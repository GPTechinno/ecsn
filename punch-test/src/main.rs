//! Hole punching between two NUCLEO-144 boards behind real NATs: `ecsn::punch_client` over
//! embassy-net on a NUCLEO-H743ZI2 (`h743`, the default) or a NUCLEO-F767ZI (`f767`), through
//! an `ecsn-rendezvous` coordinator on a server. Each board gets an address by DHCP, connects to
//! the coordinator, registers its slot toward its partner, and the one whose key sorts first asks
//! for the other: the coordinator tells both to punch, and they link. Each reports the outcome to
//! the coordinator, whose log shows it.
//!
//! Set at build time:
//! - `PUNCH_COORDINATOR`: the coordinator, `host:port` (a name resolved by DNS, or an address);
//! - `PUNCH_SECRET`: this board's secret key, 64 hex digits (a key file of `ecsn-host`'s);
//! - `PUNCH_PARTNER`: the other board's public key (x-only), 64 hex digits;
//! - `PUNCH_NETWORK`: the magic of the v2 transport and the slots, `bitcoin` by default (as the
//!   coordinator's `--network`).
//!
//! LEDs: red while connecting to the coordinator, the middle one (yellow on the H743, blue on the
//! F767) once registered, green while linked with the partner.
//!
//! `just punch-test h743` or `just punch-test f767` builds it and runs it through the board's
//! ST-LINK; `just punch-test disco` (`disco`, the STM32H747I-DISCO) runs it on `ecsn-emu-disco`,
//! whose router proxies its connections through the host; `ecsn-host --key FILE --show-key` makes a key pair. The other end can be
//! `ecsn-host --coordinator` on a computer instead of a second board.

#![no_std]
#![no_main]

extern crate alloc;

mod heap;
mod log;

use core::cell::RefCell;
use core::mem::MaybeUninit;
use core::net::{IpAddr, SocketAddr};
use core::str::FromStr;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::Network;
use defmt::{info, unwrap, warn, Debug2Format, Display2Format};
use ecsn::node::{Clock, Dialer};
use ecsn::punch::Identity;
use ecsn::punch_client::{Client, State};
use embassy_executor::Spawner;
use embassy_futures::select::{select3, Either3};
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::{IpAddress, IpEndpoint, IpListenEndpoint, Stack, StackResources};
use embassy_stm32::eth::{Ethernet, GenericPhy, PacketQueue, Sma};
use embassy_stm32::gpio::{Level, Output, Speed};
use embassy_stm32::peripherals::{ETH, ETH_SMA, RNG};
use embassy_stm32::rng::Rng;
use embassy_stm32::{bind_interrupts, eth, rng};
use embassy_time::{Duration, Instant, Timer};
use static_cell::StaticCell;
use {defmt_rtt as _, panic_probe as _};

bind_interrupts!(struct Irqs {
    ETH => eth::InterruptHandler;
    RNG => rng::InterruptHandler<RNG>;
});

#[cfg(feature = "h743")]
const USER_AGENT: &str = "/ecsn-punch-test:NUCLEO-H743ZI2/";
#[cfg(feature = "f767")]
const USER_AGENT: &str = "/ecsn-punch-test:NUCLEO-F767ZI/";
#[cfg(feature = "disco")]
const USER_AGENT: &str = "/ecsn-punch-test:STM32H747I-DISCO/";

const COORDINATOR: &str = env!(
    "PUNCH_COORDINATOR",
    "set PUNCH_COORDINATOR to the coordinator, host:port"
);
const SECRET: &str = env!(
    "PUNCH_SECRET",
    "set PUNCH_SECRET to this board's secret key, 64 hex digits"
);
const PARTNER: &str = env!(
    "PUNCH_PARTNER",
    "set PUNCH_PARTNER to the other board's public key, 64 hex digits"
);
const NETWORK: Option<&str> = option_env!("PUNCH_NETWORK");

/// Milliseconds between two connections tried while punching.
const PUNCH_RETRY: u64 = 250;
/// The bytes of each socket buffer.
const BUFFER: usize = 4096;
const HEAP_BYTES: usize = 128 * 1024;

#[global_allocator]
static HEAP: heap::Heap = heap::Heap::empty();

#[repr(C, align(16))]
struct HeapMemory([MaybeUninit<u8>; HEAP_BYTES]);

static mut HEAP_MEMORY: HeapMemory = HeapMemory([MaybeUninit::uninit(); HEAP_BYTES]);

/// What the H747's two cores share: only the Cortex-M7 runs here, so anywhere in RAM.
#[cfg(feature = "disco")]
static SHARED_DATA: MaybeUninit<embassy_stm32::SharedData> = MaybeUninit::uninit();

type Device = Ethernet<'static, ETH, GenericPhy<Sma<'static, ETH_SMA>>>;

#[embassy_executor::task]
async fn net_task(mut runner: embassy_net::Runner<'static, Device>) -> ! {
    runner.run().await
}

/// The H743 at 400 MHz from the HSI, its RNG on the HSI48; the F767 at 216 MHz from the ST-LINK's
/// 8 MHz, its RNG on the PLL's 48 MHz; the DISCO's H747 at 400 MHz from its 25 MHz crystal, on its
/// SMPS.
fn config() -> embassy_stm32::Config {
    use embassy_stm32::rcc::*;
    let mut config = embassy_stm32::Config::default();
    #[cfg(feature = "h743")]
    {
        config.rcc.hsi = Some(HSIPrescaler::DIV1);
        config.rcc.csi = true;
        config.rcc.hsi48 = Some(Default::default());
        config.rcc.pll1 = Some(Pll {
            source: PllSource::HSI,
            prediv: PllPreDiv::DIV4,
            mul: PllMul::MUL50,
            fracn: None,
            divp: Some(PllDiv::DIV2),
            divq: None,
            divr: None,
        });
        config.rcc.sys = Sysclk::PLL1_P;
        config.rcc.ahb_pre = AHBPrescaler::DIV2;
        config.rcc.apb1_pre = APBPrescaler::DIV2;
        config.rcc.apb2_pre = APBPrescaler::DIV2;
        config.rcc.apb3_pre = APBPrescaler::DIV2;
        config.rcc.apb4_pre = APBPrescaler::DIV2;
        config.rcc.voltage_scale = VoltageScale::Scale1;
    }
    #[cfg(feature = "f767")]
    {
        config.rcc.hse = Some(Hse {
            freq: embassy_stm32::time::Hertz(8_000_000),
            mode: HseMode::Bypass,
        });
        config.rcc.pll_src = PllSource::HSE;
        config.rcc.pll = Some(Pll {
            prediv: PllPreDiv::DIV4,
            mul: PllMul::MUL216,
            divp: Some(PllPDiv::DIV2),
            divq: Some(PllQDiv::DIV9),
            divr: None,
        });
        config.rcc.sys = Sysclk::PLL1_P;
        config.rcc.ahb_pre = AHBPrescaler::DIV1;
        config.rcc.apb1_pre = APBPrescaler::DIV4;
        config.rcc.apb2_pre = APBPrescaler::DIV2;
    }
    #[cfg(feature = "disco")]
    {
        config.rcc.supply_config = SupplyConfig::DirectSMPS;
        config.rcc.hse = Some(Hse {
            freq: embassy_stm32::time::Hertz(25_000_000),
            mode: HseMode::Oscillator,
        });
        config.rcc.hsi48 = Some(Default::default());
        config.rcc.pll1 = Some(Pll {
            source: PllSource::HSE,
            prediv: PllPreDiv::DIV5,
            mul: PllMul::MUL160,
            divp: Some(PllDiv::DIV2),
            divq: None,
            divr: None,
        });
        config.rcc.sys = Sysclk::PLL1_P;
        config.rcc.ahb_pre = AHBPrescaler::DIV2;
        config.rcc.apb1_pre = APBPrescaler::DIV2;
        config.rcc.apb2_pre = APBPrescaler::DIV2;
        config.rcc.apb3_pre = APBPrescaler::DIV2;
        config.rcc.apb4_pre = APBPrescaler::DIV2;
        config.rcc.voltage_scale = VoltageScale::Scale1;
    }
    config
}

struct BoardClock;

impl Clock for BoardClock {
    fn now(&self) -> u64 {
        Instant::now().as_secs()
    }

    fn unix(&self) -> i64 {
        0
    }

    async fn sleep(&self, seconds: u64) {
        Timer::after_secs(seconds).await;
    }
}

fn endpoint(addr: SocketAddr) -> Option<IpEndpoint> {
    match addr.ip() {
        IpAddr::V4(ip) => Some(IpEndpoint::new(IpAddress::Ipv4(ip), addr.port())),
        IpAddr::V6(_) => None,
    }
}

fn socket_addr(endpoint: IpEndpoint) -> SocketAddr {
    let IpAddress::Ipv4(ip) = endpoint.addr;
    SocketAddr::new(IpAddr::V4(ip), endpoint.port)
}

/// TCP connections through the stack: `connect`, and `punch` from a chosen local port with a
/// listener on it. Its buffers: a connection's receive and send, then a listener's.
struct NetDialer {
    stack: Stack<'static>,
    rng: &'static RefCell<Rng<'static, RNG>>,
    buffers: &'static mut [[u8; BUFFER]; 4],
}

impl Dialer for NetDialer {
    type Io<'a> = TcpSocket<'a>;

    async fn connect(&mut self, addr: SocketAddr) -> Option<TcpSocket<'_>> {
        let remote = endpoint(addr)?;
        let [rx, tx, ..] = &mut *self.buffers;
        let mut socket = TcpSocket::new(self.stack, rx, tx);
        socket.set_timeout(Some(Duration::from_secs(600)));
        match embassy_time::with_timeout(Duration::from_secs(10), socket.connect(remote)).await {
            Ok(Ok(())) => {
                socket.set_keep_alive(Some(Duration::from_secs(60)));
                Some(socket)
            }
            _ => None,
        }
    }

    fn random(&mut self) -> [u8; 64] {
        let mut bytes = [0; 64];
        self.rng.borrow_mut().fill_bytes(&mut bytes);
        bytes
    }

    fn local_addr<'a>(io: &TcpSocket<'a>) -> Option<SocketAddr>
    where
        Self: 'a,
    {
        io.local_endpoint().map(socket_addr)
    }

    async fn punch(
        &mut self,
        local: SocketAddr,
        addr: SocketAddr,
        ms: u64,
    ) -> Option<TcpSocket<'_>> {
        let remote = endpoint(addr)?;
        let IpAddr::V4(local_ip) = local.ip() else {
            return None;
        };
        let from = IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(local_ip)),
            port: local.port(),
        };
        let [crx, ctx, lrx, ltx] = &mut *self.buffers;
        // the connecting socket first: smoltcp gives a packet to the first socket that takes it,
        // so a SYN of the four-tuple it connects goes to it (a simultaneous open), the listener
        // getting the others
        let mut connector = TcpSocket::new(self.stack, crx, ctx);
        let mut listener = TcpSocket::new(self.stack, lrx, ltx);
        let accepted = {
            let accept = listener.accept(local.port());
            let connect = async {
                loop {
                    if connector.connect_from(remote, from).await.is_ok() {
                        return;
                    }
                    connector.abort();
                    Timer::after_millis(PUNCH_RETRY).await;
                }
            };
            match select3(accept, connect, Timer::after_millis(ms)).await {
                Either3::First(Ok(())) => Some(true),
                Either3::First(Err(_)) => None,
                Either3::Second(()) => Some(false),
                Either3::Third(()) => None,
            }
        };
        let mut socket = match accepted {
            Some(true) => {
                connector.abort();
                listener
            }
            Some(false) => {
                listener.abort();
                connector
            }
            None => return None,
        };
        socket.set_timeout(Some(Duration::from_secs(600)));
        socket.set_keep_alive(Some(Duration::from_secs(60)));
        Some(socket)
    }
}

/// The coordinator's address: `PUNCH_COORDINATOR` as an address, or its name resolved.
async fn coordinator(stack: Stack<'static>) -> SocketAddr {
    if let Ok(addr) = SocketAddr::from_str(COORDINATOR) {
        return addr;
    }
    let (host, port) = unwrap!(COORDINATOR.rsplit_once(':'), "PUNCH_COORDINATOR: host:port");
    let port: u16 = unwrap!(port.parse().ok(), "PUNCH_COORDINATOR: a port");
    loop {
        match stack.dns_query(host, DnsQueryType::A).await {
            Ok(addresses) if !addresses.is_empty() => {
                let IpAddress::Ipv4(ip) = addresses[0];
                return SocketAddr::new(IpAddr::V4(ip), port);
            }
            _ => {
                warn!("{=str}: not resolved", host);
                Timer::after_secs(5).await;
            }
        }
    }
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    #[cfg(not(feature = "disco"))]
    let p = embassy_stm32::init(config());
    #[cfg(feature = "disco")]
    let p = embassy_stm32::init_primary(config(), &SHARED_DATA);
    // SAFETY: once, before any allocation, with memory nothing else uses
    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_MEMORY) as usize, HEAP_BYTES) };
    log::init();
    info!("{=str}", USER_AGENT);

    // red, the middle one, green; the DISCO's are lit low (red, orange, green there)
    #[cfg(feature = "h743")]
    let (pins, lit) = ((p.PB14, p.PE1, p.PB0), Level::High);
    #[cfg(feature = "f767")]
    let (pins, lit) = ((p.PB14, p.PB7, p.PB0), Level::High);
    #[cfg(feature = "disco")]
    let (pins, lit) = ((p.PI14, p.PI13, p.PI12), Level::Low);
    let dark = if lit == Level::High {
        Level::Low
    } else {
        Level::High
    };
    let leds = RefCell::new([
        Output::new(pins.0, lit, Speed::Low),
        Output::new(pins.1, dark, Speed::Low),
        Output::new(pins.2, dark, Speed::Low),
    ]);
    let show = |state: State| {
        let on = match state {
            State::Connecting => 0,
            State::Registered | State::Punching => 1,
            State::Linked => 2,
        };
        for (i, led) in leds.borrow_mut().iter_mut().enumerate() {
            led.set_level(if i == on { lit } else { dark });
        }
        if state == State::Linked {
            info!("heap: {=usize} bytes at most", HEAP.peak());
        }
    };

    static RNG_CELL: StaticCell<RefCell<Rng<'static, RNG>>> = StaticCell::new();
    let rng = RNG_CELL.init(RefCell::new(Rng::new(p.RNG, Irqs)));
    let mut seed = [0; 8];
    rng.borrow_mut().fill_bytes(&mut seed);
    // a locally administered address from the chip's unique ID
    let uid = embassy_stm32::uid::uid();
    let mac = [0x02, uid[0], uid[2], uid[4], uid[6], uid[8]];

    // RMII as on the NUCLEO-144 boards, but for TXD1 on the DISCO
    #[cfg(not(feature = "disco"))]
    let txd1 = p.PB13;
    #[cfg(feature = "disco")]
    let txd1 = p.PG12;
    static PACKETS: StaticCell<PacketQueue<4, 4>> = StaticCell::new();
    let device = Ethernet::new(
        PACKETS.init(PacketQueue::new()),
        p.ETH,
        Irqs,
        p.PA1,
        p.PA7,
        p.PC4,
        p.PC5,
        p.PG13,
        txd1,
        p.PG11,
        mac,
        p.ETH_SMA,
        p.PA2,
        p.PC1,
    );
    static RESOURCES: StaticCell<StackResources<8>> = StaticCell::new();
    let (stack, runner) = embassy_net::new(
        device,
        embassy_net::Config::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        u64::from_le_bytes(seed),
    );
    spawner.spawn(unwrap!(net_task(runner)));
    while embassy_time::with_timeout(Duration::from_secs(5), stack.wait_link_up())
        .await
        .is_err()
    {
        warn!("no Ethernet link");
    }
    info!("Ethernet link up");
    stack.wait_config_up().await;
    if let Some(config) = stack.config_v4() {
        info!("address {}", Debug2Format(&config.address));
    }

    let secret = unwrap!(
        <[u8; 32]>::from_hex(SECRET).ok(),
        "PUNCH_SECRET: 64 hex digits"
    );
    let identity = unwrap!(Identity::from_secret(&secret), "PUNCH_SECRET: a secret key");
    let partner = unwrap!(
        <[u8; 32]>::from_hex(PARTNER).ok(),
        "PUNCH_PARTNER: 64 hex digits"
    );
    let network = match NETWORK {
        Some("testnet4") => Network::Testnet4,
        Some("signet") => Network::Signet,
        Some("regtest") => Network::Regtest,
        _ => Network::Bitcoin,
    };
    info!(
        "key {}, partner {=str}",
        Display2Format(&identity.key().as_hex()),
        PARTNER
    );
    let coordinator = coordinator(stack).await;
    info!("coordinator {}", Debug2Format(&coordinator));

    static BUFFERS: StaticCell<[[[u8; BUFFER]; 4]; 2]> = StaticCell::new();
    let [to_coordinator, to_partner] = BUFFERS.init([[[0; BUFFER]; 4]; 2]);
    let mut to_coordinator = NetDialer {
        stack,
        rng,
        buffers: to_coordinator,
    };
    let mut to_partner = NetDialer {
        stack,
        rng,
        buffers: to_partner,
    };
    let client = Client {
        coordinator,
        network,
        identity: &identity,
        partner,
        user_agent: USER_AGENT,
    };
    client
        .run(&mut to_coordinator, &mut to_partner, &BoardClock, &show)
        .await
}
