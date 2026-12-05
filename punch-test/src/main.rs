//! Hole punching between two NUCLEO-144 boards behind real NATs: `ecsn::coordinator` over
//! embassy-net on a NUCLEO-H743ZI2 (`h743`, the default) or a NUCLEO-F767ZI (`f767`), through
//! the hole-punching coordinator (a Cloudflare Worker, or `hpc serve`). Each board gets an address
//! by DHCP, opens the coordinator's WebSocket and authenticates with Noise, registers its slot
//! toward its partner, and the one whose key sorts first asks for the other: each learns its
//! public port from a STUN server, the coordinator tells both when to punch, and they link. Each
//! reports the outcome to the coordinator, whose log shows it.
//!
//! Set at build time:
//! - `PUNCH_COORDINATOR`: the coordinator's WebSocket, `ws://host[:port]/v1/ecsn` (a name resolved
//!   by DNS, or an address);
//! - `PUNCH_COORDINATOR_KEY`: its key on the network (`/v1/ecsn/key`), 64 hex digits;
//! - `PUNCH_ENROLLMENT`: the network owner's signature of this board's key toward the coordinator
//!   (`ecsn-host --show-noise-key`, then `hpc enroll`), 128 hex digits;
//! - `PUNCH_SECRET`: this board's secret key, 64 hex digits (a key file of `ecsn-host`'s);
//! - `PUNCH_PARTNER`: the other board's public key (x-only), 64 hex digits;
//! - `PUNCH_NETWORK`: the magic of the v2 transport and the slots, `bitcoin` by default (the
//!   partner's).
//!
//! LEDs: red while connecting to the coordinator, the middle one (yellow on the H743, blue on the
//! F767) once registered, green while linked with the partner.
//!
//! With nothing but power and a network (a board at a friend's, no debugger), its log goes to the
//! coordinator, whose own log shows it under the board's connection: the log is kept in a ring of
//! 8 KiB while the coordinator is not reached, then sent (`log`). It opens with what reset
//! the board and, after a panic, the panic's message, kept in RAM through the reset that follows
//! (with a debugger attached the panic stops there instead). A watchdog resets a board that hangs
//! for 20 s (not on the DISCO).
//!
//! `just punch-test h743` or `just punch-test f767` builds it and runs it through the board's
//! ST-LINK; `just punch-test disco` (`disco`, the STM32H747I-DISCO) runs it on `ecsn-emu-disco`,
//! whose router proxies its connections through the host; `ecsn-host --key FILE --show-key` makes a
//! key pair. The other end can be `ecsn-host --punch-only` on a computer instead of a second board.
//! For a test away from here, `just punch-pair` builds both boards against the coordinator with a key each (kept in
//! `keys/`), and `just punch-flash h743` or `just punch-flash f767` writes each into its board.

#![no_std]
#![no_main]

extern crate alloc;

mod heap;
mod log;

use core::cell::RefCell;
use core::fmt::Write;
use core::mem::MaybeUninit;
use core::net::{IpAddr, SocketAddr};
use core::ptr::addr_of_mut;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::Network;
use defmt::unwrap;
use defmt_rtt as _;
use ecsn::coordinator::{Client, Coordinator, State};
use ecsn::node::{Clock, Dialer, Resolver};
use ecsn::punch::Identity;
use embassy_executor::Spawner;
use embassy_futures::select::{select3, Either3};
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::{IpAddress, IpEndpoint, IpListenEndpoint, Stack, StackResources};
use embassy_stm32::eth::{Ethernet, GenericPhy, PacketQueue, Sma};
use embassy_stm32::gpio::{Level, Output, Speed};
use embassy_stm32::peripherals::{ETH, ETH_SMA, RNG};
use embassy_stm32::rng::Rng;
#[cfg(not(feature = "disco"))]
use embassy_stm32::wdg::IndependentWatchdog;
use embassy_stm32::{bind_interrupts, eth, rng};
use embassy_time::{Duration, Instant, Timer};
use static_cell::StaticCell;
use tracing::{info, warn};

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
    "set PUNCH_COORDINATOR to the coordinator's WebSocket, ws://host[:port]/v1/ecsn"
);
const COORDINATOR_KEY: &str = env!(
    "PUNCH_COORDINATOR_KEY",
    "set PUNCH_COORDINATOR_KEY to the coordinator's key, 64 hex digits"
);
const ENROLLMENT: &str = env!(
    "PUNCH_ENROLLMENT",
    "set PUNCH_ENROLLMENT to this board's enrollment, 128 hex digits"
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

/// The last panic's message, in RAM the reset does not clear (`.uninit`), valid when `magic` is.
#[repr(C)]
struct PanicRecord {
    magic: u32,
    len: u32,
    text: [u8; 256],
}

const PANIC_MAGIC: u32 = 0x5041_4e43;

#[link_section = ".uninit.PANIC"]
static mut PANIC: MaybeUninit<PanicRecord> = MaybeUninit::uninit();

/// Text into a fixed buffer, cut when full.
struct Text<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Keeps the message for the next boot's log, then resets the board; with a debugger attached,
/// faults instead, so that the debugger stops there.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    cortex_m::interrupt::disable();
    // SAFETY: interrupts are off and nothing else runs; the record holds plain integers
    let record = unsafe { &mut *addr_of_mut!(PANIC).cast::<PanicRecord>() };
    let mut text = Text {
        buf: &mut record.text,
        len: 0,
    };
    let _ = write!(text, "{info}");
    record.len = text.len as u32;
    record.magic = PANIC_MAGIC;
    defmt::error!("{}", defmt::Display2Format(info));
    if cortex_m::peripheral::DCB::is_debugger_attached() {
        cortex_m::asm::udf()
    }
    cortex_m::peripheral::SCB::sys_reset()
}

/// The previous run's panic message, if it panicked; forgotten once read.
fn last_panic() -> Option<alloc::string::String> {
    // SAFETY: before any panic of this run; the record holds plain integers, whatever the RAM
    let record = unsafe { &mut *addr_of_mut!(PANIC).cast::<PanicRecord>() };
    if record.magic != PANIC_MAGIC {
        return None;
    }
    record.magic = 0;
    let len = (record.len as usize).min(record.text.len());
    Some(alloc::string::String::from_utf8_lossy(&record.text[..len]).into_owned())
}

/// What reset the chip, its flags cleared once read.
fn reset_cause() -> &'static str {
    #[cfg(feature = "h743")]
    {
        let rcc = embassy_stm32::pac::RCC;
        let rsr = rcc.rsr().read();
        rcc.rsr().modify(|w| w.set_rmvf(true));
        // the reset pin's flag goes with every reset, the power-on's with brown-outs
        if rsr.iwdg1rstf() {
            "the watchdog"
        } else if rsr.wwdg1rstf() {
            "the window watchdog"
        } else if rsr.sftrstf() {
            "software (a panic, or a debugger)"
        } else if rsr.porrstf() || rsr.borrstf() {
            "power on"
        } else if rsr.pinrstf() {
            "the reset button"
        } else {
            "something unknown"
        }
    }
    #[cfg(feature = "f767")]
    {
        let rcc = embassy_stm32::pac::RCC;
        let csr = rcc.csr().read();
        rcc.csr().modify(|w| w.set_rmvf(true));
        if csr.wdgrstf() {
            "the watchdog"
        } else if csr.wwdgrstf() {
            "the window watchdog"
        } else if csr.sftrstf() {
            "software (a panic, or a debugger)"
        } else if csr.porrstf() || csr.borrstf() {
            "power on"
        } else if csr.padrstf() {
            "the reset button"
        } else {
            "something unknown"
        }
    }
    #[cfg(feature = "disco")]
    {
        "something not read on the DISCO"
    }
}

type Device = Ethernet<'static, ETH, GenericPhy<Sma<'static, ETH_SMA>>>;

#[embassy_executor::task]
async fn net_task(mut runner: embassy_net::Runner<'static, Device>) -> ! {
    runner.run().await
}

#[cfg(feature = "h743")]
type Watchdog = IndependentWatchdog<'static, embassy_stm32::peripherals::IWDG1>;
#[cfg(feature = "f767")]
type Watchdog = IndependentWatchdog<'static, embassy_stm32::peripherals::IWDG>;

/// Microseconds without a pet before the watchdog resets the chip.
#[cfg(not(feature = "disco"))]
const WATCHDOG_US: u32 = 20_000_000;

/// Pets the watchdog while the executor runs.
#[cfg(not(feature = "disco"))]
#[embassy_executor::task]
async fn watchdog_task(mut dog: Watchdog) -> ! {
    dog.unleash();
    loop {
        dog.pet();
        Timer::after_secs(2).await;
    }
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

    fn now_ms(&self) -> u64 {
        Instant::now().as_millis()
    }

    async fn sleep_ms(&self, ms: u64) {
        Timer::after_millis(ms).await;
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

/// Names resolved by the stack's DNS client, its IPv4 addresses only.
struct NetResolver(Stack<'static>);

impl Resolver for NetResolver {
    async fn resolve(&mut self, name: &str) -> alloc::vec::Vec<IpAddr> {
        match self.0.dns_query(name, DnsQueryType::A).await {
            Ok(addresses) => addresses
                .iter()
                .map(|address| {
                    let IpAddress::Ipv4(ip) = *address;
                    IpAddr::V4(ip)
                })
                .collect(),
            Err(_) => {
                warn!("{name}: not resolved");
                alloc::vec::Vec::new()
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
    info!("{USER_AGENT}, reset by {}", reset_cause());
    if let Some(message) = last_panic() {
        warn!("the last run {message}");
    }
    #[cfg(feature = "h743")]
    let dog = IndependentWatchdog::new(p.IWDG1, WATCHDOG_US);
    #[cfg(feature = "f767")]
    let dog = IndependentWatchdog::new(p.IWDG, WATCHDOG_US);
    #[cfg(not(feature = "disco"))]
    spawner.spawn(unwrap!(watchdog_task(dog)));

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
            info!("heap: {} bytes at most", HEAP.peak());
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
    // said once, not every time, so as not to fill the ring
    if embassy_time::with_timeout(Duration::from_secs(5), stack.wait_link_up())
        .await
        .is_err()
    {
        warn!("no Ethernet link yet");
        stack.wait_link_up().await;
    }
    info!("Ethernet link up after {} s", Instant::now().as_secs());
    if embassy_time::with_timeout(Duration::from_secs(10), stack.wait_config_up())
        .await
        .is_err()
    {
        warn!("no DHCP lease yet");
        stack.wait_config_up().await;
    }
    if let Some(config) = stack.config_v4() {
        info!(
            "address {} by DHCP after {} s, gateway {:?}, DNS {:?}",
            config.address,
            Instant::now().as_secs(),
            config.gateway,
            config.dns_servers
        );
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
    info!("key {}, partner {PARTNER}", identity.key().as_hex());
    let coordinator = unwrap!(
        Coordinator::parse(COORDINATOR, COORDINATOR_KEY, ENROLLMENT).ok(),
        "PUNCH_COORDINATOR, PUNCH_COORDINATOR_KEY or PUNCH_ENROLLMENT"
    );
    info!(
        "coordinator {}, our key toward it {}",
        coordinator.url,
        identity.noise_key().as_hex()
    );

    // the coordinator's WebSocket, the STUN connection a punch goes from, the punched one
    static BUFFERS: StaticCell<[[[u8; BUFFER]; 4]; 3]> = StaticCell::new();
    let [to_coordinator, to_stun, to_partner] = BUFFERS.init([[[0; BUFFER]; 4]; 3]);
    let dialer = |buffers| NetDialer {
        stack,
        rng,
        buffers,
    };
    let (mut to_coordinator, mut to_stun, mut to_partner) =
        (dialer(to_coordinator), dialer(to_stun), dialer(to_partner));
    let partners = [partner];
    let client = Client {
        coordinator: &coordinator,
        network,
        identity: &identity,
        partners: &partners,
        user_agent: USER_AGENT,
        services: 0,
        height: &|| 0,
        ready: &|| true,
        logs: Some(&log::Remote),
    };
    client
        .run(
            &mut to_coordinator,
            &mut to_stun,
            &mut to_partner,
            &mut NetResolver(stack),
            &BoardClock,
            &show,
        )
        .await
}
