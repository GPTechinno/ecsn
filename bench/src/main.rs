//! Measures what costs in ECSN's work on the Cortex-M7, in core cycles (DWT's CYCCNT), and logs it
//! through defmt: the firmware's hashes (SHA-256 for headers and transactions, SHA-512/256 for
//! the accumulator), the accumulator's additions, checks and updates (a proof `build.rs` made),
//! the v2 transport's cipher, and with the `scripts` feature Bitcoin Core's script interpreter on
//! transactions `build.rs` signed (P2WPKH, P2TR by the key). Everything runs with the instruction
//! cache alone, as the firmware runs, then with the data cache too. The heap is 384 KiB of the AXI
//! SRAM, so the data is in internal RAM, where the firmware's is in the SDRAM; the stack is at the
//! end of the AXI SRAM, or of the DTCM with the `dtcm-stack` feature, as the firmware's. It ends on
//! a breakpoint, which ends `probe-rs run` and ecsn-emu-disco's headless run.
//!
//! - NUCLEO-H743ZI2: `cargo run --release`.
//! - The emulated board: `cargo build --release --no-default-features --features disco`, then
//!   `ecsn-emu-disco --headless --no-host-sha --volatile --elf <this crate>/target/thumbv7em-none-eabihf/release/ecsn-bench`.

#![no_std]
#![no_main]

extern crate alloc;

#[cfg(feature = "scripts")]
mod cxx;
mod heap;
mod sha512;

use alloc::vec::Vec;
use core::hint::black_box;
use core::mem::MaybeUninit;

use bitcoin_hashes::Hash as _;
use chacha20_poly1305::{ChaCha20Poly1305, Key, Nonce};
use cortex_m::peripheral::DWT;
use defmt::{info, unwrap};
use rustreexo::node_hash::{AccumulatorHash, BitcoinNodeHash};
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use {defmt_rtt as _, panic_probe as _};

const BOARD: &str = if cfg!(feature = "disco") {
    "STM32H747I-DISCO (Cortex-M7)"
} else {
    "NUCLEO-H743ZI2"
};
/// The core's clock, as the firmware runs it.
const CPU_MHZ: u32 = 400;
const HEAP_BYTES: usize = 384 * 1024;

#[global_allocator]
static HEAP: heap::Heap = heap::Heap::empty();

#[repr(C, align(16))]
struct HeapMemory([MaybeUninit<u8>; HEAP_BYTES]);

static mut HEAP_MEMORY: HeapMemory = HeapMemory([MaybeUninit::uninit(); HEAP_BYTES]);

/// The clock configuration, shared with the Cortex-M4 core.
#[cfg(feature = "disco")]
#[unsafe(link_section = ".ram_d3.shared_data")]
static SHARED_DATA: MaybeUninit<embassy_stm32::SharedData> = MaybeUninit::uninit();

/// The accumulator, proof and leaves `build.rs` made.
static ACCUMULATOR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/accumulator.bin"));

/// SHA-256's compression for `bitcoin_hashes` (its `sha256-extern` feature), as the firmware
/// provides it.
///
/// # Safety
///
/// `state` and `block` point to an engine's state and a block of its input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bitcoin_hashes_sha256_compress(
    state: *mut [u32; 8],
    block: *const [u8; 64],
) {
    unsafe { bitcoin_hashes::sha256::compress(&mut *state, &*block) }
}

/// SHA-512's compression for `bitcoin_hashes` 1.1 (its `sha512-extern` feature), the
/// accumulator's hashes, as the firmware provides it.
///
/// # Safety
///
/// `state` and `block` point to an engine's state and a block of its input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bitcoin_hashes_sha512_compress(
    state: *mut [u64; 8],
    block: *const [u8; 128],
) {
    unsafe { sha512::compress_by8(&mut *state, &*block) }
}

/// 400 MHz with the buses at 200 MHz, as the firmware: on the DISCO from its 25 MHz crystal and
/// its SMPS, on the Nucleo from the HSI.
fn config() -> embassy_stm32::Config {
    use embassy_stm32::rcc::*;
    let mut config = embassy_stm32::Config::default();
    #[cfg(feature = "disco")]
    {
        config.rcc.supply_config = SupplyConfig::DirectSMPS;
        config.rcc.hse = Some(Hse {
            freq: embassy_stm32::time::Hertz(25_000_000),
            mode: HseMode::Oscillator,
        });
        config.rcc.pll1 = Some(Pll {
            source: PllSource::HSE,
            prediv: PllPreDiv::DIV5,
            mul: PllMul::MUL160,
            divp: Some(PllDiv::DIV2),
            divq: None,
            divr: None,
        });
    }
    #[cfg(not(feature = "disco"))]
    {
        config.rcc.hsi = Some(HSIPrescaler::DIV1);
        config.rcc.pll1 = Some(Pll {
            source: PllSource::HSI,
            prediv: PllPreDiv::DIV4,
            mul: PllMul::MUL50,
            fracn: None,
            divp: Some(PllDiv::DIV2),
            divq: None,
            divr: None,
        });
    }
    config.rcc.sys = Sysclk::PLL1_P;
    config.rcc.ahb_pre = AHBPrescaler::DIV2;
    config.rcc.apb1_pre = APBPrescaler::DIV2;
    config.rcc.apb2_pre = APBPrescaler::DIV2;
    config.rcc.apb3_pre = APBPrescaler::DIV2;
    config.rcc.apb4_pre = APBPrescaler::DIV2;
    config.rcc.voltage_scale = VoltageScale::Scale1;
    config
}

/// Runs `f` once, then `n` times, and logs the core cycles each of the `n` took; returns them.
fn measure(name: &str, n: u32, mut f: impl FnMut(u32)) -> u32 {
    f(0);
    let start = DWT::cycle_count();
    for i in 0..n {
        f(i);
    }
    let each = DWT::cycle_count().wrapping_sub(start) / n;
    info!(
        "{=str}: {} cycles ({} us)",
        name,
        each,
        each as u64 / CPU_MHZ as u64
    );
    each
}

/// Reads `build.rs`'s file.
struct Reader {
    at: usize,
}

impl Reader {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        bytes.copy_from_slice(&ACCUMULATOR[self.at..self.at + N]);
        self.at += N;
        bytes
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take())
    }

    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take())
    }

    fn hashes(&mut self) -> Vec<BitcoinNodeHash> {
        let count = self.u32();
        (0..count)
            .map(|_| BitcoinNodeHash::Some(self.take()))
            .collect()
    }
}

/// The accumulator, its proof of the targets, their hashes and the leaves to add.
struct Accumulator {
    stump: Stump,
    proof: Proof,
    dels: Vec<BitcoinNodeHash>,
    adds: Vec<BitcoinNodeHash>,
}

fn accumulator() -> Accumulator {
    let mut r = Reader { at: 0 };
    let leaves = r.u64();
    let roots = r.hashes();
    let targets = (0..r.u32()).map(|_| r.u64()).collect();
    let hashes = r.hashes();
    let dels = r.hashes();
    let adds = r.hashes();
    Accumulator {
        stump: Stump { leaves, roots },
        proof: Proof::new(targets, hashes),
        dels,
        adds,
    }
}

fn run(caches: &str, acc: &Accumulator) {
    info!("--- {=str}", caches);

    let mut state = [0x6a09_e667u32; 8];
    let mut block = [0x5a_u8; 64];
    let each = measure("SHA-256 compression (64 bytes)", 20_000, |i| {
        block[0] = i as u8;
        bitcoin_hashes::sha256::compress(black_box(&mut state), black_box(&block));
    });
    info!("  {} cycles a byte", each / 64);

    let mut header = [0x11_u8; 80];
    measure("header hash (double SHA-256, 80 bytes)", 20_000, |i| {
        header[76..].copy_from_slice(&i.to_le_bytes());
        black_box(bitcoin_hashes::sha256d::Hash::hash(black_box(&header)));
    });

    let mut state = [0x6a09_e667_f3bc_c908u64; 8];
    let mut block = [0xa5_u8; 128];
    let each = measure("SHA-512 compression (128 bytes)", 20_000, |i| {
        block[0] = i as u8;
        bitcoin_hashes_1::sha512::compress(black_box(&mut state), black_box(&block));
    });
    info!("  {} cycles a byte", each / 128);

    // the same compression by the other two, checked first
    let mut expected = [0x6a09_e667_f3bc_c908u64; 8];
    bitcoin_hashes_1::sha512::compress(&mut expected, &block);
    for (name, compress) in [
        (
            "SHA-512 compression, a loop of 80 rounds",
            sha512::compress_loop as fn(&mut [u64; 8], &[u8; 128]),
        ),
        (
            "SHA-512 compression, 10 passes of 8 rounds",
            sha512::compress_by8,
        ),
    ] {
        let mut got = [0x6a09_e667_f3bc_c908u64; 8];
        compress(&mut got, &block);
        defmt::assert_eq!(got, expected, "{=str}", name);
        measure(name, 20_000, |i| {
            block[0] = i as u8;
            compress(black_box(&mut state), black_box(&block));
        });
    }

    let left = BitcoinNodeHash::Some([1; 32]);
    let mut right = [2u8; 32];
    measure("accumulator parent hash (SHA-512/256)", 20_000, |i| {
        right[0] = i as u8;
        black_box(BitcoinNodeHash::parent_hash(
            black_box(&left),
            &BitcoinNodeHash::Some(right),
        ));
    });

    {
        let adds: Vec<_> = (0..2000u32)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[..4].copy_from_slice(&i.to_le_bytes());
                BitcoinNodeHash::Some(bytes)
            })
            .collect();
        let each = measure("2,000 leaves added to an empty accumulator", 3, |_| {
            black_box(Stump::new().modify(black_box(&adds), &[], &Proof::default())).ok();
        });
        info!("  {} cycles a leaf", each / 2000);
    }

    let targets = acc.proof.targets.len() as u32;
    let each = measure("proof checked", 3, |_| {
        black_box(acc.stump.verify(black_box(&acc.proof), &acc.dels)).ok();
    });
    info!(
        "  {} targets, {} hashes, {} leaves: {} cycles a target",
        targets,
        acc.proof.hashes.len(),
        acc.stump.leaves,
        each / targets
    );
    let each = measure(
        "accumulator updated (the deletions proven, the additions)",
        3,
        |_| {
            black_box(
                acc.stump
                    .modify(black_box(&acc.adds), &acc.dels, &acc.proof),
            )
            .ok();
        },
    );
    info!(
        "  {} deleted, {} added: {} cycles a leaf",
        targets,
        acc.adds.len(),
        each / (targets + acc.adds.len() as u32)
    );

    #[cfg(feature = "scripts")]
    scripts();

    let mut buffer = [0u8; 4096];
    let each = measure("ChaCha20-Poly1305 (4,096 bytes)", 200, |i| {
        let cipher = ChaCha20Poly1305::new(Key::new([7; 32]), Nonce::new([i as u8; 12]));
        black_box(cipher.encrypt(black_box(&mut buffer), None));
    });
    info!("  {} cycles a byte", each / 4096);
}

/// The transactions `build.rs` signed, their scripts checked by Bitcoin Core's interpreter under
/// the flags of a block after Taproot: the cycles an input takes.
#[cfg(feature = "scripts")]
fn scripts() {
    use bitcoin::{Amount, ScriptBuf, TxOut};

    static SIGNED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/scripts.bin"));
    let mut at = 0;
    let u32_at = |at: &mut usize| {
        let v = u32::from_le_bytes(unwrap!(SIGNED[*at..*at + 4].try_into()));
        *at += 4;
        v
    };
    for _ in 0..u32_at(&mut at) {
        let kind = u32_at(&mut at);
        let len = u32_at(&mut at) as usize;
        let tx = &SIGNED[at..at + len];
        at += len;
        let spent: Vec<TxOut> = (0..u32_at(&mut at))
            .map(|_| {
                let value = u64::from_le_bytes(unwrap!(SIGNED[at..at + 8].try_into()));
                at += 8;
                let len = u32_at(&mut at) as usize;
                let script = ScriptBuf::from(SIGNED[at..at + len].to_vec());
                at += len;
                TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: script,
                }
            })
            .collect();
        let inputs = spent.len() as u32;
        let name = if kind == 0 {
            "scripts, P2WPKH (ECDSA)"
        } else {
            "scripts, P2TR by the key (Schnorr)"
        };
        let each = measure(name, 3, |_| {
            defmt::assert!(ecsn_consensus::verify_scripts(black_box(tx), &spent, 0x20e15).is_ok());
        });
        info!("  {} inputs: {} cycles an input", inputs, each / inputs);
    }
}

#[cortex_m_rt::entry]
fn main() -> ! {
    #[cfg(feature = "disco")]
    let _p = embassy_stm32::init_primary(config(), &SHARED_DATA);
    #[cfg(not(feature = "disco"))]
    let _p = embassy_stm32::init(config());
    // SAFETY: once, before any allocation, with memory nothing else uses
    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_MEMORY) as usize, HEAP_BYTES) };
    // SAFETY: once, the heap ready, before the script interpreter runs
    #[cfg(feature = "scripts")]
    unsafe {
        cxx::run_constructors()
    };

    let mut core = unwrap!(cortex_m::Peripherals::take());
    core.DCB.enable_trace();
    // DWT_LAR: the Cortex-M7 keeps the DWT locked until this key is written
    unsafe { core::ptr::write_volatile(0xE000_1FB0 as *mut u32, 0xC5AC_CE55) };
    core.DWT.enable_cycle_counter();
    info!(
        "ecsn-bench on the {=str}, the core at {} MHz",
        BOARD, CPU_MHZ
    );
    let sp = cortex_m::register::msp::read();
    info!(
        "stack in the {=str}, at {=u32:#010x}",
        if sp < 0x2400_0000 { "DTCM" } else { "AXI SRAM" },
        sp
    );

    let acc = accumulator();
    core.SCB.enable_icache();
    run("instruction cache (as the firmware)", &acc);
    core.SCB.enable_dcache(&mut core.CPUID);
    run("instruction and data caches", &acc);
    info!("heap: {} KiB at most", HEAP.peak() / 1024);

    info!("done");
    cortex_m::asm::bkpt();
    loop {
        cortex_m::asm::wfi();
    }
}
