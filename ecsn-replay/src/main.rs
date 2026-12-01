//! Replays a recording of `ecsn-mempool` as a mempool on the board's heap, to measure how
//! fragmented the heap gets: every allocation of this program, the mempool's transactions and
//! indexes and the blocks included, goes to a TLSF allocator (rlsf with embedded-alloc's
//! parameters) over a 32 MiB arena, as on the board. Built for `wasm32-wasip1` and run with
//! wasmtime, its pointers and `usize` are 32-bit as the board's:
//!
//! ```text
//! cargo build -p ecsn-replay --release --target wasm32-wasip1
//! wasmtime run --dir <dir> target/wasm32-wasip1/release/ecsn-replay.wasm <dir>/<recording> <cap MiB> [decoded | raw | ecsn | ecsn-isolated <MiB> | compact]
//! ```
//!
//! The mempool: each transaction kept until a block confirms it or conflicts with it (or a later
//! one spends the same output, replacing it), with what spends from it, kept decoded, or as its raw
//! bytes with the outputs it spends (`raw`); beyond `cap` (its
//! transactions' serialized bytes) the oldest leave first. Or the node's own mempool
//! (`ecsn::mempool::Mempool`, `ecsn`), its transactions held unchecked (the recording has not
//! what they spend) at a fee rate drawn from their txid, 1 to 50 sat/vB: the lowest rates leave
//! first, and a conflict replaces only at a higher rate. `ecsn-isolated` is the same mempool with
//! its allocations (its transactions decoded there too) in a region of its own at the arena's end,
//! a second TLSF of the given size. `compact` is the prototype of `compact.rs`, with the same
//! rules, its arena and tables in a region of their own of the size they take. Each block: its
//! payload, decoded, held with a proof's room while validated, then dropped. The node's other
//! memory at boot is a block of 3 MiB allocated first.
//!
//! Printed: a line every 2,000 transactions and at each block (time, transactions, their bytes,
//! the heap taken, free, its largest free block, and the region's), and a summary: the memory a
//! transaction takes against its size, the smallest largest-free-block of the main heap at a
//! block's arrival, the blocks whose payload would not have fitted in one free block.

mod compact;

use std::alloc::{GlobalAlloc, Layout};
use std::cell::UnsafeCell;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, Read};
use std::mem::MaybeUninit;
use std::process::ExitCode;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::{Block, OutPoint, Transaction, Txid};
use compact::Compact;
use ecsn::mempool::Mempool;
use rlsf::Tlsf;

/// The board's heap: its 32 MiB of SDRAM.
const ARENA: usize = 32 << 20;
/// The node's memory taken at boot (chain state, accumulator, buffers), before any mempool.
const BOOT: usize = 3 << 20;
/// The memory of this program's start (its arguments), before the arena is split.
const START: usize = 64 << 10;

type TlsfHeap = Tlsf<'static, usize, usize, { usize::BITS as usize }, { usize::BITS as usize }>;

/// The arena's memory, aligned as the allocator's blocks are, so that it all becomes the pool.
#[repr(C, align(16))]
struct Memory<const N: usize>([MaybeUninit<u8>; N]);

/// A TLSF pool over a part of the memory, with the bytes allocated in it and their peak.
struct Pool {
    tlsf: TlsfHeap,
    start: usize,
    /// The bytes the pool covers.
    len: usize,
    allocated: usize,
    peak: usize,
}

impl Pool {
    const fn new() -> Self {
        Self {
            tlsf: Tlsf::new(),
            start: 0,
            len: 0,
            allocated: 0,
            peak: 0,
        }
    }

    /// # Safety
    /// Once, with memory nothing else uses.
    unsafe fn cover(&mut self, start: *mut u8, len: usize) {
        let region = NonNull::slice_from_raw_parts(NonNull::new(start).unwrap(), len);
        let covered = unsafe { self.tlsf.insert_free_block_ptr(region) };
        self.start = start as usize;
        self.len = covered.map_or(0, |n| n.get());
    }

    fn contains(&self, ptr: *mut u8) -> bool {
        let p = ptr as usize;
        self.len > 0 && p >= self.start && p < self.start + self.len
    }

    /// Free bytes, and the largest free block.
    fn free(&self) -> (usize, usize) {
        if self.len == 0 {
            return (0, 0);
        }
        let mut total = 0;
        let mut largest = 0;
        let pool =
            NonNull::slice_from_raw_parts(NonNull::new(self.start as *mut u8).unwrap(), self.len);
        // SAFETY: the bytes the pool covers, between allocations
        for block in unsafe { self.tlsf.iter_blocks(pool) } {
            if !block.is_occupied() {
                total += block.max_payload_size();
                largest = largest.max(block.max_payload_size());
            }
        }
        (total, largest)
    }
}

/// The program's start pool, then the arena: its main heap and, at its end, the region of the
/// mempool, which takes the allocations made while [`REGION`] is set.
struct Heap {
    start_memory: UnsafeCell<Memory<START>>,
    memory: UnsafeCell<Memory<ARENA>>,
    start: UnsafeCell<Pool>,
    main: UnsafeCell<Pool>,
    region: UnsafeCell<Pool>,
}

// one thread
unsafe impl Sync for Heap {}

/// Whether allocations go to the mempool's region.
static REGION: AtomicBool = AtomicBool::new(false);
/// Whether the arena is split yet.
static SPLIT: AtomicBool = AtomicBool::new(false);

impl Heap {
    const fn new() -> Self {
        Self {
            start_memory: UnsafeCell::new(Memory([MaybeUninit::uninit(); START])),
            memory: UnsafeCell::new(Memory([MaybeUninit::uninit(); ARENA])),
            start: UnsafeCell::new(Pool::new()),
            main: UnsafeCell::new(Pool::new()),
            region: UnsafeCell::new(Pool::new()),
        }
    }

    // one thread, and the allocator never calls back into itself: one `&mut` at a time
    #[allow(clippy::mut_from_ref)]
    unsafe fn pool(&self, which: &UnsafeCell<Pool>) -> &mut Pool {
        unsafe { &mut *which.get() }
    }

    /// Splits the arena: the main heap, then a region of `region` bytes for the mempool.
    fn split(&self, region: usize) {
        assert!(!SPLIT.load(Relaxed), "the arena is split once");
        let base = self.memory.get() as *mut u8;
        let main_len = (ARENA - region) & !15;
        unsafe {
            self.pool(&self.main).cover(base, main_len);
            if region > 0 {
                self.pool(&self.region)
                    .cover(base.add(main_len), ARENA - main_len);
            }
        }
        SPLIT.store(true, Relaxed);
    }

    fn main(&self) -> &Pool {
        unsafe { &*self.main.get() }
    }

    fn region(&self) -> &Pool {
        unsafe { &*self.region.get() }
    }
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pool = unsafe {
            if !SPLIT.load(Relaxed) {
                let start = self.pool(&self.start);
                if start.len == 0 {
                    start.cover(self.start_memory.get() as *mut u8, START);
                }
                start
            } else if REGION.load(Relaxed) && self.region().len > 0 {
                self.pool(&self.region)
            } else {
                self.pool(&self.main)
            }
        };
        match pool.tlsf.allocate(layout) {
            Some(ptr) => {
                pool.allocated += layout.size();
                pool.peak = pool.peak.max(pool.allocated);
                ptr.as_ptr()
            }
            None => std::ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let pool = unsafe {
            if self.region().contains(ptr) {
                self.pool(&self.region)
            } else if self.main().contains(ptr) {
                self.pool(&self.main)
            } else {
                self.pool(&self.start)
            }
        };
        unsafe {
            pool.tlsf
                .deallocate(NonNull::new_unchecked(ptr), layout.align())
        };
        pool.allocated -= layout.size();
    }
}

#[global_allocator]
static HEAP: Heap = Heap::new();

/// Runs `f` with its allocations in the mempool's region.
fn in_region<T>(f: impl FnOnce() -> T) -> T {
    REGION.store(true, Relaxed);
    let out = f();
    REGION.store(false, Relaxed);
    out
}

/// A transaction kept: decoded, or its raw bytes with the outputs it spends.
enum Kept {
    Decoded(Transaction),
    Raw {
        /// Held, as a mempool holds what it relays; not read here.
        #[allow(dead_code)]
        bytes: Vec<u8>,
        spends: Vec<OutPoint>,
    },
}

struct Entry {
    kept: Kept,
    /// Its outputs.
    outputs: u32,
    size: usize,
}

impl Entry {
    fn spends(&self) -> Vec<OutPoint> {
        match &self.kept {
            Kept::Decoded(tx) => tx.input.iter().map(|i| i.previous_output).collect(),
            Kept::Raw { spends, .. } => spends.clone(),
        }
    }
}

/// The mempool, by txid, with the output each transaction spends and its arrival order.
#[derive(Default)]
struct Pooled {
    txs: HashMap<Txid, Entry>,
    spends: HashMap<OutPoint, Txid>,
    order: VecDeque<Txid>,
    bytes: usize,
}

impl Pooled {
    /// Removes `txid` and what spends from it.
    fn remove(&mut self, txid: Txid) -> usize {
        let Some(entry) = self.txs.remove(&txid) else {
            return 0;
        };
        self.bytes -= entry.size;
        for spent in entry.spends() {
            if self.spends.get(&spent) == Some(&txid) {
                self.spends.remove(&spent);
            }
        }
        let mut removed = 1;
        for vout in 0..entry.outputs {
            if let Some(child) = self.spends.get(&OutPoint { txid, vout }).copied() {
                removed += self.remove(child);
            }
        }
        removed
    }

    /// Adds a transaction, replacing those that spend the same outputs, then makes room under
    /// `cap`. Returns whether it was new.
    fn add(&mut self, tx: Transaction, raw: Option<Vec<u8>>, size: usize, cap: usize) -> bool {
        let txid = tx.compute_txid();
        if self.txs.contains_key(&txid) {
            return false;
        }
        for input in &tx.input {
            if let Some(other) = self.spends.get(&input.previous_output).copied() {
                self.remove(other);
            }
        }
        for input in &tx.input {
            self.spends.insert(input.previous_output, txid);
        }
        let outputs = tx.output.len() as u32;
        let kept = match raw {
            Some(bytes) => Kept::Raw {
                bytes,
                spends: tx.input.iter().map(|i| i.previous_output).collect(),
            },
            None => Kept::Decoded(tx),
        };
        self.txs.insert(
            txid,
            Entry {
                kept,
                outputs,
                size,
            },
        );
        self.order.push_back(txid);
        self.bytes += size;
        while self.bytes > cap {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.remove(oldest);
        }
        // the queue also holds the txids of transactions gone: drop them when it doubles
        if self.order.len() > 2 * self.txs.len() + 1024 {
            let txs = &self.txs;
            self.order.retain(|t| txs.contains_key(t));
        }
        true
    }

    /// A block: its transactions leave, and those that conflict with them.
    fn confirm(&mut self, block: &Block) {
        for tx in &block.txdata {
            let txid = tx.compute_txid();
            if let Some(entry) = self.txs.remove(&txid) {
                self.bytes -= entry.size;
                for spent in entry.spends() {
                    self.spends.remove(&spent);
                }
                continue;
            }
            for input in &tx.input {
                if let Some(other) = self.spends.get(&input.previous_output).copied() {
                    self.remove(other);
                }
            }
        }
    }
}

struct Stats {
    /// The smallest largest-free-block of the main heap at a block's arrival, and the block's
    /// size then.
    worst: Option<(usize, usize)>,
    /// Blocks whose payload did not fit in one free block.
    misses: usize,
    blocks: usize,
    /// The most transactions and bytes the mempool held, and the memory then taken by the
    /// mempool (the heap beyond the boot, or its region).
    most: (usize, usize, usize),
    /// The smallest largest-free-block of the mempool's region, when it has one.
    region_worst: Option<usize>,
}

/// The mempool replayed: the model's, the node's (in the heap or in a region of its own), or the
/// compact prototype.
enum Model {
    Pool(Pooled),
    Ecsn(Mempool),
    Isolated(Mempool),
    Compact(Compact),
}

impl Model {
    /// Its transactions and their serialized bytes.
    fn held(&self) -> (usize, usize) {
        match self {
            Model::Pool(pool) => (pool.txs.len(), pool.bytes),
            Model::Ecsn(mempool) | Model::Isolated(mempool) => {
                let stats = mempool.stats();
                (stats.transactions, stats.bytes)
            }
            Model::Compact(compact) => compact.held(),
        }
    }

    /// The memory the mempool takes now.
    fn memory(&self) -> usize {
        match self {
            Model::Pool(_) | Model::Ecsn(_) => HEAP.main().allocated - BOOT,
            Model::Isolated(_) => HEAP.region().allocated,
            Model::Compact(compact) => compact.reserved(),
        }
    }
}

/// A fee for `tx`, at a rate drawn from its txid: 1 to 50 sat/vB.
fn drawn_fee(tx: &Transaction, txid: &Txid) -> u64 {
    let rate = 1 + u64::from(txid.as_byte_array()[0]) % 50;
    rate * tx.vsize() as u64
}

fn line(ms: u64, what: &str, model: &Model) {
    let (free, largest) = HEAP.main().free();
    let (txs, bytes) = model.held();
    let region = if HEAP.region().len > 0 {
        let (_, region_largest) = HEAP.region().free();
        format!(
            "  region {:>6} kB  largest {:>6} kB",
            HEAP.region().allocated / 1000,
            region_largest / 1000
        )
    } else {
        String::new()
    };
    println!(
        "{:>6.1} min {:<16} {:>6} tx {:>6} kB  heap {:>6} kB  free {:>6} kB  largest {:>6} kB{region}",
        ms as f64 / 60_000.0,
        what,
        txs,
        bytes / 1000,
        HEAP.main().allocated / 1000,
        free / 1000,
        largest / 1000
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: ecsn-replay <recording> <mempool cap, MiB> [decoded | raw | ecsn | ecsn-isolated <region MiB> | compact]";
    if args.len() < 3 {
        eprintln!("{usage}");
        return ExitCode::FAILURE;
    }
    let cap: usize = match args[2].parse::<usize>() {
        Ok(mib) => mib << 20,
        Err(_) => {
            eprintln!("{}: not a number of MiB", args[2]);
            return ExitCode::FAILURE;
        }
    };
    let mode = args.get(3).map(String::as_str).unwrap_or("decoded");
    let region = match (mode, args.get(4)) {
        ("ecsn-isolated", Some(mib)) => match mib.parse::<usize>() {
            Ok(mib) => mib << 20,
            Err(_) => {
                eprintln!("{mib}: not a number of MiB");
                return ExitCode::FAILURE;
            }
        },
        ("ecsn-isolated", None) => {
            eprintln!("{usage}");
            return ExitCode::FAILURE;
        }
        // the compact mempool's arena and tables, and room for what its calls allocate on the way
        ("compact", _) => (Compact::reserved_for(cap) + (512 << 10) + 4095) & !4095,
        ("decoded" | "raw" | "ecsn", _) => 0,
        (other, _) => {
            eprintln!("{other}: decoded, raw, ecsn, ecsn-isolated or compact");
            return ExitCode::FAILURE;
        }
    };
    // the arguments stay in the start pool
    HEAP.split(region);
    let boot = vec![0u8; BOOT];
    let file = match File::open(&args[1]) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{}: {e}", args[1]);
            return ExitCode::FAILURE;
        }
    };
    let mut input = BufReader::with_capacity(16 * 1024, file);
    let mut magic = [0; 8];
    if input.read_exact(&mut magic).is_err() || &magic != b"ECSNMPL1" {
        eprintln!("{}: not a recording of ecsn-mempool", args[1]);
        return ExitCode::FAILURE;
    }
    println!(
        "arena {} MiB (main heap {} kB, mempool region {} kB), boot {} MiB, mempool cap {} MiB, mode {mode}",
        ARENA >> 20,
        HEAP.main().len / 1000,
        HEAP.region().len / 1000,
        BOOT >> 20,
        cap >> 20,
    );

    let mut model = match mode {
        "ecsn" => Model::Ecsn(Mempool::new(cap, 1)),
        "ecsn-isolated" => Model::Isolated(in_region(|| Mempool::new(cap, 1))),
        "compact" => Model::Compact(in_region(|| Compact::new(cap, 1))),
        _ => Model::Pool(Pooled::default()),
    };
    let raw = mode == "raw";
    let mut stats = Stats {
        worst: None,
        misses: 0,
        blocks: 0,
        most: (0, 0, 0),
        region_worst: None,
    };
    let mut txs = 0u64;
    let mut last_ms = 0;
    loop {
        let mut head = [0; 13];
        if input.read_exact(&mut head).is_err() {
            break;
        }
        let ms = u64::from_le_bytes(head[..8].try_into().unwrap());
        let kind = head[8];
        let len = u32::from_le_bytes(head[9..13].try_into().unwrap()) as usize;
        last_ms = ms;
        if kind == 2 {
            // a block: its payload in one piece, as received
            let (_, largest) = HEAP.main().free();
            stats.blocks += 1;
            if stats.worst.is_none_or(|(w, _)| largest < w) {
                stats.worst = Some((largest, len));
            }
            if HEAP.region().len > 0 {
                let (_, region_largest) = HEAP.region().free();
                if stats.region_worst.is_none_or(|w| region_largest < w) {
                    stats.region_worst = Some(region_largest);
                }
            }
            if largest < len {
                stats.misses += 1;
                line(ms, "BLOCK MISSED", &model);
                // the node would make room: the oldest transactions leave until it fits
                if let Model::Pool(pool) = &mut model {
                    while HEAP.main().free().1 < len {
                        let Some(oldest) = pool.order.pop_front() else {
                            break;
                        };
                        pool.remove(oldest);
                    }
                }
            }
            let mut payload = vec![0u8; len];
            if input.read_exact(&mut payload).is_err() {
                break;
            }
            let block: Block = match deserialize(&payload) {
                Ok(b) => b,
                Err(_) => continue,
            };
            drop(payload);
            // its proof while validated: about 8 hashes and a leaf an input
            let inputs: usize = block.txdata.iter().map(|t| t.input.len()).sum();
            let hashes = vec![[0u8; 32]; inputs * 8];
            let leaves = vec![[0u8; 16]; inputs];
            line(ms, &format!("block {} kB", len / 1000), &model);
            match &mut model {
                Model::Pool(pool) => pool.confirm(&block),
                Model::Ecsn(mempool) => mempool.block_connected(&block),
                Model::Isolated(mempool) => in_region(|| mempool.block_connected(&block)),
                Model::Compact(compact) => in_region(|| compact.block_connected(&block)),
            }
            drop((hashes, leaves, block));
            line(ms, "  confirmed", &model);
        } else {
            let mut payload = vec![0u8; len];
            if input.read_exact(&mut payload).is_err() {
                break;
            }
            let new = match &mut model {
                Model::Isolated(mempool) => in_region(|| {
                    // decoded in the region, which keeps it
                    let Ok(tx) = deserialize::<Transaction>(&payload) else {
                        return false;
                    };
                    let txid = tx.compute_txid();
                    let fee = drawn_fee(&tx, &txid);
                    !matches!(
                        mempool.hold_unchecked(tx, fee),
                        Err(ecsn::mempool::Reject::Known)
                    )
                }),
                _ => {
                    let tx: Transaction = match deserialize(&payload) {
                        Ok(t) => t,
                        Err(_) => continue,
                    };
                    match &mut model {
                        Model::Pool(pool) => {
                            // raw: the bytes as received, in a buffer of their size
                            let raw_bytes = raw.then(|| payload[..len].to_vec());
                            pool.add(tx, raw_bytes, len, cap)
                        }
                        Model::Ecsn(mempool) => {
                            let txid = tx.compute_txid();
                            let fee = drawn_fee(&tx, &txid);
                            // a conflict at a lower rate, or below the lowest while full, is
                            // still a transaction come
                            !matches!(
                                mempool.hold_unchecked(tx, fee),
                                Err(ecsn::mempool::Reject::Known)
                            )
                        }
                        Model::Compact(compact) => {
                            let txid = tx.compute_txid();
                            let fee = drawn_fee(&tx, &txid);
                            in_region(|| {
                                compact.hold(&tx, &txid, &payload[..len], fee)
                                    != Err(compact::Reject::Known)
                            })
                        }
                        Model::Isolated(_) => unreachable!(),
                    }
                }
            };
            drop(payload);
            if new {
                txs += 1;
                let (held, bytes) = model.held();
                if held > stats.most.0 {
                    stats.most = (held, bytes, model.memory());
                }
                if txs % 2000 == 0 {
                    line(ms, "", &model);
                }
            }
        }
    }
    line(last_ms, "end", &model);
    let (most_txs, most_bytes, most_memory) = stats.most;
    println!(
        "{} transactions, {} blocks; the mempool held {} transactions at most, {} kB, taking {} kB ({:.2} bytes a byte held)",
        txs,
        stats.blocks,
        most_txs,
        most_bytes / 1000,
        most_memory / 1000,
        most_memory as f64 / most_bytes.max(1) as f64
    );
    if let Some((largest, size)) = stats.worst {
        println!(
            "at a block's arrival the main heap's largest free block was {} kB at the least (that block {} kB); {} of {} blocks did not fit in one",
            largest / 1000,
            size / 1000,
            stats.misses,
            stats.blocks
        );
    }
    println!(
        "main heap peak {} kB of {} kB",
        HEAP.main().peak / 1000,
        HEAP.main().len / 1000
    );
    if HEAP.region().len > 0 {
        println!(
            "region peak {} kB of {} kB, its largest free block at a block {} kB at the least",
            HEAP.region().peak / 1000,
            HEAP.region().len / 1000,
            stats.region_worst.unwrap_or(0) / 1000
        );
    }
    if let Model::Compact(compact) = &model {
        let work = compact.work();
        println!(
            "compact: reserved {} kB; {} compactions moving {} kB; transactions' slots {} of {} at most, outputs spent's {} of {}",
            compact.reserved() / 1000,
            work.compactions,
            work.moved / 1000,
            work.tx_slots.0,
            work.tx_slots.1,
            work.spent_slots.0,
            work.spent_slots.1
        );
    }
    drop(boot);
    ExitCode::SUCCESS
}
