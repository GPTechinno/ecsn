//! A compact mempool, measured against `ecsn::mempool::Mempool`: the same rules (a conflict
//! replaces only by paying more in all and per vbyte, what spends from a transaction leaves with
//! it, the lowest fee rates leave beyond the cap, a block that does not follow the tip empties
//! it), but each transaction kept as its serialized bytes in one arena, a journal compacted in
//! place, and fixed-size records in tables allocated once.
//!
//! An arena record is the transaction's short id (8 bytes), its length (4 bytes) and its bytes;
//! a record whose entry is gone, or points elsewhere, is dead until the next compaction. The
//! outputs spent are keyed by the spending side's view of the parent: the short id of its txid
//! and the output's index, so that what spends from a transaction is found from its short id and
//! its number of outputs, without its txid.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap};

use bitcoin::hashes::{siphash24, Hash};
use bitcoin::{Block, BlockHash, Transaction, Txid};

/// Why a transaction was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    Known,
    Conflict,
    LowFeeRate,
}

/// The arena's room beyond the cap, for dead records and headers: an eighth.
const SLACK_DIVISOR: usize = 8;
/// A record's header: the short id and the length.
const HEADER: usize = 12;
/// Serialized bytes of the cap for each slot of the transactions' table, and of the outputs
/// spent: the tables fill before the cap when transactions average less than this (with the
/// load limit).
const BYTES_A_TX_SLOT: usize = 192;
const BYTES_A_SPENT_SLOT: usize = 128;
/// The most a table is filled, in hundredths of its slots.
const MAX_LOAD: usize = 90;

/// An open-addressing table of `u64` keys (0 marks an empty slot: a key of 0 is taken as 1),
/// probed linearly, deletions shifting back, its slots allocated once.
struct Table<V: Copy + Default> {
    slots: Vec<(u64, V)>,
    len: usize,
    max: usize,
    peak: usize,
}

fn key(k: u64) -> u64 {
    k.max(1)
}

impl<V: Copy + Default> Table<V> {
    fn new(slots: usize) -> Self {
        let slots = slots.max(64);
        Self {
            slots: vec![(0, V::default()); slots],
            len: 0,
            max: slots * MAX_LOAD / 100,
            peak: 0,
        }
    }

    fn home(&self, k: u64) -> usize {
        ((u128::from(k) * self.slots.len() as u128) >> 64) as usize
    }

    fn next(&self, i: usize) -> usize {
        if i + 1 == self.slots.len() {
            0
        } else {
            i + 1
        }
    }

    fn find(&self, k: u64) -> Option<usize> {
        let k = key(k);
        let mut i = self.home(k);
        loop {
            match self.slots[i].0 {
                0 => return None,
                found if found == k => return Some(i),
                _ => i = self.next(i),
            }
        }
    }

    fn get(&self, k: u64) -> Option<V> {
        self.find(k).map(|i| self.slots[i].1)
    }

    fn get_mut(&mut self, k: u64) -> Option<&mut V> {
        self.find(k).map(|i| &mut self.slots[i].1)
    }

    fn room(&self, n: usize) -> bool {
        self.len + n <= self.max
    }

    /// Sets `k` to `v`. The caller checks for room first.
    fn insert(&mut self, k: u64, v: V) {
        let k = key(k);
        let mut i = self.home(k);
        loop {
            match self.slots[i].0 {
                0 => {
                    assert!(self.len < self.max, "a table filled beyond its load");
                    self.slots[i] = (k, v);
                    self.len += 1;
                    self.peak = self.peak.max(self.len);
                    return;
                }
                found if found == k => {
                    self.slots[i].1 = v;
                    return;
                }
                _ => i = self.next(i),
            }
        }
    }

    fn remove(&mut self, k: u64) -> Option<V> {
        let mut i = self.find(k)?;
        let value = self.slots[i].1;
        // the slots after it that could have been placed here move back
        let mut j = i;
        loop {
            j = self.next(j);
            let (kj, _) = self.slots[j];
            if kj == 0 {
                break;
            }
            let h = self.home(kj);
            let movable = if i <= j {
                h <= i || h > j
            } else {
                h <= i && h > j
            };
            if movable {
                self.slots[i] = self.slots[j];
                i = j;
            }
        }
        self.slots[i] = (0, V::default());
        self.len -= 1;
        Some(value)
    }

    fn clear(&mut self) {
        self.slots.fill((0, V::default()));
        self.len = 0;
    }

    fn bytes(&self) -> usize {
        self.slots.len() * core::mem::size_of::<(u64, V)>()
    }
}

/// A transaction held.
#[derive(Clone, Copy, Default)]
struct Tx {
    /// Its record's place in the arena.
    offset: u32,
    /// Its serialized size.
    size: u32,
    fee: u64,
    /// Satoshis per 1,000 vbytes.
    rate: u32,
    outputs: u32,
}

/// What the compaction did, and the tables' peaks.
#[derive(Default)]
pub struct Work {
    pub compactions: usize,
    pub moved: usize,
    pub tx_slots: (usize, usize),
    pub spent_slots: (usize, usize),
}

pub struct Compact {
    k0: u64,
    k1: u64,
    cap: usize,
    arena: Vec<u8>,
    /// The bytes of dead records in the arena.
    dead: usize,
    txs: Table<Tx>,
    spent: Table<u64>,
    /// By fee rate, the lowest first; entries of transactions gone or replaced stay until
    /// popped or swept.
    by_rate: BinaryHeap<Reverse<(u32, u64)>>,
    by_rate_cap: usize,
    bytes: usize,
    tip: Option<BlockHash>,
    compactions: usize,
    moved: usize,
}

impl Compact {
    /// An empty mempool holding up to `cap` serialized bytes; `seed` keys its short ids.
    pub fn new(cap: usize, seed: u64) -> Self {
        let tx_slots = cap / BYTES_A_TX_SLOT;
        Self {
            k0: seed,
            k1: seed.rotate_left(32) ^ 0x6d65_6d70_6f6f_6c00,
            cap,
            arena: Vec::with_capacity(cap + cap / SLACK_DIVISOR),
            dead: 0,
            txs: Table::new(tx_slots),
            spent: Table::new(cap / BYTES_A_SPENT_SLOT),
            by_rate: BinaryHeap::with_capacity(tx_slots),
            by_rate_cap: tx_slots,
            bytes: 0,
            tip: None,
            compactions: 0,
            moved: 0,
        }
    }

    /// The memory a mempool of `cap` takes once and for all, without making one.
    pub fn reserved_for(cap: usize) -> usize {
        let tx_slots = cap / BYTES_A_TX_SLOT;
        (cap + cap / SLACK_DIVISOR)
            + tx_slots.max(64) * core::mem::size_of::<(u64, Tx)>()
            + (cap / BYTES_A_SPENT_SLOT).max(64) * core::mem::size_of::<(u64, u64)>()
            + tx_slots * core::mem::size_of::<Reverse<(u32, u64)>>()
    }

    /// The memory it took once and for all.
    pub fn reserved(&self) -> usize {
        self.arena.capacity()
            + self.txs.bytes()
            + self.spent.bytes()
            + self.by_rate_cap * core::mem::size_of::<Reverse<(u32, u64)>>()
    }

    /// Its transactions and their serialized bytes.
    pub fn held(&self) -> (usize, usize) {
        (self.txs.len, self.bytes)
    }

    pub fn work(&self) -> Work {
        Work {
            compactions: self.compactions,
            moved: self.moved,
            tx_slots: (self.txs.peak, self.txs.slots.len()),
            spent_slots: (self.spent.peak, self.spent.slots.len()),
        }
    }

    fn short(&self, bytes: &[u8]) -> u64 {
        siphash24::Hash::hash_with_keys(self.k0, self.k1, bytes).as_u64()
    }

    fn short_txid(&self, txid: &[u8; 32]) -> u64 {
        self.short(txid)
    }

    /// The key of output `vout` of the transaction of short id `id`.
    fn output_key(&self, id: u64, vout: u32) -> u64 {
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&id.to_le_bytes());
        bytes[8..].copy_from_slice(&vout.to_le_bytes());
        self.short(&bytes)
    }

    fn lowest_rate(&mut self) -> Option<(u32, u64)> {
        while let Some(&Reverse((rate, id))) = self.by_rate.peek() {
            if self.txs.get(id).is_some_and(|t| t.rate == rate) {
                return Some((rate, id));
            }
            self.by_rate.pop();
        }
        None
    }

    /// Holds `tx` (serialized as `raw`, its txid `txid`), which pays `fee`: in place of the
    /// transactions it conflicts with if it pays more, then under the cap and the tables' room.
    pub fn hold(
        &mut self,
        tx: &Transaction,
        txid: &Txid,
        raw: &[u8],
        fee: u64,
    ) -> Result<(), Reject> {
        let id = self.short_txid(txid.as_byte_array());
        if self.txs.get(id).is_some() {
            return Err(Reject::Known);
        }
        let vsize = tx.vsize() as u64;
        let size = raw.len();
        let rate = (fee * 1000 / vsize.max(1)).min(u64::from(u32::MAX)) as u32;
        let keys: Vec<u64> = tx
            .input
            .iter()
            .map(|i| {
                let parent = self.short_txid(i.previous_output.txid.as_byte_array());
                self.output_key(parent, i.previous_output.vout)
            })
            .collect();

        let mut gone = BTreeSet::new();
        for k in &keys {
            if let Some(other) = self.spent.get(*k) {
                self.descendants(other, &mut gone);
            }
        }
        if !gone.is_empty() {
            let gone_fees: u64 = gone
                .iter()
                .filter_map(|g| self.txs.get(*g))
                .map(|t| t.fee)
                .sum();
            let gone_rate = gone
                .iter()
                .filter_map(|g| self.txs.get(*g))
                .map(|t| t.rate)
                .max()
                .unwrap_or(0);
            if fee <= gone_fees || rate <= gone_rate {
                return Err(Reject::Conflict);
            }
            for g in gone {
                self.remove(g);
            }
        }

        // room in the tables and the arena, the lowest rates leaving for a higher one
        let record = HEADER + size;
        loop {
            let tables = self.txs.room(1) && self.spent.room(keys.len());
            let arena = self.arena.len() + record <= self.arena.capacity()
                || (self.dead > 0
                    && self.arena.len() - self.dead + record <= self.arena.capacity());
            if tables && arena {
                break;
            }
            match self.lowest_rate() {
                Some((lowest, victim)) if lowest < rate => self.remove_with_descendants(victim),
                _ => return Err(Reject::LowFeeRate),
            }
        }
        if self.arena.len() + record > self.arena.capacity() {
            self.compact();
        }
        let offset = self.arena.len() as u32;
        self.arena.extend_from_slice(&id.to_le_bytes());
        self.arena.extend_from_slice(&(size as u32).to_le_bytes());
        self.arena.extend_from_slice(raw);

        for k in &keys {
            self.spent.insert(*k, id);
        }
        self.txs.insert(
            id,
            Tx {
                offset,
                size: size as u32,
                fee,
                rate,
                outputs: tx.output.len() as u32,
            },
        );
        if self.by_rate.len() == self.by_rate_cap {
            let txs = &self.txs;
            self.by_rate
                .retain(|Reverse((r, i))| txs.get(*i).is_some_and(|t| t.rate == *r));
        }
        self.by_rate.push(Reverse((rate, id)));
        self.bytes += size;

        while self.bytes > self.cap {
            let Some((_, lowest)) = self.lowest_rate() else {
                break;
            };
            self.remove_with_descendants(lowest);
        }
        if self.txs.get(id).is_none() {
            return Err(Reject::LowFeeRate);
        }
        Ok(())
    }

    /// A block connected: as `ecsn::mempool::Mempool::block_connected`, then the arena
    /// compacted when an eighth of it is dead.
    pub fn block_connected(&mut self, block: &Block) {
        let follows = self
            .tip
            .is_none_or(|tip| tip == block.header.prev_blockhash);
        self.tip = Some(block.block_hash());
        if self.txs.len == 0 {
            return;
        }
        if !follows {
            self.clear();
            return;
        }
        for tx in &block.txdata {
            let id = self.short_txid(tx.compute_txid().as_byte_array());
            if self.txs.get(id).is_some() {
                self.remove(id);
                continue;
            }
            for input in &tx.input {
                let parent = self.short_txid(input.previous_output.txid.as_byte_array());
                let k = self.output_key(parent, input.previous_output.vout);
                if let Some(other) = self.spent.get(k) {
                    self.remove_with_descendants(other);
                }
            }
        }
        if self.dead > self.arena.capacity() / SLACK_DIVISOR {
            self.compact();
        }
    }

    pub fn clear(&mut self) {
        self.arena.clear();
        self.dead = 0;
        self.txs.clear();
        self.spent.clear();
        self.by_rate.clear();
        self.bytes = 0;
    }

    fn descendants(&self, id: u64, set: &mut BTreeSet<u64>) {
        if !set.insert(id) {
            return;
        }
        let Some(t) = self.txs.get(id) else {
            return;
        };
        for vout in 0..t.outputs {
            if let Some(child) = self.spent.get(self.output_key(id, vout)) {
                self.descendants(child, set);
            }
        }
    }

    fn remove_with_descendants(&mut self, id: u64) {
        let mut gone = BTreeSet::new();
        self.descendants(id, &mut gone);
        for g in gone {
            self.remove(g);
        }
    }

    fn remove(&mut self, id: u64) {
        let Some(t) = self.txs.remove(id) else {
            return;
        };
        let start = t.offset as usize + HEADER;
        let keys: Vec<u64> = prevouts(&self.arena[start..start + t.size as usize])
            .map(|(txid, vout)| self.output_key(self.short_txid(&txid), vout))
            .collect();
        for k in keys {
            if self.spent.get(k) == Some(id) {
                self.spent.remove(k);
            }
        }
        self.bytes -= t.size as usize;
        self.dead += HEADER + t.size as usize;
    }

    /// Moves the live records to the front of the arena, in their order.
    fn compact(&mut self) {
        let mut read = 0;
        let mut write = 0;
        let len = self.arena.len();
        while read < len {
            let id = u64::from_le_bytes(self.arena[read..read + 8].try_into().unwrap());
            let size =
                u32::from_le_bytes(self.arena[read + 8..read + 12].try_into().unwrap()) as usize;
            let record = HEADER + size;
            if let Some(t) = self.txs.get_mut(id).filter(|t| t.offset as usize == read) {
                t.offset = write as u32;
                if write != read {
                    self.arena.copy_within(read..read + record, write);
                    self.moved += record;
                }
                write += record;
            }
            read += record;
        }
        self.arena.truncate(write);
        self.dead = 0;
        self.compactions += 1;
    }
}

/// The outputs a serialized transaction spends: each previous txid (its bytes as serialized) and
/// output index.
fn prevouts(tx: &[u8]) -> impl Iterator<Item = ([u8; 32], u32)> + '_ {
    let mut pos = 4;
    // the segregated witness marker and flag
    if tx[4] == 0 && tx[5] != 0 {
        pos = 6;
    }
    let count = varint(tx, &mut pos);
    (0..count).map(move |_| {
        let txid: [u8; 32] = tx[pos..pos + 32].try_into().unwrap();
        let vout = u32::from_le_bytes(tx[pos + 32..pos + 36].try_into().unwrap());
        pos += 36;
        let script = varint(tx, &mut pos) as usize;
        pos += script + 4;
        (txid, vout)
    })
}

fn varint(bytes: &[u8], pos: &mut usize) -> u64 {
    let first = bytes[*pos];
    *pos += 1;
    let width = match first {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        n => return u64::from(n),
    };
    let mut value = [0; 8];
    value[..width].copy_from_slice(&bytes[*pos..*pos + width]);
    *pos += width;
    u64::from_le_bytes(value)
}
