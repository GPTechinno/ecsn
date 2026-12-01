//! The mempool: unconfirmed transactions relayed with their Utreexo proofs (BIP 183's
//! `utreexotx`), each checked when it comes against the accumulator of the validated tip: its
//! proof, the outputs it spends (in the accumulator, or of transactions held), its amounts, the
//! maturity of the coinbase outputs it spends, its lock times, and its scripts when it is given a
//! script interpreter ([`Mempool::check_scripts`]).
//!
//! A transaction checked stays valid until a block confirms it or spends one of the outputs it
//! spends, which the block's inputs tell, so its proof is not kept. A block that does not follow
//! the tip they were checked against (a reorganisation) empties the mempool. Beyond its cap (the
//! transactions' serialized bytes), or when its tables are full, the lowest fee rates leave first,
//! with what spends from them.
//!
//! Its memory is taken once, when it is made, and never grows, so that it does not cut up the
//! heap: the transactions are kept serialized in one arena, a journal of records compacted in
//! place, and the indexes are tables of fixed-size records, open-addressed by short keyed ids.
//!
//! A transaction spending an unconfirmed output of a transaction not held (an orphan) waits aside,
//! unchecked, until that one comes, and at most until the next block: [`Reject::Orphan`] names
//! the transactions it waits for.

use alloc::collections::{BTreeMap, BTreeSet, BinaryHeap};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;

use bitcoin::consensus::encode::{deserialize, Encodable};
use bitcoin::hashes::{siphash24, Hash};
use bitcoin::{
    absolute, transaction, Amount, Block, BlockHash, ScriptBuf, Transaction, TxOut, Txid,
};
use floresta_chain::proof_util::process_proof;
use floresta_chain::pruned_utreexo::consensus::{Consensus, LockTimeCutoff};
use floresta_chain::{BlockchainError, BlockchainInterface, ChainState, ChainStore, UtxoData};
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;

use crate::p2p::UtreexoTx;
use crate::scripts::{self, ScriptRules, VerifyScripts};

/// Why a transaction was not taken.
#[derive(Debug)]
pub enum Reject {
    /// Already held.
    Known,
    /// Its inputs, flags, targets and leaf data do not match, or it spends an output a
    /// transaction held does not have.
    Malformed,
    /// Its leaf data or the transaction against the outputs it spends: amounts, maturity,
    /// relative lock times, sizes.
    Invalid(BlockchainError),
    /// Its proof does not prove the outputs it spends in the accumulator.
    InvalidProof,
    /// It spends unconfirmed outputs of these transactions, not held: it waits for them aside.
    Orphan(Vec<Txid>),
    /// Its absolute lock time is not reached for the next block.
    NotFinal,
    /// The script of this input fails.
    Script(usize),
    /// It spends an output a transaction held spends, without paying more than it (and what
    /// spends from it) in all and per vbyte.
    Conflict,
    /// Its fee rate is the lowest while the mempool is full.
    LowFeeRate,
}

impl From<BlockchainError> for Reject {
    fn from(e: BlockchainError) -> Self {
        Self::Invalid(e)
    }
}

/// A transaction held, as [`Mempool::get`] tells it; [`Mempool::transaction`] gives the
/// transaction.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// Satoshis.
    pub fee: u64,
    pub vsize: u64,
    /// Its serialized size.
    pub size: usize,
    /// Satoshis per 1,000 vbytes.
    pub rate: u64,
}

/// What the mempool holds, for a display.
#[derive(Clone, Copy, Debug, Default)]
pub struct MempoolStats {
    pub transactions: usize,
    /// Their serialized bytes.
    pub bytes: usize,
    /// Satoshis.
    pub fees: u64,
    /// The lowest fee rate held, satoshis per 1,000 vbytes.
    pub min_rate: u64,
    /// Orphans waiting for a transaction.
    pub orphans: usize,
}

/// The most orphans kept, and their most bytes (transactions and proofs): the oldest leave.
const ORPHANS: usize = 100;
const ORPHAN_BYTES: usize = 500_000;

/// The arena's room beyond the cap, for dead records and headers: an eighth of the cap.
const SLACK_DIVISOR: usize = 8;
/// A record's header in the arena: the transaction's short id and its length.
const HEADER: usize = 12;
/// Serialized bytes of the cap for each slot of the transactions' table, and of the outputs
/// spent's: a table fills before the cap when transactions average less than this, its load
/// limit counted.
const BYTES_A_TX_SLOT: usize = 192;
const BYTES_A_SPENT_SLOT: usize = 128;
/// The most a table is filled, in hundredths of its slots.
const MAX_LOAD: usize = 90;
/// The fewest slots a table has.
const MIN_SLOTS: usize = 64;

/// A table of `u64` keys, open-addressed (a key of 0 marks an empty slot, so 0 is taken as 1),
/// probed linearly, a deletion shifting back the slots after it; its slots allocated once.
struct Table<V: Copy + Default> {
    slots: Vec<(u64, V)>,
    len: usize,
    max: usize,
}

fn table_key(k: u64) -> u64 {
    k.max(1)
}

impl<V: Copy + Default> Table<V> {
    fn new(slots: usize) -> Self {
        let slots = slots.max(MIN_SLOTS);
        Self {
            slots: vec![(0, V::default()); slots],
            len: 0,
            max: slots * MAX_LOAD / 100,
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
        let k = table_key(k);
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

    /// Whether `n` more keys fit under the load limit.
    fn room(&self, n: usize) -> bool {
        self.len + n <= self.max
    }

    /// Sets `k` to `v`. A new key needs [`Table::room`].
    fn insert(&mut self, k: u64, v: V) {
        let k = table_key(k);
        let mut i = self.home(k);
        loop {
            match self.slots[i].0 {
                0 => {
                    debug_assert!(self.len < self.max, "a table filled beyond its load");
                    self.slots[i] = (k, v);
                    self.len += 1;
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
}

/// A transaction held, in the transactions' table.
#[derive(Clone, Copy, Default)]
struct Held {
    /// Satoshis.
    fee: u64,
    /// Its record's place in the arena.
    offset: u32,
    /// Its serialized size.
    size: u32,
    vsize: u32,
    outputs: u32,
}

impl Held {
    /// Satoshis per 1,000 vbytes.
    fn rate(&self) -> u64 {
        self.fee * 1000 / u64::from(self.vsize).max(1)
    }
}

pub struct Mempool {
    /// The keys of the short ids.
    k0: u64,
    k1: u64,
    /// The most serialized bytes held.
    cap: usize,
    /// The transactions, serialized: records of a short id (8 bytes), a length (4 bytes) and the
    /// bytes. A record whose transaction left, or was held again elsewhere, is dead until the next
    /// compaction. Its capacity never changes.
    arena: Vec<u8>,
    /// The bytes of the dead records.
    dead: usize,
    txs: Table<Held>,
    /// The transaction spending an output, keyed by the short id of the output's transaction and
    /// the output's index, so that what spends from a transaction is found from its short id.
    spent: Table<u64>,
    /// Short ids by fee rate, the lowest first. Entries of transactions gone stay until they
    /// come to the top, which is always a transaction held.
    by_rate: BinaryHeap<Reverse<(u64, u64)>>,
    by_rate_cap: usize,
    bytes: usize,
    fees: u64,
    /// The block the transactions were checked on top of.
    tip: Option<BlockHash>,
    /// Orphans by arrival, with their txid and size.
    orphans: BTreeMap<u64, (Txid, UtreexoTx, usize)>,
    orphan_bytes: usize,
    arrivals: u64,
    /// The script interpreter and when each rule applies, if scripts are checked.
    scripts: Option<(VerifyScripts, ScriptRules)>,
}

impl Mempool {
    /// An empty mempool holding up to `cap` serialized bytes, its memory taken now (about 1.5
    /// times `cap`); `seed` keys its short ids.
    pub fn new(cap: usize, seed: u64) -> Self {
        let tx_slots = (cap / BYTES_A_TX_SLOT).max(MIN_SLOTS);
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
            fees: 0,
            tip: None,
            orphans: BTreeMap::new(),
            orphan_bytes: 0,
            arrivals: 0,
            scripts: None,
        }
    }

    /// Checks the scripts of the transactions it takes with `verify`, under the flags of the
    /// next block.
    pub fn check_scripts(&mut self, verify: VerifyScripts, rules: ScriptRules) {
        self.scripts = Some((verify, rules));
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

    /// The key of the output `txid`:`vout`.
    fn outpoint_key(&self, txid: &Txid, vout: u32) -> u64 {
        self.output_key(self.short_txid(txid.as_byte_array()), vout)
    }

    /// The serialized bytes of a transaction held.
    fn record(&self, held: &Held) -> &[u8] {
        let start = held.offset as usize + HEADER;
        &self.arena[start..start + held.size as usize]
    }

    pub fn contains(&self, txid: &Txid) -> bool {
        self.txs
            .get(self.short_txid(txid.as_byte_array()))
            .is_some()
    }

    pub fn get(&self, txid: &Txid) -> Option<Entry> {
        self.txs
            .get(self.short_txid(txid.as_byte_array()))
            .map(|held| Entry {
                fee: held.fee,
                vsize: held.vsize.into(),
                size: held.size as usize,
                rate: held.rate(),
            })
    }

    /// A transaction held, decoded from its bytes.
    pub fn transaction(&self, txid: &Txid) -> Option<Transaction> {
        let held = self.txs.get(self.short_txid(txid.as_byte_array()))?;
        deserialize(self.record(&held)).ok()
    }

    pub fn stats(&self) -> MempoolStats {
        MempoolStats {
            transactions: self.txs.len,
            bytes: self.bytes,
            fees: self.fees,
            min_rate: self.by_rate.peek().map_or(0, |Reverse((rate, _))| *rate),
            orphans: self.orphans.len(),
        }
    }

    /// Checks `utx` against the accumulator of `chain`'s validated tip and the transactions
    /// held, and holds it, then the orphans that waited for it. Returns the txids of those held:
    /// its own, then the orphans'.
    pub fn admit<S: ChainStore>(
        &mut self,
        utx: UtreexoTx,
        chain: &ChainState<S>,
    ) -> Result<Vec<Txid>, Reject> {
        let mut taken = vec![self.admit_one(utx, chain)?];
        let mut i = 0;
        while i < taken.len() {
            let parent = taken[i];
            i += 1;
            let waiting: Vec<u64> = self
                .orphans
                .iter()
                .filter(|(_, (_, utx, _))| {
                    utx.tx
                        .input
                        .iter()
                        .zip(&utx.unconfirmed)
                        .any(|(input, u)| *u && input.previous_output.txid == parent)
                })
                .map(|(arrival, _)| *arrival)
                .collect();
            for arrival in waiting {
                let Some((_, utx, size)) = self.orphans.remove(&arrival) else {
                    continue;
                };
                self.orphan_bytes -= size;
                // one still waiting for another transaction is kept aside again
                if let Ok(txid) = self.admit_one(utx, chain) {
                    taken.push(txid);
                }
            }
        }
        Ok(taken)
    }

    fn admit_one<S: ChainStore>(
        &mut self,
        utx: UtreexoTx,
        chain: &ChainState<S>,
    ) -> Result<Txid, Reject> {
        if utx.unconfirmed.len() != utx.tx.input.len() {
            return Err(Reject::Malformed);
        }
        let txid = utx.tx.compute_txid();
        let id = self.short_txid(txid.as_byte_array());
        if self.txs.get(id).is_some() {
            return Err(Reject::Known);
        }
        let tip = chain.get_validation_index()?;
        let height = tip + 1;
        let mtp = chain.get_mtp_by_height(tip)?;
        let tip_hash = chain.get_block_hash(tip)?;
        if self.tip != Some(tip_hash) {
            // checked on top of another block, which a block connected did not follow
            self.clear();
            self.tip = Some(tip_hash);
        }

        // the transactions not held whose outputs it spends: it waits for them
        let mut parents = Vec::new();
        for (input, _) in utx
            .tx
            .input
            .iter()
            .zip(&utx.unconfirmed)
            .filter(|(_, u)| **u)
        {
            let parent = input.previous_output.txid;
            if !self.contains(&parent) && !parents.contains(&parent) {
                parents.push(parent);
            }
        }
        if !parents.is_empty() {
            self.keep_orphan(txid, utx);
            return Err(Reject::Orphan(parents));
        }
        let UtreexoTx {
            tx,
            unconfirmed,
            targets,
            proof_hashes,
            leaf_data,
        } = utx;

        // the confirmed inputs: the outputs they spend from their leaf data, and the proof
        let confirmed: Vec<_> = tx
            .input
            .iter()
            .zip(&unconfirmed)
            .filter(|(_, u)| !**u)
            .map(|(input, _)| input.clone())
            .collect();
        if confirmed.len() != leaf_data.len() || confirmed.len() != targets.len() {
            return Err(Reject::Malformed);
        }
        // the proof's processing skips the first transaction, a block's coinbase
        let placeholder = Transaction {
            version: transaction::Version::ONE,
            lock_time: absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        let spending = Transaction {
            version: tx.version,
            lock_time: tx.lock_time,
            input: confirmed,
            output: tx.output.clone(),
        };
        let (del_hashes, mut utxos) = process_proof::<_, _, BlockchainError>(
            &leaf_data,
            &[placeholder, spending],
            height,
            |h| chain.get_block_hash(h),
            |h| chain.get_mtp_by_height(h),
        )?;
        if !del_hashes.is_empty() {
            let del_hashes: Vec<_> = del_hashes
                .iter()
                .map(|h| BitcoinNodeHash::Some(h.to_byte_array()))
                .collect();
            let proof = Proof::new(targets, proof_hashes);
            if !matches!(chain.acc().verify(&proof, &del_hashes), Ok(true)) {
                return Err(Reject::InvalidProof);
            }
        }

        // the unconfirmed inputs: outputs of transactions held, read from their bytes
        for (input, _) in tx.input.iter().zip(&unconfirmed).filter(|(_, u)| **u) {
            let prevout = input.previous_output;
            let parent = self
                .txs
                .get(self.short_txid(prevout.txid.as_byte_array()))
                .ok_or(Reject::Malformed)?;
            let txout = output_at(self.record(&parent), prevout.vout).ok_or(Reject::Malformed)?;
            utxos.insert(
                prevout,
                UtxoData {
                    txout,
                    is_coinbase: false,
                    creation_height: height,
                    creation_time: mtp,
                },
            );
        }

        // the outputs it spends in the order of its inputs, for its scripts
        let spent: Option<Vec<TxOut>> = self.scripts.as_ref().and_then(|_| {
            tx.input
                .iter()
                .map(|input| utxos.get(&input.previous_output).map(|u| u.txout.clone()))
                .collect()
        });

        // the transaction against them, for the next block
        let (in_value, out_value) = Consensus::verify_transaction(
            &tx,
            &mut utxos,
            height,
            LockTimeCutoff::Mtp(mtp),
            false,
            0,
        )?;
        if !is_final(&tx, height, mtp) {
            return Err(Reject::NotFinal);
        }
        // the scripts last, the costliest
        if let (Some((verify, rules)), Some(spent)) = (&self.scripts, &spent) {
            scripts::check(*verify, &tx, spent, rules.flags(height, None))
                .map_err(Reject::Script)?;
        }
        let fee = (in_value - out_value).to_sat();
        self.hold(tx, txid, id, fee)
    }

    /// The lowest fee rate held, and that transaction.
    fn lowest(&self) -> Option<(u64, u64)> {
        self.by_rate.peek().map(|Reverse(top)| *top)
    }

    /// Holds `tx`, checked, which pays `fee`: in place of the transactions it conflicts with if
    /// it pays more, then under the cap and the tables' room, the lowest rates leaving.
    fn hold(&mut self, tx: Transaction, txid: Txid, id: u64, fee: u64) -> Result<Txid, Reject> {
        let vsize = tx.vsize() as u64;
        let size = tx.total_size();
        let rate = fee * 1000 / vsize.max(1);
        let keys: Vec<u64> = tx
            .input
            .iter()
            .map(|input| self.outpoint_key(&input.previous_output.txid, input.previous_output.vout))
            .collect();

        // conflicts: replaced if it pays more than them and what spends from them, in all and
        // per vbyte
        let mut gone = BTreeSet::new();
        for k in &keys {
            if let Some(other) = self.spent.get(*k) {
                self.descendants(other, &mut gone);
            }
        }
        if !gone.is_empty() {
            let held: Vec<Held> = gone.iter().filter_map(|g| self.txs.get(*g)).collect();
            let gone_fees: u64 = held.iter().map(|h| h.fee).sum();
            let gone_rate = held.iter().map(Held::rate).max().unwrap_or(0);
            if fee <= gone_fees || rate <= gone_rate {
                return Err(Reject::Conflict);
            }
            for g in gone {
                self.remove(g);
            }
        }

        // room in the tables and the arena: lower rates leave for it
        let record = HEADER + size;
        loop {
            let tables = self.txs.room(1) && self.spent.room(keys.len());
            let arena = self.arena.len() - self.dead + record <= self.arena.capacity();
            if tables && arena {
                break;
            }
            match self.lowest() {
                Some((lowest, victim)) if lowest < rate => self.remove_with_descendants(victim),
                _ => return Err(Reject::LowFeeRate),
            }
        }
        if self.arena.len() + record > self.arena.capacity() {
            self.compact();
        }
        let capacity = self.arena.capacity();
        let offset = self.arena.len() as u32;
        self.arena.extend_from_slice(&id.to_le_bytes());
        self.arena.extend_from_slice(&(size as u32).to_le_bytes());
        let written = tx.consensus_encode(&mut self.arena).unwrap_or(0);
        debug_assert_eq!(written, size, "a transaction's serialized size");
        debug_assert_eq!(self.arena.capacity(), capacity, "the arena never grows");

        for k in &keys {
            self.spent.insert(*k, id);
        }
        self.txs.insert(
            id,
            Held {
                fee,
                offset,
                size: size as u32,
                vsize: vsize as u32,
                outputs: tx.output.len() as u32,
            },
        );
        if self.by_rate.len() == self.by_rate_cap {
            let txs = &self.txs;
            self.by_rate
                .retain(|Reverse((r, i))| txs.get(*i).is_some_and(|h| h.rate() == *r));
        }
        self.by_rate.push(Reverse((rate, id)));
        self.bytes += size;
        self.fees += fee;

        // room under the cap: the lowest fee rates leave
        while self.bytes > self.cap {
            let Some((_, lowest)) = self.lowest() else {
                break;
            };
            self.remove_with_descendants(lowest);
        }
        if self.txs.get(id).is_none() {
            return Err(Reject::LowFeeRate);
        }
        Ok(txid)
    }

    /// Holds `tx` as if it had passed admission, paying `fee`: for measurements of the mempool's
    /// memory (`ecsn-replay`), which have the transactions without what they spend.
    #[cfg(feature = "unchecked")]
    #[doc(hidden)]
    pub fn hold_unchecked(&mut self, tx: Transaction, fee: u64) -> Result<Txid, Reject> {
        let txid = tx.compute_txid();
        let id = self.short_txid(txid.as_byte_array());
        if self.txs.get(id).is_some() {
            return Err(Reject::Known);
        }
        self.hold(tx, txid, id, fee)
    }

    /// Keeps `utx` aside until the transactions it spends from come, if it is not already.
    fn keep_orphan(&mut self, txid: Txid, utx: UtreexoTx) {
        if self.orphans.values().any(|(t, _, _)| *t == txid) {
            return;
        }
        let size = utx.tx.total_size() + 32 * utx.proof_hashes.len() + 24 * utx.leaf_data.len();
        if size > ORPHAN_BYTES {
            return;
        }
        self.arrivals += 1;
        self.orphans.insert(self.arrivals, (txid, utx, size));
        self.orphan_bytes += size;
        while self.orphans.len() > ORPHANS || self.orphan_bytes > ORPHAN_BYTES {
            let Some((_, (_, _, size))) = self.orphans.pop_first() else {
                break;
            };
            self.orphan_bytes -= size;
        }
    }

    /// A block connected: on the tip the transactions were checked against, its transactions
    /// leave, and those spending an output one of them spends, with what spends from them; on
    /// another block, every transaction leaves. The orphans leave, their proofs no longer the
    /// accumulator's. The arena is compacted once an eighth of it is dead.
    pub fn block_connected(&mut self, block: &Block) {
        self.orphans.clear();
        self.orphan_bytes = 0;
        // a mempool that has not seen a tip yet has checked nothing against one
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
                // what spends from it now spends a confirmed output
                self.remove(id);
                continue;
            }
            for input in &tx.input {
                let k = self.outpoint_key(&input.previous_output.txid, input.previous_output.vout);
                if let Some(other) = self.spent.get(k) {
                    self.remove_with_descendants(other);
                }
            }
        }
        if self.dead > self.arena.capacity() / SLACK_DIVISOR {
            self.compact();
        }
    }

    /// Drops every transaction, and the orphans.
    pub fn clear(&mut self) {
        self.orphans.clear();
        self.orphan_bytes = 0;
        self.arena.clear();
        self.dead = 0;
        self.txs.clear();
        self.spent.clear();
        self.by_rate.clear();
        self.bytes = 0;
        self.fees = 0;
    }

    /// Adds `id` and what spends from it, from it on, to `set`.
    fn descendants(&self, id: u64, set: &mut BTreeSet<u64>) {
        if !set.insert(id) {
            return;
        }
        let Some(held) = self.txs.get(id) else {
            return;
        };
        for vout in 0..held.outputs {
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
        let Some(held) = self.txs.remove(id) else {
            return;
        };
        let keys: Vec<u64> = prevouts(self.record(&held))
            .map(|(txid, vout)| self.output_key(self.short_txid(&txid), vout))
            .collect();
        for k in keys {
            if self.spent.get(k) == Some(id) {
                self.spent.remove(k);
            }
        }
        self.bytes -= held.size as usize;
        self.fees -= held.fee;
        self.dead += HEADER + held.size as usize;
        // the top of the rates stays a transaction held
        while let Some(Reverse((rate, top))) = self.by_rate.peek() {
            if self.txs.get(*top).is_some_and(|h| h.rate() == *rate) {
                break;
            }
            self.by_rate.pop();
        }
    }

    /// Moves the live records to the front of the arena, in their order.
    fn compact(&mut self) {
        let mut read = 0;
        let mut write = 0;
        let len = self.arena.len();
        while read < len {
            let mut id = [0; 8];
            id.copy_from_slice(&self.arena[read..read + 8]);
            let mut size = [0; 4];
            size.copy_from_slice(&self.arena[read + 8..read + 12]);
            let record = HEADER + u32::from_le_bytes(size) as usize;
            let live = self
                .txs
                .get_mut(u64::from_le_bytes(id))
                .filter(|held| held.offset as usize == read);
            if let Some(held) = live {
                held.offset = write as u32;
                if write != read {
                    self.arena.copy_within(read..read + record, write);
                }
                write += record;
            }
            read += record;
        }
        self.arena.truncate(write);
        self.dead = 0;
    }
}

/// Reads a CompactSize at `pos`, which it moves past it.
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

/// Where the inputs of a serialized transaction start, past its version and its segregated
/// witness marker and flag.
fn inputs_start(tx: &[u8]) -> usize {
    if tx[4] == 0 && tx[5] != 0 {
        6
    } else {
        4
    }
}

/// The outputs a serialized transaction spends: each previous txid (its bytes as serialized) and
/// output index.
fn prevouts(tx: &[u8]) -> impl Iterator<Item = ([u8; 32], u32)> + '_ {
    let mut pos = inputs_start(tx);
    let count = varint(tx, &mut pos);
    (0..count).map(move |_| {
        let mut txid = [0; 32];
        txid.copy_from_slice(&tx[pos..pos + 32]);
        let mut vout = [0; 4];
        vout.copy_from_slice(&tx[pos + 32..pos + 36]);
        pos += 36;
        let script = varint(tx, &mut pos) as usize;
        pos += script + 4;
        (txid, u32::from_le_bytes(vout))
    })
}

/// Output `vout` of a serialized transaction.
fn output_at(tx: &[u8], vout: u32) -> Option<TxOut> {
    let mut pos = inputs_start(tx);
    for _ in 0..varint(tx, &mut pos) {
        pos += 36;
        let script = varint(tx, &mut pos) as usize;
        pos += script + 4;
    }
    let count = varint(tx, &mut pos);
    if u64::from(vout) >= count {
        return None;
    }
    for i in 0..=vout {
        let mut value = [0; 8];
        value.copy_from_slice(&tx[pos..pos + 8]);
        pos += 8;
        let script = varint(tx, &mut pos) as usize;
        if i == vout {
            return Some(TxOut {
                value: Amount::from_sat(u64::from_le_bytes(value)),
                script_pubkey: ScriptBuf::from(tx[pos..pos + script].to_vec()),
            });
        }
        pos += script;
    }
    None
}

/// Whether `tx`'s absolute lock time lets it into the block at `height`, the previous block's
/// median time past being `mtp` (BIP 113).
fn is_final(tx: &Transaction, height: u32, mtp: u32) -> bool {
    let reached = match tx.lock_time {
        absolute::LockTime::Blocks(h) => h.to_consensus_u32() < height,
        absolute::LockTime::Seconds(t) => t.to_consensus_u32() < mtp,
    };
    tx.lock_time == absolute::LockTime::ZERO || reached || !tx.is_lock_time_enabled()
}

/// The rows a forest of `leaves` leaves has.
fn tree_rows(leaves: u64) -> u8 {
    if leaves <= 1 {
        return 0;
    }
    (64 - (leaves - 1).leading_zeros()) as u8
}

/// The rows of the forest positions are written in on the wire, whatever the accumulator's
/// size, so that they never move as it grows.
const WIRE_ROWS: u8 = 63;

fn detect_row(pos: u64, rows: u8) -> u8 {
    let mut marker: u64 = 1 << rows;
    let mut row = 0;
    while pos & marker != 0 {
        marker >>= 1;
        row += 1;
    }
    row
}

fn row_start(row: u8, rows: u8) -> u64 {
    ((2u128 << rows) - (2u128 << (rows - row))) as u64
}

/// `pos`, in a forest of `from` rows, in one of `to`.
fn translate(pos: u64, from: u8, to: u8) -> u64 {
    let row = detect_row(pos, from);
    if row == 0 {
        return pos;
    }
    pos - row_start(row, from) + row_start(row, to)
}

fn parent(pos: u64, rows: u8) -> u64 {
    (pos >> 1) | (1 << rows)
}

fn is_root(pos: u64, leaves: u64, rows: u8) -> bool {
    let row = detect_row(pos, rows);
    let mask = (2u64 << rows) - 1;
    let before = leaves & (mask << (row + 1));
    let root = ((before >> row) | (mask << (rows + 1 - row))) & mask;
    leaves & (1 << row) != 0 && root == pos
}

/// The positions of the hashes that prove the leaves at `targets` in an accumulator of `leaves`
/// leaves, both in the wire's coordinates: the siblings of the targets and of the nodes computed
/// from them up to the roots, those computed excluded; ascending.
pub fn proof_positions(targets: &[u64], leaves: u64) -> Vec<u64> {
    let rows = tree_rows(leaves);
    let mut computed: Vec<u64> = targets
        .iter()
        .map(|t| translate(*t, WIRE_ROWS, rows))
        .collect();
    computed.sort_unstable();
    computed.dedup();
    let mut known: BTreeSet<u64> = computed.iter().copied().collect();
    let mut proof = BTreeSet::new();
    let mut i = 0;
    while i < computed.len() {
        let pos = computed[i];
        i += 1;
        if is_root(pos, leaves, rows) {
            continue;
        }
        let sibling = pos ^ 1;
        if known.contains(&sibling) {
            proof.remove(&pos);
        } else {
            proof.insert(sibling);
        }
        let up = parent(pos, rows);
        if known.insert(up) {
            computed.push(up);
        }
    }
    let mut positions: Vec<u64> = proof
        .into_iter()
        .map(|p| translate(p, rows, WIRE_ROWS))
        .collect();
    positions.sort_unstable();
    positions
}

#[cfg(test)]
mod tests {
    use rustreexo::node_hash::BitcoinNodeHash;
    use rustreexo::stump::Stump;

    use super::*;

    fn hash(i: u8) -> BitcoinNodeHash {
        BitcoinNodeHash::Some([i; 32])
    }

    /// The positions agree with the proofs rustreexo makes: a proof checked by rustreexo needs
    /// exactly as many hashes as there are positions.
    #[test]
    fn proof_positions_match_rustreexo() {
        use rustreexo::mem_forest::MemForest;
        for leaves in [1u8, 2, 3, 5, 8, 13, 31, 64] {
            let mut forest = MemForest::new();
            let hashes: Vec<_> = (0..leaves).map(hash).collect();
            forest.modify(&hashes, &[]).unwrap();
            for mut target_set in [
                vec![0u8],
                vec![0, leaves - 1],
                (0..leaves).step_by(3).collect(),
            ] {
                target_set.dedup();
                let wanted: Vec<_> = target_set.iter().map(|i| hash(*i)).collect();
                let proof = forest.prove(&wanted).unwrap();
                let positions = proof_positions(&proof.targets, leaves as u64);
                assert_eq!(
                    positions.len(),
                    proof.hashes.len(),
                    "{leaves} leaves, targets {:?}",
                    proof.targets
                );
                let mut stump = Stump::new();
                stump = stump.modify(&hashes, &[], &Proof::default()).unwrap();
                assert!(
                    stump.verify(&proof, &wanted).unwrap(),
                    "{leaves} leaves, {target_set:?}"
                );
            }
        }
    }

    /// The same, hash for hash, in forests that deletions cut up (leaves moved up several rows):
    /// the hashes at the positions, taken from the forest, are rustreexo's proof, in order.
    #[test]
    fn proof_positions_are_rustreexos_after_deletions() {
        use rustreexo::mem_forest::MemForest;
        let hash = |i: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&i.to_le_bytes());
            bytes[4] = 1;
            BitcoinNodeHash::Some(bytes)
        };
        // a small xorshift for the choices
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..20u32 {
            let mut forest = MemForest::new();
            let mut alive = Vec::new();
            let mut added = 0u32;
            // blocks of additions and deletions
            for _ in 0..(3 + round % 5) {
                let add: Vec<_> = (0..(50 + next() % 400) as u32)
                    .map(|i| hash(added + i))
                    .collect();
                added += add.len() as u32;
                let mut del = Vec::new();
                alive.retain(|h| {
                    if next() % 3 == 0 {
                        del.push(*h);
                        false
                    } else {
                        true
                    }
                });
                forest.modify(&add, &del).unwrap();
                alive.extend(add);
            }
            let leaves = u64::from(added);
            let wanted: Vec<_> = alive
                .iter()
                .filter(|_| next() % (1 + round as u64 % 7 * 5) == 0)
                .take(200)
                .copied()
                .collect();
            if wanted.is_empty() {
                continue;
            }
            let proof = forest.prove(&wanted).unwrap();
            let positions = proof_positions(&proof.targets, leaves);
            let rows = tree_rows(leaves);
            let hashes: Vec<_> = positions
                .iter()
                .map(|p| {
                    forest
                        .grab_node(translate(*p, WIRE_ROWS, rows))
                        .unwrap()
                        .0
                        .get_data()
                })
                .collect();
            assert_eq!(hashes, proof.hashes, "round {round}");
            assert!(forest
                .verify(&Proof::new(proof.targets.clone(), hashes), &wanted)
                .unwrap());
        }
    }

    #[test]
    fn a_lock_time_past_is_final() {
        let mut tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::from_height(100).unwrap(),
            input: vec![bitcoin::TxIn {
                sequence: bitcoin::Sequence::ENABLE_LOCKTIME_NO_RBF,
                ..Default::default()
            }],
            output: Vec::new(),
        };
        assert!(!is_final(&tx, 100, 0));
        assert!(is_final(&tx, 101, 0));
        // every input final: the lock time does not apply
        tx.input[0].sequence = bitcoin::Sequence::MAX;
        assert!(is_final(&tx, 100, 0));
    }

    /// A small xorshift.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[test]
    fn a_table_agrees_with_a_map() {
        let mut table = Table::<u64>::new(64);
        let mut map = BTreeMap::new();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20_000 {
            // few distinct keys, so that inserts, overwrites and removals all happen
            let k = 2 + rng.below(80);
            if rng.below(3) == 0 {
                assert_eq!(table.remove(k), map.remove(&k));
            } else if map.contains_key(&k) || table.room(1) {
                table.insert(k, k * 3);
                map.insert(k, k * 3);
            }
            assert_eq!(table.len, map.len());
            for probe in 2..82 {
                assert_eq!(table.get(probe), map.get(&probe).copied(), "key {probe}");
            }
        }
    }

    fn txid(i: u64) -> Txid {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&i.to_le_bytes());
        bytes[8] = 0xa5;
        Txid::from_byte_array(bytes)
    }

    /// A transaction spending `inputs`, with `outputs` outputs, a script and a witness of the
    /// given sizes on each input (no witness at 0: the legacy serialization).
    fn made(
        seed: u64,
        inputs: &[(Txid, u32)],
        outputs: usize,
        script: usize,
        witness: usize,
    ) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|(txid, vout)| bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: *txid,
                        vout: *vout,
                    },
                    script_sig: ScriptBuf::from(vec![seed as u8; script]),
                    sequence: bitcoin::Sequence(seed as u32),
                    witness: if witness == 0 {
                        bitcoin::Witness::new()
                    } else {
                        bitcoin::Witness::from_slice(&[vec![seed as u8; witness]])
                    },
                })
                .collect(),
            output: (0..outputs)
                .map(|i| TxOut {
                    value: Amount::from_sat(1_000 + seed + i as u64),
                    script_pubkey: ScriptBuf::from(vec![0x51; 1 + (seed as usize + i) % 40]),
                })
                .collect(),
        }
    }

    #[test]
    fn the_parsers_read_what_rust_bitcoin_decodes() {
        let cases = [
            made(1, &[(txid(1), 0)], 1, 0, 0),
            made(2, &[(txid(2), 3), (txid(3), 7)], 3, 107, 0),
            made(3, &[(txid(4), 1)], 2, 0, 72),
            // CompactSize of 3 and 5 bytes
            made(4, &[(txid(5), 2), (txid(6), 0)], 300, 300, 70_000),
            made(5, &[(txid(7), 9)], 1, 70_000, 0),
        ];
        for tx in cases {
            let bytes = bitcoin::consensus::serialize(&tx);
            let read: Vec<_> = prevouts(&bytes).collect();
            let expected: Vec<_> = tx
                .input
                .iter()
                .map(|i| {
                    (
                        *i.previous_output.txid.as_byte_array(),
                        i.previous_output.vout,
                    )
                })
                .collect();
            assert_eq!(read, expected);
            for (vout, out) in tx.output.iter().enumerate() {
                assert_eq!(output_at(&bytes, vout as u32).as_ref(), Some(out));
            }
            assert_eq!(output_at(&bytes, tx.output.len() as u32), None);
        }
    }

    /// The tables, the arena and the counters agree with the transactions held, each of which
    /// decodes as it was given.
    fn check(mempool: &Mempool, given: &BTreeMap<Txid, Transaction>) {
        let mut held = 0;
        let mut bytes = 0;
        let mut fees = 0;
        let mut lowest = None;
        for (txid, tx) in given {
            let Some(entry) = mempool.get(txid) else {
                continue;
            };
            held += 1;
            bytes += entry.size;
            fees += entry.fee;
            lowest = Some(lowest.map_or(entry.rate, |l: u64| l.min(entry.rate)));
            assert_eq!(mempool.transaction(txid).as_ref(), Some(tx));
            assert_eq!(entry.size, tx.total_size());
            let id = mempool.short_txid(txid.as_byte_array());
            for input in &tx.input {
                let k =
                    mempool.outpoint_key(&input.previous_output.txid, input.previous_output.vout);
                assert_eq!(mempool.spent.get(k), Some(id), "the output it spends");
            }
        }
        let stats = mempool.stats();
        assert_eq!(stats.transactions, held);
        assert_eq!(stats.bytes, bytes);
        assert_eq!(stats.fees, fees);
        assert_eq!(stats.min_rate, lowest.unwrap_or(0));
        assert!(bytes <= mempool.cap);
        assert!(mempool.arena.len() <= mempool.arena.capacity());
    }

    #[test]
    fn the_arena_and_tables_keep_what_is_held() {
        let mut mempool = Mempool::new(20_000, 7);
        let capacity = mempool.arena.capacity();
        let mut given: BTreeMap<Txid, Transaction> = BTreeMap::new();
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut confirmed = 1_000;
        for round in 0..1_500u64 {
            // spends a confirmed output, or an output of a transaction given (held or not, or
            // spent already: a conflict)
            let inputs: Vec<(Txid, u32)> = (0..1 + rng.below(3))
                .map(|_| {
                    if given.is_empty() || rng.below(3) == 0 {
                        confirmed += 1;
                        (txid(confirmed), rng.below(4) as u32)
                    } else {
                        let pick = rng.below(given.len() as u64) as usize;
                        let (parent, tx) = given.iter().nth(pick).unwrap();
                        (*parent, rng.below(tx.output.len() as u64) as u32)
                    }
                })
                .collect();
            let tx = made(
                round,
                &inputs,
                1 + rng.below(4) as usize,
                rng.below(120) as usize,
                rng.below(3) as usize * 40,
            );
            let id = tx.compute_txid();
            let fee = 1 + rng.below(50) * tx.vsize() as u64;
            let _ = mempool.hold(tx.clone(), id, mempool.short_txid(id.as_byte_array()), fee);
            given.insert(id, tx);
            check(&mempool, &given);
            if round % 100 == 99 {
                // a block confirming some held transactions and spending some outputs they
                // spend
                let held: Vec<Transaction> = given
                    .iter()
                    .filter(|(t, _)| mempool.contains(t) && rng.below(4) == 0)
                    .map(|(_, tx)| tx.clone())
                    .collect();
                let mut txdata = vec![made(0, &[(Txid::all_zeros(), u32::MAX)], 1, 4, 0)];
                txdata.extend(held.iter().take(10).cloned());
                if let Some(victim) = held.get(10) {
                    let spends = victim.input[0].previous_output;
                    txdata.push(made(round + 7, &[(spends.txid, spends.vout)], 1, 3, 0));
                }
                let block = Block {
                    header: bitcoin::block::Header {
                        version: bitcoin::block::Version::TWO,
                        prev_blockhash: mempool.tip.unwrap_or(BlockHash::all_zeros()),
                        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                        time: round as u32,
                        bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
                        nonce: 0,
                    },
                    txdata,
                };
                mempool.block_connected(&block);
                for tx in held.iter().take(11) {
                    assert!(
                        !mempool.contains(&tx.compute_txid()),
                        "confirmed or in conflict"
                    );
                }
                check(&mempool, &given);
                mempool.compact();
                check(&mempool, &given);
            }
        }
        assert_eq!(mempool.arena.capacity(), capacity, "the arena never grew");
    }
}
