//! The node: its connections to peers, the header sync, then each block validated with its
//! Utreexo proof (`floresta-chain`), in order, with several blocks asked for at once.
//!
//! One connection is to a Utreexo bridge (BIP 183): the headers, then the blocks with their
//! proofs, then each new block. The others are to ordinary peers: they announce new blocks with
//! their headers, which the node checks and adds to its header chain (so that a bridge that falls
//! behind or keeps a weaker chain does not go unnoticed), and they give addresses of peers. Each
//! connection runs in a slot ([`Node::run_slot`]) that connects to one address of the book after
//! another; the DNS seeds fill the book at the start ([`Node::discover`]).
//!
//! Once synced, the bridge relays unconfirmed transactions with their Utreexo proofs (BIP 183's
//! `utreexotx`) to a mempool ([`Config::mempool`]): each announced with the positions of the
//! leaves it spends, asked for with the positions of the proof hashes that prove them, checked
//! against the accumulator of the validated tip when it comes ([`crate::mempool`]). A transaction
//! whose parent is not held waits aside for it. Each transaction is asked for once: utreexod
//! 0.5.1 changes its own copy of a transaction each time it sends one.
//!
//! Everything runs in one task: the connections share the node through `&Node`.
//!
//! A block is accepted on its proof of work, its structure, its Utreexo proof, the amounts and
//! the other rules `floresta-chain` checks, and its scripts when the node is given a script
//! interpreter ([`Config::verify_scripts`]; `floresta-chain` checks none without
//! `bitcoinkernel`).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::future::{pending, poll_fn};
use core::net::{IpAddr, SocketAddr};
use core::task::{Poll, Waker};

use bitcoin::hashes::Hash;
use bitcoin::{Block, BlockHash, Network, Txid};
use embassy_futures::select::{select, select3, Either, Either3};
use embedded_io_async::{Read, Write};
use floresta_chain::extensions::BlockExt;
use floresta_chain::proof_util::process_proof;
use floresta_chain::pruned_utreexo::{IBDState, UpdatableChainstate};
use floresta_chain::{
    AssumeUtreexoValue, AssumeValidArg, BlockValidationErrors, BlockchainError,
    BlockchainInterface, ChainParams, ChainState, ChainStore, CompactLeafData,
};
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use tracing::{debug, info, warn};

use crate::addrbook::{dns_seeds, AddrBook};
pub use crate::addrbook::{Outcome, Role, Source};
use crate::mempool::{proof_positions, Mempool, MempoolStats, Reject};
use crate::p2p::{
    self, inv, services, Connection, GetUtreexoProof, Inventory, Message, NetAddress, UtreexoTx,
    Version, MAX_HEADERS, PROTOCOL_VERSION,
};
use crate::punch::{
    self, Key, Partners, Punch, PunchAuth, PunchFail, PunchReg, PunchRole, Rendezvous, Short, Slot,
};
use crate::scripts::{self, ScriptRules, VerifyScripts};

/// What the node is set up with.
pub struct Config {
    pub network: Network,
    /// The user agent of our `version` message (BIP 14).
    pub user_agent: String,
    /// An accumulator to start from, taken as valid once its block is in the best header chain.
    pub assume_utreexo: Option<AssumeUtreexoValue>,
    /// Blocks asked for at once while syncing. Each is held until it is validated: up to a few
    /// megabytes on mainnet.
    pub blocks_in_flight: usize,
    /// Whether peers are reached over IPv6 too (their addresses kept).
    pub ipv6: bool,
    /// Whether the v2 transport (BIP 324) is tried with the ordinary peers that speak it.
    pub v2: bool,
    /// Whether it is tried with the bridge too, whose blocks then cost their decryption.
    pub v2_bridge: bool,
    /// The bytes the heap has left and its largest free block, if known: while syncing, a block
    /// is asked for only if they leave room for it (beyond the first block in flight, always
    /// asked for).
    pub free_memory: Option<fn() -> (usize, usize)>,
    /// The most serialized bytes of unconfirmed transactions the mempool holds, its memory (about
    /// 1.5 times that) taken when the node is made; 0 for no mempool, the bridge then asked for no
    /// transactions.
    pub mempool: usize,
    /// A script interpreter: the scripts of each block validated and of each transaction the
    /// mempool takes are checked with it. None: no script is checked.
    pub verify_scripts: Option<VerifyScripts>,
}

/// Validated heights between two progress lines while syncing.
const PROGRESS_EVERY: u32 = 1000;

/// The heap kept free while syncing for a block's validation and for the decoding of the block
/// arriving (its payload and the block it becomes, side by side).
const MEMORY_RESERVE: usize = 8 << 20;
/// The heap a block asked for takes once here (a mainnet block of 2 MB takes about twice that
/// decoded), counted for each block asked and not here yet.
const BLOCK_ROOM: usize = 4 << 20;
/// The largest free block kept while syncing: a block's decoding and validation allocate pieces
/// of up to about 600 KB at once (its transactions, its proof's hashes).
const CONTIGUOUS_RESERVE: usize = 2 << 20;

/// Seconds a slot waits when the book has no address for it.
const IDLE: u64 = 5;
/// Seconds a connection has to do its handshake.
const HANDSHAKE_TIMEOUT: u64 = 15;
/// A connection that ends sooner than this many seconds after it opened counts as a failure.
const SHORT_LIVED: u64 = 60;
/// Seconds between two looks at the book by [`Node::discover`].
const DISCOVER_EVERY: u64 = 600;
/// Below this many addresses of ordinary peers, [`Node::discover`] asks the DNS seeds.
const FEW_PEERS: usize = 32;
/// Seconds without a block validated, the best header chain ahead, after which the bridge's
/// connection ends: the bridge lacks the blocks of the best chain (it is behind, or on a weaker
/// chain), and another may have them.
const STALE_BRIDGE: u64 = 1200;
/// Seconds between two looks at the bridge's progress.
const STALE_CHECK: u64 = 60;
/// Seconds without a new header while syncing headers, after which the bridge's connection ends
/// and the next one asks again: the request or its answer was dropped (castor drops a peer's
/// messages beyond 100 in a second, which a sync on a fast link reaches).
const HEADERS_TIMEOUT: u64 = 15;

/// The most transactions asked of the bridge and not here yet.
const MAX_ASKED: usize = 5000;

/// Seconds between two `rendezvous` for a partner not linked.
const REQUEST_EVERY: u64 = 30;
/// Milliseconds a punch is tried for.
const PUNCH_WINDOW: u64 = 10_000;
/// Milliseconds of a punch spent toward the partner's own address, when the bridge sends one.
const LOCAL_PHASE: u64 = 3_000;
/// Milliseconds before another attempt after a refused one.
const PUNCH_RETRY: u64 = 250;
/// The most punches taken in [`PUNCH_PERIOD`] seconds; more are ignored.
const MAX_PUNCHES: usize = 6;
const PUNCH_PERIOD: u64 = 600;
/// Seconds a partner has to prove its key on a punched connection.
const AUTH_TIMEOUT: u64 = 10;
/// Seconds between two pings on a partner's link, which keep the NAT mappings.
const PARTNER_PING: u64 = 60;
/// The most answers of the bridge about punches waiting for [`Node::run_partners`].
const MAX_PUNCH_EVENTS: usize = 8;

/// What the node needs to wait and to tell the time.
#[allow(async_fn_in_trait)]
pub trait Clock {
    /// Monotonic seconds.
    fn now(&self) -> u64;
    /// Unix seconds: the time of day, or the best guess until it is known.
    fn unix(&self) -> i64;
    async fn sleep(&self, seconds: u64);
    /// Monotonic milliseconds, for hole punching: by default, the seconds'.
    fn now_ms(&self) -> u64 {
        self.now() * 1000
    }
    /// Waits `ms` milliseconds, for hole punching: by default, rounded up to seconds.
    async fn sleep_ms(&self, ms: u64) {
        self.sleep(ms.div_ceil(1000)).await
    }
}

/// Opens a slot's connections.
#[allow(async_fn_in_trait)]
pub trait Dialer {
    /// A connection's byte stream.
    type Io<'a>: Read + Write
    where
        Self: 'a;
    /// Opens a TCP connection to `addr`: `None` if it fails, within a few seconds.
    async fn connect(&mut self, addr: SocketAddr) -> Option<Self::Io<'_>>;
    /// 64 random bytes, for the keys of a v2 connection.
    fn random(&mut self) -> [u8; 64];
    /// Our own address and port of a connection, if known: hole punching goes from it.
    fn local_addr<'a>(io: &Self::Io<'a>) -> Option<SocketAddr>
    where
        Self: 'a,
    {
        let _ = io;
        None
    }
    /// Opens a TCP connection to `addr` from `local`, the local address of another connection,
    /// which stays open: a TCP simultaneous open when `addr` connects to `local` at the same
    /// time. `None` if it fails or is refused; the caller bounds how long it is tried for. By
    /// default no hole punching: always `None`.
    async fn connect_from(&mut self, local: SocketAddr, addr: SocketAddr) -> Option<Self::Io<'_>> {
        let _ = (local, addr);
        None
    }
}

/// What the bridge answered about hole punching, for [`Node::run_partners`].
enum PunchEvent {
    Punch(Punch),
    Fail(PunchFail),
}

/// Resolves the DNS seeds.
#[allow(async_fn_in_trait)]
pub trait Resolver {
    /// The addresses `name` resolves to, none if it does not.
    async fn resolve(&mut self, name: &str) -> Vec<IpAddr>;
}

/// Something any number of connections wait for, counted.
#[derive(Default)]
struct Event {
    count: Cell<u32>,
    wakers: RefCell<Vec<Waker>>,
}

impl Event {
    fn fire(&self) {
        self.count.set(self.count.get().wrapping_add(1));
        for waker in self.wakers.borrow_mut().drain(..) {
            waker.wake();
        }
    }

    fn count(&self) -> u32 {
        self.count.get()
    }

    /// Waits until it happens after `seen`, its count then.
    async fn after(&self, seen: u32) {
        poll_fn(|cx| {
            if self.count.get() != seen {
                return Poll::Ready(());
            }
            let mut wakers = self.wakers.borrow_mut();
            if !wakers.iter().any(|w| w.will_wake(cx.waker())) {
                wakers.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

/// A flag the bridge's connection waits on, which any connection sets.
#[derive(Default)]
struct Notify {
    set: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl Notify {
    fn notify(&self) {
        self.set.set(true);
        if let Some(waker) = self.waker.borrow_mut().take() {
            waker.wake();
        }
    }

    fn is_set(&self) -> bool {
        self.set.get()
    }

    fn take(&self) -> bool {
        self.set.replace(false)
    }

    /// Waits until the flag is set, which it leaves set.
    async fn wait(&self) {
        poll_fn(|cx| {
            if self.set.get() {
                Poll::Ready(())
            } else {
                *self.waker.borrow_mut() = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

/// What the node is doing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    /// No connection to a peer.
    #[default]
    Idle,
    /// Exchanging `version` and `verack`.
    Handshake,
    Headers,
    /// Taking the configured accumulator as valid.
    Assume,
    Blocks,
    /// Synced, waiting for new blocks.
    Following,
}

/// A peer's `version` message.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub user_agent: String,
    pub version: u32,
    pub services: u64,
    /// Its best height when it connected.
    pub height: i32,
    /// Its time when it connected, Unix seconds.
    pub time: i64,
}

/// A block validated.
#[derive(Clone, Copy, Debug)]
pub struct BlockInfo {
    pub height: u32,
    pub hash: BlockHash,
    /// Its header's time, Unix seconds.
    pub time: u32,
    pub transactions: usize,
    /// The inputs its Utreexo proof proves.
    pub inputs: usize,
    /// Its serialized size, bytes.
    pub size: usize,
}

/// A connection, open or being opened.
#[derive(Clone, Debug)]
pub struct PeerStatus {
    pub slot: usize,
    pub role: Role,
    /// Its address; `None` for a connection the node was handed without it.
    pub addr: Option<SocketAddr>,
    /// Its `version` message, once the handshake is done.
    pub info: Option<PeerInfo>,
    /// Whether the connection is in the v2 transport.
    pub v2: bool,
}

/// What the node is doing and what it did since it started, for a display.
#[derive(Clone, Debug, Default)]
pub struct Status {
    /// What the bridge's connection is doing.
    pub phase: Phase,
    /// The connections, open or being opened, by slot.
    pub peers: Vec<PeerStatus>,
    /// Handshakes done, which tells connections apart.
    pub connections: u32,
    /// The last block validated.
    pub last_block: Option<BlockInfo>,
    /// Blocks validated.
    pub validated: u32,
    /// Addresses in the book, and those of bridges among them.
    pub known: usize,
    pub known_bridges: usize,
    /// What the mempool holds.
    pub mempool: MempoolStats,
    /// Transactions the mempool took, and those it refused (invalid, or checked against another
    /// accumulator than ours, or below its lowest fee rate).
    pub taken: u32,
    pub refused: u32,
}

impl Status {
    /// The bridge's connection, if one is open or being opened.
    pub fn bridge(&self) -> Option<&PeerStatus> {
        self.peers.iter().find(|p| p.role == Role::Bridge)
    }
}

/// A block asked for, until it is validated.
struct InFlight {
    height: u32,
    hash: BlockHash,
    block: Option<Block>,
    /// The outputs the block spends and their proof: asked for once the block is here, empty at
    /// once for a block of its coinbase alone.
    proof: Option<(Vec<CompactLeafData>, Proof)>,
}

/// What ends a connection.
#[derive(Debug)]
pub enum Error<E> {
    P2p(p2p::Error<E>),
    Chain(BlockchainError),
    /// A bridge's connection to a peer that serves no Utreexo proofs of past blocks.
    NotABridge,
    /// An ordinary peer sent a header that is not valid.
    InvalidHeader,
    /// A punched connection's peer did not prove the partner's key first.
    NotThePartner,
    /// A punched connection's peer did not prove its key in time.
    NoAuth,
}

impl<E> Error<E> {
    /// How the connection ended, for the address book, its handshake done.
    pub fn outcome(&self) -> Outcome {
        match self {
            Self::P2p(p2p::Error::Io(_) | p2p::Error::Closed) => Outcome::Ended,
            Self::P2p(_) | Self::InvalidHeader | Self::NotThePartner => Outcome::Misbehaved,
            Self::NoAuth => Outcome::Unreached,
            Self::NotABridge => Outcome::WrongRole,
            // ours, or the best chain changed under the sync (another peer's headers)
            Self::Chain(BlockchainError::Database(_))
            | Self::Chain(BlockchainError::BlockValidation(
                BlockValidationErrors::BlockDoesntExtendTip,
            )) => Outcome::Ended,
            // an invalid block or proof
            Self::Chain(_) => Outcome::Misbehaved,
        }
    }
}

impl<E> From<p2p::Error<E>> for Error<E> {
    fn from(e: p2p::Error<E>) -> Self {
        Self::P2p(e)
    }
}

impl<E> From<BlockchainError> for Error<E> {
    fn from(e: BlockchainError) -> Self {
        Self::Chain(e)
    }
}

pub struct Node<S: ChainStore> {
    chain: ChainState<S>,
    config: Config,
    /// The nonce of our `version` messages, to notice a connection to ourselves.
    nonce: u64,
    /// A block was announced, by any peer: the bridge's connection syncs again.
    news: Notify,
    /// The bridge's connection ended a header sync: the ordinary peers ahead of the header chain
    /// ask for theirs.
    headers_synced: Event,
    /// The best height the bridge has, from its handshake, its headers and its announcements:
    /// no block beyond is asked of it. Unknown (no limit) until a bridge's connection sets it.
    bridge_best: Cell<u32>,
    book: RefCell<AddrBook>,
    status: RefCell<Status>,
    mempool: RefCell<Mempool>,
    /// The script interpreter and when each rule applies.
    scripts: Option<(VerifyScripts, ScriptRules)>,
    /// The transactions asked of the bridge, until they come, it has them no more, or the next
    /// block.
    asked: RefCell<BTreeSet<Txid>>,
    /// Our key and the partners linked with through the bridge ([`Node::set_partners`]).
    partners: Option<Partners>,
    /// Our own address of the bridge's connection, where its NAT mapping is: punches go from it.
    bridge_local: Cell<Option<SocketAddr>>,
    /// The bridge coordinates hole punching and has our slots.
    rendezvous: Cell<bool>,
    /// Messages for the bridge's connection to send (`rendezvous` requests), once following.
    outbox: RefCell<VecDeque<Message>>,
    outbox_ready: Notify,
    /// The bridge's answers about punches, for [`Node::run_partners`].
    punch_events: RefCell<VecDeque<PunchEvent>>,
    punch_ready: Notify,
}

impl<S: ChainStore> Node<S> {
    /// Opens the chain kept in `store`, or starts one from the genesis block. `nonce` is random:
    /// it tells our `version` messages apart and drives the address book's picks.
    pub fn new(store: S, config: Config, nonce: u64) -> Result<Self, BlockchainError> {
        let chain = ChainState::open(store, config.network, AssumeValidArg::Disabled)?;
        let book = AddrBook::new(config.ipv6, nonce ^ 0x5eed);
        let scripts = config
            .verify_scripts
            .map(|verify| (verify, ScriptRules::new(&ChainParams::from(config.network))));
        let mut mempool = Mempool::new(config.mempool, nonce ^ 0x6d70_6f6f_6c00);
        if let Some((verify, rules)) = &scripts {
            mempool.check_scripts(*verify, rules.clone());
        }
        Ok(Self {
            chain,
            config,
            nonce,
            news: Notify::default(),
            headers_synced: Event::default(),
            bridge_best: Cell::new(u32::MAX),
            book: RefCell::new(book),
            status: RefCell::new(Status::default()),
            mempool: RefCell::new(mempool),
            scripts,
            asked: RefCell::new(BTreeSet::new()),
            partners: None,
            bridge_local: Cell::new(None),
            rendezvous: Cell::new(false),
            outbox: RefCell::new(VecDeque::new()),
            outbox_ready: Notify::default(),
            punch_events: RefCell::new(VecDeque::new()),
            punch_ready: Notify::default(),
        })
    }

    /// Links with `partners` through a bridge that coordinates hole punching
    /// ([`crate::punch`]), with [`Node::run_partners`] running beside the slots.
    pub fn set_partners(&mut self, partners: Partners) {
        self.partners = Some(partners);
    }

    pub fn chain(&self) -> &ChainState<S> {
        &self.chain
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// What the node is doing.
    pub fn status(&self) -> Status {
        let mut status = self.status.borrow().clone();
        let book = self.book.borrow();
        status.known = book.len();
        status.known_bridges = book.count(Role::Bridge);
        status.mempool = self.mempool.borrow().stats();
        status
    }

    /// The mempool.
    pub fn mempool(&self) -> core::cell::Ref<'_, Mempool> {
        self.mempool.borrow()
    }

    /// The book's most useful entries in at most `max` bytes, to save and load after a restart
    /// ([`Node::load_book`]).
    pub fn book_bytes(&self, max: usize) -> Vec<u8> {
        self.book.borrow().encode(max)
    }

    /// Adds the entries of a book [`Node::book_bytes`] gave. Returns how many.
    pub fn load_book(&self, bytes: &[u8]) -> usize {
        self.book.borrow_mut().load(bytes)
    }

    /// Changes to the book's saved entries, counted: to save it only when it changed.
    pub fn book_changes(&self) -> u32 {
        self.book.borrow().changes()
    }

    /// Adds a peer's address to the book: `Source::Configured` for the bridge to try first.
    pub fn add_address(&self, addr: SocketAddr, services: u64, source: Source) -> bool {
        self.book.borrow_mut().add(addr, services, source)
    }

    /// A connection of `role` to `addr` is being opened in `slot`.
    fn slot_open(&self, slot: usize, role: Role, addr: Option<SocketAddr>) {
        let mut status = self.status.borrow_mut();
        status.peers.retain(|p| p.slot != slot);
        let at = status.peers.partition_point(|p| p.slot < slot);
        status.peers.insert(
            at,
            PeerStatus {
                slot,
                role,
                addr,
                info: None,
                v2: false,
            },
        );
    }

    /// The handshake of the connection in `slot` is done, in the v2 transport or not.
    fn slot_ready(
        &self,
        slot: usize,
        role: Role,
        addr: Option<SocketAddr>,
        version: &Version,
        v2: bool,
    ) {
        if self
            .status
            .borrow()
            .peers
            .iter()
            .all(|p| p.slot != slot || p.role != role)
        {
            self.slot_open(slot, role, addr);
        }
        if let Some(addr) = addr {
            self.book.borrow_mut().handshake(addr, version.services);
        }
        let mut status = self.status.borrow_mut();
        if let Some(peer) = status.peers.iter_mut().find(|p| p.slot == slot) {
            peer.v2 = v2;
            peer.info = Some(PeerInfo {
                user_agent: version.user_agent.clone(),
                version: version.version,
                services: version.services,
                height: version.start_height,
                time: version.timestamp,
            });
        }
    }

    fn slot_ready_now(&self, slot: usize) -> bool {
        self.status
            .borrow()
            .peers
            .iter()
            .any(|p| p.slot == slot && p.info.is_some())
    }

    fn slot_closed(&self, slot: usize) {
        self.status.borrow_mut().peers.retain(|p| p.slot != slot);
    }

    fn set_phase(&self, phase: Phase) {
        self.status.borrow_mut().phase = phase;
    }

    /// Exchanges `version` and `verack` with the peer, asking for `addrv2` (BIP 155), and for no
    /// transactions. `now` is the Unix time in seconds.
    pub async fn handshake<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
        now: i64,
    ) -> Result<Version, Error<T::Error>> {
        self.handshake_with(conn, now, false).await
    }

    /// The handshake, asking for the transactions (`relay`) as a Utreexo node does: announced
    /// with the positions of the leaves they spend, relayed with their proofs (BIP 183).
    async fn handshake_with<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
        now: i64,
        relay: bool,
    ) -> Result<Version, Error<T::Error>> {
        let (height, _) = self.chain.get_best_block()?;
        conn.send(&Message::Version(Version {
            version: PROTOCOL_VERSION,
            services: if relay {
                services::WITNESS | services::UTREEXO
            } else {
                services::WITNESS
            },
            timestamp: now,
            receiver: NetAddress::default(),
            sender: NetAddress::default(),
            nonce: self.nonce,
            user_agent: self.config.user_agent.clone(),
            start_height: height as i32,
            relay,
        }))
        .await?;

        let mut theirs = None;
        let mut verack = false;
        loop {
            match next(conn).await? {
                Message::Version(version) => {
                    // before our `verack`
                    conn.send(&Message::SendAddrV2).await?;
                    conn.send(&Message::Verack).await?;
                    theirs = Some(version);
                }
                Message::Verack => verack = true,
                _ => {}
            }
            if let (Some(version), true) = (&theirs, verack) {
                debug!(
                    "peer {} version {} services {:#x} height {}",
                    version.user_agent, version.version, version.services, version.start_height
                );
                self.status.borrow_mut().connections += 1;
                return Ok(version.clone());
            }
        }
    }

    /// Downloads and checks headers until the peer has no more. Returns the best header height.
    /// The next batch is asked for as soon as a full one comes, from its last header, so that it
    /// comes while this one is checked and the connection does not idle.
    pub async fn sync_headers<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
    ) -> Result<u32, Error<T::Error>> {
        self.set_phase(Phase::Headers);
        let locator = self.chain.get_block_locator().inspect_err(|e| {
            warn!("block locator: {e:?}");
        })?;
        conn.send(&Message::GetHeaders {
            locator,
            stop: BlockHash::all_zeros(),
        })
        .await?;
        loop {
            let headers = loop {
                let message = next(conn).await?;
                if let Message::Headers(headers) = message {
                    // A header announcement (`sendheaders`) can come before the answer. One that
                    // does not connect to a header we have is skipped: the answer brings its
                    // parents, or a sync after this one does.
                    if let Some(first) = headers.first() {
                        if self.chain.get_block_header(&first.prev_blockhash).is_err() {
                            debug!(
                                "headers from {} skipped: unknown parent",
                                first.prev_blockhash
                            );
                            self.news.notify();
                            continue;
                        }
                    }
                    break headers;
                }
                self.note(&message);
            };
            let count = headers.len();
            let headers_last = headers.last().map(|h| h.block_hash());
            // a failure to ask is returned once this batch is kept
            let asked = if count == MAX_HEADERS {
                conn.send(&Message::GetHeaders {
                    locator: vec![headers[count - 1].block_hash()],
                    stop: BlockHash::all_zeros(),
                })
                .await
            } else {
                Ok(())
            };
            for header in headers {
                self.chain.accept_header(header).inspect_err(|e| {
                    warn!(
                        "header {} on {}: {e:?}",
                        header.block_hash(),
                        header.prev_blockhash
                    );
                })?;
            }
            // A reset then keeps the headers synced so far as the best chain: without it they
            // would be found beyond the saved best chain, and the whole chain reindexed.
            self.chain.flush()?;
            if let Some(last) = headers_last {
                self.bridge_has(&last);
            }
            asked?;
            let (height, hash) = self.chain.get_best_block()?;
            debug!("headers: {count} more, best {height} {hash}");
            if count < MAX_HEADERS {
                info!("headers synced: best {height} {hash}");
                self.headers_synced.fire();
                return Ok(height);
            }
        }
    }

    /// Takes the configured accumulator as valid if its block is in the best header chain and
    /// beyond the blocks validated so far. Returns whether it did.
    pub fn assume_utreexo(&self) -> Result<bool, BlockchainError> {
        let Some(assumed) = &self.config.assume_utreexo else {
            return Ok(false);
        };
        if self.chain.get_validation_index()? >= assumed.height
            || self.chain.get_block_hash(assumed.height).ok() != Some(assumed.block_hash)
        {
            return Ok(false);
        }
        let acc = Stump {
            leaves: assumed.leaves,
            roots: assumed.roots.clone(),
        };
        self.set_phase(Phase::Assume);
        self.chain.mark_chain_as_assumed(acc, assumed.block_hash)?;
        info!(
            "assumed the accumulator of block {} {}",
            assumed.height, assumed.block_hash
        );
        Ok(true)
    }

    /// Downloads and validates every block after the last validated one, up to the best header.
    /// Up to [`Config::blocks_in_flight`] blocks are asked for at once, the proof of each as it
    /// comes, and they are validated in order whatever order they come in. Returns the height
    /// of the last validated block.
    pub async fn sync_blocks<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
    ) -> Result<u32, Error<T::Error>> {
        self.set_phase(Phase::Blocks);
        let window = self.config.blocks_in_flight.max(1);
        let (best, _) = self.chain.get_best_block()?;
        // what the bridge has, which may be less than the best header
        let mut best = best.min(self.bridge_best.get());
        let mut asked = self.chain.get_validation_index()?;
        let mut in_flight: VecDeque<InFlight> = VecDeque::new();
        let mut held = false;
        loop {
            let mut inventory = Vec::new();
            while asked < best && in_flight.len() < window {
                if !in_flight.is_empty() && !self.room_for_another(&in_flight) {
                    if !held {
                        debug!("{} blocks in flight: no room for more", in_flight.len());
                    }
                    held = true;
                    break;
                }
                held = false;
                asked += 1;
                let hash = self.chain.get_block_hash(asked)?;
                inventory.push(Inventory::witness_block(hash));
                in_flight.push_back(InFlight {
                    height: asked,
                    hash,
                    block: None,
                    proof: None,
                });
            }
            if !inventory.is_empty() {
                conn.send(&Message::GetData(inventory)).await?;
            }

            let mut progress = false;
            while in_flight
                .front()
                .is_some_and(|b| b.block.is_some() && b.proof.is_some())
            {
                let Some(InFlight {
                    height,
                    hash,
                    block: Some(block),
                    proof: Some((leaf_data, proof)),
                }) = in_flight.pop_front()
                else {
                    break;
                };
                block
                    .check_block_structure()
                    .map_err(BlockchainError::from)?;
                let proof_hashes = proof.hashes.len();
                self.validate_block(height, &block, &leaf_data, proof, true)
                    .await?;
                debug!(
                    "block {height} {hash}: {} transactions, {} inputs proven by {proof_hashes} hashes",
                    block.txdata.len(),
                    leaf_data.len()
                );
                progress = true;
                // the block's header, index and accumulator are in the store already: the best
                // chain with them, a reset resumes after this block
                self.chain.flush()?;
                if height % PROGRESS_EVERY == 0 {
                    info!("validated up to {height} of {best}");
                }
            }
            if in_flight.is_empty() && asked >= best {
                return Ok(self.chain.get_validation_index()?);
            }
            if progress {
                // ask for more before waiting
                continue;
            }

            match next(conn).await? {
                Message::Block(block) => {
                    let hash = block.block_hash();
                    let Some(slot) = in_flight
                        .iter_mut()
                        .find(|b| b.hash == hash && b.block.is_none())
                    else {
                        continue;
                    };
                    // a block of its coinbase alone spends nothing
                    if block.txdata.len() > 1 {
                        conn.send(&Message::GetUtreexoProof(GetUtreexoProof::all(hash)))
                            .await?;
                    } else {
                        slot.proof = Some((Vec::new(), Proof::default()));
                    }
                    slot.block = Some(block);
                }
                Message::UtreexoProof(uproof) => {
                    if let Some(slot) = in_flight.iter_mut().find(|b| {
                        b.hash == uproof.block_hash && b.block.is_some() && b.proof.is_none()
                    }) {
                        let proof = Proof {
                            hashes: uproof.proof_hashes,
                            targets: uproof.targets,
                        };
                        slot.proof = Some((uproof.leaf_data, proof));
                    }
                }
                Message::NotFound(list) => {
                    // the bridge does not have it yet: neither it nor those after it are asked of
                    // the bridge until it announces them
                    let missing = list
                        .iter()
                        .filter_map(Inventory::block)
                        .filter_map(|h| in_flight.iter().find(|b| b.hash == h).map(|b| b.height))
                        .min();
                    if let Some(height) = missing {
                        debug!("the bridge has no block {height} yet");
                        self.bridge_best.set(height - 1);
                        best = best.min(height - 1);
                        in_flight.retain(|b| b.height < height);
                        asked = asked.min(height - 1);
                    }
                }
                other => self.note(&other),
            }
        }
    }

    /// Whether the heap left takes one more block asked for: the reserve, and the room of each
    /// block asked and not here yet, that one included, with a free block of
    /// [`CONTIGUOUS_RESERVE`] at least. Yes when the heap left is not known.
    fn room_for_another(&self, in_flight: &VecDeque<InFlight>) -> bool {
        let Some(free_memory) = self.config.free_memory else {
            return true;
        };
        let (free, largest) = free_memory();
        let coming = in_flight.iter().filter(|b| b.block.is_none()).count() + 1;
        free >= MEMORY_RESERVE + coming * BLOCK_ROOM && largest >= CONTIGUOUS_RESERVE
    }

    /// Validates the block at `height`, the one after the last validated, with the outputs it
    /// spends (`leaf_data`) and their Utreexo proof, then makes it the validated tip. The block's
    /// structure (merkle root, witness commitment, weight) must have been checked already.
    pub fn connect_block(
        &self,
        height: u32,
        block: &Block,
        leaf_data: &[CompactLeafData],
        proof: Proof,
    ) -> Result<(), BlockchainError> {
        // never pending: it yields only when asked to
        embassy_futures::block_on(self.validate_block(height, block, leaf_data, proof, false))
    }

    /// [`Node::connect_block`], yielding to the other tasks after each transaction whose scripts
    /// it checks when `yielding`: a mainnet block's scripts hold a microcontroller's core for
    /// seconds, which the other connections and a watchdog do not wait out.
    async fn validate_block(
        &self,
        height: u32,
        block: &Block,
        leaf_data: &[CompactLeafData],
        proof: Proof,
        yielding: bool,
    ) -> Result<(), BlockchainError> {
        // `ChainState::connect_block` takes the validated tip again and adds its outputs to the
        // accumulator a second time
        let hash = block.block_hash();
        if height != self.chain.get_validation_index()? + 1
            || self.chain.get_block_hash(height)? != hash
        {
            return Err(BlockchainError::BlockValidation(
                BlockValidationErrors::BlockDoesntExtendTip,
            ));
        }
        let (del_hashes, inputs) = process_proof(
            leaf_data,
            &block.txdata,
            height,
            |h| self.chain.get_block_hash(h),
            |h| self.chain.get_mtp_by_height(h),
        )?;
        if let Some((verify, rules)) = &self.scripts {
            let flags = rules.flags(height, Some(&hash));
            // the block's own transactions by txid, for the outputs it spends in itself
            let mut in_block: Option<BTreeMap<Txid, usize>> = None;
            for tx in block.txdata.iter().skip(1) {
                let mut spent = Vec::with_capacity(tx.input.len());
                for input in &tx.input {
                    let prevout = input.previous_output;
                    let txout = match inputs.get(&prevout) {
                        Some(utxo) => Some(utxo.txout.clone()),
                        None => {
                            let txids = in_block.get_or_insert_with(|| {
                                block
                                    .txdata
                                    .iter()
                                    .enumerate()
                                    .map(|(i, tx)| (tx.compute_txid(), i))
                                    .collect()
                            });
                            txids
                                .get(&prevout.txid)
                                .and_then(|i| block.txdata[*i].output.get(prevout.vout as usize))
                                .cloned()
                        }
                    };
                    spent.push(txout.ok_or(BlockValidationErrors::UtxoNotFound(prevout))?);
                }
                if let Err(index) = scripts::check(*verify, tx, &spent, flags) {
                    return Err(BlockchainError::BlockValidation(
                        BlockValidationErrors::ScriptValidationError(alloc::format!(
                            "transaction {} input {index}: script",
                            tx.compute_txid()
                        )),
                    ));
                }
                if yielding {
                    embassy_futures::yield_now().await;
                }
            }
        }
        self.chain.connect_block(block, proof, inputs, del_hashes)?;
        self.mempool.borrow_mut().block_connected(block);
        // what was asked for against the accumulator before this block
        self.asked.borrow_mut().clear();
        let mut status = self.status.borrow_mut();
        status.last_block = Some(BlockInfo {
            height,
            hash,
            time: block.header.time,
            transactions: block.txdata.len(),
            inputs: leaf_data.len(),
            size: block.total_size(),
        });
        status.validated += 1;
        Ok(())
    }

    /// The bridge's connection: syncs headers and blocks with the peer, then follows the new
    /// blocks, those it announces and those the other peers announce. Returns only on an error.
    /// `addr` is its address, if known, and `slot` where the status shows it.
    pub async fn run_bridge<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
        slot: usize,
        addr: Option<SocketAddr>,
        now: i64,
    ) -> Result<(), Error<T::Error>> {
        let result = self.bridge_connected(conn, slot, addr, now).await;
        self.set_phase(Phase::Idle);
        result
    }

    async fn bridge_connected<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
        slot: usize,
        addr: Option<SocketAddr>,
        now: i64,
    ) -> Result<(), Error<T::Error>> {
        self.set_phase(Phase::Handshake);
        let version = self
            .handshake_with(conn, now, self.config.mempool > 0)
            .await?;
        self.slot_ready(slot, Role::Bridge, addr, &version, conn.is_v2());
        info!(
            "bridge {}: {} height {} services {:#x}{}",
            Show(addr),
            version.user_agent,
            version.start_height,
            version.services,
            if conn.is_v2() { ", v2" } else { "" }
        );
        if version.services & services::UTREEXO_ARCHIVE == 0 {
            if !addr.is_none_or(|a| self.configured(a)) {
                return Err(Error::NotABridge);
            }
            warn!("the configured peer serves no Utreexo proofs of past blocks");
        }
        self.bridge_best.set(version.start_height.max(0) as u32);
        conn.send(&Message::Other {
            command: *b"sendheaders\0",
            payload: Vec::new(),
        })
        .await?;
        conn.send(&Message::GetAddr).await?;
        self.register_slots(conn, &version).await?;
        self.sync(conn).await?;
        loop {
            // blocks announced during the last sync, or since
            if !self.news.is_set() {
                match select3(conn.recv(), self.news.wait(), self.outbox_ready.wait()).await {
                    Either3::First(message) => match message? {
                        Message::Ping(nonce) => conn.send(&Message::Pong(nonce)).await?,
                        Message::UtreexoTx(utx) => self.take_transaction(utx),
                        message => {
                            self.note(&message);
                            match &message {
                                Message::Inv(list) => self.ask_transactions(conn, list).await?,
                                Message::NotFound(list) => self.not_found(list),
                                _ => {}
                            }
                        }
                    },
                    Either3::Second(()) => {}
                    Either3::Third(()) => {
                        self.outbox_ready.take();
                        let messages: Vec<Message> = self.outbox.borrow_mut().drain(..).collect();
                        for message in messages {
                            conn.send(&message).await?;
                        }
                    }
                }
            }
            if self.news.take() {
                self.sync(conn).await?;
            }
        }
    }

    /// Registers our slots toward our partners with a bridge that coordinates hole punching.
    async fn register_slots<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
        version: &Version,
    ) -> Result<(), Error<T::Error>> {
        let Some(partners) = &self.partners else {
            return Ok(());
        };
        if version.services & punch::NODE_RENDEZVOUS == 0 {
            info!("the bridge does not coordinate hole punching: no partner links through it");
            return Ok(());
        }
        let magic = self.config.network.magic().to_bytes();
        let slots: Vec<Slot> = partners
            .keys
            .iter()
            .take(punch::MAX_SLOTS)
            .filter_map(|key| partners.identity.slot_toward(key, magic))
            .collect();
        conn.send(
            &PunchReg {
                slots,
                local: self.bridge_local.get(),
            }
            .message(),
        )
        .await?;
        self.rendezvous.set(true);
        info!(
            "the bridge coordinates hole punching: registered for {} partners",
            partners.keys.len().min(punch::MAX_SLOTS)
        );
        Ok(())
    }

    /// Keeps an answer of the bridge about a punch for [`Node::run_partners`].
    fn punch_event(&self, command: &[u8; 12], payload: &[u8]) {
        if self.partners.is_none() {
            return;
        }
        let event = if *command == punch::PUNCH {
            Punch::decode(payload).map(PunchEvent::Punch)
        } else {
            PunchFail::decode(payload).map(PunchEvent::Fail)
        };
        match event {
            Ok(event) => {
                let mut events = self.punch_events.borrow_mut();
                if events.len() < MAX_PUNCH_EVENTS {
                    events.push_back(event);
                    self.punch_ready.notify();
                }
            }
            Err(e) => warn!("the bridge's punch message does not decode: {e:?}"),
        }
    }

    /// Asks the bridge for the transactions it announces in `list` that the mempool lacks, each
    /// with the positions of the proof hashes that prove the leaves it spends: once synced, with
    /// a mempool and the room for it. Each transaction is asked for once.
    async fn ask_transactions<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
        list: &[Inventory],
    ) -> Result<(), Error<T::Error>> {
        if self.config.mempool == 0
            || self.status.borrow().phase != Phase::Following
            || !self.room_for_transactions()
        {
            return Ok(());
        }
        let wanted = self.wanted(list, self.chain.acc().leaves);
        if !wanted.is_empty() {
            conn.send(&Message::GetData(wanted)).await?;
        }
        Ok(())
    }

    /// The `getdata` entries for the transactions announced in `list` that the mempool lacks
    /// and that were not asked for already, which it notes as asked for.
    fn wanted(&self, list: &[Inventory], leaves: u64) -> Vec<Inventory> {
        let mempool = self.mempool.borrow();
        let mut asked = self.asked.borrow_mut();
        let mut wanted = Vec::new();
        let mut i = 0;
        while i < list.len() {
            let Some(txid) = list[i].tx() else {
                i += 1;
                continue;
            };
            // the positions of the leaves it spends follow it
            let end = list[i + 1..]
                .iter()
                .position(|e| e.kind != inv::PROOF_POSITIONS)
                .map_or(list.len(), |n| i + 1 + n);
            if !mempool.contains(&txid) && asked.len() < MAX_ASKED && asked.insert(txid) {
                let packed: Vec<[u8; 32]> = list[i + 1..end].iter().map(|e| e.hash).collect();
                let targets = p2p::unpack_positions(&packed);
                wanted.push(Inventory::utreexo_tx(txid));
                let positions = proof_positions(&targets, leaves);
                wanted.extend(
                    p2p::pack_positions(&positions)
                        .into_iter()
                        .map(|hash| Inventory {
                            kind: inv::PROOF_POSITIONS,
                            hash,
                        }),
                );
            }
            i = end;
        }
        wanted
    }

    /// A transaction the bridge relays with its proof, into the mempool if it passes: one asked
    /// for only, a transaction the bridge changed on its way having another txid (utreexod
    /// 0.5.1 shifts the output indexes of its own copy each time it sends one).
    fn take_transaction(&self, utx: UtreexoTx) {
        if self.config.mempool == 0 || self.status.borrow().phase != Phase::Following {
            return;
        }
        let txid = utx.tx.compute_txid();
        if !self.asked.borrow_mut().remove(&txid) {
            debug!("transaction {txid} not asked for");
            self.status.borrow_mut().refused += 1;
            return;
        }
        let result = self.mempool.borrow_mut().admit(utx, &self.chain);
        let mut status = self.status.borrow_mut();
        match result {
            Ok(taken) => {
                status.taken += taken.len() as u32;
                debug!(
                    "transaction {txid} into the mempool{}",
                    if taken.len() > 1 {
                        ", with orphans"
                    } else {
                        ""
                    }
                );
            }
            Err(Reject::Orphan(parents)) => {
                debug!("transaction {txid} waits for {} parents", parents.len());
            }
            Err(Reject::Known) => {}
            Err(e) => {
                status.refused += 1;
                debug!("transaction {txid} refused: {e:?}");
            }
        }
    }

    /// Transactions the bridge no longer has.
    fn not_found(&self, list: &[Inventory]) {
        let mut asked = self.asked.borrow_mut();
        for txid in list.iter().filter_map(Inventory::tx) {
            debug!("the bridge has no transaction {txid}");
            asked.remove(&txid);
        }
    }

    /// Whether the heap left takes more transactions: the reserve and a block's room, with a
    /// free block of [`CONTIGUOUS_RESERVE`] at least. Yes when the heap left is not known.
    fn room_for_transactions(&self) -> bool {
        let Some(free_memory) = self.config.free_memory else {
            return true;
        };
        let (free, largest) = free_memory();
        free >= MEMORY_RESERVE + BLOCK_ROOM && largest >= CONTIGUOUS_RESERVE
    }

    /// An ordinary peer's connection: its headers checked and added to the header chain, the
    /// blocks it announces passed on to the bridge's connection, its addresses to the book.
    /// Returns only on an error.
    pub async fn run_peer<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
        slot: usize,
        addr: Option<SocketAddr>,
        now: i64,
    ) -> Result<(), Error<T::Error>> {
        let version = self.handshake(conn, now).await?;
        self.slot_ready(slot, Role::Peer, addr, &version, conn.is_v2());
        info!(
            "peer {}: {} height {} services {:#x}{}",
            Show(addr),
            version.user_agent,
            version.start_height,
            version.services,
            if conn.is_v2() { ", v2" } else { "" }
        );
        conn.send(&Message::Other {
            command: *b"sendheaders\0",
            payload: Vec::new(),
        })
        .await?;
        conn.send(&Message::GetAddr).await?;
        // ahead of the header chain while the bridge's connection synced headers: its headers
        // are asked for once that sync ends
        let mut ahead = false;
        loop {
            if ahead && self.status.borrow().phase != Phase::Headers {
                ahead = false;
                self.ask_headers(conn).await?;
            }
            let message = if ahead {
                let seen = self.headers_synced.count();
                match select(conn.recv(), self.headers_synced.after(seen)).await {
                    Either::First(message) => message?,
                    Either::Second(()) => continue,
                }
            } else {
                conn.recv().await?
            };
            match message {
                Message::Ping(nonce) => conn.send(&Message::Pong(nonce)).await?,
                Message::Headers(headers) => ahead |= self.peer_headers(conn, headers).await?,
                Message::Inv(list) => {
                    // a block announced without its header: ask for the headers
                    let unknown = list
                        .iter()
                        .filter_map(Inventory::block)
                        .any(|h| self.chain.get_block_height(&h).ok().flatten().is_none());
                    if unknown {
                        self.ask_headers(conn).await?;
                    }
                }
                message @ (Message::Addr(_) | Message::AddrV2(_)) => self.note(&message),
                _ => {}
            }
        }
    }

    /// Asks the peer for the headers after our best chain.
    async fn ask_headers<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
    ) -> Result<(), Error<T::Error>> {
        let locator = self.chain.get_block_locator()?;
        conn.send(&Message::GetHeaders {
            locator,
            stop: BlockHash::all_zeros(),
        })
        .await?;
        Ok(())
    }

    /// Headers from an ordinary peer: an announcement, or an answer to `getheaders`. Returns
    /// whether the peer is ahead of the header chain while the bridge's connection syncs headers,
    /// its headers to ask for once that sync ends.
    async fn peer_headers<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
        headers: Vec<bitcoin::block::Header>,
    ) -> Result<bool, Error<T::Error>> {
        let Some(first) = headers.first() else {
            return Ok(false);
        };
        if self.chain.get_block_header(&first.prev_blockhash).is_err() {
            // ahead of our header chain: the headers in between from this peer, once the
            // bridge's connection has synced its own
            if self.status.borrow().phase == Phase::Headers {
                return Ok(true);
            }
            self.ask_headers(conn).await?;
            return Ok(false);
        }
        let (before, _) = self.chain.get_best_block()?;
        let count = headers.len();
        let last = headers[count - 1].block_hash();
        for header in headers {
            if let Err(e) = self.chain.accept_header(header) {
                warn!("header {} from a peer: {e:?}", header.block_hash());
                return Err(match e {
                    BlockchainError::Database(_) => Error::Chain(e),
                    _ => Error::InvalidHeader,
                });
            }
        }
        self.chain.flush()?;
        if count == MAX_HEADERS {
            conn.send(&Message::GetHeaders {
                locator: vec![last],
                stop: BlockHash::all_zeros(),
            })
            .await?;
        }
        let (after, hash) = self.chain.get_best_block()?;
        if after != before {
            debug!("headers from a peer: best {after} {hash}");
            self.news.notify();
        }
        Ok(false)
    }

    /// Notes what a message of the bridge's connection tells, outside of what it is waiting for:
    /// a block announced (an `inv` of a block, or headers), addresses of peers.
    fn note(&self, message: &Message) {
        match message {
            Message::Inv(list) => {
                let mut announces = false;
                for hash in list.iter().filter_map(Inventory::block) {
                    announces = true;
                    self.bridge_has(&hash);
                }
                if announces {
                    self.news.notify();
                }
            }
            Message::Headers(headers) if !headers.is_empty() => {
                if let Some(last) = headers.last() {
                    self.bridge_has(&last.block_hash());
                }
                self.news.notify();
            }
            Message::Addr(list) | Message::AddrV2(list) => {
                let mut book = self.book.borrow_mut();
                let added = list
                    .iter()
                    .filter(|a| book.add(a.socket, a.services, Source::Peer))
                    .count();
                debug!("{} addresses, {added} new", list.len());
            }
            Message::Other { command, payload }
                if *command == punch::PUNCH || *command == punch::PUNCHFAIL =>
            {
                self.punch_event(command, payload)
            }
            _ => {}
        }
    }

    /// The bridge has the block `hash`: if in our header chain, its height bounds what is asked
    /// of the bridge.
    fn bridge_has(&self, hash: &BlockHash) {
        if let Ok(Some(height)) = self.chain.get_block_height(hash) {
            if self.bridge_best.get() == u32::MAX || height > self.bridge_best.get() {
                self.bridge_best.set(height);
            }
        }
    }

    /// Whether `addr` is the configured peer.
    fn configured(&self, addr: SocketAddr) -> bool {
        self.book
            .borrow()
            .entries()
            .iter()
            .any(|e| e.addr == addr && e.source == Source::Configured)
    }

    /// Keeps a connection of `role` open in `slot`, to one address of the book after another:
    /// the bridge's ([`Node::run_bridge`]) or an ordinary peer's ([`Node::run_peer`]).
    pub async fn run_slot<D: Dialer, C: Clock>(
        &self,
        slot: usize,
        role: Role,
        dialer: &mut D,
        clock: &C,
    ) -> ! {
        let name = match role {
            Role::Bridge => "bridge",
            Role::Peer => "peer",
        };
        // the slot's receive buffer, kept from one connection to the next
        let mut buffer = Vec::new();
        loop {
            let picked = self.book.borrow_mut().pick(role, clock.now());
            let Some(addr) = picked else {
                clock.sleep(IDLE).await;
                continue;
            };
            self.slot_open(slot, role, Some(addr));
            debug!("{name} {addr}: connecting");
            let opened = clock.now();
            // in v2 with a peer that speaks it, in v1 again at once if its v2 handshake fails
            let outcome = loop {
                let v2 = self.config.v2
                    && (role == Role::Peer || self.config.v2_bridge)
                    && self.book.borrow().wants_v2(addr);
                let random = v2.then(|| dialer.random());
                let Some(io) = dialer.connect(addr).await else {
                    debug!("{name} {addr}: not reached");
                    break Outcome::Unreached;
                };
                if role == Role::Bridge {
                    self.bridge_local.set(D::local_addr(&io));
                    self.rendezvous.set(false);
                }
                let mut conn =
                    Connection::with_buffer(io, self.config.network, core::mem::take(&mut buffer));
                let now = clock.unix();
                let keyed = Cell::new(false);
                let run = async {
                    if let Some(random) = random {
                        conn.start_v2(bip324::Role::Initiator, random)
                            .await
                            .map_err(Error::P2p)?;
                    }
                    keyed.set(true);
                    match role {
                        Role::Bridge => self.run_bridge(&mut conn, slot, Some(addr), now).await,
                        Role::Peer => self.run_peer(&mut conn, slot, Some(addr), now).await,
                    }
                };
                let handshake = async {
                    clock.sleep(HANDSHAKE_TIMEOUT).await;
                    if self.slot_ready_now(slot) {
                        pending::<()>().await;
                    }
                };
                let stale = async {
                    match role {
                        Role::Bridge => {
                            select(self.stalled(clock), self.headers_stalled(clock)).await
                        }
                        Role::Peer => pending().await,
                    }
                };
                let result = select3(run, handshake, stale).await;
                buffer = conn.into_buffer();
                if v2 && !keyed.get() {
                    match &result {
                        Either3::First(Err(e)) => debug!("{name} {addr}: no v2 ({e:?}), v1"),
                        _ => debug!("{name} {addr}: no v2 handshake in {HANDSHAKE_TIMEOUT} s, v1"),
                    }
                    self.book.borrow_mut().v1_only(addr);
                    continue;
                }
                break match result {
                    Either3::First(result) => {
                        let ready = self.slot_ready_now(slot);
                        let e = match result {
                            Ok(()) => unreachable!("a connection returns only on an error"),
                            Err(e) => e,
                        };
                        let short = clock.now() - opened < SHORT_LIVED;
                        let outcome = match (ready, e.outcome()) {
                            (_, Outcome::Misbehaved) => Outcome::Misbehaved,
                            (false, _) => Outcome::Unreached,
                            // a peer that hangs up at once waits longer each time
                            (true, Outcome::Ended) if short => Outcome::Unreached,
                            (true, outcome) => outcome,
                        };
                        match outcome {
                            Outcome::Misbehaved => warn!("{name} {addr}: {e:?}, banned"),
                            Outcome::WrongRole => debug!("{name} {addr}: not a bridge"),
                            _ => info!("{name} {addr}: {e:?}"),
                        }
                        outcome
                    }
                    Either3::Second(()) => {
                        debug!("{name} {addr}: no handshake in {HANDSHAKE_TIMEOUT} s");
                        Outcome::Unreached
                    }
                    Either3::Third(Either::First(())) => {
                        warn!(
                            "{name} {addr}: no block of the best chain in {} min, another bridge",
                            STALE_BRIDGE / 60
                        );
                        Outcome::Behind
                    }
                    Either3::Third(Either::Second(())) => {
                        info!("{name} {addr}: no headers in {HEADERS_TIMEOUT} s, asked again");
                        Outcome::Ended
                    }
                };
            };
            self.slot_closed(slot);
            if role == Role::Bridge {
                self.bridge_local.set(None);
                self.rendezvous.set(false);
            }
            self.book.borrow_mut().release(addr, outcome, clock.now());
            clock.sleep(1).await;
        }
    }

    /// Returns once the bridge's connection has validated no block for [`STALE_BRIDGE`] seconds
    /// while syncing blocks or following, the best header chain ahead of the validated tip.
    async fn stalled<C: Clock>(&self, clock: &C) {
        let mut validated = self.chain.get_validation_index().unwrap_or(0);
        let mut since = clock.now();
        loop {
            clock.sleep(STALE_CHECK).await;
            let now_validated = self.chain.get_validation_index().unwrap_or(0);
            let best = self.chain.get_best_block().map_or(0, |(h, _)| h);
            let phase = self.status.borrow().phase;
            let waiting = matches!(phase, Phase::Blocks | Phase::Following) && now_validated < best;
            if now_validated != validated || !waiting {
                validated = now_validated;
                since = clock.now();
            } else if clock.now() - since >= STALE_BRIDGE {
                return;
            }
        }
    }

    /// Returns once the bridge's connection has brought no new header for [`HEADERS_TIMEOUT`]
    /// seconds while syncing headers: an answer is not coming.
    async fn headers_stalled<C: Clock>(&self, clock: &C) {
        let mut best = None;
        let mut since = clock.now();
        loop {
            clock.sleep(1).await;
            let now_best = self.chain.get_best_block().ok();
            if now_best != best || self.status.borrow().phase != Phase::Headers {
                best = now_best;
                since = clock.now();
            } else if clock.now() - since >= HEADERS_TIMEOUT {
                return;
            }
        }
    }

    /// Links with the partners ([`Node::set_partners`]) through the bridge, when it coordinates
    /// hole punching: once following, asks it every [`REQUEST_EVERY`] seconds for each partner
    /// whose key sorts after ours, punches when it says so (for our requests and our slots),
    /// then keeps the partner's link open until it ends. One link at a time. Without partners it
    /// waits forever.
    pub async fn run_partners<D: Dialer, C: Clock>(&self, dialer: &mut D, clock: &C) -> ! {
        let Some(partners) = &self.partners else {
            loop {
                pending::<()>().await;
            }
        };
        let identity = &partners.identity;
        let magic = self.config.network.magic().to_bytes();
        // our slots, to tell which partner a punch for one of them is for
        let registered: BTreeMap<Slot, Key> = partners
            .keys
            .iter()
            .filter_map(|key| Some((identity.slot_toward(key, magic)?, *key)))
            .collect();
        // our requests not answered: nonce, then the partner and when
        let mut asked: BTreeMap<u64, (Key, u64)> = BTreeMap::new();
        let mut last_asked: BTreeMap<Key, u64> = BTreeMap::new();
        // when the recent punches were taken
        let mut taken: VecDeque<u64> = VecDeque::new();
        loop {
            let now = clock.now();
            asked.retain(|_, (_, at)| now - *at < REQUEST_EVERY);
            if self.rendezvous.get() && self.status.borrow().phase == Phase::Following {
                for key in partners.keys.iter().filter(|key| identity.requests(key)) {
                    if last_asked
                        .get(key)
                        .is_some_and(|at| now - at < REQUEST_EVERY)
                    {
                        continue;
                    }
                    let Some(slot) = identity.partner_slot(key, magic) else {
                        continue;
                    };
                    let random = dialer.random();
                    let mut nonce = [0; 8];
                    nonce.copy_from_slice(&random[..8]);
                    let nonce = u64::from_le_bytes(nonce);
                    let request = Rendezvous {
                        nonce,
                        slot,
                        local: self.bridge_local.get(),
                    };
                    self.outbox.borrow_mut().push_back(request.message());
                    self.outbox_ready.notify();
                    asked.insert(nonce, (*key, now));
                    last_asked.insert(*key, now);
                    debug!("partner {}: asked the bridge for it", Short(key));
                }
            }
            if !self.punch_ready.is_set() {
                select(self.punch_ready.wait(), clock.sleep(1)).await;
            }
            self.punch_ready.take();
            let events: Vec<PunchEvent> = self.punch_events.borrow_mut().drain(..).collect();
            for event in events {
                let punch = match event {
                    PunchEvent::Fail(fail) => {
                        if let Some((key, _)) = asked.remove(&fail.nonce) {
                            info!(
                                "partner {}: the bridge did not pair us ({:?})",
                                Short(&key),
                                fail.reason
                            );
                        }
                        continue;
                    }
                    PunchEvent::Punch(punch) => punch,
                };
                let partner = match punch.role {
                    PunchRole::Initiator => asked.remove(&punch.nonce).map(|(key, _)| key),
                    PunchRole::Responder => registered.get(&punch.slot).copied(),
                };
                let Some(partner) = partner else {
                    debug!("a punch for none of our requests or slots: ignored");
                    continue;
                };
                let now = clock.now();
                while taken.front().is_some_and(|at| now - at >= PUNCH_PERIOD) {
                    taken.pop_front();
                }
                if taken.len() >= MAX_PUNCHES {
                    warn!(
                        "partner {}: {MAX_PUNCHES} punches in {} min already, ignored",
                        Short(&partner),
                        PUNCH_PERIOD / 60
                    );
                    continue;
                }
                taken.push_back(now);
                let Some(local) = self.bridge_local.get() else {
                    warn!(
                        "partner {}: our address of the bridge's connection is unknown, no punch",
                        Short(&partner)
                    );
                    continue;
                };
                self.partner_link(dialer, clock, identity, partner, &punch, local)
                    .await;
                last_asked.insert(partner, clock.now());
                // what came during the link is stale
                self.punch_events.borrow_mut().clear();
                break;
            }
        }
    }

    /// Punches through to `partner` as `punch` says, from `local`, then keeps its link open
    /// until it ends.
    async fn partner_link<D: Dialer, C: Clock>(
        &self,
        dialer: &mut D,
        clock: &C,
        identity: &punch::Identity,
        partner: Key,
        punch: &Punch,
        local: SocketAddr,
    ) {
        let random = dialer.random();
        // toward the partner's own address first when the bridge sends it (both behind the same
        // NAT), unless that address is ours
        let local_phase = punch.peer_local.filter(|addr| addr.ip() != local.ip());
        info!(
            "partner {}: punching to {} from {} ({:?})",
            Short(&partner),
            punch.peer,
            local,
            punch.role
        );
        let start = clock.now_ms();
        loop {
            let elapsed = clock.now_ms().saturating_sub(start);
            if elapsed >= PUNCH_WINDOW {
                info!(
                    "partner {}: no connection in {} s",
                    Short(&partner),
                    PUNCH_WINDOW / 1000
                );
                return;
            }
            let (target, until) = match local_phase {
                Some(addr) if elapsed < LOCAL_PHASE => (addr, LOCAL_PHASE),
                _ => (punch.peer, PUNCH_WINDOW),
            };
            match select(
                dialer.connect_from(local, target),
                clock.sleep_ms(until - elapsed),
            )
            .await
            {
                Either::First(Some(io)) => {
                    let mut conn = Connection::new(io, self.config.network);
                    let result = self
                        .partner_connected(&mut conn, clock, identity, partner, punch.role, random)
                        .await;
                    if let Err(e) = result {
                        info!("partner {} at {target}: {e:?}", Short(&partner));
                    }
                    return;
                }
                Either::First(None) => clock.sleep_ms(PUNCH_RETRY).await,
                Either::Second(()) => {}
            }
        }
    }

    /// A punched connection: the v2 handshake as `role`, each side proving its key first
    /// (`punchauth`), the versions, then pings until it ends. Returns only on an error.
    async fn partner_connected<T: Read + Write, C: Clock>(
        &self,
        conn: &mut Connection<T>,
        clock: &C,
        identity: &punch::Identity,
        partner: Key,
        role: PunchRole,
        random: [u8; 64],
    ) -> Result<(), Error<T::Error>> {
        let setup = async {
            conn.start_v2(role.bip324(), random).await?;
            let Some(session) = conn.session_id() else {
                return Err(Error::NotThePartner);
            };
            conn.send(&identity.auth(&session, role).message()).await?;
            let Message::Other { command, payload } = next(conn).await? else {
                return Err(Error::NotThePartner);
            };
            let proven = command == punch::PUNCHAUTH
                && PunchAuth::decode(&payload)
                    .is_ok_and(|auth| auth.proves(&partner, &session, role.other()));
            if !proven {
                return Err(Error::NotThePartner);
            }
            self.handshake(conn, clock.unix()).await
        };
        let version = match select(setup, clock.sleep(AUTH_TIMEOUT)).await {
            Either::First(version) => version?,
            Either::Second(()) => return Err(Error::NoAuth),
        };
        info!(
            "partner {}: linked, {} height {}",
            Short(&partner),
            version.user_agent,
            version.start_height
        );
        let mut pings = 0u64;
        loop {
            match select(conn.recv(), clock.sleep(PARTNER_PING)).await {
                Either::First(message) => match message? {
                    Message::Ping(nonce) => conn.send(&Message::Pong(nonce)).await?,
                    message => debug!(
                        "partner {}: {}",
                        Short(&partner),
                        String::from_utf8_lossy(&message.command()).trim_end_matches('\0')
                    ),
                },
                Either::Second(()) => {
                    pings += 1;
                    conn.send(&Message::Ping(pings)).await?;
                }
            }
        }
    }

    /// Fills the book from the network's DNS seeds at the start, and again whenever it runs
    /// short of ordinary peers.
    pub async fn discover<R: Resolver, C: Clock>(&self, resolver: &mut R, clock: &C) -> ! {
        let port = p2p::default_port(self.config.network);
        loop {
            if self.book.borrow().count(Role::Peer) < FEW_PEERS {
                for seed in dns_seeds(self.config.network) {
                    let ips = resolver.resolve(seed.name).await;
                    let mut book = self.book.borrow_mut();
                    let added = ips
                        .iter()
                        .filter(|ip| {
                            book.add(SocketAddr::new(**ip, port), seed.services, Source::Seed)
                        })
                        .count();
                    info!(
                        "DNS seed {}: {} addresses, {added} new",
                        seed.name,
                        ips.len()
                    );
                }
            }
            clock.sleep(DISCOVER_EVERY).await;
        }
    }

    /// Headers, the assumed accumulator if any, then blocks. Returns the height of the last
    /// validated block.
    pub async fn sync<T: Read + Write>(
        &self,
        conn: &mut Connection<T>,
    ) -> Result<u32, Error<T::Error>> {
        self.sync_headers(conn).await?;
        self.assume_utreexo()?;
        self.chain.update_ibd(IBDState::ProofSync);
        let height = self.sync_blocks(conn).await?;
        self.chain.update_ibd(IBDState::Done);
        self.chain.flush()?;
        self.set_phase(Phase::Following);
        info!("validated up to {height}");
        Ok(height)
    }
}

/// An address that may be unknown, for the logs.
struct Show(Option<SocketAddr>);

impl core::fmt::Display for Show {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(addr) => write!(f, "{addr}"),
            None => f.write_str("(unknown)"),
        }
    }
}

/// The next message, answering pings on the way.
async fn next<T: Read + Write>(conn: &mut Connection<T>) -> Result<Message, p2p::Error<T::Error>> {
    loop {
        match conn.recv().await? {
            Message::Ping(nonce) => conn.send(&Message::Pong(nonce)).await?,
            message => return Ok(message),
        }
    }
}
