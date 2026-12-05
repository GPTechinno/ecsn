//! Links with partner nodes behind NATs, through a hole-punching coordinator (the generic one of
//! GPTechinno/hole-punching-coordinator, a Cloudflare Worker), on its network `ecsn`.
//!
//! The client keeps a WebSocket to the coordinator, on which it authenticates with Noise
//! (`Noise_IK_25519_ChaChaPoly_BLAKE2s`): it trusts the coordinator's key, and proves its own,
//! which the network's owner enrolled ([`Coordinator`]); every message is then sealed. It
//! registers its slot toward each partner, and asks for the slots of the partners whose keys sort
//! after its own. When the coordinator prepares a session, the client opens a connection to a
//! STUN server from a new local port, learns there the public address and port its NAT gave that
//! port, and reports them; the coordinator then tells both sides where the other is and when to
//! start. Each side punches from that port (it connects to the other and listens,
//! [`Dialer::punch`]) while the STUN connection stays open and keeps the NAT's mapping. On the
//! punched connection the requester starts the v2 handshake (BIP 324), each side proves its key
//! first (`punchauth`), then the versions, then pings keep the link. The coordinator never sees a
//! node's key: slots come from both partners' keys ([`crate::punch`]).
//!
//! The client sends the coordinator each punch's outcome, and, given [`Logs`], its own log
//! lines, so that a board with nothing but power and a network can be followed from the
//! coordinator's log. Over the node's [`Dialer`], [`Resolver`] and [`Clock`], so the same code
//! runs on boards and hosts. The WebSocket is plain (`ws://`): a board has no TLS, and Noise
//! does without it.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

use bitcoin::hex::FromHex;
use bitcoin::Network;
use embassy_futures::select::{select, Either};
use embedded_io_async::{Read, Write};
use hpc_protocol::noise::{self, Cipher, Initiator};
use hpc_protocol::{stun, ws, ClientMsg, Role, ServerMsg, SessionId, Slot as HpcSlot};
use tracing::{debug, info, warn};

use crate::node::{Clock, Dialer, Resolver};
use crate::p2p::{Connection, Message, NetAddress, Version, PROTOCOL_VERSION};
use crate::punch::{Identity, Key, PunchAuth, PunchRole, Short, PUNCHAUTH};

/// The coordinator's network of ECSN nodes.
pub const NETWORK: &str = "ecsn";
/// The most bytes of one `log`.
pub const MAX_LOG: usize = hpc_protocol::msg::MAX_LOG;

/// Seconds before connecting to the coordinator again.
const RETRY: u64 = 5;
/// Seconds the coordinator's handshake and `welcome` may take.
const OPEN_TIMEOUT: u64 = 10;
/// Seconds between two requests for a partner not linked (within the coordinator's limit, three
/// then one every 20 s, for one partner).
const ASK_EVERY: u64 = 25;
/// Seconds between two keepalives on the coordinator's WebSocket (Cloudflare closes it after
/// 100 s idle).
const KEEP_EVERY: u64 = 30;
/// Milliseconds a session may take between our endpoint and the coordinator's `punch`.
const PUNCH_WAIT: u64 = 10_000;
/// Seconds the handshakes and the partner's proof may take.
const PROVE_TIMEOUT: u64 = 10;
/// Seconds between two pings on a partner's link, which keep the NAT mappings.
const PING_EVERY: u64 = 30;
/// The most sessions taken in [`SESSION_PERIOD`] seconds; more are let go.
const MAX_SESSIONS: usize = 6;
const SESSION_PERIOD: u64 = 600;

/// The coordinator's place: `ws://host[:port]/path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    /// `ws://host[:port][/path]`; the path is the network's, `/v1/ecsn`, when not given.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        if text.starts_with("wss://") {
            return Err("wss:// needs TLS, which this client has not: ws://");
        }
        let rest = text.strip_prefix("ws://").ok_or("not a ws:// URL")?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => {
                (h, p.parse().map_err(|_| "not a port")?)
            }
            _ => (authority, 80),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err("no host");
        }
        let path = if path.is_empty() || path == "/" {
            alloc::format!("{}{NETWORK}", hpc_protocol::PATH)
        } else {
            path.into()
        };
        if !path
            .strip_prefix(hpc_protocol::PATH)
            .is_some_and(hpc_protocol::valid_network)
        {
            return Err("not a network's path, /v1/<network>");
        }
        Ok(Self {
            host: host.into(),
            port,
            path,
        })
    }

    /// The network of the path, `/v1/<network>`.
    pub fn network(&self) -> &str {
        self.path
            .strip_prefix(hpc_protocol::PATH)
            .unwrap_or(NETWORK)
    }

    /// The `Host` header: the host, with its port when not 80.
    fn authority(&self) -> String {
        if self.port == 80 {
            self.host.clone()
        } else {
            alloc::format!("{}:{}", self.host, self.port)
        }
    }
}

impl core::fmt::Display for Url {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ws://{}{}", self.authority(), self.path)
    }
}

/// A coordinator and our credentials with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coordinator {
    pub url: Url,
    /// Its public key on the network (its `/v1/<network>/key`), which we trust.
    pub key: [u8; 32],
    /// The network owner's signature of our key toward it ([`Identity::noise_key`]).
    pub enrollment: [u8; 64],
}

impl Coordinator {
    /// From its URL, its key (64 hex digits) and our enrollment (128 hex digits).
    pub fn parse(url: &str, key: &str, enrollment: &str) -> Result<Self, &'static str> {
        Ok(Self {
            url: Url::parse(url)?,
            key: <[u8; 32]>::from_hex(key.trim())
                .map_err(|_| "the coordinator's key is not 64 hex digits")?,
            enrollment: <[u8; 64]>::from_hex(enrollment.trim())
                .map_err(|_| "the enrollment is not 128 hex digits")?,
        })
    }
}

/// Where a client's log lines wait to go to the coordinator.
pub trait Logs {
    /// Moves whole lines waiting, `\n` included, into `out` while it stays within `max` bytes.
    fn drain(&self, out: &mut Vec<u8>, max: usize);
}

/// What the client is doing, for a board's LEDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Connecting,
    Registered,
    Punching,
    Linked,
}

/// A WebSocket client over a byte stream, its messages sealed by Noise.
struct Ws<T> {
    io: T,
    buf: Vec<u8>,
    assembler: ws::Assembler,
    /// The masks' generator (xorshift).
    mask: u32,
    send: Cipher,
    recv: Cipher,
}

/// Why opening the coordinator's WebSocket failed: a reason of ours, or the coordinator's own
/// in its close frame.
enum Refused {
    Ours(&'static str),
    Theirs(String),
}

impl From<&'static str> for Refused {
    fn from(why: &'static str) -> Self {
        Self::Ours(why)
    }
}

/// Reads more bytes of `io` into `buf`.
async fn fill<T: Read>(io: &mut T, buf: &mut Vec<u8>) -> Result<(), ()> {
    let mut chunk = [0; 512];
    let n = io.read(&mut chunk).await.map_err(|_| ())?;
    if n == 0 {
        return Err(());
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

impl<T: Read + Write> Ws<T> {
    /// Opens the WebSocket of `coordinator` over `io` and runs the Noise handshake as
    /// `identity`; returns it and the coordinator's `welcome`. `random` makes the WebSocket's
    /// key and masks, `ephemeral` our ephemeral key.
    async fn open(
        mut io: T,
        coordinator: &Coordinator,
        identity: &Identity,
        random: &[u8; 64],
        ephemeral: [u8; 32],
        agent: &str,
    ) -> Result<(Self, ServerMsg), Refused> {
        let url = &coordinator.url;
        let mut key = [0; 16];
        key.copy_from_slice(&random[16..32]);
        let request = ws::request(&url.authority(), &url.path, key, agent);
        io.write_all(request.as_bytes())
            .await
            .map_err(|_| "the connection broke")?;
        io.flush().await.map_err(|_| "the connection broke")?;
        let mut buf = Vec::new();
        let head = loop {
            match ws::response(&buf) {
                Ok(Some(n)) => break n,
                Ok(None) => {}
                Err(ws::Error::Refused(404)) => return Err("no such network there".into()),
                Err(ws::Error::Refused(429)) => return Err("too many connections from here".into()),
                Err(_) => return Err("not a WebSocket".into()),
            }
            fill(&mut io, &mut buf)
                .await
                .map_err(|_| "the connection broke")?;
        };
        buf.drain(..head);
        let seed = u32::from_le_bytes([random[32], random[33], random[34], random[35]]);
        let (initiator, first) = Initiator::start(
            identity.noise_secret(),
            ephemeral,
            &coordinator.key,
            &noise::prologue(url.network()),
            &coordinator.enrollment,
        )
        .ok_or("the coordinator's key is not a key")?;
        let mut ws = Self {
            io,
            buf,
            assembler: ws::Assembler::default(),
            mask: seed | 1,
            // the transport's, once the handshake is done
            send: Cipher {
                key: [0; 32],
                nonce: 0,
            },
            recv: Cipher {
                key: [0; 32],
                nonce: 0,
            },
        };
        ws.frame(ws::BINARY, &first)
            .await
            .map_err(|_| "the connection broke")?;
        let answer = match ws.data().await {
            Ok((ws::BINARY, answer)) => answer,
            Ok(_) => return Err("not a handshake's answer".into()),
            Err(Some(reason)) => return Err(Refused::Theirs(reason)),
            Err(None) => return Err("the connection broke".into()),
        };
        // a coordinator without our trusted key cannot answer so that it opens
        let (transport, welcome) = initiator
            .finish(&answer)
            .ok_or("not the coordinator we trust")?;
        ws.send = transport.send;
        ws.recv = transport.recv;
        let welcome = core::str::from_utf8(&welcome)
            .ok()
            .and_then(|text| ServerMsg::decode(text).ok())
            .ok_or("no welcome")?;
        Ok((ws, welcome))
    }

    fn next_mask(&mut self) -> [u8; 4] {
        let mut x = self.mask;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.mask = x;
        x.to_le_bytes()
    }

    async fn frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), ()> {
        let mask = self.next_mask();
        let frame = ws::encode(opcode, payload, mask);
        self.io.write_all(&frame).await.map_err(|_| ())?;
        self.io.flush().await.map_err(|_| ())
    }

    /// Sends `msg`, sealed.
    async fn send(&mut self, msg: &ClientMsg) -> Result<(), ()> {
        let sealed = self.send.encrypt(msg.encode().as_bytes()).ok_or(())?;
        self.frame(ws::BINARY, &sealed).await
    }

    /// The keepalive, plain text.
    async fn keepalive(&mut self) -> Result<(), ()> {
        self.frame(ws::TEXT, hpc_protocol::KEEPALIVE.as_bytes())
            .await
    }

    /// The next data message (text or binary) and its opcode; pings answered on the way. A
    /// close gives its reason. Safe to drop between reads.
    async fn data(&mut self) -> Result<(u8, Vec<u8>), Option<String>> {
        loop {
            while let Some((frame, used)) = ws::decode(&self.buf).map_err(|_| None)? {
                self.buf.drain(..used);
                match self.assembler.push(frame).map_err(|_| None)? {
                    Some((op @ (ws::TEXT | ws::BINARY), data)) => return Ok((op, data)),
                    Some((ws::PING, data)) => {
                        self.frame(ws::PONG, &data).await.map_err(|_| None)?
                    }
                    Some((ws::CLOSE, data)) => {
                        // a close's payload: its code, then its reason
                        let reason = data.get(2..).unwrap_or_default();
                        return Err(Some(String::from_utf8_lossy(reason).into_owned()));
                    }
                    _ => {}
                }
            }
            fill(&mut self.io, &mut self.buf).await.map_err(|_| None)?;
        }
    }

    /// The next message of the coordinator, opened; the keepalive's answer skipped. Its
    /// connection ends at a message that does not open or decode.
    async fn message(&mut self) -> Result<ServerMsg, ()> {
        loop {
            let data = match self.data().await {
                Ok((ws::BINARY, sealed)) => self.recv.decrypt(&sealed).ok_or(())?,
                // `pong`
                Ok(_) => continue,
                Err(Some(reason)) => {
                    warn!("coordinator: closed ({reason})");
                    return Err(());
                }
                Err(None) => return Err(()),
            };
            let text = core::str::from_utf8(&data).map_err(|_| ())?;
            match ServerMsg::decode(text) {
                Ok(msg) => return Ok(msg),
                Err(e) => {
                    warn!("coordinator: a message that does not decode ({e:?})");
                    return Err(());
                }
            }
        }
    }
}

/// The public address of `io`'s local end as the STUN server at its other end sees it.
async fn binding<T: Read + Write>(io: &mut T, random: &[u8; 64]) -> Option<SocketAddr> {
    let mut tid = [0; 12];
    tid.copy_from_slice(&random[40..52]);
    io.write_all(&stun::request(tid)).await.ok()?;
    io.flush().await.ok()?;
    let mut buf = Vec::new();
    loop {
        fill(io, &mut buf).await.ok()?;
        match stun::parse_response(&buf, tid) {
            Ok(Some((addr, _))) => return Some(addr),
            Ok(None) if buf.len() < 1024 => {}
            _ => return None,
        }
    }
}

/// `host:port`'s first IPv4 address, `host` an address or a name.
async fn resolve<R: Resolver>(resolver: &mut R, host: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    let ips = resolver.resolve(host).await;
    let ip = ips
        .iter()
        .find(|ip| ip.is_ipv4())
        .or(ips.first())
        .copied()?;
    Some(SocketAddr::new(ip, port))
}

/// `host:port` split, the port required.
fn host_port(text: &str) -> Option<(&str, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    Some((
        host.trim_start_matches('[').trim_end_matches(']'),
        port.parse().ok()?,
    ))
}

/// Exchanges `version` and `verack`, ours carrying `services` and `height`; returns the peer's
/// version.
pub async fn handshake<T: Read + Write>(
    conn: &mut Connection<T>,
    services: u64,
    user_agent: &str,
    height: i32,
    nonce: u64,
    now: i64,
) -> Result<Version, &'static str> {
    conn.send(&Message::Version(Version {
        version: PROTOCOL_VERSION,
        services,
        timestamp: now,
        receiver: NetAddress::default(),
        sender: NetAddress::default(),
        nonce,
        user_agent: user_agent.into(),
        start_height: height,
        relay: false,
    }))
    .await
    .map_err(|_| "the connection broke")?;
    let mut theirs = None;
    let mut verack = false;
    loop {
        match conn.recv().await.map_err(|_| "the connection broke")? {
            Message::Version(version) => {
                conn.send(&Message::Verack)
                    .await
                    .map_err(|_| "the connection broke")?;
                theirs = Some(version);
            }
            Message::Verack => verack = true,
            Message::Ping(nonce) => conn
                .send(&Message::Pong(nonce))
                .await
                .map_err(|_| "the connection broke")?,
            _ => {}
        }
        if let (Some(version), true) = (&theirs, verack) {
            return Ok(version.clone());
        }
    }
}

/// `random`'s first 8 bytes.
fn nonce(random: &[u8; 64]) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&random[..8]);
    u64::from_le_bytes(bytes)
}

fn punch_role(role: Role) -> PunchRole {
    match role {
        Role::Initiator => PunchRole::Initiator,
        Role::Responder => PunchRole::Responder,
    }
}

/// A coordinator's `punch`: where and when.
struct Order {
    peer: SocketAddr,
    peer_local: Option<SocketAddr>,
    delay: u64,
    window: u64,
    local_phase: u64,
}

/// A client toward its partners through one coordinator.
pub struct Client<'a> {
    pub coordinator: &'a Coordinator,
    /// The magic of the v2 transport and the slots.
    pub network: Network,
    pub identity: &'a Identity,
    pub partners: &'a [Key],
    pub user_agent: &'a str,
    /// The services announced on a partner's link.
    pub services: u64,
    /// The height announced on a partner's link.
    pub height: &'a dyn Fn() -> i32,
    /// Whether to ask for partners now (a node asks once it follows the chain); our slots are
    /// registered all the same.
    pub ready: &'a dyn Fn() -> bool,
    /// The lines to send the coordinator, if any.
    pub logs: Option<&'a dyn Logs>,
}

impl Client<'_> {
    /// Connects to the coordinator through `coordinator`, asks STUN servers through `stun`,
    /// punches through `puncher`, and keeps at it: a connection that ends is made again. `state`
    /// hears what the client is doing.
    #[allow(clippy::too_many_arguments)]
    pub async fn run<D: Dialer, S: Dialer, P: Dialer, R: Resolver, C: Clock>(
        &self,
        coordinator: &mut D,
        stun: &mut S,
        puncher: &mut P,
        resolver: &mut R,
        clock: &C,
        state: &impl Fn(State),
    ) -> ! {
        // when the recent sessions were taken, across connections
        let mut taken = VecDeque::new();
        loop {
            state(State::Connecting);
            let why = self
                .session(
                    coordinator,
                    stun,
                    puncher,
                    resolver,
                    clock,
                    state,
                    &mut taken,
                )
                .await;
            warn!("coordinator {}: {why}", self.coordinator.url);
            clock.sleep(RETRY).await;
        }
    }

    /// Sends the coordinator the lines waiting in [`Client::logs`].
    async fn send_logs<T: Read + Write>(&self, ws: &mut Ws<T>) -> Result<(), ()> {
        let Some(logs) = self.logs else {
            return Ok(());
        };
        loop {
            let mut lines = Vec::new();
            logs.drain(&mut lines, MAX_LOG);
            if lines.is_empty() {
                return Ok(());
            }
            let text = String::from_utf8_lossy(&lines).into_owned();
            ws.send(&ClientMsg::Log { text }).await?;
        }
    }

    /// One connection to the coordinator; returns why it ended.
    #[allow(clippy::too_many_arguments)]
    async fn session<D: Dialer, S: Dialer, P: Dialer, R: Resolver, C: Clock>(
        &self,
        coordinator: &mut D,
        stun: &mut S,
        puncher: &mut P,
        resolver: &mut R,
        clock: &C,
        state: &impl Fn(State),
        taken: &mut VecDeque<u64>,
    ) -> String {
        let url = &self.coordinator.url;
        let Some(addr) = resolve(resolver, &url.host, url.port).await else {
            return "its name does not resolve".into();
        };
        let random = coordinator.random();
        let mut ephemeral = [0; 32];
        ephemeral.copy_from_slice(&coordinator.random()[..32]);
        let Some(io) = coordinator.connect(addr).await else {
            return "not reached".into();
        };
        let opening = Ws::open(
            io,
            self.coordinator,
            self.identity,
            &random,
            ephemeral,
            self.user_agent,
        );
        let (mut ws, welcome) = match select(opening, clock.sleep(OPEN_TIMEOUT)).await {
            Either::First(Ok(opened)) => opened,
            Either::First(Err(Refused::Ours(why))) => return why.into(),
            Either::First(Err(Refused::Theirs(why))) => return alloc::format!("refused: {why}"),
            Either::Second(()) => return "no welcome in time".into(),
        };
        let ServerMsg::Welcome {
            stun: servers,
            ip: seen,
            ..
        } = welcome
        else {
            return "no welcome".into();
        };
        // what was logged while not connected, the start of a board's log included
        if self.send_logs(&mut ws).await.is_err() {
            return "the connection broke".into();
        }
        let magic = self.network.magic().to_bytes();
        // our slots, to tell which partner a session is for
        let ours: BTreeMap<[u8; 32], Key> = self
            .partners
            .iter()
            .filter_map(|key| Some((self.identity.slot_toward(key, magic)?, *key)))
            .take(hpc_protocol::msg::MAX_SLOTS)
            .collect();
        let slots = ours.keys().map(|s| HpcSlot(*s)).collect();
        if ws.send(&ClientMsg::Register { slots }).await.is_err() {
            return "the connection broke".into();
        }
        state(State::Registered);
        info!(
            "coordinator {url}: seen from {seen:?}, registered toward {} partners",
            ours.len()
        );
        // the partners we ask for: their slots, when we last asked
        let asked_for: Vec<(Key, [u8; 32])> = self
            .partners
            .iter()
            .filter(|key| self.identity.requests(key))
            .filter_map(|key| Some((*key, self.identity.partner_slot(key, magic)?)))
            .collect();
        let mut last_asked: BTreeMap<Key, u64> = BTreeMap::new();
        let mut requests: BTreeMap<u32, Key> = BTreeMap::new();
        let mut next_id = nonce(&random) as u32;
        let mut kept = clock.now();
        loop {
            if self.send_logs(&mut ws).await.is_err() {
                return "the connection broke".into();
            }
            let now = clock.now();
            for (key, slot) in asked_for.iter().filter(|_| (self.ready)()) {
                if last_asked.get(key).is_some_and(|at| now - at < ASK_EVERY) {
                    continue;
                }
                next_id = next_id.wrapping_add(1);
                let request = ClientMsg::Rendezvous {
                    id: next_id,
                    slot: HpcSlot(*slot),
                };
                if ws.send(&request).await.is_err() {
                    return "the connection broke".into();
                }
                requests.insert(next_id, *key);
                last_asked.insert(*key, now);
                debug!("partner {}: asked for it", Short(key));
                // answers to older requests are stale
                requests.retain(|id, _| next_id.wrapping_sub(*id) < 64);
            }
            if now - kept >= KEEP_EVERY {
                if ws.keepalive().await.is_err() {
                    return "the connection broke".into();
                }
                kept = now;
            }
            let msg = match select(ws.message(), clock.sleep(1)).await {
                Either::First(Ok(msg)) => msg,
                Either::First(Err(())) => return "the connection broke".into(),
                Either::Second(()) => continue,
            };
            match msg {
                ServerMsg::Prepare {
                    session,
                    role,
                    id,
                    slot,
                } => {
                    let partner = match role {
                        Role::Initiator => id.and_then(|id| requests.remove(&id)),
                        Role::Responder => ours.get(&slot.0).copied(),
                    };
                    let Some(partner) = partner else {
                        debug!("a session for none of our requests or slots: ignored");
                        continue;
                    };
                    let now = clock.now();
                    while taken.front().is_some_and(|at| now - at >= SESSION_PERIOD) {
                        taken.pop_front();
                    }
                    if taken.len() >= MAX_SESSIONS {
                        warn!(
                            "partner {}: {MAX_SESSIONS} sessions in {} min already, let go",
                            Short(&partner),
                            SESSION_PERIOD / 60
                        );
                        continue;
                    }
                    taken.push_back(now);
                    state(State::Punching);
                    let why = self
                        .punch(
                            &mut ws, session, role, partner, &servers, stun, puncher, resolver,
                            clock, state,
                        )
                        .await;
                    info!("partner {}: {why}", Short(&partner));
                    state(State::Registered);
                    // asked for again at the next round
                    last_asked.remove(&partner);
                    kept = clock.now();
                }
                ServerMsg::Fail { id, reason, .. } => {
                    let partner = id.and_then(|id| requests.remove(&id));
                    match partner {
                        Some(key) => {
                            info!("partner {}: not paired ({})", Short(&key), reason.as_str())
                        }
                        None => debug!("coordinator: {}", reason.as_str()),
                    }
                }
                ServerMsg::Error { reason } => return alloc::format!("refused: {reason}"),
                _ => {}
            }
        }
    }

    /// A session with `partner`: learns our endpoint from a STUN server, reports it, punches
    /// when the coordinator says, then keeps the link until it ends; returns why it ended.
    #[allow(clippy::too_many_arguments)]
    async fn punch<T: Read + Write, S: Dialer, P: Dialer, R: Resolver, C: Clock>(
        &self,
        ws: &mut Ws<T>,
        session: SessionId,
        role: Role,
        partner: Key,
        servers: &[String],
        stun: &mut S,
        puncher: &mut P,
        resolver: &mut R,
        clock: &C,
        state: &impl Fn(State),
    ) -> &'static str {
        let started = clock.now_ms();
        for server in servers {
            let Some((host, port)) = host_port(server) else {
                continue;
            };
            let Some(addr) = resolve(resolver, host, port).await else {
                continue;
            };
            let random = stun.random();
            let Some(mut io) = stun.connect(addr).await else {
                debug!("STUN {server}: not reached");
                continue;
            };
            let local = S::local_addr(&io);
            let public = match select(binding(&mut io, &random), clock.sleep(3)).await {
                Either::First(public) => public,
                Either::Second(()) => None,
            };
            info!(
                "partner {}: session {session}, {:?} is {:?}",
                Short(&partner),
                local,
                public
            );
            let took = clock.now_ms().saturating_sub(started) as u32;
            let endpoint = ClientMsg::Endpoint {
                session,
                public,
                local,
                took,
            };
            if ws.send(&endpoint).await.is_err() {
                return "the coordinator's connection broke";
            }
            let Some(local) = local else {
                return "our address of the STUN connection is unknown";
            };
            let order = match self.order(ws, session, clock).await {
                Ok(order) => order,
                Err(why) => return why,
            };
            // `io` stays open through the punch: it holds the NAT's mapping
            let why = self
                .link(
                    ws, session, role, partner, local, order, puncher, clock, state,
                )
                .await;
            drop(io);
            return why;
        }
        "no STUN server reached"
    }

    /// The coordinator's `punch` for `session`, within [`PUNCH_WAIT`].
    async fn order<T: Read + Write, C: Clock>(
        &self,
        ws: &mut Ws<T>,
        session: SessionId,
        clock: &C,
    ) -> Result<Order, &'static str> {
        let wait = async {
            loop {
                match ws.message().await {
                    Ok(ServerMsg::Punch {
                        session: s,
                        peer,
                        peer_local,
                        delay,
                        window,
                        local_phase,
                        ..
                    }) if s == session => {
                        return Ok(Order {
                            peer,
                            peer_local,
                            delay: delay.into(),
                            window: window.into(),
                            local_phase: local_phase.into(),
                        })
                    }
                    Ok(ServerMsg::Fail {
                        session: Some(s), ..
                    }) if s == session => return Err("the coordinator ended the session"),
                    Ok(_) => {}
                    Err(()) => return Err("the coordinator's connection broke"),
                }
            }
        };
        match select(wait, clock.sleep_ms(PUNCH_WAIT)).await {
            Either::First(order) => order,
            Either::Second(()) => Err("no punch from the coordinator in time"),
        }
    }

    /// Punches as `order` says from `local`, proves our key, then keeps the link until it ends;
    /// returns why it ended.
    #[allow(clippy::too_many_arguments)]
    async fn link<T: Read + Write, P: Dialer, C: Clock>(
        &self,
        ws: &mut Ws<T>,
        session: SessionId,
        role: Role,
        partner: Key,
        local: SocketAddr,
        order: Order,
        puncher: &mut P,
        clock: &C,
        state: &impl Fn(State),
    ) -> &'static str {
        let role = punch_role(role);
        let random = puncher.random();
        clock.sleep_ms(order.delay).await;
        // toward the partner's own address first when the coordinator sends it (both behind
        // the same NAT), unless that address is ours
        let local_phase = order
            .peer_local
            .filter(|addr| addr.ip() != local.ip() && order.local_phase > 0);
        let phases = match local_phase {
            Some(addr) => [
                Some((addr, order.local_phase)),
                Some((order.peer, order.window.saturating_sub(order.local_phase))),
            ],
            None => [Some((order.peer, order.window)), None],
        };
        info!(
            "partner {}: punching to {} from {} ({:?})",
            Short(&partner),
            order.peer,
            local,
            role
        );
        for (target, ms) in phases.into_iter().flatten() {
            let Some(io) = puncher.punch(local, target, ms).await else {
                continue;
            };
            let mut conn = Connection::new(io, self.network);
            let proving = async {
                conn.start_v2(role.bip324(), random)
                    .await
                    .map_err(|_| "no v2 handshake")?;
                let Some(id) = conn.session_id() else {
                    return Err("no session");
                };
                conn.send(&self.identity.auth(&id, role).message())
                    .await
                    .map_err(|_| "the link broke")?;
                let proven = match conn.recv().await {
                    Ok(Message::Other { command, payload }) if command == PUNCHAUTH => {
                        PunchAuth::decode(&payload)
                            .is_ok_and(|auth| auth.proves(&partner, &id, role.other()))
                    }
                    _ => false,
                };
                if !proven {
                    return Err("not the partner");
                }
                handshake(
                    &mut conn,
                    self.services,
                    self.user_agent,
                    (self.height)(),
                    nonce(&random),
                    clock.unix(),
                )
                .await
            };
            let version = match select(proving, clock.sleep(PROVE_TIMEOUT)).await {
                Either::First(Ok(version)) => version,
                Either::First(Err(why)) => {
                    let _ = ws
                        .send(&ClientMsg::Result {
                            session,
                            linked: false,
                        })
                        .await;
                    return why;
                }
                Either::Second(()) => {
                    let _ = ws
                        .send(&ClientMsg::Result {
                            session,
                            linked: false,
                        })
                        .await;
                    return "no proof in time";
                }
            };
            info!(
                "partner {}: linked toward {}, {} height {}",
                Short(&partner),
                target,
                version.user_agent,
                version.start_height
            );
            state(State::Linked);
            let _ = ws
                .send(&ClientMsg::Result {
                    session,
                    linked: true,
                })
                .await;
            let mut pings = 0u64;
            let (mut pinged, mut kept) = (clock.now(), clock.now());
            loop {
                // the coordinator still hears the log while linked, and its WebSocket is kept;
                // its breaking shows once the link ends
                let _ = self.send_logs(ws).await;
                if clock.now() - kept >= KEEP_EVERY {
                    let _ = ws.keepalive().await;
                    kept = clock.now();
                }
                match select(conn.recv(), clock.sleep(1)).await {
                    Either::First(Ok(Message::Ping(nonce))) => {
                        if conn.send(&Message::Pong(nonce)).await.is_err() {
                            return "the link broke";
                        }
                    }
                    Either::First(Ok(_)) => {}
                    Either::First(Err(_)) => return "the link broke",
                    Either::Second(()) if clock.now() - pinged >= PING_EVERY => {
                        pings += 1;
                        pinged = clock.now();
                        if conn.send(&Message::Ping(pings)).await.is_err() {
                            return "the link broke";
                        }
                    }
                    Either::Second(()) => {}
                }
            }
        }
        let _ = ws
            .send(&ClientMsg::Result {
                session,
                linked: false,
            })
            .await;
        "no connection in the punch's window"
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn urls() {
        let u = Url::parse("ws://hole-punching-coordinator.example.workers.dev/v1/ecsn").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str(), u.network()),
            (
                "hole-punching-coordinator.example.workers.dev",
                80,
                "/v1/ecsn",
                "ecsn"
            )
        );
        assert_eq!(
            u.authority(),
            "hole-punching-coordinator.example.workers.dev"
        );
        let u = Url::parse("ws://192.168.1.136:8080").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("192.168.1.136", 8080, "/v1/ecsn")
        );
        assert_eq!(u.to_string(), "ws://192.168.1.136:8080/v1/ecsn");
        let u = Url::parse("ws://[2001:db8::1]:8787/v1/test").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.network()),
            ("2001:db8::1", 8787, "test")
        );
        assert!(Url::parse("wss://x/v1/ecsn").is_err());
        assert!(Url::parse("http://x").is_err());
        assert!(Url::parse("ws://x/elsewhere").is_err());
        assert_eq!(
            host_port("turn.cloudflare.com:3478"),
            Some(("turn.cloudflare.com", 3478))
        );
        let key = "11".repeat(32);
        let enrollment = "22".repeat(64);
        let c = Coordinator::parse("ws://x", &key, &enrollment).unwrap();
        assert_eq!((c.key, c.enrollment), ([0x11; 32], [0x22; 64]));
        assert!(Coordinator::parse("ws://x", &enrollment, &key).is_err());
    }
}
