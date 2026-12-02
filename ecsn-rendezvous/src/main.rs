//! A hole-punching coordinator on its own: castor's `--rendezvous` without the bridge, for a
//! server with a public address. It speaks the same messages over the v2 transport (BIP 324)
//! after a `version` that advertises `NODE_RENDEZVOUS`:
//!
//! - `punchreg` registers a connection's slots (at most 16, the last registration of a slot
//!   keeping it), with the connection's own address and port if it sends them;
//! - `rendezvous` asks for a slot: both connections get `punch`, each with the other's address and
//!   port as seen here, and their own addresses too when both are behind the same public
//!   address; or the requester gets `punchfail`;
//! - `punchres`, a client's report of a punch's outcome (`ecsn::punch_client`), is logged;
//! - `punchlog`, a client's own log lines, is logged line by line under the target `board`,
//!   each after the client's address and user agent (a board with no debugger shows its log
//!   here).
//!
//! Limits as castor's: `rendezvous` in a bucket of 3 a connection, one more every 20 s; one punch
//! a slot every 10 s. It keeps nothing but the slots of the connections open.
//!
//! `ecsn-rendezvous --listen 0.0.0.0:8335`; the logs on stdout (`RUST_LOG`, `info` by default).

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::hex::DisplayHex;
use bitcoin::Network;
use clap::Parser;
use ecsn::p2p::{services, Connection, Message};
use ecsn::punch::{
    FailReason, Punch, PunchFail, PunchReg, PunchRole, Rendezvous, Slot, MAX_SLOTS,
    NODE_RENDEZVOUS, PUNCHREG, RENDEZVOUS,
};
use ecsn::punch_client::{handshake, MAX_LOG, PUNCHLOG, PUNCHRES};
use embedded_io_adapters::tokio_1::FromTokio;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

const USER_AGENT: &str = concat!("/ecsn-rendezvous:", env!("CARGO_PKG_VERSION"), "/");
/// Seconds a connection has for the v2 and version handshakes.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// `rendezvous` a connection may send at once, and the seconds before one more.
const BURST: u32 = 3;
const REFILL: Duration = Duration::from_secs(20);
/// Seconds between two punches of the same slot.
const SLOT_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// The address and port to listen on
    #[arg(long, default_value = "0.0.0.0:8335")]
    listen: SocketAddr,
    /// The network whose magic the v2 transport and the slots use: bitcoin, testnet4, signet or
    /// regtest
    #[arg(long, default_value = "bitcoin")]
    network: Network,
}

/// A connection that registered a slot.
struct Registrant {
    id: u64,
    addr: SocketAddr,
    local: Option<SocketAddr>,
    outbox: mpsc::UnboundedSender<Message>,
}

#[derive(Default)]
struct Hub {
    slots: HashMap<Slot, Registrant>,
    /// When each slot was last punched.
    punched: HashMap<Slot, Instant>,
    next_id: u64,
}

fn random() -> [u8; 64] {
    use std::io::Read;
    let mut bytes = [0; 64];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .expect("/dev/urandom");
    bytes
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `addr` with an IPv4-mapped IPv6 address turned back into IPv4.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// A connection's slots, removed from the hub when it ends.
struct Slots {
    hub: Rc<RefCell<Hub>>,
    id: u64,
    held: Vec<Slot>,
}

impl Slots {
    fn release(&mut self) {
        let mut hub = self.hub.borrow_mut();
        for slot in self.held.drain(..) {
            if hub.slots.get(&slot).is_some_and(|r| r.id == self.id) {
                hub.slots.remove(&slot);
            }
        }
    }
}

impl Drop for Slots {
    fn drop(&mut self) {
        self.release();
    }
}

async fn serve(stream: TcpStream, addr: SocketAddr, hub: Rc<RefCell<Hub>>, network: Network) {
    let _ = stream.set_nodelay(true);
    let id = {
        let mut hub = hub.borrow_mut();
        hub.next_id += 1;
        hub.next_id
    };
    let random = random();
    let mut conn = Connection::new(FromTokio::new(stream), network);
    let setup = async {
        conn.start_v2(bip324::Role::Responder, random)
            .await
            .map_err(|_| "no v2 handshake")?;
        let nonce = u64::from_le_bytes(random[..8].try_into().expect("8 bytes"));
        handshake(
            &mut conn,
            NODE_RENDEZVOUS | services::P2P_V2,
            USER_AGENT,
            nonce,
            unix_now(),
        )
        .await
    };
    let version = match tokio::time::timeout(HANDSHAKE_TIMEOUT, setup).await {
        Ok(Ok(version)) => version,
        Ok(Err(why)) => return info!("{addr}: {why}"),
        Err(_) => return info!("{addr}: no handshake in time"),
    };
    info!("{addr}: {}", version.user_agent);

    let (outbox, mut inbox) = mpsc::unbounded_channel();
    let mut slots = Slots {
        hub: hub.clone(),
        id,
        held: Vec::new(),
    };
    let (mut tokens, mut refilled) = (BURST, Instant::now());
    let why = loop {
        let message = tokio::select! {
            message = conn.recv() => match message {
                Ok(message) => message,
                Err(_) => break "closed",
            },
            Some(out) = inbox.recv() => {
                if conn.send(&out).await.is_err() {
                    break "closed";
                }
                continue;
            }
        };
        let reply = match message {
            Message::Ping(nonce) => Some(Message::Pong(nonce)),
            Message::Other { command, payload } if command == PUNCHREG => {
                let Ok(reg) = PunchReg::decode(&payload) else {
                    break "a malformed punchreg";
                };
                slots.release();
                let mut hub = hub.borrow_mut();
                for slot in reg.slots.iter().take(MAX_SLOTS) {
                    hub.slots.insert(
                        *slot,
                        Registrant {
                            id,
                            addr,
                            local: reg.local,
                            outbox: outbox.clone(),
                        },
                    );
                    slots.held.push(*slot);
                }
                info!(
                    "{addr}: registered {} slots (local {:?}), {} in all",
                    slots.held.len(),
                    reg.local,
                    hub.slots.len()
                );
                None
            }
            Message::Other { command, payload } if command == RENDEZVOUS => {
                let Ok(request) = Rendezvous::decode(&payload) else {
                    break "a malformed rendezvous";
                };
                let refills = (refilled.elapsed().as_secs() / REFILL.as_secs()) as u32;
                if refills > 0 {
                    tokens = (tokens + refills).min(BURST);
                    refilled = Instant::now();
                }
                Some(pair(&hub, id, addr, &request, &mut tokens))
            }
            Message::Other { command, payload } if command == PUNCHRES && payload.len() == 33 => {
                let outcome = if payload[32] == 1 {
                    "linked"
                } else {
                    "not linked"
                };
                info!("{addr}: {outcome} with partner {}", payload[..4].as_hex());
                None
            }
            Message::Other { command, payload } if command == PUNCHLOG => {
                let text = String::from_utf8_lossy(&payload[..payload.len().min(MAX_LOG)]);
                for line in text.lines().filter(|line| !line.is_empty()) {
                    let line: String = line.chars().filter(|c| !c.is_control()).collect();
                    info!(target: "board", "{addr} {}: {line}", version.user_agent);
                }
                None
            }
            _ => None,
        };
        if let Some(reply) = reply {
            if conn.send(&reply).await.is_err() {
                break "closed";
            }
        }
    };
    info!("{addr}: {why}");
}

/// The answer to `request` from connection `id` at `addr`: `punch` for both, the registrant's
/// sent through its outbox, or `punchfail`.
fn pair(
    hub: &RefCell<Hub>,
    id: u64,
    addr: SocketAddr,
    request: &Rendezvous,
    tokens: &mut u32,
) -> Message {
    let fail = |reason| {
        PunchFail {
            nonce: request.nonce,
            reason,
        }
        .message()
    };
    if *tokens == 0 {
        return fail(FailReason::RateLimited);
    }
    *tokens -= 1;
    let mut hub = hub.borrow_mut();
    let Some(registrant) = hub.slots.get(&request.slot) else {
        return fail(FailReason::UnknownSlot);
    };
    if registrant.id == id {
        return fail(FailReason::OwnSlot);
    }
    if hub
        .punched
        .get(&request.slot)
        .is_some_and(|at| at.elapsed() < SLOT_INTERVAL)
    {
        return fail(FailReason::RateLimited);
    }
    // their own addresses when both are behind the same public address
    let same = registrant.addr.ip() == addr.ip();
    let (to_registrant_local, to_requester_local) = match (same, request.local, registrant.local) {
        (true, Some(requester), Some(registrant)) => (Some(requester), Some(registrant)),
        _ => (None, None),
    };
    let to_registrant = Punch {
        nonce: request.nonce,
        slot: request.slot,
        role: PunchRole::Responder,
        peer: addr,
        peer_local: to_registrant_local,
    };
    if registrant.outbox.send(to_registrant.message()).is_err() {
        return fail(FailReason::Other(0));
    }
    let to_requester = Punch {
        nonce: request.nonce,
        slot: request.slot,
        role: PunchRole::Initiator,
        peer: registrant.addr,
        peer_local: to_requester_local,
    };
    info!("{addr} and {} told to punch", registrant.addr);
    hub.punched.insert(request.slot, Instant::now());
    to_requester.message()
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async {
        let listener = match TcpListener::bind(args.listen).await {
            Ok(listener) => listener,
            Err(e) => {
                warn!("{}: {e}", args.listen);
                return ExitCode::FAILURE;
            }
        };
        info!(
            "{USER_AGENT} on {} for {}, service bit 26",
            args.listen, args.network
        );
        let hub = Rc::new(RefCell::new(Hub::default()));
        loop {
            match listener.accept().await {
                Ok((stream, addr)) => {
                    tokio::task::spawn_local(serve(
                        stream,
                        canonical(addr),
                        hub.clone(),
                        args.network,
                    ));
                }
                Err(e) => warn!("accept: {e}"),
            }
        }
    })
}
