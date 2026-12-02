//! A client of a hole-punching coordinator on its own, without the node: it registers its slot
//! toward its partner, asks for the partner's slot when its key sorts first, punches when the
//! coordinator says so, proves its key on the punched link, then keeps the link with pings. It
//! reports each punch's outcome to the coordinator (`punchres`: the partner's key, then 1 if
//! linked, 0 if not; castor ignores it), and, given [`Logs`], sends it its own log lines
//! (`punchlog`: UTF-8 text, whole lines ending in `\n`), so that a board with nothing but power
//! and a network can be followed from the coordinator. Over the node's [`Dialer`] and [`Clock`],
//! so the same code runs on boards and hosts, to try hole punching behind real NATs.

use alloc::vec;
use alloc::vec::Vec;
use core::net::SocketAddr;

use bitcoin::Network;
use embassy_futures::select::{select, Either};
use embedded_io_async::{Read, Write};
use tracing::{info, warn};

use crate::node::{Clock, Dialer};
use crate::p2p::{command, Connection, Message, NetAddress, Version, PROTOCOL_VERSION};
use crate::punch::{
    Identity, Key, Punch, PunchAuth, PunchFail, PunchReg, PunchRole, Rendezvous, Short,
    NODE_RENDEZVOUS, PUNCH, PUNCHAUTH, PUNCHFAIL,
};

/// A punch's outcome, from a client to its coordinator.
pub const PUNCHRES: [u8; 12] = command("punchres");
/// A client's log lines, to its coordinator.
pub const PUNCHLOG: [u8; 12] = command("punchlog");
/// The most bytes of one `punchlog`.
pub const MAX_LOG: usize = 2000;

/// Where a client's log lines wait to go to the coordinator.
pub trait Logs {
    /// Moves whole lines waiting, `\n` included, into `out` while it stays within `max` bytes.
    fn drain(&self, out: &mut Vec<u8>, max: usize);
}

/// Seconds between two requests for the partner, while not linked.
const ASK_EVERY: u64 = 25;
/// Milliseconds a punch is tried for, and of them toward the partner's own address first.
const PUNCH_WINDOW: u64 = 10_000;
const LOCAL_PHASE: u64 = 3_000;
/// Seconds the handshakes and the partner's proof may take.
const HANDSHAKE_TIMEOUT: u64 = 10;
/// Seconds between two pings on the partner's link.
const PING_EVERY: u64 = 30;
/// Seconds before connecting to the coordinator again.
const RETRY: u64 = 5;

/// What the client is doing, for a board's LEDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Connecting,
    Registered,
    Punching,
    Linked,
}

/// Exchanges `version` and `verack`, ours carrying `services`; returns the peer's version.
pub async fn handshake<T: Read + Write>(
    conn: &mut Connection<T>,
    services: u64,
    user_agent: &str,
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
        start_height: 0,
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

/// A client toward one partner through one coordinator.
pub struct Client<'a> {
    pub coordinator: SocketAddr,
    pub network: Network,
    pub identity: &'a Identity,
    pub partner: Key,
    pub user_agent: &'a str,
    /// The lines to send the coordinator, if any.
    pub logs: Option<&'a dyn Logs>,
}

impl Client<'_> {
    /// Connects to the coordinator through `coordinator`, punches through `puncher`, and keeps
    /// at it: a connection that ends is made again. `state` hears what the client is doing.
    pub async fn run<D: Dialer, P: Dialer, C: Clock>(
        &self,
        coordinator: &mut D,
        puncher: &mut P,
        clock: &C,
        state: &impl Fn(State),
    ) -> ! {
        loop {
            state(State::Connecting);
            let random = coordinator.random();
            match coordinator.connect(self.coordinator).await {
                Some(io) => {
                    let local = D::local_addr(&io);
                    let mut conn = Connection::new(io, self.network);
                    let why = self
                        .session(&mut conn, local, random, puncher, clock, state)
                        .await;
                    warn!("coordinator {}: {}", self.coordinator, why);
                }
                None => warn!("coordinator {}: not reached", self.coordinator),
            }
            clock.sleep(RETRY).await;
        }
    }

    /// One connection to the coordinator; returns why it ended.
    async fn session<T: Read + Write, P: Dialer, C: Clock>(
        &self,
        conn: &mut Connection<T>,
        local: Option<SocketAddr>,
        random: [u8; 64],
        puncher: &mut P,
        clock: &C,
        state: &impl Fn(State),
    ) -> &'static str {
        let setup = async {
            conn.start_v2(bip324::Role::Initiator, random)
                .await
                .map_err(|_| "no v2 handshake")?;
            handshake(conn, 0, self.user_agent, nonce(&random), clock.unix()).await
        };
        let version = match select(setup, clock.sleep(HANDSHAKE_TIMEOUT)).await {
            Either::First(Ok(version)) => version,
            Either::First(Err(why)) => return why,
            // a coordinator on another network never finds our garbage terminator
            Either::Second(()) => return "no handshake in time (on another network?)",
        };
        if version.services & NODE_RENDEZVOUS == 0 {
            return "it coordinates no hole punching";
        }
        // what was logged while not connected, the start of a board's log included
        if self.send_logs(conn).await.is_err() {
            return "the connection broke";
        }
        let magic = self.network.magic().to_bytes();
        let (Some(slot), Some(partner_slot)) = (
            self.identity.slot_toward(&self.partner, magic),
            self.identity.partner_slot(&self.partner, magic),
        ) else {
            return "the partner's key is not a key";
        };
        if conn
            .send(
                &PunchReg {
                    slots: vec![slot],
                    local,
                }
                .message(),
            )
            .await
            .is_err()
        {
            return "the connection broke";
        }
        state(State::Registered);
        info!(
            "coordinator {}: {}, registered toward partner {} from {:?}",
            self.coordinator,
            version.user_agent,
            Short(&self.partner),
            local
        );
        let requester = self.identity.requests(&self.partner);
        let mut asked: Option<(u64, u64)> = None;
        loop {
            if self.send_logs(conn).await.is_err() {
                return "the connection broke";
            }
            if requester && asked.is_none_or(|(_, at)| clock.now() - at >= ASK_EVERY) {
                let request = Rendezvous {
                    nonce: nonce(&puncher.random()),
                    slot: partner_slot,
                    local,
                };
                if conn.send(&request.message()).await.is_err() {
                    return "the connection broke";
                }
                asked = Some((request.nonce, clock.now()));
            }
            let message = match select(conn.recv(), clock.sleep(1)).await {
                Either::First(Ok(message)) => message,
                Either::First(Err(_)) => return "the connection broke",
                Either::Second(()) => continue,
            };
            match message {
                Message::Ping(nonce) => {
                    if conn.send(&Message::Pong(nonce)).await.is_err() {
                        return "the connection broke";
                    }
                }
                Message::Other { command, payload } if command == PUNCH => {
                    let Ok(punch) = Punch::decode(&payload) else {
                        warn!("a punch that does not decode");
                        continue;
                    };
                    let ours = match punch.role {
                        PunchRole::Initiator => asked.is_some_and(|(n, _)| n == punch.nonce),
                        PunchRole::Responder => punch.slot == slot,
                    };
                    let Some(local) = local.filter(|_| ours) else {
                        continue;
                    };
                    state(State::Punching);
                    let why = self.link(conn, puncher, clock, &punch, local, state).await;
                    info!("partner {}: {}", Short(&self.partner), why);
                    state(State::Registered);
                    // asked again at once
                    asked = None;
                }
                Message::Other { command, payload } if command == PUNCHFAIL => {
                    if let Ok(fail) = PunchFail::decode(&payload) {
                        info!("coordinator: no pairing ({:?})", fail.reason);
                    }
                }
                _ => {}
            }
        }
    }

    /// Sends the coordinator the lines waiting in [`Client::logs`].
    async fn send_logs<T: Read + Write>(&self, conn: &mut Connection<T>) -> Result<(), ()> {
        let Some(logs) = self.logs else {
            return Ok(());
        };
        loop {
            let mut payload = Vec::new();
            logs.drain(&mut payload, MAX_LOG);
            if payload.is_empty() {
                return Ok(());
            }
            conn.send(&Message::Other {
                command: PUNCHLOG,
                payload,
            })
            .await
            .map_err(|_| ())?;
        }
    }

    /// Tells the coordinator a punch's outcome.
    async fn report<T: Read + Write>(&self, conn: &mut Connection<T>, linked: bool) {
        let mut payload: Vec<u8> = self.partner.to_vec();
        payload.push(linked.into());
        let _ = conn
            .send(&Message::Other {
                command: PUNCHRES,
                payload,
            })
            .await;
    }

    /// Punches as `punch` says from `local`, proves our key, then keeps the link until it ends;
    /// returns why it ended.
    async fn link<T: Read + Write, P: Dialer, C: Clock>(
        &self,
        coordinator: &mut Connection<T>,
        puncher: &mut P,
        clock: &C,
        punch: &Punch,
        local: SocketAddr,
        state: &impl Fn(State),
    ) -> &'static str {
        let random = puncher.random();
        info!(
            "partner {}: punching to {} from {} ({:?})",
            Short(&self.partner),
            punch.peer,
            local,
            punch.role
        );
        // toward the partner's own address first when the coordinator sends it (both behind
        // the same NAT), unless that address is ours
        let local_phase = punch.peer_local.filter(|addr| addr.ip() != local.ip());
        let phases = match local_phase {
            Some(addr) => [
                Some((addr, LOCAL_PHASE)),
                Some((punch.peer, PUNCH_WINDOW - LOCAL_PHASE)),
            ],
            None => [Some((punch.peer, PUNCH_WINDOW)), None],
        };
        for (target, ms) in phases.into_iter().flatten() {
            if let Some(io) = puncher.punch(local, target, ms).await {
                let mut conn = Connection::new(io, self.network);
                let setup = async {
                    conn.start_v2(punch.role.bip324(), random)
                        .await
                        .map_err(|_| "no v2 handshake")?;
                    let Some(session) = conn.session_id() else {
                        return Err("no session");
                    };
                    conn.send(&self.identity.auth(&session, punch.role).message())
                        .await
                        .map_err(|_| "the link broke")?;
                    let proven = match conn.recv().await {
                        Ok(Message::Other { command, payload }) if command == PUNCHAUTH => {
                            PunchAuth::decode(&payload).is_ok_and(|auth| {
                                auth.proves(&self.partner, &session, punch.role.other())
                            })
                        }
                        _ => false,
                    };
                    if !proven {
                        return Err("not the partner");
                    }
                    handshake(&mut conn, 0, self.user_agent, nonce(&random), clock.unix()).await
                };
                let version = match select(setup, clock.sleep(HANDSHAKE_TIMEOUT)).await {
                    Either::First(Ok(version)) => version,
                    Either::First(Err(why)) => {
                        self.report(coordinator, false).await;
                        return why;
                    }
                    Either::Second(()) => {
                        self.report(coordinator, false).await;
                        return "no proof in time";
                    }
                };
                info!(
                    "partner {}: linked toward {}, {}",
                    Short(&self.partner),
                    target,
                    version.user_agent
                );
                state(State::Linked);
                self.report(coordinator, true).await;
                let mut pings = 0u64;
                let mut pinged = clock.now();
                loop {
                    // the coordinator still hears the log while linked; its connection breaking
                    // shows once the link ends
                    let _ = self.send_logs(coordinator).await;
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
        }
        self.report(coordinator, false).await;
        "no connection in the punch's window"
    }
}
