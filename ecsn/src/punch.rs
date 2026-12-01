//! Links between partners behind NATs, punched through with a Utreexo bridge as the coordinator.
//!
//! Each node has a key (BIP 340) and knows its partners' keys. Two partners derive *slots* from
//! their keys (ECDH): each registers its slot toward the other at the bridge (`punchreg`), and
//! the one whose key sorts first asks for the other's (`rendezvous`). The bridge then tells both
//! to punch (`punch`): each connects to the other's address as the bridge sees it, from the local
//! port of its connection to the bridge, where its NAT mapping is, and a TCP simultaneous open
//! follows. On the punched connection the requester starts the v2 handshake (BIP 324), and each
//! side proves its key first (`punchauth`, a signature of the session ID): the bridge cannot
//! pair a node with anyone else, and it never sees a key.
//!
//! The wire format is the bridge's (castor's `docs/rendezvous.md`); `punchauth` is between the
//! partners only.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bitcoin::consensus::encode::{self, Decodable, Encodable, VarInt};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use secp256k1::ecdh::shared_secret_point;
use secp256k1::schnorr::Signature;
use secp256k1::{Keypair, Parity, Secp256k1, XOnlyPublicKey};

use crate::p2p::{command, Message};

/// The service bit of a node that coordinates hole punching: one of the bits reserved for
/// temporary experiments, until a BIP assigns one.
pub const NODE_RENDEZVOUS: u64 = 1 << 26;

/// The most slots one `punchreg` may register.
pub const MAX_SLOTS: usize = 16;

pub const PUNCHREG: [u8; 12] = command("punchreg");
pub const RENDEZVOUS: [u8; 12] = command("rendezvous");
pub const PUNCH: [u8; 12] = command("punch");
pub const PUNCHFAIL: [u8; 12] = command("punchfail");
pub const PUNCHAUTH: [u8; 12] = command("punchauth");

/// An opaque identifier a node registers under.
pub type Slot = [u8; 32];

/// An x-only public key (BIP 340), as partners are configured.
pub type Key = [u8; 32];

/// BIP 340's tagged hash of the concatenated `parts`.
fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag = sha256::Hash::hash(tag.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_ref());
    engine.input(tag.as_ref());
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// A node's key pair.
#[derive(Clone)]
pub struct Identity {
    keypair: Keypair,
    key: Key,
}

impl Identity {
    /// The key pair of a secret key: `None` if it is not one (zero or beyond the curve's order).
    pub fn from_secret(secret: &[u8; 32]) -> Option<Self> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_seckey_slice(&secp, secret).ok()?;
        let key = keypair.x_only_public_key().0.serialize();
        Some(Self { keypair, key })
    }

    /// The public key, x-only, as partners configure it.
    pub fn key(&self) -> Key {
        self.key
    }

    /// The x coordinate of the ECDH point of our secret key and `partner`'s key: the same from
    /// both sides, whatever the parity of either key.
    fn shared(&self, partner: &Key) -> Option<[u8; 32]> {
        let point = XOnlyPublicKey::from_slice(partner)
            .ok()?
            .public_key(Parity::Even);
        let xy = shared_secret_point(&point, &self.keypair.secret_key());
        let mut x = [0; 32];
        x.copy_from_slice(&xy[..32]);
        Some(x)
    }

    /// Our slot toward `partner`, which we register: `None` if `partner` is not a key.
    pub fn slot_toward(&self, partner: &Key, magic: [u8; 4]) -> Option<Slot> {
        Some(slot(&self.shared(partner)?, &self.key, partner, magic))
    }

    /// `partner`'s slot toward us, which we ask for: `None` if `partner` is not a key.
    pub fn partner_slot(&self, partner: &Key, magic: [u8; 4]) -> Option<Slot> {
        Some(slot(&self.shared(partner)?, partner, &self.key, magic))
    }

    /// Whether we ask for `partner` (our key sorts first) rather than wait for it to ask.
    pub fn requests(&self, partner: &Key) -> bool {
        self.key < *partner
    }

    /// Our `punchauth` on a connection of session ID `session`, where we are `role`.
    pub fn auth(&self, session: &[u8; 32], role: PunchRole) -> PunchAuth {
        let secp = Secp256k1::new();
        let digest = auth_digest(session, role);
        let message = secp256k1::Message::from_digest(digest);
        let signature = secp.sign_schnorr_no_aux_rand(&message, &self.keypair);
        PunchAuth {
            key: self.key,
            signature: signature.serialize(),
        }
    }
}

/// The slot of `owner` toward `other`: the tagged hash of their shared secret, which side
/// `owner` is (0 if its key sorts first) and the network.
fn slot(shared: &[u8; 32], owner: &Key, other: &Key, magic: [u8; 4]) -> Slot {
    let side = [u8::from(owner >= other)];
    tagged_hash("rendezvous/slot", &[shared, &side, &magic])
}

fn auth_digest(session: &[u8; 32], role: PunchRole) -> [u8; 32] {
    tagged_hash("rendezvous/auth", &[session, &[role as u8]])
}

/// Which side of a punched connection starts the v2 handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchRole {
    /// The requester, which chose its partner.
    Initiator = 0,
    /// The registrant.
    Responder = 1,
}

impl PunchRole {
    /// The other side's role.
    pub fn other(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }

    /// The role in the v2 handshake.
    pub fn bip324(self) -> bip324::Role {
        match self {
            Self::Initiator => bip324::Role::Initiator,
            Self::Responder => bip324::Role::Responder,
        }
    }
}

/// `punchreg`: the slots this connection answers for, replacing any earlier ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PunchReg {
    pub slots: Vec<Slot>,
    /// Our own address and port of this connection.
    pub local: Option<SocketAddr>,
}

/// `rendezvous`: asks to be connected to the registrant of a slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendezvous {
    pub nonce: u64,
    pub slot: Slot,
    /// Our own address and port of this connection.
    pub local: Option<SocketAddr>,
}

/// `punch`: connect now to `peer`, from the local port of the connection this came on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Punch {
    pub nonce: u64,
    pub slot: Slot,
    pub role: PunchRole,
    /// The other side, as the bridge sees it.
    pub peer: SocketAddr,
    /// The other side's own address, sent when both have the same public address.
    pub peer_local: Option<SocketAddr>,
}

/// Why a `rendezvous` got no `punch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailReason {
    UnknownSlot,
    RateLimited,
    OwnSlot,
    Other(u8),
}

/// `punchfail`: the answer to a `rendezvous` the bridge cannot serve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PunchFail {
    pub nonce: u64,
    pub reason: FailReason,
}

/// `punchauth`: a partner's key and its signature of the connection's session ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PunchAuth {
    pub key: Key,
    pub signature: [u8; 64],
}

impl PunchAuth {
    /// Whether it proves `key` on a connection of session ID `session`, its sender being
    /// `role`.
    pub fn proves(&self, key: &Key, session: &[u8; 32], role: PunchRole) -> bool {
        if self.key != *key {
            return false;
        }
        let (Ok(public), Ok(signature)) = (
            XOnlyPublicKey::from_slice(key),
            Signature::from_slice(&self.signature),
        ) else {
            return false;
        };
        let message = secp256k1::Message::from_digest(auth_digest(session, role));
        Secp256k1::verification_only()
            .verify_schnorr(&signature, &message, &public)
            .is_ok()
    }
}

fn put<T: Encodable + ?Sized>(out: &mut Vec<u8>, value: &T) {
    let _ = value.consensus_encode(out);
}

/// IPv4-mapped IPv6 addresses back to IPv4.
fn normalize(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 => v4,
    }
}

/// BIP 155's encoding of an address, then the port, big-endian.
fn put_endpoint(out: &mut Vec<u8>, endpoint: SocketAddr) {
    match normalize(endpoint.ip()) {
        IpAddr::V4(ip) => {
            out.extend_from_slice(&[1, 4]);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.extend_from_slice(&[2, 16]);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&endpoint.port().to_be_bytes());
}

fn put_optional_endpoint(out: &mut Vec<u8>, endpoint: Option<SocketAddr>) {
    match endpoint {
        Some(endpoint) => {
            out.push(1);
            put_endpoint(out, endpoint);
        }
        None => out.push(0),
    }
}

fn get<T: Decodable>(r: &mut &[u8]) -> Result<T, encode::Error> {
    T::consensus_decode(r)
}

fn get_endpoint(r: &mut &[u8]) -> Result<SocketAddr, encode::Error> {
    let network: u8 = get(r)?;
    let len = get::<VarInt>(r)?.0;
    let ip = match (network, len) {
        (1, 4) => IpAddr::V4(Ipv4Addr::from(get::<[u8; 4]>(r)?)),
        (2, 16) => IpAddr::V6(Ipv6Addr::from(get::<[u8; 16]>(r)?)),
        _ => return Err(encode::Error::ParseFailed("unsupported rendezvous address")),
    };
    let port = u16::from_be_bytes(get(r)?);
    if port == 0 {
        return Err(encode::Error::ParseFailed(
            "rendezvous address without a port",
        ));
    }
    Ok(SocketAddr::new(normalize(ip), port))
}

fn get_optional_endpoint(r: &mut &[u8]) -> Result<Option<SocketAddr>, encode::Error> {
    match get::<VarInt>(r)?.0 {
        0 => Ok(None),
        1 => get_endpoint(r).map(Some),
        _ => Err(encode::Error::ParseFailed(
            "more than one rendezvous address",
        )),
    }
}

fn ensure_empty(r: &[u8]) -> Result<(), encode::Error> {
    if r.is_empty() {
        Ok(())
    } else {
        Err(encode::Error::ParseFailed("trailing bytes"))
    }
}

impl PunchReg {
    pub fn message(&self) -> Message {
        let mut payload = Vec::new();
        put(&mut payload, &VarInt(self.slots.len() as u64));
        for slot in &self.slots {
            payload.extend_from_slice(slot);
        }
        put_optional_endpoint(&mut payload, self.local);
        Message::Other {
            command: PUNCHREG,
            payload,
        }
    }

    pub fn decode(mut payload: &[u8]) -> Result<Self, encode::Error> {
        let r = &mut payload;
        let n = get::<VarInt>(r)?.0;
        if n > MAX_SLOTS as u64 {
            return Err(encode::Error::ParseFailed("too many slots"));
        }
        let slots = (0..n).map(|_| get(r)).collect::<Result<Vec<Slot>, _>>()?;
        let local = get_optional_endpoint(r)?;
        ensure_empty(r)?;
        Ok(Self { slots, local })
    }
}

impl Rendezvous {
    pub fn message(&self) -> Message {
        let mut payload = Vec::new();
        put(&mut payload, &self.nonce);
        payload.extend_from_slice(&self.slot);
        put_optional_endpoint(&mut payload, self.local);
        Message::Other {
            command: RENDEZVOUS,
            payload,
        }
    }

    pub fn decode(mut payload: &[u8]) -> Result<Self, encode::Error> {
        let r = &mut payload;
        let nonce = get(r)?;
        let slot = get(r)?;
        let local = get_optional_endpoint(r)?;
        ensure_empty(r)?;
        Ok(Self { nonce, slot, local })
    }
}

impl Punch {
    pub fn message(&self) -> Message {
        let mut payload = Vec::new();
        put(&mut payload, &self.nonce);
        payload.extend_from_slice(&self.slot);
        payload.push(self.role as u8);
        put_endpoint(&mut payload, self.peer);
        put_optional_endpoint(&mut payload, self.peer_local);
        Message::Other {
            command: PUNCH,
            payload,
        }
    }

    pub fn decode(mut payload: &[u8]) -> Result<Self, encode::Error> {
        let r = &mut payload;
        let nonce = get(r)?;
        let slot = get(r)?;
        let role = match get::<u8>(r)? {
            0 => PunchRole::Initiator,
            1 => PunchRole::Responder,
            _ => return Err(encode::Error::ParseFailed("unknown punch role")),
        };
        let peer = get_endpoint(r)?;
        let peer_local = get_optional_endpoint(r)?;
        ensure_empty(r)?;
        Ok(Self {
            nonce,
            slot,
            role,
            peer,
            peer_local,
        })
    }
}

impl PunchFail {
    pub fn message(&self) -> Message {
        let mut payload = Vec::new();
        put(&mut payload, &self.nonce);
        payload.push(match self.reason {
            FailReason::UnknownSlot => 1,
            FailReason::RateLimited => 2,
            FailReason::OwnSlot => 3,
            FailReason::Other(code) => code,
        });
        Message::Other {
            command: PUNCHFAIL,
            payload,
        }
    }

    pub fn decode(mut payload: &[u8]) -> Result<Self, encode::Error> {
        let r = &mut payload;
        let nonce = get(r)?;
        let reason = match get::<u8>(r)? {
            1 => FailReason::UnknownSlot,
            2 => FailReason::RateLimited,
            3 => FailReason::OwnSlot,
            code => FailReason::Other(code),
        };
        ensure_empty(r)?;
        Ok(Self { nonce, reason })
    }
}

impl PunchAuth {
    pub fn message(&self) -> Message {
        let mut payload = Vec::with_capacity(96);
        payload.extend_from_slice(&self.key);
        payload.extend_from_slice(&self.signature);
        Message::Other {
            command: PUNCHAUTH,
            payload,
        }
    }

    pub fn decode(mut payload: &[u8]) -> Result<Self, encode::Error> {
        let r = &mut payload;
        let key = get(r)?;
        let mut signature = [0; 64];
        if r.len() != 64 {
            return Err(encode::Error::ParseFailed("punchauth signature length"));
        }
        signature.copy_from_slice(r);
        Ok(Self { key, signature })
    }
}

/// A node's key and its partners', the nodes it links with through the bridge.
#[derive(Clone)]
pub struct Partners {
    pub identity: Identity,
    pub keys: Vec<Key>,
}

/// A short form of a key for the logs: its first 8 hex digits.
pub struct Short<'a>(pub &'a Key);

impl core::fmt::Display for Short<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in &self.0[..4] {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn identity(byte: u8) -> Identity {
        Identity::from_secret(&[byte; 32]).unwrap()
    }

    fn payload(message: Message, expected: [u8; 12]) -> Vec<u8> {
        let Message::Other { command, payload } = message else {
            panic!("not a long command");
        };
        assert_eq!(command, expected);
        payload
    }

    #[test]
    fn partners_derive_the_same_slots() {
        let magic = [0x0a, 0x03, 0xcf, 0x40];
        let (p, q) = (identity(1), identity(2));
        let p_toward_q = p.slot_toward(&q.key(), magic).unwrap();
        let q_toward_p = q.slot_toward(&p.key(), magic).unwrap();
        assert_eq!(q.partner_slot(&p.key(), magic).unwrap(), p_toward_q);
        assert_eq!(p.partner_slot(&q.key(), magic).unwrap(), q_toward_p);
        assert_ne!(p_toward_q, q_toward_p);
        // another network, other slots
        assert_ne!(
            p.slot_toward(&q.key(), [0xf9, 0xbe, 0xb4, 0xd9]).unwrap(),
            p_toward_q
        );
        // a third node shares no slot with them
        let r = identity(3);
        assert_ne!(r.slot_toward(&q.key(), magic).unwrap(), p_toward_q);
        // exactly one of the two asks
        assert_ne!(p.requests(&q.key()), q.requests(&p.key()));
        assert!(p.slot_toward(&[0xff; 32], magic).is_none());
    }

    #[test]
    fn punchauth_binds_key_session_and_role() {
        let p = identity(1);
        let session = [7; 32];
        let auth = p.auth(&session, PunchRole::Initiator);
        assert!(auth.proves(&p.key(), &session, PunchRole::Initiator));
        assert!(!auth.proves(&p.key(), &session, PunchRole::Responder));
        assert!(!auth.proves(&p.key(), &[8; 32], PunchRole::Initiator));
        assert!(!auth.proves(&identity(2).key(), &session, PunchRole::Initiator));
        let decoded = PunchAuth::decode(&payload(auth.message(), PUNCHAUTH)).unwrap();
        assert_eq!(decoded, auth);
        let mut forged = auth.clone();
        forged.signature[0] ^= 1;
        assert!(!forged.proves(&p.key(), &session, PunchRole::Initiator));
    }

    #[test]
    fn messages_round_trip_in_the_bridges_encoding() {
        let registration = PunchReg {
            slots: vec![[1; 32], [2; 32]],
            local: Some("192.168.1.20:50123".parse().unwrap()),
        };
        let bytes = payload(registration.message(), PUNCHREG);
        assert_eq!(PunchReg::decode(&bytes).unwrap(), registration);

        let request = Rendezvous {
            nonce: 7,
            slot: [3; 32],
            local: None,
        };
        let bytes = payload(request.message(), RENDEZVOUS);
        assert_eq!(Rendezvous::decode(&bytes).unwrap(), request);

        // castor's test vector: 203.0.113.24:8335, no local address
        let punch = Punch {
            nonce: 1,
            slot: [0; 32],
            role: PunchRole::Initiator,
            peer: "203.0.113.24:8335".parse().unwrap(),
            peer_local: None,
        };
        let bytes = payload(punch.message(), PUNCH);
        assert_eq!(&bytes[41..], &[1, 4, 203, 0, 113, 24, 0x20, 0x8f, 0]);
        assert_eq!(Punch::decode(&bytes).unwrap(), punch);
        let mapped = Punch {
            peer: "[::ffff:203.0.113.24]:8335".parse().unwrap(),
            peer_local: Some("[2001:db8::1]:40000".parse().unwrap()),
            ..punch
        };
        let decoded = Punch::decode(&payload(mapped.message(), PUNCH)).unwrap();
        assert_eq!(decoded.peer, "203.0.113.24:8335".parse().unwrap());
        assert_eq!(decoded.peer_local, mapped.peer_local);

        let fail = PunchFail {
            nonce: 9,
            reason: FailReason::UnknownSlot,
        };
        let bytes = payload(fail.message(), PUNCHFAIL);
        assert_eq!(bytes, [9, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(PunchFail::decode(&bytes).unwrap(), fail);

        assert!(PunchReg::decode(&[17]).is_err());
        assert!(PunchReg::decode(&[0, 1, 4, 32]).is_err());
        assert!(PunchReg::decode(&[0, 1, 1, 4, 10, 0, 0, 1, 0, 0]).is_err());
        assert!(PunchAuth::decode(&[0; 95]).is_err());
    }
}
