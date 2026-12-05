//! Links between partners behind NATs, punched through with the help of a hole-punching
//! coordinator ([`crate::coordinator`]).
//!
//! Each node has a key (BIP 340) and knows its partners' keys. Two partners derive *slots* from
//! their keys (ECDH): each registers its slot toward the other at the coordinator, and the one
//! whose key sorts first asks for the other's. The coordinator then tells both where the other
//! is and when to punch. On the punched connection the requester starts the v2 handshake
//! (BIP 324), and each side proves its key first (`punchauth`, a signature of the session ID):
//! the coordinator cannot pair a node with anyone else, and it never sees a node's key.
//!
//! A node's key to the coordinator (Noise, X25519) comes from its node key
//! ([`Identity::noise_secret`]), so that it has one secret only; the network's owner enrolls its
//! public half.

use alloc::vec::Vec;

use bitcoin::consensus::encode::{self, Decodable};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use secp256k1::ecdh::shared_secret_point;
use secp256k1::schnorr::Signature;
use secp256k1::{Keypair, Parity, Secp256k1, XOnlyPublicKey};

use crate::coordinator::Coordinator;
use crate::p2p::{command, Message};

/// The most slots registered at the coordinator: its limit.
pub const MAX_SLOTS: usize = 16;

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

    /// Our static secret toward the coordinator (X25519), from our secret key.
    pub fn noise_secret(&self) -> [u8; 32] {
        tagged_hash(
            "rendezvous/noise",
            &[&self.keypair.secret_key().secret_bytes()],
        )
    }

    /// Our public key toward the coordinator, which the network's owner enrolls.
    pub fn noise_key(&self) -> [u8; 32] {
        hpc_protocol::noise::public_key(&self.noise_secret())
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

fn get<T: Decodable>(r: &mut &[u8]) -> Result<T, encode::Error> {
    T::consensus_decode(r)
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

/// A node's key, its partners' keys, and the coordinator it links with them through.
#[derive(Clone)]
pub struct Partners {
    pub identity: Identity,
    pub keys: Vec<Key>,
    pub coordinator: Coordinator,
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
    use super::*;

    fn identity(byte: u8) -> Identity {
        Identity::from_secret(&[byte; 32]).unwrap()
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
        let Message::Other { command, payload } = auth.message() else {
            panic!("not a long command");
        };
        assert_eq!(command, PUNCHAUTH);
        let decoded = PunchAuth::decode(&payload).unwrap();
        assert_eq!(decoded, auth);
        let mut forged = auth.clone();
        forged.signature[0] ^= 1;
        assert!(!forged.proves(&p.key(), &session, PunchRole::Initiator));
    }

    #[test]
    fn the_noise_key_comes_from_the_node_key() {
        let (p, q) = (identity(1), identity(2));
        assert_eq!(p.noise_secret(), identity(1).noise_secret());
        assert_ne!(p.noise_secret(), q.noise_secret());
        assert_eq!(
            p.noise_key(),
            hpc_protocol::noise::public_key(&p.noise_secret())
        );
        assert!(PunchAuth::decode(&[0; 95]).is_err());
    }
}
