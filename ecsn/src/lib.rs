//! Embedded Compact State Node: a Utreexo compact state node over `floresta-chain`, `no_std`
//! with `alloc`, talking to its peers over any `embedded-io-async` byte stream.
//!
//! - [`p2p`]: the Bitcoin P2P messages the node uses, with BIP 183's `getuproof`, `uproof` and
//!   `utreexotx`, and their framing.
//! - [`addrbook`]: the peers the node knows of, and the DNS seeds.
//! - [`store`]: [`ChainStore`](floresta_chain::ChainStore)s in RAM, and on NOR [`flash`].
//! - [`node`]: the connections to a bridge and to ordinary peers, the header sync and the
//!   validation of each block with its Utreexo proof.
//! - [`mempool`]: unconfirmed transactions with their Utreexo proofs, checked as they come.
//! - [`scripts`]: the flags of the script interpreter, and the checks of a transaction's scripts
//!   by the function the node is given.
//! - [`sha512`]: SHA-512's compression unrolled by 8 rounds, for the accumulator's hashes on the
//!   board.
//! - [`sntp`]: the time of day from an SNTP server, for a board with no clock.
//! - [`punch`]: the keys of links between partners behind NATs: slots, `punchauth`.
//! - [`coordinator`]: a client of a hole-punching coordinator (a Cloudflare Worker, over a
//!   WebSocket with Noise), which links with partners by TCP hole punching, for the node or on
//!   its own.

#![no_std]

extern crate alloc;

pub mod addrbook;
pub mod coordinator;
pub mod flash;
pub mod mempool;
pub mod node;
pub mod p2p;
pub mod punch;
pub mod scripts;
pub mod sha512;
pub mod sntp;
pub mod store;
