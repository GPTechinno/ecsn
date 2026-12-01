//! Prints the Utreexo proof a bridge serves for one block: `uproof <host:port> <block hash>`.

use std::str::FromStr;

use bitcoin::{BlockHash, Network};
use ecsn::p2p::{services, Connection, GetUtreexoProof, Message, NetAddress, Version};
use embedded_io_adapters::tokio_1::FromTokio;
use tokio::net::TcpStream;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let peer = args.next().expect("host:port");
    let hash = BlockHash::from_str(&args.next().expect("block hash")).expect("a block hash");

    let stream = TcpStream::connect(&peer).await.expect("connect");
    let mut conn = Connection::new(FromTokio::new(stream), Network::Bitcoin);
    conn.send(&Message::Version(Version {
        version: 70016,
        services: services::WITNESS,
        timestamp: 0,
        receiver: NetAddress::default(),
        sender: NetAddress::default(),
        nonce: 1,
        user_agent: "/uproof/".into(),
        start_height: 0,
        relay: false,
    }))
    .await
    .expect("send version");
    loop {
        match conn.recv().await.expect("recv") {
            Message::Version(v) => {
                eprintln!("{} {:#x} {}", v.user_agent, v.services, v.start_height);
                conn.send(&Message::Verack).await.expect("send verack");
            }
            Message::Verack => break,
            Message::Ping(n) => conn.send(&Message::Pong(n)).await.expect("pong"),
            _ => {}
        }
    }
    conn.send(&Message::GetUtreexoProof(GetUtreexoProof::all(hash)))
        .await
        .expect("send getuproof");
    loop {
        match conn.recv().await.expect("recv") {
            Message::UtreexoProof(p) => {
                println!("block {}", p.block_hash);
                println!(
                    "targets {} hashes {} leaves {}",
                    p.targets.len(),
                    p.proof_hashes.len(),
                    p.leaf_data.len()
                );
                for t in &p.targets {
                    println!("target {t}");
                }
                for h in &p.proof_hashes {
                    println!("hash {h}");
                }
                for l in &p.leaf_data {
                    println!("leaf {l:?}");
                }
                return;
            }
            Message::Ping(n) => conn.send(&Message::Pong(n)).await.expect("pong"),
            Message::NotFound(inv) => panic!("notfound {inv:?}"),
            _ => {}
        }
    }
}
