//! The memory map (`memory.x` from `memory.x.in`, the stack at the end of the DTCM with the
//! `dtcm-stack` feature), the linker scripts, and the accumulator and proof the benchmarks check,
//! made here with rustreexo: an accumulator of `LEAVES` leaves, a proof of `TARGETS` of them, the
//! hashes of those and `ADDS` leaves to add, checked here, then written to `accumulator.bin` in
//! `OUT_DIR`:
//!
//! - the accumulator's leaves (u64) and roots (u32 count, then 32 bytes each);
//! - the proof's targets (u32 count, then u64 each) and hashes (u32 count, then 32 bytes each);
//! - the targets' hashes, in the order of the targets (u32 count, then 32 bytes each);
//! - the leaves to add (u32 count, then 32 bytes each).
//!
//! All integers little-endian.

use std::{env, fs, path::PathBuf};

use rustreexo::mem_forest::MemForest;
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;

const LEAVES: u64 = 1 << 16;
const TARGETS: usize = 300;
const ADDS: u64 = 500;

/// A leaf's hash: its index and a tag.
fn leaf(i: u64) -> BitcoinNodeHash {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&i.to_le_bytes());
    bytes[8..16].copy_from_slice(b"ecsnleaf");
    BitcoinNodeHash::Some(bytes)
}

fn bytes(hash: &BitcoinNodeHash) -> [u8; 32] {
    match hash {
        BitcoinNodeHash::Some(bytes) => *bytes,
        other => panic!("not a hash: {other:?}"),
    }
}

fn put_hashes(out: &mut Vec<u8>, hashes: &[BitcoinNodeHash]) {
    out.extend_from_slice(&(hashes.len() as u32).to_le_bytes());
    for hash in hashes {
        out.extend_from_slice(&bytes(hash));
    }
}

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=memory.x.in");
    // `memory.x` only in OUT_DIR: the linker would take one beside the manifest first
    let mut memory = fs::read_to_string("memory.x.in").expect("memory.x.in");
    if env::var_os("CARGO_FEATURE_DTCM_STACK").is_some() {
        memory.push_str(
            "\n_stack_start = ORIGIN(DTCM) + LENGTH(DTCM);\n_stack_end = ORIGIN(DTCM);\n",
        );
    }
    fs::write(out.join("memory.x"), memory).expect("memory.x");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg-bins=--nmagic");
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!("cargo:rustc-link-arg-bins=-Tdefmt.x");

    let leaves: Vec<_> = (0..LEAVES).map(leaf).collect();
    let mut forest = MemForest::new();
    forest.modify(&leaves, &[]).expect("the forest");
    let stump = Stump::new()
        .modify(&leaves, &[], &Proof::default())
        .expect("the stump");

    // distinct targets drawn by a small xorshift
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut picked = std::collections::BTreeSet::new();
    while picked.len() < TARGETS {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        picked.insert(seed % LEAVES);
    }
    let wanted: Vec<_> = picked.iter().map(|i| leaves[*i as usize]).collect();
    let proof = forest.prove(&wanted).expect("the proof");
    // a leaf's position is its index in an accumulator that only grew
    let dels: Vec<_> = proof.targets.iter().map(|t| leaves[*t as usize]).collect();
    let adds: Vec<_> = (LEAVES..LEAVES + ADDS).map(leaf).collect();
    assert!(stump.verify(&proof, &dels).expect("verify"), "the proof");
    stump
        .modify(&adds, &dels, &proof)
        .expect("the modification");

    let mut file = Vec::new();
    file.extend_from_slice(&stump.leaves.to_le_bytes());
    put_hashes(&mut file, &stump.roots);
    file.extend_from_slice(&(proof.targets.len() as u32).to_le_bytes());
    for target in &proof.targets {
        file.extend_from_slice(&target.to_le_bytes());
    }
    put_hashes(&mut file, &proof.hashes);
    put_hashes(&mut file, &dels);
    put_hashes(&mut file, &adds);
    fs::write(out.join("accumulator.bin"), file).expect("accumulator.bin");
}
