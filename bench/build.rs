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
    let scripts = env::var_os("CARGO_FEATURE_SCRIPTS").is_some();
    if scripts {
        // both flash banks: the script interpreter does not fit beside the rest in one
        memory = memory.replace("LENGTH = 1024K", "LENGTH = 2048K");
    }
    if env::var_os("CARGO_FEATURE_DTCM_STACK").is_some() {
        memory.push_str(
            "\n_stack_start = ORIGIN(DTCM) + LENGTH(DTCM);\n_stack_end = ORIGIN(DTCM);\n",
        );
    }
    fs::write(out.join("memory.x"), memory).expect("memory.x");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg-bins=--nmagic");
    if scripts {
        println!("cargo:rerun-if-changed=cxx.x");
        println!("cargo:rerun-if-changed=link-cxx.x");
        fs::copy("cxx.x", out.join("cxx.x")).expect("cxx.x");
        fs::copy("link-cxx.x", out.join("link-cxx.x")).expect("link-cxx.x");
        println!("cargo:rustc-link-arg-bins=-Tcxx.x");
        // cortex-m-rt's link.x keeping the exception tables
        println!("cargo:rustc-link-arg-bins=-Tlink-cxx.x");
        // the exception tables' references to type information: PC-relative, as bare-metal
        // libsupc++ reads them
        println!("cargo:rustc-link-arg-bins=--target2=rel");
        cxx_runtime();
        fs::write(out.join("scripts.bin"), signed_transactions()).expect("scripts.bin");
    } else {
        println!("cargo:rustc-link-arg-bins=-Tlink.x");
    }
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

/// Arm's C++ runtime and newlib, for the script interpreter: the directories of arm-none-eabi-g++'s
/// libraries for the Cortex-M7 with its double-precision FPU.
fn cxx_runtime() {
    println!("cargo:rerun-if-env-changed=CXX_thumbv7em_none_eabihf");
    let cxx = env::var("CXX_thumbv7em_none_eabihf").unwrap_or_else(|_| "arm-none-eabi-g++".into());
    let flags = [
        "-mcpu=cortex-m7",
        "-mthumb",
        "-mfpu=fpv5-d16",
        "-mfloat-abi=hard",
    ];
    let dir_of = |query: &str| {
        let output = std::process::Command::new(&cxx)
            .args(flags)
            .arg(query)
            .output()
            .unwrap_or_else(|e| panic!("{cxx}: {e} (the `scripts` feature needs it)"));
        let path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
        assert!(path.is_absolute(), "{cxx} {query}: not found");
        path.parent().expect("a directory").to_owned()
    };
    println!(
        "cargo:rustc-link-search=native={}",
        dir_of("-print-file-name=libstdc++_nano.a").display()
    );
    println!(
        "cargo:rustc-link-search=native={}",
        dir_of("-print-libgcc-file-name").display()
    );
    for lib in ["stdc++_nano", "supc++_nano", "c_nano", "m", "gcc"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
}

/// Transactions whose scripts are checked, signed here: one spending `INPUTS` P2WPKH outputs
/// (ECDSA), one spending `INPUTS` P2TR outputs by their key (Schnorr). Each is its kind (0 or 1,
/// u32), its serialization (u32 length, then the bytes) and the outputs it spends (u32 count,
/// then each value (u64) and script (u32 length, then the bytes)), after their count (u32).
fn signed_transactions() -> Vec<u8> {
    use bitcoin::absolute::LockTime;
    use bitcoin::consensus::encode::serialize;
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::key::{CompressedPublicKey, Keypair, TapTweak};
    use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

    const INPUTS: u32 = 10;
    let secp = Secp256k1::new();
    let secret = |i: u32| {
        SecretKey::from_slice(&sha256::Hash::hash(&i.to_le_bytes()).to_byte_array())
            .expect("a secret key")
    };
    let unsigned = |kind: u8| Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: (0..INPUTS)
            .map(|i| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array(
                        sha256::Hash::hash(&[kind, i as u8]).to_byte_array(),
                    ),
                    vout: i,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: ScriptBuf::from(vec![0x6a]),
        }],
    };

    // P2WPKH, ECDSA
    let keys: Vec<SecretKey> = (0..INPUTS).map(secret).collect();
    let wpkh_spent: Vec<TxOut> = keys
        .iter()
        .map(|k| TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::new_p2wpkh(
                &CompressedPublicKey(k.public_key(&secp)).wpubkey_hash(),
            ),
        })
        .collect();
    let mut wpkh = unsigned(0);
    let mut cache = SighashCache::new(wpkh.clone());
    for (i, key) in keys.iter().enumerate() {
        let sighash = cache
            .p2wpkh_signature_hash(
                i,
                &wpkh_spent[i].script_pubkey,
                wpkh_spent[i].value,
                EcdsaSighashType::All,
            )
            .expect("a sighash");
        let signature = bitcoin::ecdsa::Signature {
            signature: secp.sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), key),
            sighash_type: EcdsaSighashType::All,
        };
        wpkh.input[i].witness = Witness::p2wpkh(&signature, &key.public_key(&secp));
    }

    // P2TR by the key, Schnorr
    let keypairs: Vec<Keypair> = (0..INPUTS)
        .map(|i| Keypair::from_secret_key(&secp, &secret(100 + i)))
        .collect();
    let tr_spent: Vec<TxOut> = keypairs
        .iter()
        .map(|kp| TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::new_p2tr(&secp, kp.x_only_public_key().0, None),
        })
        .collect();
    let mut tr = unsigned(1);
    let mut cache = SighashCache::new(tr.clone());
    for (i, keypair) in keypairs.iter().enumerate() {
        let sighash = cache
            .taproot_key_spend_signature_hash(i, &Prevouts::All(&tr_spent), TapSighashType::Default)
            .expect("a sighash");
        let tweaked = keypair.tap_tweak(&secp, None).to_keypair();
        let signature =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &tweaked);
        tr.input[i].witness = Witness::from_slice(&[signature.as_ref()]);
    }

    let mut file = Vec::new();
    file.extend_from_slice(&2u32.to_le_bytes());
    for (kind, tx, spent) in [(0u32, &wpkh, &wpkh_spent), (1, &tr, &tr_spent)] {
        file.extend_from_slice(&kind.to_le_bytes());
        let bytes = serialize(tx);
        file.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        file.extend_from_slice(&bytes);
        file.extend_from_slice(&(spent.len() as u32).to_le_bytes());
        for out in spent.iter() {
            file.extend_from_slice(&out.value.to_sat().to_le_bytes());
            let script = out.script_pubkey.as_bytes();
            file.extend_from_slice(&(script.len() as u32).to_le_bytes());
            file.extend_from_slice(script);
        }
    }
    file
}
