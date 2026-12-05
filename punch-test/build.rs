//! The linker scripts (the memory map is embassy-stm32's, its `memory-x` feature), and the
//! settings read at build time.

fn main() {
    println!("cargo:rustc-link-arg-bins=--nmagic");
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!("cargo:rustc-link-arg-bins=-Tdefmt.x");
    for var in [
        "PUNCH_COORDINATOR",
        "PUNCH_COORDINATOR_KEY",
        "PUNCH_ENROLLMENT",
        "PUNCH_SECRET",
        "PUNCH_PARTNER",
        "PUNCH_NETWORK",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }
}
