//! Stops an Android build with a Rust version whose `std::fs::File::lock` compiles there but always fails: every
//! operation on a vault file would then return an I/O error at run time. Other targets need only `rust-version`.

use std::process::Command;

const ANDROID_MIN_MINOR: u32 = 98;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // The target, not the host: a build script is compiled for the host.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("android") {
        return;
    }
    // A version that cannot be read is let through: this check is a help, not a gate.
    if rustc_version().is_some_and(|v| v < (1, ANDROID_MIN_MINOR)) {
        println!(
            "cargo::error=duress-core needs Rust 1.{ANDROID_MIN_MINOR} or newer for Android: older versions cannot \
             lock files there"
        );
    }
}

/// `(major, minor)` of the compiler Cargo uses, from `rustc 1.98.0 (…)`.
fn rustc_version() -> Option<(u32, u32)> {
    let out = Command::new(std::env::var_os("RUSTC")?).arg("--version").output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let mut parts = text.split_whitespace().nth(1)?.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}
