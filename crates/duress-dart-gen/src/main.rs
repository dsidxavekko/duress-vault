//! `cargo run -p duress-dart-gen -- <path to libduress_ffi.{dylib,so}> <out dir>`
//!
//! Generates the Dart bindings with uniffi-dart, then zeroes the scratch copies the generated code makes of
//! arguments on their way to Rust (see [`wipe_scratch`]).

use camino::{Utf8Path, Utf8PathBuf};

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(lib), Some(out)) = (args.next(), args.next()) else {
        anyhow::bail!("usage: duress-dart-gen <libduress_ffi> <out-dir>");
    };
    let lib = Utf8PathBuf::from(lib);
    let out = Utf8PathBuf::from(out);
    let config = Utf8PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../duress-ffi/uniffi.toml"));
    std::fs::create_dir_all(&out)?;
    // Library mode: the interface comes from the proc-macro metadata embedded in the library.
    uniffi_dart::gen::generate_dart_bindings(&config, Some(&config), Some(&out), &lib, true)?;
    wipe_scratch(&out)
}

/// A patch: every occurrence of `from` becomes `to`, and there must be at least one.
struct Patch {
    file: &'static str,
    from: &'static str,
    to: &'static str,
}

const PATCHES: &[Patch] = &[
    // The native copy of every argument buffer (PINs, `secret`, `settings`, the device secret): Rust copies it into
    // its own RustBuffer, then this block goes back to the C heap.
    Patch {
        file: "uniffi_runtime.dart",
        from: "  } finally {\n    calloc.free(frameData);\n  }",
        to: "  } finally {\n    frameData.asTypedList(length).fillRange(0, length, 0);\n    calloc.free(frameData);\n  }",
    },
    // The Dart buffer each record, sequence or byte-array argument is serialized into before that copy.
    Patch {
        file: "duress_ffi.dart",
        from: "return toRustBuffer(buf);",
        to: "try {\n      return toRustBuffer(buf);\n    } finally {\n      buf.fillRange(0, buf.length, 0);\n    }",
    },
];

/// Zeroes the scratch buffers the generated Dart code fills with arguments before handing them to Rust. On the
/// Rust side the zeroing allocator wipes the copies (`duress-ffi`'s `wipe_alloc`), but these two belong to the Dart
/// side: the native block from `calloc` would otherwise go back to the C heap intact, out of the app's reach. Fails
/// if uniffi-dart no longer generates the expected code, so a generator update cannot drop the wiping silently.
fn wipe_scratch(out: &Utf8Path) -> anyhow::Result<()> {
    for p in PATCHES {
        let path = out.join(p.file);
        let src = std::fs::read_to_string(&path)?;
        let n = src.matches(p.from).count();
        anyhow::ensure!(n > 0, "{path}: generated code changed, cannot apply the wiping patch for {:?}", p.from);
        std::fs::write(&path, src.replace(p.from, p.to))?;
    }
    Ok(())
}
