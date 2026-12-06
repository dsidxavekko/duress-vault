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

/// A patch: every occurrence of `from` becomes `to`, and there must be at least one. `from` is matched ignoring
/// whitespace: uniffi-dart formats its output only when `dart` is on the PATH (otherwise each file is one long
/// line), so the same code can come out in either shape.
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
        from: "} finally { calloc.free(frameData); }",
        to: "} finally {\n    frameData.asTypedList(length).fillRange(0, length, 0);\n    calloc.free(frameData);\n  }",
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
        let found = find_ignoring_whitespace(&src, p.from);
        anyhow::ensure!(
            !found.is_empty(),
            "{path}: generated code changed, cannot apply the wiping patch for {:?}",
            p.from
        );
        let mut patched = String::with_capacity(src.len() + found.len() * p.to.len());
        let mut at = 0;
        for (a, b) in found {
            patched.push_str(&src[at..a]);
            patched.push_str(p.to);
            at = b;
        }
        patched.push_str(&src[at..]);
        std::fs::write(&path, patched)?;
    }
    Ok(())
}

/// Non-overlapping byte ranges of `text` that equal `pattern` once all whitespace is ignored, each starting at a
/// token boundary.
fn find_ignoring_whitespace(text: &str, pattern: &str) -> Vec<(usize, usize)> {
    let pat: Vec<u8> = pattern.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let t = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if t[i] == pat[0] && (i == 0 || !word(t[i - 1]) || !word(pat[0])) {
            let (mut j, mut k) = (i, 0);
            while k < pat.len() && j < t.len() {
                if t[j].is_ascii_whitespace() {
                    j += 1;
                } else if t[j] == pat[k] {
                    j += 1;
                    k += 1;
                } else {
                    break;
                }
            }
            if k == pat.len() {
                out.push((i, j));
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::find_ignoring_whitespace as find;

    #[test]
    fn matches_formatted_and_unformatted_code() {
        let formatted = "  } finally {\n    calloc.free(frameData);\n  }";
        let one_line = "x; } finally { calloc.free(frameData); } y";
        assert_eq!(find(formatted, "} finally { calloc.free(frameData); }"), vec![(2, formatted.len())]);
        assert_eq!(find(one_line, "} finally { calloc.free(frameData); }").len(), 1);
        assert_eq!(
            find("a return toRustBuffer(buf); b return toRustBuffer(buf);", "return toRustBuffer(buf);").len(),
            2
        );
        assert!(find("xreturn toRustBuffer(buf);", "return toRustBuffer(buf);").is_empty());
        assert!(find("calloc.free(other);", "calloc.free(frameData);").is_empty());
    }
}
