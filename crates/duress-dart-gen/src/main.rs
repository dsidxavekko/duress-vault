//! `cargo run -p duress-dart-gen -- <path to libduress_ffi.{dylib,so}> <out dir>`
//!
//! Generates the Dart bindings with uniffi-dart, then patches the output: restores the string interpolation that
//! uniffi-dart's templates lose (see [`fix_interpolation`]), runs the UniFFI contract-version and API checksum checks
//! before the first call into Rust (see [`INIT_PATCHES`]), keeps `checkStorage` on the isolate's thread (see
//! [`THREAD_PATCHES`]), keeps every handle and storage callback in its isolate (see [`ISOLATE_PATCHES`]), and zeroes
//! the scratch copies the generated code makes of arguments on their way to Rust (see [`wipe_scratch`]).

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
    for (file, holes) in INTERPOLATION_HOLES {
        let path = out.join(file);
        let src = std::fs::read_to_string(&path)?;
        let fixed = fix_interpolation(&src, holes).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
        std::fs::write(&path, fixed)?;
    }
    apply(&out, INIT_PATCHES, "the initialization patch")?;
    apply(&out, THREAD_PATCHES, "the storage-check patch")?;
    apply(&out, ISOLATE_PATCHES, "the isolate patch")?;
    wipe_scratch(&out)
}

/// The string-interpolation holes uniffi-dart's templates put into Dart string literals, per generated file.
///
/// uniffi-dart writes its Dart templates with genco's `quote!`, where a Rust string literal such as
/// `"bindings version $bindingsVersion"` becomes a *quoted string* token. genco's Dart backend escapes every `$` in
/// quoted strings (so that arbitrary text stays literal), which turns each intended interpolation into the literal
/// text `\$bindingsVersion`; genco interpolates only through its own `$[str](...)` syntax, which those templates do
/// not use. [`fix_interpolation`] undoes the escape for exactly these holes.
const INTERPOLATION_HOLES: &[(&str, &[&str])] = &[
    // `_checkApiVersion`: the contract-version mismatch message.
    ("duress_ffi.dart", &["bindingsVersion", "scaffoldingVersion"]),
    // `checkCallStatus`, `RustBuffer.toString`, `uniffiRustCallAsync`.
    ("uniffi_runtime.dart", &["{status.ref.code}", "capacity", "len", "data", "pollResult"]),
];

/// Turns each escaped `\$hole` / `\${expr}` in `src` back into an interpolation when the hole is listed in `holes`.
///
/// A `$` counts as escaped only after an odd number of backslashes (`\\$x` is a literal backslash followed by a real
/// interpolation, and stays as it is). An escaped `$` that does not start a hole (followed by a digit, a space, a
/// quote, ...) is a genuine literal dollar sign and stays escaped. An escaped `$` that does start a hole but is not
/// listed is an error, as is a listed hole that does not occur: either means uniffi-dart's output changed and a
/// person has to decide whether that text was meant to interpolate.
fn fix_interpolation(src: &str, holes: &[&str]) -> anyhow::Result<String> {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut used = vec![false; holes.len()];
    let (mut i, mut copied) = (0, 0);
    while i < b.len() {
        if b[i] != b'\\' {
            i += 1;
            continue;
        }
        let run = b[i..].iter().take_while(|&&c| c == b'\\').count();
        let dollar = i + run;
        if run % 2 == 0 || b.get(dollar) != Some(&b'$') {
            i = dollar;
            continue;
        }
        let rest = &src[dollar + 1..];
        let hole = if rest.starts_with('{') {
            let mut depth = 0;
            let end = rest.char_indices().find_map(|(k, c)| {
                match c {
                    '{' => depth += 1,
                    '}' => depth -= 1,
                    _ => {}
                }
                (depth == 0).then_some(k + 1)
            });
            Some(&rest[..end.ok_or_else(|| anyhow::anyhow!("unterminated `\\${{` at byte {dollar}"))?])
        } else if rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
            Some(&rest[..end])
        } else {
            None
        };
        if let Some(hole) = hole {
            let k = holes.iter().position(|h| *h == hole).ok_or_else(|| {
                anyhow::anyhow!(
                    "generated code changed: escaped `\\${hole}` at byte {dollar} is not a known interpolation \
                     hole; check whether uniffi-dart meant to interpolate it and update INTERPOLATION_HOLES"
                )
            })?;
            used[k] = true;
            // Drop the backslash that escapes the `$`, keep any escaped backslashes before it.
            out.push_str(&src[copied..dollar - 1]);
            copied = dollar;
        }
        i = dollar + 1;
    }
    out.push_str(&src[copied..]);
    if let Some(k) = used.iter().position(|u| !u) {
        anyhow::bail!("generated code changed: interpolation hole `{}` not found", holes[k]);
    }
    Ok(out)
}

/// A patch: every occurrence of `from` becomes `to`, and there must be at least one. `from` is matched ignoring
/// whitespace: uniffi-dart formats its output only when `dart` is on the PATH (otherwise each file is one long
/// line), so the same code can come out in either shape.
struct Patch {
    file: &'static str,
    from: &'static str,
    to: &'static str,
}

/// Put in front of the generated `FfiConverterString`, which the patches below make use them.
const UTF8_HELPERS: &str = r"/// Number of bytes [uniffiWriteUtf8] writes for [value].
int uniffiUtf8Length(String value) {
  var length = 0;
  for (final rune in value.runes) {
    length += rune < 0x80 ? 1 : rune < 0x800 ? 2 : rune < 0x10000 ? 3 : 4;
  }
  return length;
}

/// Writes the UTF-8 form of [value] to the start of [out] and returns its length, without any buffer in between. The
/// bytes are those of the SDK's UTF-8 encoder: an unpaired surrogate becomes U+FFFD.
int uniffiWriteUtf8(String value, Uint8List out) {
  var at = 0;
  for (var rune in value.runes) {
    if (rune < 0x80) {
      out[at++] = rune;
      continue;
    }
    if (rune >= 0xD800 && rune <= 0xDFFF) rune = 0xFFFD;
    final tail = rune < 0x800 ? 1 : rune < 0x10000 ? 2 : 3;
    out[at++] = const [0, 0xC0, 0xE0, 0xF0][tail] | (rune >> (6 * tail));
    for (var shift = 6 * (tail - 1); shift >= 0; shift -= 6) {
      out[at++] = 0x80 | ((rune >> shift) & 0x3F);
    }
  }
  return at;
}

class FfiConverterString {";

const PATCHES: &[Patch] = &[
    // The native copy of every argument buffer (PINs, `secret`, `settings`, the device secret): Rust copies it into
    // its own RustBuffer, then this block goes back to the C heap.
    Patch {
        file: "uniffi_runtime.dart",
        from: "} finally { calloc.free(frameData); }",
        to: "} finally {\n    frameData.asTypedList(length).fillRange(0, length, 0);\n    calloc.free(frameData);\n  }",
    },
    // UTF-8 of a `String` (blob names, file paths, fields of records and sequences). The SDK encoder works in a buffer
    // of its own, three bytes per code unit, and returns a copy of its used part: wiping the result would leave the
    // other copy. These helpers write straight into a buffer that is wiped, with the SDK's result (U+FFFD for an
    // unpaired surrogate).
    Patch { file: "uniffi_runtime.dart", from: "class FfiConverterString {", to: UTF8_HELPERS },
    Patch {
        file: "uniffi_runtime.dart",
        from: "return toRustBuffer(Utf8Encoder().convert(value));",
        to: "final bytes = Uint8List(uniffiUtf8Length(value));\n    try {\n      uniffiWriteUtf8(value, bytes);\n      return toRustBuffer(bytes);\n    } finally {\n      bytes.fillRange(0, bytes.length, 0);\n    }",
    },
    Patch {
        file: "uniffi_runtime.dart",
        from: "return utf8.encoder.convert(value).length + 4;",
        to: "return uniffiUtf8Length(value) + 4;",
    },
    // `buf` is a view of the argument buffer, which `wipe_lowering` zeroes.
    Patch {
        file: "uniffi_runtime.dart",
        from: "final list = utf8.encoder.convert(value); buf.buffer.asByteData(buf.offsetInBytes).setInt32(0, list.length); buf.setAll(4, list); return list.length + 4;",
        to: "final length = uniffiWriteUtf8(value, Uint8List.sublistView(buf, 4));\n    buf.buffer.asByteData(buf.offsetInBytes).setInt32(0, length);\n    return length + 4;",
    },
];

/// uniffi-dart generates `ensureInitialized()` (UniFFI contract version and per-function API checksums) but never
/// calls it and leaves that to the app. The Kotlin bindings run the same checks on their own when the library is
/// first bound, so a native library built from another revision fails with a clear error instead of being called
/// through a mismatched ABI. These patches do the same in Dart: `ensureInitialized()` runs the checks once per
/// isolate (a failure is not remembered, so every later call fails again), and the two functions every call into
/// Rust goes through (`rustCall`, `rustCallWithLifter`: constructors, methods, functions, buffer management,
/// callback registration) call it first. The checks call the native checksum functions directly, not through
/// `rustCall`, so they do not recurse.
const INIT_PATCHES: &[Patch] = &[
    Patch {
        file: "duress_ffi.dart",
        from: "void ensureInitialized() { _checkApiVersion(); _checkApiChecksums(); }",
        to: "bool _uniffiInitialized = false;\n\n/// Checks that the native library matches these bindings (UniFFI contract version and API checksums). Runs\n/// on its own before the first call into Rust; once the checks have passed, further calls do nothing.\nvoid ensureInitialized() {\n  if (_uniffiInitialized) return;\n  _checkApiVersion();\n  _checkApiChecksums();\n  _uniffiInitialized = true;\n}",
    },
    // A library cycle, which Dart allows: `duress_ffi.dart` already imports and re-exports the runtime.
    Patch {
        file: "uniffi_runtime.dart",
        from: "import \"package:ffi/ffi.dart\";",
        to: "import \"package:ffi/ffi.dart\";\n\nimport \"duress_ffi.dart\" show ensureInitialized, uniffiEnterIsolate;",
    },
    Patch {
        file: "uniffi_runtime.dart",
        from: "final status = calloc<RustCallStatus>(); try { final result = callback(status);",
        to: "ensureInitialized();\n  uniffiEnterIsolate();\n  final status = calloc<RustCallStatus>();\n  try {\n    final result = callback(status);",
    },
    Patch {
        file: "uniffi_runtime.dart",
        from: "final status = calloc<RustCallStatus>(); try { final rawResult = ffiCall(status);",
        to: "ensureInitialized();\n  uniffiEnterIsolate();\n  final status = calloc<RustCallStatus>();\n  try {\n    final rawResult = ffiCall(status);",
    },
];

/// `checkStorage(threads: true)` calls the app's `VaultStorage` from other threads, and a Dart callback called
/// outside its isolate's thread aborts the whole process. The Dart API therefore has no `threads` parameter and
/// always passes `false`; Kotlin and Swift keep it.
const THREAD_PATCHES: &[Patch] = &[Patch {
    file: "duress_ffi.dart",
    from: "required String? lockPath, required bool threads, }) {",
    to: "required String? lockPath,\n}) {\n  // Dart callbacks must run on the isolate's own thread (see duress-dart-gen).\n  const threads = false;",
}];

/// Dart callbacks and native handles belong to one isolate. UniFFI's callback table is shared by the whole process, so
/// a second isolate with its own `VaultStorage` would replace the first one's callbacks, and the next call into the
/// first storage would abort the process. Here every isolate gets a number, its storage handles carry it, its table
/// goes to the router in `duress-ffi` (`dart_isolates.rs`) instead of UniFFI, and every call into Rust says first
/// which isolate it comes from.
///
/// `Finalizable` makes the runtime refuse to send a `Vault`, `Session` or `Admin` to another isolate: the copy would
/// share the native object, which the first isolate frees as soon as it collects its own.
const ISOLATE_PATCHES: &[Patch] = &[
    Patch {
        file: "duress_ffi.dart",
        from: "bool _uniffiInitialized = false;",
        to: "@Native<Uint32 Function()>(assetId: _uniffiAssetId)\nexternal int duress_ffi_dart_new_isolate();\n\n@Native<Void Function(Uint32, Pointer<UniffiVTableCallbackInterfaceVaultStorage>)>(\n  assetId: _uniffiAssetId,\n)\nexternal void duress_ffi_dart_enter(\n  int isolate,\n  Pointer<UniffiVTableCallbackInterfaceVaultStorage> callbacks,\n);\n\nfinal int _uniffiIsolate = duress_ffi_dart_new_isolate();\nPointer<UniffiVTableCallbackInterfaceVaultStorage> _uniffiCallbacks = nullptr;\n\n/// Tells the native library which isolate the next call comes from. Runs on its own before every call into Rust.\nvoid uniffiEnterIsolate() {\n  duress_ffi_dart_enter(_uniffiIsolate, _uniffiCallbacks);\n}\n\nbool _uniffiInitialized = false;",
    },
    Patch {
        file: "duress_ffi.dart",
        from: "rustCall((status) { uniffi_duress_ffi_fn_init_callback_vtable_vaultstorage(vaultStorageVTable); checkCallStatus(NullRustCallStatusErrorHandler(), status); });",
        to: "_uniffiCallbacks = vaultStorageVTable;\n  uniffiEnterIsolate();",
    },
    Patch {
        file: "duress_ffi.dart",
        from: "static final _handleMap = UniffiHandleMap<VaultStorage>();",
        to: "static final _handleMap = UniffiHandleMap<VaultStorage>(\n    _uniffiIsolate << 32,\n  );",
    },
    Patch {
        file: "uniffi_runtime.dart",
        from: "final Map<int, T> _map = {}; int _counter = 1;",
        to: "final Map<int, T> _map = {};\n  int _counter;\n  UniffiHandleMap([int base = 0]) : _counter = base + 1;",
    },
    // `dispose()` calls Rust without `rustCall`.
    Patch {
        file: "duress_ffi.dart",
        from: "final status = calloc<RustCallStatus>(); _uniffiDisposed = true;",
        to: "uniffiEnterIsolate();\n    final status = calloc<RustCallStatus>();\n    _uniffiDisposed = true;",
    },
    Patch {
        file: "duress_ffi.dart",
        from: "class Admin implements AdminInterface {",
        to: "class Admin implements AdminInterface, Finalizable {",
    },
    Patch {
        file: "duress_ffi.dart",
        from: "class Session implements SessionInterface {",
        to: "class Session implements SessionInterface, Finalizable {",
    },
    Patch {
        file: "duress_ffi.dart",
        from: "class Vault implements VaultInterface {",
        to: "class Vault implements VaultInterface, Finalizable {",
    },
];

/// Zeroes the scratch buffers the generated Dart code fills with arguments before handing them to Rust. On the
/// Rust side the zeroing allocator wipes the copies (`duress-ffi`'s `wipe_alloc`), but these belong to the Dart
/// side: the native block from `calloc` would otherwise go back to the C heap intact, out of the app's reach. Fails
/// if uniffi-dart no longer generates the expected code, so a generator update cannot drop the wiping silently.
fn wipe_scratch(out: &Utf8Path) -> anyhow::Result<()> {
    apply(out, PATCHES, "the wiping patch")?;
    let path = out.join("duress_ffi.dart");
    let wiped = wipe_lowering(&std::fs::read_to_string(&path)?).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    Ok(std::fs::write(&path, wiped)?)
}

/// Zeroes the Dart buffer that each record, sequence or byte-array argument is serialized into before
/// `toRustBuffer` copies it. The `try` starts right after the buffer is made, not after it is filled: a field that
/// cannot be converted (a negative number for an unsigned one) throws while the fields before it, the device secret
/// among them, are already in the buffer.
fn wipe_lowering(src: &str) -> anyhow::Result<String> {
    let made = find_ignoring_whitespace(src, "final buf = Uint8List(");
    let returned = find_ignoring_whitespace(src, "return toRustBuffer(buf);");
    anyhow::ensure!(!returned.is_empty(), "generated code changed: no argument buffer is copied to Rust");
    let mut out = String::with_capacity(src.len() + returned.len() * 80);
    let mut at = 0;
    for (from, to) in returned {
        let start = made.iter().map(|m| m.1).rfind(|&end| end <= from && end > at);
        let filled = start.and_then(|s| src[s..from].find(';').map(|k| s + k + 1));
        let Some(filled) = filled.filter(|&f| !src[f..from].contains("static ")) else {
            anyhow::bail!("generated code changed: cannot find where the buffer copied at byte {from} is made");
        };
        out.push_str(&src[at..filled]);
        out.push_str("\n    try {");
        out.push_str(&src[filled..to]);
        out.push_str("\n    } finally {\n      buf.fillRange(0, buf.length, 0);\n    }");
        at = to;
    }
    out.push_str(&src[at..]);
    Ok(out)
}

/// Applies `patches` in order. Each must match at least once, so a uniffi-dart update cannot drop one silently.
fn apply(out: &Utf8Path, patches: &[Patch], what: &str) -> anyhow::Result<()> {
    for p in patches {
        let path = out.join(p.file);
        let src = std::fs::read_to_string(&path)?;
        let found = find_ignoring_whitespace(&src, p.from);
        anyhow::ensure!(!found.is_empty(), "{path}: generated code changed, cannot apply {what} for {:?}", p.from);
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
/// token boundary. A comma right before `)` is ignored too, in both: `dart format` adds and removes it.
fn find_ignoring_whitespace(text: &str, pattern: &str) -> Vec<(usize, usize)> {
    fn ignored(s: &[u8], i: usize) -> bool {
        let next = || s[i + 1..].iter().find(|c| !c.is_ascii_whitespace());
        s[i].is_ascii_whitespace() || (s[i] == b',' && next() == Some(&b')'))
    }
    let p = pattern.as_bytes();
    let pat: Vec<u8> = (0..p.len()).filter(|&i| !ignored(p, i)).map(|i| p[i]).collect();
    let t = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if t[i] == pat[0] && (i == 0 || !word(t[i - 1]) || !word(pat[0])) {
            let (mut j, mut k) = (i, 0);
            while k < pat.len() && j < t.len() {
                if ignored(t, j) {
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
    use camino::Utf8Path;

    use super::{
        apply, find_ignoring_whitespace as find, fix_interpolation, wipe_lowering, wipe_scratch, Patch, PATCHES,
    };

    #[test]
    fn argument_buffers_are_wiped_even_if_filling_them_throws() {
        let one = "static B lower(P v) { final buf = Uint8List(size(v)); write(v, buf); return toRustBuffer(buf); }";
        let wiped = wipe_lowering(&format!("{one} {one}")).unwrap();
        let order = ["Uint8List(size(v));", "try {", "write(v, buf);", "toRustBuffer(buf);", "finally", "fillRange"];
        let (first, second) = wiped.split_at(wiped.rfind("static").unwrap());
        for body in [first, second] {
            let at: Vec<_> = order.iter().map(|t| body.find(t).unwrap()).collect();
            assert!(at.is_sorted(), "{body}");
        }
        // Nothing to patch, or a buffer that comes from elsewhere: the generator stops.
        assert!(wipe_lowering("static B lower(P v) { return other(v); }").is_err());
        assert!(wipe_lowering("static B lower(B buf) { return toRustBuffer(buf); }").is_err());
        let elsewhere = "final buf = Uint8List(1); } static B lower(B buf) { return toRustBuffer(buf); }";
        assert!(wipe_lowering(elsewhere).is_err());
    }

    #[test]
    fn restores_interpolation_holes() {
        let holes = &["bindingsVersion", "scaffoldingVersion", "{status.ref.code}"];
        let src = r#"throw X("bindings \$bindingsVersion, scaffolding \$scaffoldingVersion");
            throw X("code: \${status.ref.code}");"#;
        assert_eq!(
            fix_interpolation(src, holes).unwrap(),
            r#"throw X("bindings $bindingsVersion, scaffolding $scaffoldingVersion");
            throw X("code: ${status.ref.code}");"#
        );
        // A literal backslash before a hole keeps its escape.
        assert_eq!(fix_interpolation(r#""\\\$len""#, &["len"]).unwrap(), r#""\\$len""#);
    }

    #[test]
    fn keeps_literal_dollars_escaped() {
        // Escaped `$` that starts no hole: genuine literal dollar signs.
        let literal = r#"a("cost: \$5"); b("\$"); c("\$ x"); d("\$\"");"#;
        assert_eq!(fix_interpolation(literal, &[]).unwrap(), literal);
        // `\\$x` is an escaped backslash followed by a real interpolation: left alone.
        assert_eq!(fix_interpolation(r#""\\$x""#, &[]).unwrap(), r#""\\$x""#);
        // Unlisted names are not unescaped: the generator stops for a person to decide.
        assert!(fix_interpolation(r#""\$price""#, &[]).is_err());
        assert!(fix_interpolation(r#""\${a.b}""#, &["a"]).is_err());
        // A listed hole that no longer occurs means the template changed.
        assert!(fix_interpolation(r#""\$len""#, &["len", "capacity"]).is_err());
    }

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
        assert_eq!(find("init( table, ); check();", "init(table);").len(), 1);
        assert_eq!(find("init(table);", "init(\n  table,\n);").len(), 1);
        assert!(find("init(table, other);", "init(table);").is_empty());
        assert!(find("xreturn toRustBuffer(buf);", "return toRustBuffer(buf);").is_empty());
        assert!(find("calloc.free(other);", "calloc.free(frameData);").is_empty());
    }

    #[test]
    fn a_patch_replaces_every_match_and_must_match() {
        let dir = tempfile::tempdir().unwrap();
        let out = Utf8Path::from_path(dir.path()).unwrap();
        std::fs::write(out.join("a.dart"), "x; f( 1 ); y; f(1); z").unwrap();
        let patch = |from, to| Patch { file: "a.dart", from, to };
        apply(out, &[patch("f(1);", "g();"), patch("g(); z", "end")], "a test patch").unwrap();
        assert_eq!(std::fs::read_to_string(out.join("a.dart")).unwrap(), "x; g(); y; end");

        let e = apply(out, &[patch("gone();", "")], "a test patch").unwrap_err().to_string();
        assert!(e.contains("a.dart") && e.contains("a test patch") && e.contains("gone();"), "{e}");
        assert_eq!(std::fs::read_to_string(out.join("a.dart")).unwrap(), "x; g(); y; end", "left as it was");
    }

    /// The whole wiping step on a file that holds just the code it looks for.
    #[test]
    fn wiping_needs_both_the_patches_and_an_argument_buffer() {
        let dir = tempfile::tempdir().unwrap();
        let out = Utf8Path::from_path(dir.path()).unwrap();
        let generated = |tail: &str| {
            for file in PATCHES.iter().map(|p| p.file).chain(["duress_ffi.dart"]) {
                let code: Vec<_> = PATCHES.iter().filter(|p| p.file == file).map(|p| p.from).collect();
                let tail = if file == "duress_ffi.dart" { tail } else { "" };
                std::fs::write(out.join(file), code.join("\n") + tail).unwrap();
            }
        };
        generated("\nfinal buf = Uint8List(n);\nwrite(value, buf);\nreturn toRustBuffer(buf);\n");
        wipe_scratch(out).unwrap();
        assert!(std::fs::read_to_string(out.join("duress_ffi.dart"))
            .unwrap()
            .contains("buf.fillRange(0, buf.length, 0);"));

        generated("");
        let e = wipe_scratch(out).unwrap_err().to_string();
        assert!(e.contains("duress_ffi.dart") && e.contains("no argument buffer"), "{e}");
    }
}
