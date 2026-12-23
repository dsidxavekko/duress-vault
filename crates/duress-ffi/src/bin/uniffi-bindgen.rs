//! UniFFI's generator, followed by one patch to its Swift output: the scratch copies that the generated converters
//! make of arguments and results (PINs, profiles, the device secret) are zeroed before Swift frees them. Rust's own
//! copies are wiped on the Rust side; these belong to Swift and are out of the app's reach.

use std::path::Path;

fn main() -> Result<(), String> {
    uniffi::uniffi_bindgen_main(); // exits by itself on an error
    let args: Vec<String> = std::env::args().skip(1).collect();
    if values(&args, "--language", "-l").any(|l| l == "swift") {
        let out = values(&args, "--out-dir", "-o").next().ok_or("--out-dir is required for Swift")?;
        let path = Path::new(out).join("duress_ffi.swift");
        let src = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::write(&path, wipe_swift_scratch(&src)?).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// The values given for an option, as `--name value` or `--name=value`.
fn values<'a>(args: &'a [String], long: &'a str, short: &'a str) -> impl Iterator<Item = &'a str> {
    args.iter().enumerate().filter_map(move |(i, a)| {
        if a == long || a == short {
            return args.get(i + 1).map(String::as_str);
        }
        a.strip_prefix(long)?.strip_prefix('=')
    })
}

/// (what UniFFI generates, what it becomes). Each must occur exactly once, so an update cannot drop one silently.
const SWIFT_PATCHES: &[(&str, &str)] = &[
    // The argument buffer grows as fields are appended. `Array` frees the old block when it grows, so grow by hand
    // and wipe the block first.
    (
        "fileprivate func writeBytes<S>(_ writer: inout [UInt8], _ byteArr: S) where S: Sequence, S.Element == UInt8 {
    writer.append(contentsOf: byteArr)
}",
        "fileprivate func wipeScratch(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { block in
        guard let start = block.baseAddress else { return }
#if canImport(Darwin)
        _ = memset_s(start, block.count, 0, block.count)
#else
        explicit_bzero(start, block.count)
#endif
    }
}

fileprivate func makeRoom(_ writer: inout [UInt8], for count: Int) {
    let needed = writer.count + count
    if needed <= writer.capacity { return }
    var grown = [UInt8]()
    grown.reserveCapacity(max(needed, 2 * writer.capacity, 256))
    grown.append(contentsOf: writer)
    wipeScratch(&writer)
    writer = grown
}

fileprivate func writeBytes<S>(_ writer: inout [UInt8], _ byteArr: S) where S: Collection, S.Element == UInt8 {
    makeRoom(&writer, for: byteArr.count)
    writer.append(contentsOf: byteArr)
}",
    ),
    (
        "    withUnsafeBytes(of: &value) { writer.append(contentsOf: $0) }",
        "    makeRoom(&writer, for: MemoryLayout<T>.size)
    withUnsafeBytes(of: &value) { writer.append(contentsOf: $0) }",
    ),
    (
        "          var writer = createWriter()
          write(value, into: &writer)",
        "          var writer = createWriter()
          defer { wipeScratch(&writer) }
          write(value, into: &writer)",
    ),
    // Results: the bytes are read into an array and copied from there into the `Data` or `String` the app gets.
    (
        "        return Data(try readBytes(&buf, count: Int(len)))",
        "        var bytes = try readBytes(&buf, count: Int(len))
        defer { wipeScratch(&bytes) }
        return Data(bytes)",
    ),
    (
        "        return String(decoding: try readBytes(&buf, count: Int(len)), as: UTF8.self)",
        "        var bytes = try readBytes(&buf, count: Int(len))
        defer { wipeScratch(&bytes) }
        return String(decoding: bytes, as: UTF8.self)",
    ),
];

fn wipe_swift_scratch(src: &str) -> Result<String, String> {
    let mut out = src.to_string();
    for (from, to) in SWIFT_PATCHES {
        let found = out.matches(from).count();
        if found != 1 {
            return Err(format!("generated Swift code changed: expected this once, found it {found} times:\n{from}"));
        }
        out = out.replacen(from, to, 1);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swift_patches_apply_exactly_once() {
        let src: String = SWIFT_PATCHES.iter().map(|(from, _)| format!("{from}\n")).collect();
        let out = wipe_swift_scratch(&src).unwrap();
        assert!(SWIFT_PATCHES.iter().all(|(_, to)| out.contains(to)));
        assert!(wipe_swift_scratch("").is_err());
        assert!(wipe_swift_scratch(&src.repeat(2)).is_err());
    }

    #[test]
    fn option_values_are_found_in_every_form() {
        let args: Vec<String> =
            ["generate", "--language", "kotlin", "-l", "swift", "--out-dir=out"].map(String::from).to_vec();
        assert_eq!(values(&args, "--language", "-l").collect::<Vec<_>>(), ["kotlin", "swift"]);
        assert_eq!(values(&args, "--out-dir", "-o").collect::<Vec<_>>(), ["out"]);
    }
}
