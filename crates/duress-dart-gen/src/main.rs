//! `cargo run -p duress-dart-gen -- <path to libduress_ffi.{dylib,so}> <out dir>`

use camino::Utf8PathBuf;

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
    uniffi_dart::gen::generate_dart_bindings(&config, Some(&config), Some(&out), &lib, true)
}
