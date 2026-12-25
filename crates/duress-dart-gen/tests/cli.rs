//! The command line: a wrong call must fail, so that a build script does not go on with old or missing bindings.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_duress-dart-gen")).args(args).output().unwrap()
}

#[test]
fn missing_arguments_print_the_usage_and_fail() {
    for args in [&[][..], &["libduress_ffi.so"]] {
        let out = run(args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("usage: duress-dart-gen"), "{out:?}");
    }
}

#[test]
fn a_missing_library_fails_and_writes_no_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let out_dir = dir.path().join("out");
    let out = run(&[dir.path().join("no-such-library").to_str().unwrap(), out_dir.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(!out_dir.join("duress_ffi.dart").exists());
}

/// The whole run on the library of this checkout. Each patch must still match what uniffi-dart generates, so an update of
/// it fails here too and not only when the bindings are built.
#[test]
fn bindings_for_the_real_library_are_generated_and_patched() {
    let build = Command::new(env!("CARGO"))
        .args(["build", "--locked", "-p", "duress-ffi", "--message-format=json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let messages = String::from_utf8_lossy(&build.stdout);
    let name = format!("{}duress_ffi{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX);
    let lib = messages.split('"').find(|s| s.ends_with(&name));
    let lib = lib.unwrap_or_else(|| panic!("no {name}: {}", String::from_utf8_lossy(&build.stderr)));

    let dir = tempfile::tempdir().unwrap();
    let out = run(&[lib, dir.path().to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let read = |file: &str| std::fs::read_to_string(dir.path().join(file)).unwrap();
    let (api, runtime) = (read("duress_ffi.dart"), read("uniffi_runtime.dart"));
    assert!(api.contains("buf.fillRange(0, buf.length, 0);"), "argument buffers are not wiped");
    assert!(api.contains("duress_ffi_dart_enter"), "calls do not name their isolate");
    assert!(api.contains("$bindingsVersion") && !api.contains(r"\$bindingsVersion"), "escaped interpolation");
    assert!(!runtime.contains(r"\${status.ref.code}"), "escaped interpolation");
}
