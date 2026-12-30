"""Type-check documentation snippets against the checkout and generated bindings."""

import argparse

from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DART = ROOT / "dart/duress"


def snippets(filename, language):
    text = (ROOT / filename).read_text(encoding="utf-8")
    fence = "```"
    return re.findall(rf"^{fence}{language}\n(.*?)^{fence}$", text, re.M | re.S)


def check_rust():
    (example,) = snippets("README.md", "rust")
    # Cargo discovers examples by filename. Keep the snippet out of normal builds.
    with tempfile.NamedTemporaryFile(mode="w", prefix="readme_", suffix=".rs",
                                     dir=ROOT / "crates/duress-core/examples") as source:
        source.write("""#![allow(unused_variables, dead_code)]
fn secret_from_keystore() -> [u8; 32] { unimplemented!() }
fn example(real_seed: Vec<u8>, settings: Vec<u8>, decoy_seed: Vec<u8>,
           decoy_settings: Vec<u8>, pin: &[u8]) -> duress_core::Result<()> {
""")
        source.write(example)
        source.write("Ok(())\n}\nfn main() {}\n")
        source.flush()
        subprocess.run(["cargo", "check", "--locked", "-p", "duress-core", "--example",
                        Path(source.name).stem], cwd=ROOT, check=True)


def check_dart():
    (readme,) = snippets("README.md", "dart")
    create, unlock, manage = snippets("docs/GETTING-STARTED.md", "dart")
    imports = [line for line in create.splitlines() if line.startswith("import ")]
    body = "\n".join(line for line in create.splitlines() if not line.startswith("import "))
    with tempfile.TemporaryDirectory(dir=DART) as directory:
        source = Path(directory) / "examples.dart"
        source.write_text("""import 'dart:isolate';
import 'dart:typed_data';
""" + "\n".join(imports) + """
Future<Uint8List> deviceSecret(String vaultPath) => throw UnimplementedError();
Future<void> setup(String path, Uint8List realPin, Uint8List seedBytes, Uint8List settingsJson) async {
""" + body + """
}
Future<Profile?> overview(String path, Uint8List secret, Uint8List pin) async {
""" + readme + """
  return profile;
}
Future<Profile?> open(String path, Uint8List secret, Uint8List pin) async {
""" + unlock + """
  return profile;
}
void configure(Vault vault, Uint8List realPin, Uint8List bip39Seed64, Uint8List decoyPin,
               Uint8List decoySettings, Uint8List panicPin) {
""" + manage + """
}
""", encoding="utf-8")
        subprocess.run(["dart", "analyze", "--fatal-infos", str(source)], cwd=DART, check=True)


def mobile_examples(directory):
    # The host interop build supplies both compilers and the generated bindings.
    (overview,) = snippets("README.md", "swift")
    setup, unlock, manage = snippets("docs/GETTING-STARTED.md", "swift")
    setup = setup.replace("import Duress", "")  # Compiled in the same module.
    (directory / "Examples.swift").write_text("""import Foundation
private enum DeviceSecret { static func get(vaultFile: String) throws -> Data { fatalError() } }
private func showWallet(_ profile: Profile) {}
private func showWrongPin() {}
private func overview(path: String, realPin: Data, seed: Data, settingsJson: Data, pin: Data) throws {
""" + overview + """
}
private func setup(realPin: Data, seedBytes: Data, settingsJson: Data) throws {
""" + setup + """
}
private func unlock(vault: Vault, pin: Data) async throws {
""" + unlock + """
}
private func manage(vault: Vault, realPin: Data, bip39Seed64: Data, decoyPin: Data,
                    decoySettings: Data, panicPin: Data) throws {
""" + manage + """
}
""", encoding="utf-8")

    overview, add = snippets("README.md", "kotlin")
    _, setup, unlock, save, files, manage = snippets("docs/GETTING-STARTED.md", "kotlin")
    setup = setup.replace("import uniffi.duress_ffi.*", "")
    (directory / "Examples.kt").write_text("""import java.io.File
import kotlin.contracts.*
import uniffi.duress_ffi.*

private class Context(val noBackupFilesDir: File)
private object DeviceSecret { fun get(vaultFile: File): ByteArray = TODO() }
private object Dispatchers { val IO = Unit }
// The contract of the real function: without it the examples could not use a variable that the block assigns.
@OptIn(ExperimentalContracts::class)
private fun <T> withContext(dispatcher: Unit, action: () -> T): T {
    contract { callsInPlace(action, InvocationKind.EXACTLY_ONCE) }
    return action()
}
private fun showWallet(profile: Profile) {}
private fun showWrongPin() {}
private fun overview(context: Context, realPin: ByteArray, seed: ByteArray,
                     settingsJson: ByteArray, pin: ByteArray) {
""" + overview + """
}
private fun add(vault: Vault, realPin: ByteArray, decoyPin: ByteArray, decoySeed: ByteArray,
                decoySettingsJson: ByteArray, panicPin: ByteArray) {
""" + add + """
}
private fun setup(context: Context, realPin: ByteArray, seedBytes: ByteArray, settingsJson: ByteArray) {
""" + setup + """
}
private fun unlock(vault: Vault, pin: ByteArray) {
""" + unlock + """
}
private fun update(session: Session, newSettingsJson: ByteArray) {
""" + save + files + """
}
private fun manage(vault: Vault, realPin: ByteArray, bip39Seed64: ByteArray,
                   decoyPin: ByteArray, decoySettingsJson: ByteArray, panicPin: ByteArray) {
""" + manage + """
}
""", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mobile-dir", type=Path, help="write Swift and Kotlin inputs for interop-v1.sh")
    args = parser.parse_args()
    if args.mobile_dir:
        mobile_examples(args.mobile_dir)
    else:
        check_rust()
        check_dart()
