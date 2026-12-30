"""Interop between the independent Python reference (reference/python) and the Rust implementation
(via generated bindings). Run: scripts/gen-bindings.sh && python3 tests/python/test_interop.py"""
import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "reference", "python"))
sys.path.insert(0, os.path.join(ROOT, "bindings", "python"))
import duress_ffi as d  # noqa: E402
import duress_ref as ref  # noqa: E402


class Mem(d.VaultStorage):
    def __init__(self, b=None):
        self.b = b

    def load(self):
        return self.b

    def store(self, b):
        self.b = bytes(b)

    def delete(self):
        self.b = None


FAST = d.CreateConfig(kdf=d.KdfConfig(m_cost_kib=64, t_cost=1, p_cost=1), max_attempts=0)


class Interop(unittest.TestCase):
    def test_rust_reads_files_rewritten_by_reference(self):
        with open(os.path.join(ROOT, "test-vectors", "v1", "02-decoy-and-panic.json")) as fh:
            v = json.load(fh)
        ds = bytes.fromhex(v["device_secret"])
        py = ref.Vault(bytes.fromhex(v["file"]), ds)
        self.assertEqual(py.unlock(b"1379")["secret"], b"decoy secret")
        self.assertEqual(py.unlock(b"0000")["secret"], b"decoy secret")  # panic performed by the reference
        rust = d.Vault.with_storage(Mem(py.file), d.VaultConfig(device_secret=ds, min_unlock_ms=0))
        self.assertEqual(bytes(rust.unlock(b"1379").profile().secret), b"decoy secret")
        with self.assertRaises(d.DuressError.InvalidPin):
            rust.unlock(b"482915")

    def test_reference_reads_fresh_rust_vault(self):
        st = Mem()
        ds = os.urandom(32)
        rust = d.Vault.with_storage(st, d.VaultConfig(device_secret=ds, min_unlock_ms=0))
        admin = rust.create(FAST, b"2580", d.Profile(secret=b"real", settings=b"s"))
        decoy = admin.add_decoy(b"1111", d.Profile(secret=b"decoy", settings=b""))
        admin.add_panic(b"9999", decoy, [])
        py = ref.Vault(st.b, ds)
        self.assertEqual(py.unlock(b"2580")["secret"], b"real")
        with self.assertRaises(ref.InvalidPin):
            py.unlock(b"0000")
        self.assertEqual(py.unlock(b"9999")["secret"], b"decoy")
        with self.assertRaises(ref.InvalidPin):
            py.unlock(b"2580")
        with self.assertRaises(ref.Corrupt):
            ref.Vault(st.b, os.urandom(32)).unlock(b"2580")

    def test_version_bytes_are_judged_like_rust(self):
        st = Mem()
        ds = os.urandom(32)
        rust = d.Vault.with_storage(st, d.VaultConfig(device_secret=ds, min_unlock_ms=0))
        rust.create(FAST, b"2580", d.Profile(secret=b"real", settings=b""))
        good = st.b
        for version in range(256):
            for file in (bytes([version]) + good[1:], bytes([version])):
                if file == good:
                    continue
                newer = 3 <= version <= 15  # 2 is known, but not with the length of a v1 file
                with self.subTest(version=version, length=len(file)):
                    py = ref.Vault(file, ds)
                    with self.assertRaises(ref.UnsupportedVersion if newer else ref.Corrupt):
                        py.unlock(b"2580")
                    st.b = file
                    with self.assertRaises(d.DuressError.UnsupportedVersion if newer else d.DuressError.Corrupt):
                        rust.unlock(b"2580")
                    self.assertEqual((py.file, st.b), (file, file), "nothing may be written")

    def test_counter_saturates_like_rust(self):
        # max_attempts = 0 (no wipe): a counter at u32::MAX stays there on both sides instead of overflowing.
        st = Mem()
        ds = os.urandom(32)
        rust = d.Vault.with_storage(st, d.VaultConfig(device_secret=ds, min_unlock_ms=0))
        rust.create(FAST, b"2580", d.Profile(secret=b"real", settings=b""))
        py = ref.Vault(st.b, ds)
        s = py._load()
        s["failed"] = 0xFFFFFFFF
        py._store(s)
        with self.assertRaises(ref.InvalidPin):
            py.unlock(b"0000")
        self.assertEqual(py._load()["failed"], 0xFFFFFFFF)
        st.b = py.file
        with self.assertRaises(d.DuressError.InvalidPin):
            rust.unlock(b"0000")
        self.assertEqual(ref.Vault(st.b, ds)._load()["failed"], 0xFFFFFFFF)
        self.assertEqual(bytes(rust.unlock(b"2580").profile().secret), b"real")

    def test_saturated_counter_is_not_lowered_by_decoy_or_panic(self):
        # A decoy or panic unlock returns only its own attempt: at u32::MAX that attempt added nothing, so the
        # counter must stay saturated on both sides (SPEC §5 step 6).
        for pin in (b"1111", b"9999"):
            st = Mem()
            ds = os.urandom(32)
            rust = d.Vault.with_storage(st, d.VaultConfig(device_secret=ds, min_unlock_ms=0))
            admin = rust.create(FAST, b"2580", d.Profile(secret=b"real", settings=b""))
            decoy = admin.add_decoy(b"1111", d.Profile(secret=b"decoy", settings=b""))
            admin.add_panic(b"9999", decoy, [])
            py = ref.Vault(st.b, ds)
            s = py._load()
            s["failed"] = 0xFFFFFFFF
            py._store(s)
            py.unlock(pin)
            self.assertEqual(py._load()["failed"], 0xFFFFFFFF)
            st.b = py.file
            rust.unlock(pin)
            self.assertEqual(ref.Vault(st.b, ds)._load()["failed"], 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main(verbosity=2)
