"""Smoke test of the generated Python bindings. Run: scripts/gen-bindings.sh && python3 tests/python/test_bindings.py"""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "bindings", "python"))
import duress_ffi as d  # noqa: E402

FAST = d.CreateConfig(kdf=d.KdfConfig(m_cost_kib=64, t_cost=1, p_cost=1), max_attempts=0)
CFG = d.VaultConfig(device_secret=None, min_unlock_ms=0, allow_without_device_secret=True)


def prof(s):
    return d.Profile(secret=s.encode(), settings=b"{}")


class MemStorage(d.VaultStorage):
    def __init__(self):
        self.data = None
        self.stores = 0

    def load(self):
        return self.data

    def store(self, b):
        self.stores += 1
        self.data = bytes(b)


class Bindings(unittest.TestCase):
    def setUp(self):
        self.st = MemStorage()
        self.v = d.Vault.with_storage(self.st, CFG)
        admin = self.v.create(FAST, b"482915", prof("real"))
        self.decoy = admin.add_decoy(b"1379", prof("decoy"))
        admin.add_panic(b"0000", self.decoy, [])

    def secret(self, pin):
        return bytes(self.v.unlock(pin).profile().secret).decode()

    def test_unlock(self):
        self.assertEqual(self.secret(b"482915"), "real")
        self.assertEqual(self.secret(b"1379"), "decoy")
        with self.assertRaises(d.DuressError.InvalidPin):
            self.v.unlock(b"9999")
        self.assertEqual(len(self.st.data), d.vault_file_len())

    def test_panic(self):
        self.assertEqual(self.secret(b"0000"), "decoy")
        with self.assertRaises(d.DuressError.InvalidPin):
            self.v.unlock(b"482915")

    def test_admin_only_for_primary(self):
        with self.assertRaises(d.DuressError.InvalidPin):
            self.v.open_admin(b"1379")
        kinds = sorted(str(p.kind) for p in self.v.open_admin(b"482915").profiles())
        self.assertEqual(len(kinds), 2)

    def test_session_save(self):
        s = self.v.unlock(b"1379")
        s.save(prof("decoy-2"))
        self.assertEqual(self.secret(b"1379"), "decoy-2")
        self.assertEqual(len(s.blob_name("bdk.sqlite")), 32)

    def test_device_secret_and_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c7")
            v = d.Vault.with_file(path, d.VaultConfig(device_secret=b"\x07" * 32, min_unlock_ms=0))
            v.create(FAST, b"1", prof("x"))
            other = d.Vault.with_file(path, CFG)
            with self.assertRaises(d.DuressError.Corrupt):
                other.unlock(b"1")
        with self.assertRaises(d.DuressError.InvalidArgument):
            d.Vault.with_file("x", d.VaultConfig(device_secret=b"short", min_unlock_ms=0))

    def test_decoys_need_a_device_secret_unless_allowed(self):
        v = d.Vault.with_storage(MemStorage(), d.VaultConfig(device_secret=None, min_unlock_ms=0))
        admin = v.create(FAST, b"1", prof("x"))
        with self.assertRaises(d.DuressError.InvalidArgument):
            admin.add_decoy(b"2", prof("decoy"))
        v = d.Vault.with_storage(MemStorage(), d.VaultConfig(device_secret=b"\x07" * 32, min_unlock_ms=0))
        v.create(FAST, b"1", prof("x")).add_decoy(b"2", prof("decoy"))

    def test_close_wipes_the_handle(self):
        s = self.v.unlock(b"1379")
        s.close()
        with self.assertRaises(d.DuressError.Closed):
            s.profile()
        admin = self.v.open_admin(b"482915")
        admin.close()
        with self.assertRaises(d.DuressError.Closed):
            admin.profiles()
        self.assertEqual(self.secret(b"1379"), "decoy")
        seed = b"\x42" * 64
        self.assertEqual(d.bip85_mnemonic_bytes_from_seed(seed, 12, 1), d.bip85_mnemonic_from_seed(seed, 12, 1).encode())
        self.assertTrue(d.heap_wiping_enabled())

    def test_min_unlock(self):
        v = d.Vault.with_storage(MemStorage(), d.VaultConfig(device_secret=None, min_unlock_ms=100))
        v.create(FAST, b"1", prof("x"))
        t = time.monotonic()
        with self.assertRaises(d.DuressError.InvalidPin):
            v.unlock(b"2")
        self.assertGreaterEqual(time.monotonic() - t, 0.1)

    def test_bip85(self):
        self.assertEqual(d.coldcard_decoy_index(24, 1), 1001)
        words = d.bip85_mnemonic_from_seed(bytes(64), 12, 0).split()
        self.assertEqual(len(words), 12)


if __name__ == "__main__":
    unittest.main(verbosity=2)
