"""Smoke test of the generated Python bindings. Run: scripts/gen-bindings.sh && python3 tests/python/test_bindings.py"""
import contextlib
import io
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

    def delete(self):
        self.data = None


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

    def test_save_if_unchanged(self):
        stale = self.v.unlock(b"1379")
        self.v.unlock(b"1379").set_settings(b"other")
        self.assertFalse(stale.save_if_unchanged(prof("lost")))
        self.assertEqual(self.secret(b"1379"), "decoy")
        self.assertEqual(bytes(stale.profile().settings), b"other")
        self.assertTrue(stale.save_if_unchanged(prof("merged")))
        self.assertEqual(self.secret(b"1379"), "merged")

    def test_v2_migration_and_session_pin_change(self):
        decoy = self.v.unlock(b"1379")
        decoy.set_settings(b'{"fiat":"EUR"}')
        key, name = bytes(decoy.blob_key()), decoy.blob_name("wallet.db")
        with self.assertRaises(d.DuressError):
            decoy.upgrade_to_v2()  # only the primary migrates
        with self.assertRaises(d.DuressError):
            decoy.change_pin(b"2468")  # v1 has no session PIN change
        self.assertEqual(len(self.st.data), d.vault_file_len())

        self.v.unlock(b"482915").upgrade_to_v2()
        self.assertEqual(len(self.st.data), d.vault_v2_file_len())

        decoy = self.v.unlock(b"1379")
        for taken in (b"482915", b"0000", b"1379"):
            with self.assertRaises(d.DuressError.PinInUse):
                decoy.change_pin(taken)
        decoy.change_pin(b"2468")
        with self.assertRaises(d.DuressError.InvalidPin):
            self.v.unlock(b"1379")
        reopened = d.Vault.with_storage(self.st, CFG).unlock(b"2468")
        self.assertEqual(bytes(reopened.profile().settings), b'{"fiat":"EUR"}')
        self.assertEqual(bytes(reopened.blob_key()), key)
        self.assertEqual(reopened.blob_name("wallet.db"), name)
        self.assertEqual(self.secret(b"0000"), "decoy")  # the panic PIN still opens the decoy

    def test_session_pin_change_limit(self):
        st = MemStorage()
        v = d.Vault.with_storage(st, CFG)
        config = d.CreateConfig(kdf=FAST.kdf, max_attempts=3)
        v.create(config, b"482915", prof("real")).add_decoy(b"1379", prof("decoy"))
        v.unlock(b"482915").upgrade_to_v2()
        limit = d.max_session_rotations()
        self.assertEqual(limit, 5)

        # The session's own PIN is "in use": it uses up the limit but never counts toward auto-wipe.
        decoy = v.unlock(b"1379")
        for _ in range(limit):
            with self.assertRaises(d.DuressError.PinInUse):
                decoy.change_pin(b"1379")
        before = st.data
        with self.assertRaises(d.DuressError.PinChangeLimit):
            decoy.change_pin(b"2000")
        self.assertEqual(st.data, before)
        # A decoy unlock does not reset the limit.
        with self.assertRaises(d.DuressError.PinChangeLimit):
            v.unlock(b"1379").change_pin(b"2000")

        primary = v.unlock(b"482915")  # nothing was wiped; resets the limit
        self.assertEqual(bytes(primary.profile().secret), b"real")
        # Changes in the real profile count in its own session and take none from the decoy.
        for _ in range(limit):
            with self.assertRaises(d.DuressError.PinInUse):
                primary.change_pin(b"1379")
        with self.assertRaises(d.DuressError.PinChangeLimit):
            primary.change_pin(b"2000")
        decoy = v.unlock(b"1379")
        for i in range(limit):
            decoy.change_pin(f"200{i}".encode())
        with self.assertRaises(d.DuressError.PinChangeLimit):
            decoy.change_pin(b"3000")
        v.unlock(b"482915")
        decoy.change_pin(b"3000")
        self.assertEqual(bytes(v.unlock(b"3000").profile().secret), b"decoy")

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

    def test_wipe_clears_the_handle(self):
        s = self.v.unlock(b"1379")
        s.wipe()
        with self.assertRaises(d.DuressError.Wiped):
            s.profile()
        admin = self.v.open_admin(b"482915")
        admin.wipe()
        with self.assertRaises(d.DuressError.Wiped):
            admin.profiles()
        self.assertEqual(self.secret(b"1379"), "decoy")
        seed = b"\x42" * 64
        self.assertEqual(d.bip85_mnemonic_bytes_from_seed(seed, 12, 1), d.bip85_mnemonic_from_seed(seed, 12, 1).encode())
        self.assertTrue(d.heap_wiping_enabled())

    def test_wiped_vault_refuses_calls_but_not_its_open_session(self):
        s = self.v.unlock(b"1379")
        self.v.wipe()
        with self.assertRaises(d.DuressError.Wiped):
            self.v.unlock(b"1379")
        self.assertEqual(bytes(s.profile().secret), b"decoy")

    def test_device_secret_of_zeros_is_refused(self):
        v = d.Vault.with_storage(MemStorage(), d.VaultConfig(device_secret=bytes(32), min_unlock_ms=0))
        with self.assertRaises(d.DuressError.InvalidArgument):
            v.create(FAST, b"1", prof("x"))

    def test_min_unlock(self):
        v = d.Vault.with_storage(MemStorage(), d.VaultConfig(device_secret=None, min_unlock_ms=100))
        v.create(FAST, b"1", prof("x"))
        t = time.monotonic()
        with self.assertRaises(d.DuressError.InvalidPin):
            v.unlock(b"2")
        self.assertGreaterEqual(time.monotonic() - t, 0.1)

    def test_check_pins(self):
        self.assertEqual(d.check_pins([b"482915", b"135791"], [b"246802"]), [])
        found = d.check_pins([b"482915", b"111111"], [b"482916"])
        self.assertEqual([(p.rule, p.blocking, p.panic, p.index) for p in found],
                         [(d.PinRule.PREDICTABLE, False, False, 1), (d.PinRule.PANIC_TOO_CLOSE, True, True, 0)])

    def test_bip85(self):
        self.assertEqual(d.coldcard_decoy_index(24, 1), 1001)
        words = d.bip85_mnemonic_from_seed(bytes(64), 12, 0).split()
        self.assertEqual(len(words), 12)


class LockFileStorage(unittest.TestCase):
    """with_storage_and_lock_file keeps the bytes in the app's storage and locks the file the app names."""

    def test_lock_file_holds_no_data_and_serialises_operations(self):
        import fcntl
        import threading

        st = MemStorage()
        with tempfile.TemporaryDirectory() as tmp:
            lock = os.path.join(tmp, "c7.lock")
            v = d.Vault.with_storage_and_lock_file(st, lock, CFG)
            v.create(FAST, b"482915", prof("real"))
            self.assertEqual(len(st.data), d.vault_file_len())
            self.assertEqual(os.path.getsize(lock), 0)
            self.assertEqual(bytes(v.unlock(b"482915").profile().secret), b"real")

            # Another holder of the same lock file (here: this test, as another process would) blocks the vault.
            with open(lock, "rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                done = threading.Event()
                errors = []

                def wrong_pin():
                    try:
                        v.unlock(b"999999")
                    except d.DuressError.InvalidPin:
                        pass
                    except Exception as e:  # noqa: BLE001
                        errors.append(e)
                    done.set()

                t = threading.Thread(target=wrong_pin)
                t.start()
                self.assertFalse(done.wait(0.4), "unlock ran while another holder had the lock file")
                fcntl.flock(held, fcntl.LOCK_UN)
            self.assertTrue(done.wait(10))
            t.join()
            self.assertEqual(errors, [])


class EscapingErrors(unittest.TestCase):
    """The generated code catches `Exception` only. Anything else that ends a callback is reported to nobody, and must
    not count as a stored vault."""

    class Storage(MemStorage):
        escape = None

        def store(self, b):
            if self.escape:
                raise self.escape("no answer to Rust")
            super().store(b)

    def test_create_and_panic_fail_when_store_is_cut_off(self):
        for error in (KeyboardInterrupt, SystemExit, GeneratorExit):
            with self.subTest(error.__name__), contextlib.redirect_stderr(io.StringIO()):
                st = self.Storage()
                v = d.Vault.with_storage(st, CFG)
                st.escape = error
                with self.assertRaises(d.DuressError.Io):
                    v.create(FAST, b"482915", prof("real"))
                st.escape = None
                admin = v.create(FAST, b"482915", prof("real"))
                admin.add_panic(b"0000", admin.add_decoy(b"1379", prof("decoy")), [])
                st.escape = error
                with self.assertRaises(d.DuressError.Io):
                    v.unlock(b"0000")
                st.escape = None
                self.assertEqual(bytes(v.unlock(b"482915").profile().secret), b"real")


class TextForms(unittest.TestCase):
    def test_printing_shows_no_secrets(self):
        profile = d.Profile(secret=b"abandon ability", settings=b"{}")
        config = d.VaultConfig(device_secret=b"\x07" * 32, min_unlock_ms=0)
        for shown in (str(profile), f"{profile}", repr(profile), str(config), repr(config), str([profile, config])):
            self.assertNotIn("abandon", shown)
            self.assertNotIn("\\x07", shown)
            self.assertNotIn("7, 7", shown)
        self.assertEqual(str(profile), "Profile(secret: 15 bytes, settings: 2 bytes)")
        self.assertIn("device_secret: 32 bytes", str(config))


class StorageChecks(unittest.TestCase):
    def test_working_storage_passes_with_threads(self):
        st = MemStorage()
        checks = d.check_storage(st, st, None, True)
        self.assertEqual(len(checks), 9)
        for c in checks:
            self.assertEqual(c.outcome, d.CheckOutcome.PASSED, c)

    def test_text_storage_fails_binary_safe(self):
        class TextStorage(MemStorage):
            def store(self, b):
                self.data = bytes(b).decode("utf-8", "replace").encode()

        st = TextStorage()
        outcomes = {c.name: c.outcome for c in d.check_storage(st, st, None, False)}
        self.assertEqual(outcomes["binary_safe"], d.CheckOutcome.FAILED)
        self.assertEqual(outcomes["whole_files_while_writing"], d.CheckOutcome.SKIPPED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
