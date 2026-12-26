"""v2 cases for the independent Python reference (reference/python).
Needs no bindings. Run: python3 -I tests/python/test_reference_v2.py"""
import json
import os
import struct
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "reference", "python"))
import check_vectors  # noqa: E402
import duress_ref as ref  # noqa: E402
from primitives import xchacha_open, xchacha_seal  # noqa: E402


def load(name):
    with open(os.path.join(ROOT, "test-vectors", "v2", name)) as f:
        v = json.load(f)
    ds = bytes.fromhex(v["device_secret"]) if v["device_secret"] else None
    return ref.Vault(bytes.fromhex(v["file"]), ds)


def damaged(vault, field, flip=True):
    """Returns a vault whose every payload (or envelope) has one flipped byte, sealed again by the reference."""
    st = vault._load()
    st[field] = [bytes([b[0] ^ 1]) + b[1:] if flip else b for b in st[field]]
    vault._store(st)
    return vault


def build(version=ref.VERSION_V2, rotations=0, max_attempts=10):
    """A small vault made here, without the test vectors. Slot 0 is primary (482915), 1 decoy (0000), 2 panic (1379)."""
    v = ref.Vault(b"")
    v2 = version == ref.VERSION_V2
    st = {"m": 8, "t": 1, "p": 1, "max": max_attempts, "failed": 0, "salt": b"s" * 32,
          "slots": [os.urandom(ref.SLOT_LEN) for _ in range(ref.SLOT_COUNT)],
          "wraps": [os.urandom(ref.WRAP_LEN) for _ in range(ref.SLOT_COUNT)] if v2 else None,
          "rotations": rotations if v2 else None}
    keys = [v._slot_key(st, pin) for pin in (b"482915", b"0000", b"1379")]
    data_keys = [os.urandom(32) for _ in keys] if v2 else keys

    def profile(secret):
        return b"k" * 32 + struct.pack("<I", len(secret)) + secret + struct.pack("<I", 0)

    bodies = [
        (ref.PRIMARY, profile(b"real secret") + bytes([2, 1, ref.DECOY]) + data_keys[1]
         + bytes([2, ref.PANIC]) + data_keys[2]),
        (ref.DECOY, profile(b"decoy secret")),
        (ref.PANIC, bytes([1]) + data_keys[1] + bytes([1, 0])),
    ]
    for i, (kind, body) in enumerate(bodies):
        plain = (bytes([kind]) + struct.pack("<I", len(body)) + body).ljust(ref.SLOT_PLAINTEXT_LEN, b"\0")
        st["slots"][i] = xchacha_seal(data_keys[i], os.urandom(ref.NONCE_LEN), v._aad(st, i), plain)
        if v2:
            aad = v._aad(st, i) + b"/pin-wrap"
            st["wraps"][i] = xchacha_seal(keys[i], os.urandom(ref.NONCE_LEN), aad, data_keys[i])
    v._store(st)
    return v


def inner_of(vault):
    return xchacha_open(vault.outer_key, vault.file[:1], vault.file[1:])


class SessionRotations(unittest.TestCase):
    def test_round_trip_and_any_u32(self):
        for count in (0, 1, 4, 5, 6, 0x01020304, 0xFFFFFFFF):
            v = build(rotations=count)
            self.assertEqual(len(v.file), 16929)
            self.assertEqual(inner_of(v)[-4:], count.to_bytes(4, "little"))
            st = v._load()
            self.assertEqual(st["rotations"], count)
            v._store(st)
            self.assertEqual(v._load()["rotations"], count)

    def test_primary_resets_the_count(self):
        for count in (3, 5, 0xFFFFFFFF):
            v = build(rotations=count)
            self.assertEqual(v.unlock(b"482915")["secret"], b"real secret")
            self.assertEqual(v._load()["rotations"], 0)

    def test_decoy_panic_and_wrong_pin_keep_the_count(self):
        for count in (3, 0xFFFFFFFF):
            v = build(rotations=count)
            self.assertEqual(v.unlock(b"0000")["secret"], b"decoy secret")
            self.assertEqual(v._load()["rotations"], count)
            with self.assertRaises(ref.InvalidPin):
                v.unlock(b"9999")
            self.assertEqual(v._load()["rotations"], count)
            self.assertEqual(v.unlock(b"1379")["secret"], b"decoy secret")
            self.assertEqual(v._load()["rotations"], count)

    def test_auto_wipe_keeps_the_count(self):
        v = build(rotations=3, max_attempts=1)
        with self.assertRaises(ref.InvalidPin):
            v.unlock(b"9999")
        self.assertEqual(v._load()["rotations"], 3)
        with self.assertRaises(ref.InvalidPin):
            v.unlock(b"482915")
        self.assertEqual(v._load()["rotations"], 3)

    def test_file_without_the_count_is_rejected(self):
        v = build()
        inner = inner_of(v)[:-4]  # a correctly sealed file of the earlier preview length
        v.file = v.file[:1] + xchacha_seal(v.outer_key, os.urandom(ref.NONCE_LEN), v.file[:1], inner)
        self.assertEqual(len(v.file), 16925)
        with self.assertRaises(ref.Corrupt):
            v.unlock(b"482915")

    def test_v1_has_no_count(self):
        v = build(version=ref.VERSION)
        for pin in (b"482915", b"0000", b"1379"):
            v.unlock(pin)
            self.assertEqual(len(v.file), ref.FILE_LEN)
            self.assertEqual(len(inner_of(v)), ref.INNER_LEN)
            self.assertIsNone(v._load()["rotations"])


class VectorRotationFields(unittest.TestCase):
    def test_required_in_v2_and_absent_from_v1(self):
        good = {"format_version": 2, "unlocks": [{}, {}], "session_rotations": 5,
                "session_rotations_after_unlocks": [5, 0]}
        self.assertIsNone(check_vectors.rotation_fields_problem(good))
        self.assertIsNone(check_vectors.rotation_fields_problem({"format_version": 1, "unlocks": []}))
        for field in check_vectors.ROTATION_FIELDS:
            missing = {k: x for k, x in good.items() if k != field}
            self.assertIn(field, check_vectors.rotation_fields_problem(missing))
            self.assertIsNotNone(check_vectors.rotation_fields_problem({"format_version": 1, field: 0}))
        for field, bad in (("session_rotations_after_unlocks", [5]), ("session_rotations_after_unlocks", None),
                           ("session_rotations", -1), ("session_rotations", None)):
            self.assertIsNotNone(check_vectors.rotation_fields_problem({**good, field: bad}))

    def test_limit_vector_keeps_the_count_until_the_primary_unlocks(self):
        v = load("06-rotation-limit.json")
        self.assertEqual(v._load()["rotations"], 5)
        with self.assertRaises(ref.InvalidPin):
            v.unlock(b"9999")
        self.assertEqual(v._load()["rotations"], 5)
        v.unlock(b"2005")
        self.assertEqual(v._load()["rotations"], 5)
        v.unlock(b"482915")
        self.assertEqual(v._load()["rotations"], 0)


class ReferenceV2(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual(ref.V2_FILE_LEN, 16929)
        self.assertEqual(len(load("01-migrated.json").file), ref.V2_FILE_LEN)

    def test_rotated_pin_replaces_the_old_one(self):
        v = load("03-rotated-pins.json")
        with self.assertRaises(ref.InvalidPin):
            v.unlock(b"482915")
        self.assertEqual(v.unlock(b"739150")["secret"], b"real secret")

    def test_envelope_miss_is_an_invalid_pin(self):
        v = damaged(load("01-migrated.json"), "wraps")
        for pin in (b"482915", b"1379", b"0000", b"9999"):
            with self.assertRaises(ref.InvalidPin):
                v.unlock(pin)

    def test_matching_envelope_with_bad_payload_is_corruption(self):
        v = damaged(load("01-migrated.json"), "slots")
        with self.assertRaises(ref.Corrupt):
            v.unlock(b"482915")
        with self.assertRaises(ref.InvalidPin):  # no envelope matches: still just a wrong PIN
            v.unlock(b"9999")

    def test_wrong_length_is_rejected(self):
        v = load("01-migrated.json")
        v.file = v.file[:-1]
        with self.assertRaises(ref.Corrupt):
            v.unlock(b"482915")

    def test_a_newer_version_is_not_corruption(self):
        good = load("01-migrated.json").file
        for version in range(256):
            for file in (bytes([version]) + good[1:], bytes([version])):
                if file == good:
                    continue
                v = ref.Vault(file, None)
                expected = ref.UnsupportedVersion if 3 <= version <= 15 else ref.Corrupt
                with self.subTest(version=version, length=len(file)), self.assertRaises(expected):
                    v.unlock(b"482915")
                self.assertEqual(v.file, file, "nothing may be written")

    def test_slot_plaintext_of_the_wrong_length_is_rejected(self):
        # A well-formed decoy slot, so that only the length is wrong.
        body = b"k" * 32 + struct.pack("<II", 0, 0)
        slot = (bytes([ref.DECOY]) + struct.pack("<I", len(body)) + body).ljust(ref.SLOT_PLAINTEXT_LEN, b"\0")
        self.assertEqual(ref.decode_slot(slot)[0], ref.DECOY)
        for bad in (b"", slot[:1], slot[:4], slot[:5], slot[:-1], slot + b"\0"):
            with self.subTest(length=len(bad)), self.assertRaises(ref.Corrupt):
                ref.decode_slot(bad)

    def test_panic_wipes_envelopes_too(self):
        v = load("01-migrated.json")
        v.unlock(b"0000")
        self.assertEqual(v.unlock(b"1379")["secret"], b"decoy secret")
        with self.assertRaises(ref.InvalidPin):
            v.unlock(b"482915")


if __name__ == "__main__":
    unittest.main()
