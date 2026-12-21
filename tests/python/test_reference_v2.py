"""Negative cases for the v2 support of the independent Python reference (reference/python).
Needs no bindings. Run: python3 -I tests/python/test_reference_v2.py"""
import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "reference", "python"))
import duress_ref as ref  # noqa: E402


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


class ReferenceV2(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual(ref.V2_FILE_LEN, 16925)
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

    def test_panic_wipes_envelopes_too(self):
        v = load("01-migrated.json")
        v.unlock(b"0000")
        self.assertEqual(v.unlock(b"1379")["secret"], b"decoy secret")
        with self.assertRaises(ref.InvalidPin):
            v.unlock(b"482915")


if __name__ == "__main__":
    unittest.main()
