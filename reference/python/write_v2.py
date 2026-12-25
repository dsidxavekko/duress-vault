"""Independent writer of format v2 files, written from docs/SPEC.md only: it builds each file from its layout and does
not migrate a v1 file as the library does. The parts that v2 shares with v1 come from write_v1.py. With no arguments it
writes test-vectors/v2-python/*.json; `--check` compares them with a fresh run instead.

    python3 -I reference/python/write_v2.py [--check]

Test use only: the random bytes come from a fixed seed, and pure Python is slow and not constant-time.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from primitives import argon2id, hkdf_sha256, xchacha_seal  # noqa: E402
from write_v1 import (CORRUPT, INVALID, SEALED_SLOT_LEN, SLOTS, Random, damage, decoy, panic, primary, run,  # noqa: E402
                      slot_plaintext)
from write_v1 import vector as v1_vector  # noqa: E402

ENVELOPE_LEN = 24 + 32 + 16


def write_file(sc):
    """The bytes of one vault file and the storage key of each profile slot."""
    rnd = Random(sc["seed"])
    device_secret = sc["device_secret"]
    slots = {s["index"]: s for s in sc["slots"]}
    m, t, p = sc["kdf"]
    salt = rnd.take(32)
    params = struct.pack("<3I", m, t, p)
    kdf_secret = hkdf_sha256(device_secret, b"duress/v1/kdf", b"kdf-secret") if device_secret else b""
    data_keys = {i: rnd.take(32) for i in slots}
    storage_keys = {i: rnd.take(32) for i, s in slots.items() if s["kind"] != "panic"}

    payloads, envelopes = [], []
    for i in range(SLOTS):
        if i not in slots:
            payloads.append(rnd.take(SEALED_SLOT_LEN))
            envelopes.append(rnd.take(ENVELOPE_LEN))
            continue
        aad = b"duress/v2/slot" + bytes([i]) + params + salt
        pin_key = hkdf_sha256(argon2id(slots[i]["pin"].encode(), salt, t, m, p, 32, secret=kdf_secret), None,
                              b"duress/v1/slot-key")
        payload = xchacha_seal(data_keys[i], rnd.take(24), aad, slot_plaintext(slots[i], slots, data_keys, storage_keys))
        payloads.append(damage(payload) if slots[i].get("damaged") else payload)
        envelopes.append(xchacha_seal(pin_key, rnd.take(24), aad + b"/pin-wrap", data_keys[i]))

    header = params + struct.pack("<2I", sc["max_attempts"], sc["failed_attempts"]) + salt
    inner = header + b"".join(payloads) + b"".join(envelopes) + struct.pack("<I", sc["session_rotations"])
    outer_key = hkdf_sha256(device_secret or bytes(32), b"duress/v1/outer", b"outer-key")
    return b"\x02" + xchacha_seal(outer_key, rnd.take(24), b"\x02", inner), storage_keys


# `unlocks`: the PIN, then the slot whose profile it opens or the error, then the stored session_rotations. Written down
# by hand from the specification, not computed.
SCENARIOS = [
    {
        "name": "01-every-kind",
        "description": "The real profile in the last slot, a decoy in the first, a panic PIN and a free slot; counters "
                       "already in use. Only the real PIN resets session_rotations.",
        "seed": b"\x21" * 32, "device_secret": b"\xa1" * 32, "kdf": (256, 2, 1),
        "max_attempts": 10, "failed_attempts": 4, "session_rotations": 3,
        "slots": [decoy(0, "1379", b"decoy secret", b"decoy settings"), panic(2, "0000", 0),
                  primary(3, "482915", b"real secret", b"real settings")],
        "unlocks": [("9999", INVALID, 3), ("1379", 0, 3), ("482915", 3, 0), ("0000", 0, 0), ("482915", INVALID, 0),
                    ("1379", 0, 0), ("0000", 0, 0)],
    },
    {
        "name": "02-full-and-large",
        "description": "All four slots used, no device secret, two Argon2id lanes. One profile has the largest allowed "
                       "secret, one is empty, and the PINs are not digits. The panic PIN also wipes the second decoy. "
                       "session_rotations is the largest u32.",
        "seed": b"\x22" * 32, "device_secret": None, "kdf": (64, 1, 2),
        "max_attempts": 0, "failed_attempts": 0xFFFFFFFF, "session_rotations": 0xFFFFFFFF,
        "slots": [panic(0, "паніка", 2, [3]), primary(1, "correct horse", bytes(range(256)) * 15 + b"\xff" * 108),
                  decoy(2, "é", b"", b""), decoy(3, "4444", b"second", b"{}")],
        "unlocks": [("4444", 3, 0xFFFFFFFF), ("é", 2, 0xFFFFFFFF), ("паніка", 2, 0xFFFFFFFF),
                    ("4444", INVALID, 0xFFFFFFFF), ("correct horse", INVALID, 0xFFFFFFFF), ("é", 2, 0xFFFFFFFF)],
    },
    {
        "name": "03-one-attempt-left",
        "description": "failed_attempts is one below max_attempts. A decoy unlock returns only its own attempt, so the next "
                       "wrong PIN wipes every slot and every envelope.",
        "seed": b"\x23" * 32, "device_secret": b"\xa3" * 32, "kdf": (256, 2, 1),
        "max_attempts": 5, "failed_attempts": 4, "session_rotations": 5,
        "slots": [primary(0, "482915", b"real"), decoy(1, "1379", b"decoy")],
        "unlocks": [("1379", 1, 5), ("1", INVALID, 5), ("482915", INVALID, 5), ("1379", INVALID, 5)],
    },
    {
        "name": "04-damaged-decoy",
        "description": "The decoy's envelope opens and its payload does not authenticate. Its PIN returns corrupt and wipes "
                       "nothing; the panic PIN that opens it wipes the real profile and then returns corrupt.",
        "seed": b"\x24" * 32, "device_secret": b"\xa4" * 32, "kdf": (256, 2, 1),
        "max_attempts": 0, "failed_attempts": 0, "session_rotations": 1,
        "slots": [decoy(1, "1379", b"decoy", damaged=True), primary(2, "482915", b"real"), panic(3, "0000", 1)],
        "unlocks": [("1379", CORRUPT, 1), ("482915", 2, 0), ("0000", CORRUPT, 0), ("482915", INVALID, 0),
                    ("1379", CORRUPT, 0)],
    },
]


def vector(sc):
    return {
        **v1_vector(sc, write_file),
        "format_version": 2,
        "session_rotations": sc["session_rotations"],
        "session_rotations_after_unlocks": [count for _, _, count in sc["unlocks"]],
    }


if __name__ == "__main__":
    run("v2-python", [vector(sc) for sc in SCENARIOS])
