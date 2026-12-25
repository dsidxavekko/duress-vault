"""Independent writer of format v1 files, written from docs/SPEC.md only: it builds each file from its layout, without
the library. With no arguments it writes test-vectors/v1-python/*.json; `--check` compares them with a fresh run instead.

    python3 -I reference/python/write_v1.py [--check]

Test use only: the random bytes come from a fixed seed, and pure Python is slow and not constant-time.
"""

import hashlib
import hmac
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from primitives import argon2id, hkdf_sha256, xchacha_seal  # noqa: E402

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "test-vectors")
SLOTS = 4
PLAINTEXT_LEN = 4096
SEALED_SLOT_LEN = 24 + PLAINTEXT_LEN + 16
KINDS = {"primary": 1, "decoy": 2, "panic": 3}


class Random:
    """SHAKE-256 of the seed, read as a stream. Every nonce, key and filler comes from here."""

    def __init__(self, seed):
        self.data, self.pos = hashlib.shake_256(b"duress-vault writer" + seed).digest(1 << 16), 0

    def take(self, n):
        assert self.pos + n <= len(self.data), "not enough random bytes"
        self.pos += n
        return self.data[self.pos - n:self.pos]


def prefixed(data):
    return struct.pack("<I", len(data)) + data


def slot_plaintext(slot, slots, keys, storage_keys):
    """SPEC §3.1. `keys` holds the key that seals each slot; the directory and panic slots carry copies of them."""
    if slot["kind"] == "panic":
        # The slots this PIN destroys: the primary, always, and the decoys it names.
        wipe = [i for i, s in slots.items() if s["kind"] == "primary"] + slot["also_wipe"]
        body = bytes([slot["opens"]]) + keys[slot["opens"]] + bytes([len(wipe)]) + bytes(wipe)
    else:
        body = storage_keys[slot["index"]] + prefixed(slot["secret"]) + prefixed(slot["settings"])
    if slot["kind"] == "primary":
        others = [s for s in slots.values() if s["kind"] != "primary"]
        body += bytes([len(others)])
        for s in others:
            body += bytes([s["index"], KINDS[s["kind"]]]) + keys[s["index"]]
    plaintext = bytes([KINDS[slot["kind"]]]) + prefixed(body)
    assert len(plaintext) <= PLAINTEXT_LEN
    return plaintext.ljust(PLAINTEXT_LEN, b"\0")


def damage(sealed):
    """One flipped ciphertext bit, so that the slot no longer authenticates."""
    return sealed[:100] + bytes([sealed[100] ^ 1]) + sealed[101:]


def write_file(sc):
    """The bytes of one vault file and the storage key of each profile slot."""
    rnd = Random(sc["seed"])
    device_secret = sc["device_secret"]
    slots = {s["index"]: s for s in sc["slots"]}
    m, t, p = sc["kdf"]
    salt = rnd.take(32)
    params = struct.pack("<3I", m, t, p)
    kdf_secret = hkdf_sha256(device_secret, b"duress/v1/kdf", b"kdf-secret") if device_secret else b""
    keys = {i: hkdf_sha256(argon2id(s["pin"].encode(), salt, t, m, p, 32, secret=kdf_secret), None, b"duress/v1/slot-key")
            for i, s in slots.items()}
    storage_keys = {i: rnd.take(32) for i, s in slots.items() if s["kind"] != "panic"}

    sealed = []
    for i in range(SLOTS):
        if i not in slots:
            sealed.append(rnd.take(SEALED_SLOT_LEN))
            continue
        aad = b"duress/v1/slot" + bytes([i]) + params + salt
        slot = xchacha_seal(keys[i], rnd.take(24), aad, slot_plaintext(slots[i], slots, keys, storage_keys))
        sealed.append(damage(slot) if slots[i].get("damaged") else slot)

    inner = params + struct.pack("<2I", sc["max_attempts"], sc["failed_attempts"]) + salt + b"".join(sealed)
    outer_key = hkdf_sha256(device_secret or bytes(32), b"duress/v1/outer", b"outer-key")
    return b"\x01" + xchacha_seal(outer_key, rnd.take(24), b"\x01", inner), storage_keys


def primary(index, pin, secret, settings=b"", **more):
    return {"index": index, "kind": "primary", "pin": pin, "secret": secret, "settings": settings, **more}


def decoy(index, pin, secret, settings=b"", **more):
    return {"index": index, "kind": "decoy", "pin": pin, "secret": secret, "settings": settings, **more}


def panic(index, pin, opens, also_wipe=(), **more):
    return {"index": index, "kind": "panic", "pin": pin, "opens": opens, "also_wipe": list(also_wipe), **more}


INVALID, CORRUPT = "invalid_pin", "corrupt"

# `unlocks`: the PIN, then the slot whose profile it opens or the error. Written down by hand from the specification, not
# computed.
SCENARIOS = [
    {
        "name": "01-every-kind",
        "description": "The real profile in the last slot, a decoy in the first, a panic PIN and a free slot; the attempt "
                       "counter already in use.",
        "seed": b"\x11" * 32, "device_secret": b"\xb1" * 32, "kdf": (256, 2, 1),
        "max_attempts": 10, "failed_attempts": 4,
        "slots": [decoy(0, "1379", b"decoy secret", b"decoy settings"), panic(2, "0000", 0),
                  primary(3, "482915", b"real secret", b"real settings")],
        "unlocks": [("9999", INVALID), ("1379", 0), ("482915", 3), ("0000", 0), ("482915", INVALID), ("1379", 0),
                    ("0000", 0)],
    },
    {
        "name": "02-full-and-large",
        "description": "All four slots used, no device secret, two Argon2id lanes. One profile has the largest allowed "
                       "secret, one is empty, and the PINs are not digits. The panic PIN also wipes the second decoy. "
                       "failed_attempts is the largest u32.",
        "seed": b"\x12" * 32, "device_secret": None, "kdf": (64, 1, 2),
        "max_attempts": 0, "failed_attempts": 0xFFFFFFFF,
        "slots": [panic(0, "паніка", 2, [3]), primary(1, "correct horse", bytes(range(256)) * 15 + b"\xff" * 108),
                  decoy(2, "é", b"", b""), decoy(3, "4444", b"second", b"{}")],
        "unlocks": [("4444", 3), ("correct horse", 1), ("é", 2), ("паніка", 2), ("4444", INVALID),
                    ("correct horse", INVALID), ("é", 2)],
    },
    {
        "name": "03-one-attempt-left",
        "description": "failed_attempts is one below max_attempts. A decoy unlock returns only its own attempt, so the next "
                       "wrong PIN wipes every slot.",
        "seed": b"\x13" * 32, "device_secret": b"\xb3" * 32, "kdf": (256, 2, 1),
        "max_attempts": 5, "failed_attempts": 4,
        "slots": [primary(0, "482915", b"real"), decoy(1, "1379", b"decoy")],
        "unlocks": [("1379", 1), ("1", INVALID), ("482915", INVALID), ("1379", INVALID)],
    },
    {
        "name": "04-damaged-decoy",
        "description": "The decoy's slot does not authenticate, so its PIN is a wrong PIN. The panic PIN that opens it wipes "
                       "the real profile and then returns corrupt.",
        "seed": b"\x14" * 32, "device_secret": b"\xb4" * 32, "kdf": (256, 2, 1),
        "max_attempts": 0, "failed_attempts": 0,
        "slots": [decoy(1, "1379", b"decoy", damaged=True), primary(2, "482915", b"real"), panic(3, "0000", 1)],
        "unlocks": [("1379", INVALID), ("482915", 2), ("0000", CORRUPT), ("482915", INVALID), ("0000", CORRUPT)],
    },
]


def vector(sc, write=write_file):
    file, storage_keys = write(sc)
    slots = {s["index"]: s for s in sc["slots"]}

    def outcome(pin, result):
        if isinstance(result, str):
            return {"pin": pin, "result": result}
        s = slots[result]
        # Shows which storage key the profile has (SPEC §8).
        name = hmac.new(storage_keys[result], b"duress/v1/blob-name" + b"db", hashlib.sha256).digest()[:16].hex()
        return {"pin": pin, "result": "ok", "secret": s["secret"].hex(), "settings": s["settings"].hex(),
                "blob_name_db": name}

    m, t, p = sc["kdf"]
    return {
        "name": sc["name"],
        "description": sc["description"],
        "seed": sc["seed"].hex(),
        "device_secret": sc["device_secret"].hex() if sc["device_secret"] else None,
        "kdf": {"m_cost_kib": m, "t_cost": t, "p_cost": p},
        "max_attempts": sc["max_attempts"],
        "failed_attempts": sc["failed_attempts"],
        "slots": [{k: v.hex() if isinstance(v, bytes) else v for k, v in s.items()} for s in sc["slots"]],
        "file": file.hex(),
        "unlocks": [outcome(pin, result) for pin, result, *_ in sc["unlocks"]],
    }


def run(folder, vectors):
    """Writes the vectors to test-vectors/<folder>, or with `--check` compares them with the stored files."""
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        sys.exit("usage: [--check]")
    out = os.path.join(VECTORS, folder)
    expected = {v["name"] + ".json": json.dumps(v, indent=2, ensure_ascii=False) + "\n" for v in vectors}
    if not check:
        os.makedirs(out, exist_ok=True)
        for name, text in expected.items():
            with open(os.path.join(out, name), "w", encoding="utf-8") as f:
                f.write(text)
            print("wrote", name)
        return
    if sorted(os.listdir(out)) != sorted(expected):
        sys.exit(f"test-vectors/{folder} holds other files than this writer makes")
    for name, text in expected.items():
        with open(os.path.join(out, name), encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{name} differs from a fresh run")
    print(f"{len(expected)} files match a fresh run")


if __name__ == "__main__":
    run("v1-python", [vector(sc) for sc in SCENARIOS])
