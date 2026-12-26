"""Independent reference of the duress vault format v1 and the experimental v2, written from docs/SPEC.md only.

Purpose: check that the specification text is enough to interoperate with the Rust implementation.
Test use only (pure Python: slow and not constant-time).
"""

import os
import struct

from primitives import argon2id, hkdf_sha256, xchacha_open, xchacha_seal

VERSION = 0x01
VERSION_V2 = 0x02
NEWER_VERSIONS = range(0x03, 0x10)  # SPEC §5 step 1
SLOT_COUNT = 4
SLOT_PLAINTEXT_LEN = 4096
NONCE_LEN = 24
TAG_LEN = 16
SLOT_LEN = NONCE_LEN + SLOT_PLAINTEXT_LEN + TAG_LEN
HEADER_LEN = 52
INNER_LEN = HEADER_LEN + SLOT_COUNT * SLOT_LEN
FILE_LEN = 1 + NONCE_LEN + INNER_LEN + TAG_LEN
# Experimental v2: one PIN envelope per slot (nonce + encrypted 32-byte data key + tag), then session_rotations
# (u32 LE: PIN changes made from a session since the last successful primary attempt), all inside the outer seal.
WRAP_LEN = NONCE_LEN + 32 + TAG_LEN
V2_FILE_LEN = FILE_LEN + SLOT_COUNT * WRAP_LEN + 4

PRIMARY, DECOY, PANIC = 1, 2, 3
MAX_PROFILE_DATA_LEN = SLOT_PLAINTEXT_LEN - 5 - 40 - (1 + (SLOT_COUNT - 1) * 34)


class InvalidPin(Exception):
    pass


class Corrupt(Exception):
    pass


class UnsupportedVersion(Exception):
    """A newer version wrote the file (SPEC §5 step 1): not damage."""


class _Reader:
    def __init__(self, b):
        self.b, self.pos = b, 0

    def take(self, n):
        if self.pos + n > len(self.b):
            raise Corrupt("truncated")
        out = self.b[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self):
        return self.take(1)[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def index(self):
        i = self.u8()
        if i >= SLOT_COUNT:
            raise Corrupt("index out of range")
        return i


def decode_slot(pt):
    """SPEC §3.1. Returns (kind, fields)."""
    if len(pt) != SLOT_PLAINTEXT_LEN:
        raise Corrupt("bad slot length")
    kind = pt[0]
    body_len = struct.unpack("<I", pt[1:5])[0]
    if kind not in (PRIMARY, DECOY, PANIC) or body_len > SLOT_PLAINTEXT_LEN - 5:
        raise Corrupt("bad slot header")
    if any(pt[5 + body_len:]):
        raise Corrupt("non-zero padding")
    r = _Reader(pt[5:5 + body_len])

    def profile():
        storage_key = r.take(32)
        secret = r.take(r.u32())
        settings = r.take(r.u32())
        if len(secret) + len(settings) > MAX_PROFILE_DATA_LEN:
            raise Corrupt("profile too large")
        return {"storage_key": storage_key, "secret": secret, "settings": settings}

    if kind == PRIMARY:
        fields = {"profile": profile(), "dir": []}
        n = r.u8()
        if n > SLOT_COUNT - 1:
            raise Corrupt("directory too long")
        for _ in range(n):
            index, kind_, key = r.index(), r.u8(), r.take(32)
            if kind_ not in (DECOY, PANIC):
                raise Corrupt("bad directory kind")
            if any(index == e[0] for e in fields["dir"]):
                raise Corrupt("duplicate directory entry")
            fields["dir"].append((index, kind_, key))
    elif kind == DECOY:
        fields = {"profile": profile()}
    else:
        fields = {"decoy_index": r.index(), "decoy_key": r.take(32)}
        n = r.u8()
        if n > SLOT_COUNT:
            raise Corrupt("wipe list too long")
        fields["wipe"] = [r.index() for _ in range(n)]
        if len(set(fields["wipe"])) != n:
            raise Corrupt("duplicate wipe entry")
    if r.pos != len(r.b):
        raise Corrupt("trailing bytes")
    return kind, fields


class Vault:
    """Operates on the raw bytes of a vault file, like storage would."""

    def __init__(self, file_bytes, device_secret=None):
        self.file = bytes(file_bytes)
        ikm = device_secret if device_secret is not None else b"\x00" * 32
        self.outer_key = hkdf_sha256(ikm, b"duress/v1/outer", b"outer-key")
        self.kdf_secret = hkdf_sha256(device_secret, b"duress/v1/kdf", b"kdf-secret") if device_secret else b""
        self._kdf_cache = {}

    # -- §3 file layout

    def _load(self):
        f = self.file
        version = f[0] if f else None
        if version in NEWER_VERSIONS:  # before the length: a newer format can have any
            raise UnsupportedVersion(f"version {version}")
        if (version, len(f)) not in ((VERSION, FILE_LEN), (VERSION_V2, V2_FILE_LEN)):
            raise Corrupt("bad length or version")
        inner = xchacha_open(self.outer_key, bytes([version]), f[1:])
        if inner is None:
            raise Corrupt("outer seal")
        m, t, p, max_attempts, failed = struct.unpack("<5I", inner[:20])
        salt = inner[20:52]
        if not (1 <= t <= 8 and 1 <= p <= 4 and 8 * p <= m <= 262144):
            raise Corrupt("kdf params")
        slots = [inner[HEADER_LEN + i * SLOT_LEN:HEADER_LEN + (i + 1) * SLOT_LEN] for i in range(SLOT_COUNT)]
        wraps, rotations = None, None
        if version == VERSION_V2:
            tail = inner[INNER_LEN:]
            wraps = [tail[i * WRAP_LEN:(i + 1) * WRAP_LEN] for i in range(SLOT_COUNT)]
            # Every u32 is valid here; the limit on PIN changes is a rule for writers, not for the parser.
            rotations = struct.unpack("<I", tail[SLOT_COUNT * WRAP_LEN:])[0]
        return {"m": m, "t": t, "p": p, "max": max_attempts, "failed": failed, "salt": salt, "slots": slots,
                "wraps": wraps, "rotations": rotations}

    def _store(self, st):
        inner = struct.pack("<5I", st["m"], st["t"], st["p"], st["max"], st["failed"]) + st["salt"]
        inner += b"".join(st["slots"])
        assert len(inner) == INNER_LEN
        version = VERSION
        if st["wraps"] is not None:
            version = VERSION_V2
            inner += b"".join(st["wraps"]) + struct.pack("<I", st["rotations"])
        self.file = bytes([version]) + xchacha_seal(self.outer_key, os.urandom(NONCE_LEN), bytes([version]), inner)

    @staticmethod
    def _aad(st, i):
        label = b"duress/v1/slot" if st["wraps"] is None else b"duress/v2/slot"
        return label + bytes([i]) + struct.pack("<3I", st["m"], st["t"], st["p"]) + st["salt"]

    # -- §4 KDF

    def _slot_key(self, st, pin):
        ck = (pin, st["salt"], st["m"], st["t"], st["p"])
        if ck not in self._kdf_cache:  # caching is a test-speed shortcut, not part of the spec
            k = argon2id(pin, st["salt"], st["t"], st["m"], st["p"], 32, secret=self.kdf_secret)
            self._kdf_cache[ck] = hkdf_sha256(k, None, b"duress/v1/slot-key")
        return self._kdf_cache[ck]

    def _wipe(self, st, i):
        """Replaces a slot (and in v2 its envelope) with random bytes."""
        st["slots"][i] = os.urandom(SLOT_LEN)
        if st["wraps"] is not None:
            st["wraps"][i] = os.urandom(WRAP_LEN)

    # -- §5 unlock

    def unlock(self, pin):
        st = self._load()
        before = st["failed"]
        st["failed"] = min(before + 1, 0xFFFFFFFF)  # saturating u32, as in the Rust core
        self._store(st)  # step 2: persist the attempt before PIN work
        try:
            return self._decide(st, pin, before)
        finally:
            self._store(st)  # step 7: exactly one more write, whatever the outcome (errors included)

    def _decide(self, st, pin, before):
        key = self._slot_key(st, pin)
        v2 = st["wraps"] is not None
        # v2: the PIN key opens a per-slot envelope holding the payload key; on an envelope miss a dummy payload key
        # (HKDF-SHA-256 of the candidate slot key, no salt, fixed info) keeps the same payload work.
        dummy = hkdf_sha256(key, None, b"duress/v2/missed-envelope") if v2 else None
        match, damaged = None, False
        for i in range(SLOT_COUNT):
            data = key
            if v2:
                data = xchacha_open(key, self._aad(st, i) + b"/pin-wrap", st["wraps"][i])
            pt = xchacha_open(data if data is not None else dummy, self._aad(st, i), st["slots"][i])
            if v2 and data is not None and pt is None:
                damaged = True  # an envelope matches but its payload does not authenticate: corruption
            if match is None and data is not None and pt is not None:
                match = (i, data, pt)
        if damaged:
            raise Corrupt("matching envelope with invalid payload")

        if match is None:
            if st["max"] > 0 and st["failed"] >= st["max"]:
                for j in range(SLOT_COUNT):
                    self._wipe(st, j)
            raise InvalidPin()

        i, key, pt = match
        try:
            kind, fields = decode_slot(pt)
            if kind == PANIC and fields["decoy_index"] == i:
                raise Corrupt("panic slot names itself as its decoy")
        except Corrupt:
            if pt[0] == PANIC:  # step 6: a malformed panic slot still wipes every other slot (fail safe)
                for j in range(SLOT_COUNT):
                    if j != i:
                        self._wipe(st, j)
            raise
        if kind == PRIMARY:
            st["failed"] = 0
            if st["wraps"] is not None:
                st["rotations"] = 0  # only a successful primary attempt resets the count; all else keeps it
            st["slots"][i] = xchacha_seal(key, os.urandom(NONCE_LEN), self._aad(st, i), pt)
            profile = fields["profile"]
        elif kind == DECOY:
            st["failed"] = before  # only this attempt is returned; a saturated counter stays
            st["slots"][i] = xchacha_seal(key, os.urandom(NONCE_LEN), self._aad(st, i), pt)
            profile = fields["profile"]
        else:
            st["failed"] = before  # only this attempt is returned; a saturated counter stays
            d, dkey = fields["decoy_index"], fields["decoy_key"]
            for w in fields["wipe"]:
                if w not in (i, d):
                    self._wipe(st, w)
            dpt = xchacha_open(dkey, self._aad(st, d), st["slots"][d])
            try:
                dkind, dfields = decode_slot(dpt) if dpt is not None else (None, None)
            except Corrupt:
                dkind, dfields = None, None
            if dkind != DECOY:
                raise Corrupt("panic decoy missing")  # the wipe is still persisted by the final write
            st["slots"][d] = xchacha_seal(dkey, os.urandom(NONCE_LEN), self._aad(st, d), dpt)
            profile = dfields["profile"]
        return profile
