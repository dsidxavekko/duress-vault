"""Runs the files in test-vectors (v1, v1-python, v2, v2-python) through the independent Python reference.

    python3 -I reference/python/check_vectors.py
"""

import glob
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import primitives  # noqa: E402
from duress_ref import FILE_LEN, V2_FILE_LEN, Corrupt, InvalidPin, Vault  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


ROTATION_FIELDS = ("session_rotations", "session_rotations_after_unlocks")


def rotation_fields_problem(v):
    """Both fields are required in a v2 vector and belong to no v1 vector. Returns what is wrong, or None."""
    if v.get("format_version", 1) != 2:
        return "v1 vector with v2 fields" if any(k in v for k in ROTATION_FIELDS) else None
    missing = [k for k in ROTATION_FIELDS if k not in v]
    if missing:
        return "missing " + ", ".join(missing)
    stored, after = v["session_rotations"], v["session_rotations_after_unlocks"]
    if not isinstance(after, list) or len(after) != len(v["unlocks"]):
        return "session_rotations_after_unlocks is not parallel to unlocks"
    if any(type(n) is not int or not 0 <= n <= 0xFFFFFFFF for n in [stored, *after]):
        return "session_rotations is not a u32"
    return None


def main():
    primitives.self_test()
    paths = []
    for version in ("v1", "v1-python", "v2", "v2-python"):
        found = sorted(glob.glob(os.path.join(ROOT, "test-vectors", version, "*.json")))
        assert found, f"no {version} test vectors found"
        paths += found
    failures = 0
    for path in paths:
        v = json.load(open(path))
        ds = bytes.fromhex(v["device_secret"]) if v["device_secret"] else None
        file = bytes.fromhex(v["file"])
        if file[0] != v.get("format_version", 1) or len(file) != (V2_FILE_LEN if file[0] == 2 else FILE_LEN):
            failures += 1
            print(f"FAIL {v['name']}: format version or length")
        if "missed_envelope" in v:  # envelope-miss dummy key known answer (experimental v2)
            m = v["missed_envelope"]
            got = primitives.hkdf_sha256(bytes.fromhex(m["slot_key"]), None, m["info"].encode()).hex()
            if got != m["dummy_key"] or m["info"] != "duress/v2/missed-envelope":
                failures += 1
                print(f"FAIL {v['name']}: missed-envelope dummy key")
        vault = Vault(file, ds)
        t0 = time.monotonic()
        problem = rotation_fields_problem(v)
        counts = None
        if problem:
            failures += 1
            print(f"FAIL {v['name']}: {problem}")
        elif v.get("format_version", 1) == 2:
            counts = v["session_rotations_after_unlocks"]
            stored = vault._load()["rotations"]
            if stored != v["session_rotations"]:
                failures += 1
                print(f"FAIL {v['name']}: session_rotations is {stored}, expected {v['session_rotations']}")
        for n, exp in enumerate(v["unlocks"]):
            pin = exp["pin"]
            try:
                p = vault.unlock(pin.encode())
                got = {"pin": pin, "result": "ok", "secret": p["secret"].hex(), "settings": p["settings"].hex()}
            except InvalidPin:
                got = {"pin": pin, "result": "invalid_pin"}
            except Corrupt:
                got = {"pin": pin, "result": "corrupt"}
            exp = {k: value for k, value in exp.items() if k != "blob_name_db"}  # the Rust tests check it
            if got != exp:
                failures += 1
                print(f"FAIL {v['name']} pin {pin}: expected {exp}, got {got}")
            if counts is not None:
                stored = vault._load()["rotations"]
                if stored != counts[n]:
                    failures += 1
                    print(f"FAIL {v['name']} pin {pin}: session_rotations is {stored}, expected {counts[n]}")
        print(f"{'ok  ' if not failures else '    '} v{v.get('format_version', 1)} {v['name']} ({len(v['unlocks'])} unlocks, {time.monotonic() - t0:.1f}s)")
    if failures:
        sys.exit(f"{failures} mismatches")
    print("all test vectors match the independent reference")


if __name__ == "__main__":
    main()
