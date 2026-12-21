"""Runs test-vectors/v1 and test-vectors/v2 through the independent Python reference.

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


def main():
    primitives.self_test()
    paths = []
    for version in ("v1", "v2"):
        found = sorted(glob.glob(os.path.join(ROOT, "test-vectors", version, "*.json")))
        assert found, f"no {version} test vectors found"
        paths += found
    failures = 0
    for path in paths:
        v = json.load(open(path))
        ds = bytes.fromhex(v["device_secret"]) if v["device_secret"] else None
        file = bytes.fromhex(v["file"])
        if file[0] != v["format_version"] or len(file) != (V2_FILE_LEN if file[0] == 2 else FILE_LEN):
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
        for exp in v["unlocks"]:
            pin = exp["pin"]
            try:
                p = vault.unlock(pin.encode())
                got = {"pin": pin, "result": "ok", "secret": p["secret"].hex(), "settings": p["settings"].hex()}
            except InvalidPin:
                got = {"pin": pin, "result": "invalid_pin"}
            except Corrupt:
                got = {"pin": pin, "result": "corrupt"}
            if got != exp:
                failures += 1
                print(f"FAIL {v['name']} pin {pin}: expected {exp}, got {got}")
        print(f"{'ok  ' if not failures else '    '} v{v['format_version']} {v['name']} ({len(v['unlocks'])} unlocks, {time.monotonic() - t0:.1f}s)")
    if failures:
        sys.exit(f"{failures} mismatches")
    print("all test vectors match the independent reference")


if __name__ == "__main__":
    main()
