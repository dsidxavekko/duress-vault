"""Runs test-vectors/v1 and test-vectors/v1-python through the independent Python reference.

    python3 -I reference/python/check_vectors.py
"""

import glob
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import primitives  # noqa: E402
from duress_ref import Corrupt, InvalidPin, Vault  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


def main():
    primitives.self_test()
    paths = []
    for folder in ("v1", "v1-python"):
        found = sorted(glob.glob(os.path.join(ROOT, "test-vectors", folder, "*.json")))
        assert found, f"no {folder} test vectors found"
        paths += found
    failures = 0
    for path in paths:
        v = json.load(open(path))
        ds = bytes.fromhex(v["device_secret"]) if v["device_secret"] else None
        vault = Vault(bytes.fromhex(v["file"]), ds)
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
            exp = {k: value for k, value in exp.items() if k != "blob_name_db"}  # the Rust tests check it
            if got != exp:
                failures += 1
                print(f"FAIL {v['name']} pin {pin}: expected {exp}, got {got}")
        print(f"{'ok  ' if not failures else '    '} {v['name']} ({len(v['unlocks'])} unlocks, {time.monotonic() - t0:.1f}s)")
    if failures:
        sys.exit(f"{failures} mismatches")
    print("all test vectors match the independent reference")


if __name__ == "__main__":
    main()
