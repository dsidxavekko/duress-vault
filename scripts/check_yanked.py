"""Fail if a lockfile pins a crate version that its authors withdrew (yanked) from crates.io.

Cargo keeps using such a version without a warning, and OSV has no record of it. Standard library only.
"""

import argparse
import concurrent.futures
import json
from pathlib import Path
import re
import sys
import time
import urllib.request

INDEX = "https://index.crates.io"
MAX_INDEX_BYTES = 64 * 1024 * 1024  # far above any real entry; a larger answer is an error, not a pass
SOURCE = "registry+https://github.com/rust-lang/crates.io-index"


def index_path(name):
    name = name.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def locked(text):
    """The crates.io packages of a Cargo.lock. (tomllib needs Python 3.11, the repository supports 3.10.)"""
    for block in text.split("[[package]]")[1:]:
        package = dict(re.findall(r'^(\w+) = "(.*)"$', block, flags=re.M))
        if package.get("source") == SOURCE:
            yield package["name"], package["version"]


def yanked(index, name, version):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(f"{index}/{index_path(name)}", timeout=30) as response:
                body = response.read(MAX_INDEX_BYTES + 1)
            break
        except OSError:
            if attempt == 2:
                raise
            time.sleep(attempt + 1)
    if len(body) > MAX_INDEX_BYTES:
        raise ValueError(f"index entry of {name} is larger than {MAX_INDEX_BYTES} bytes")
    entries = [json.loads(line) for line in body.splitlines() if line]
    # A version that is missing from the index is an error, not a pass.
    return next(e["yanked"] for e in entries if e["vers"] == version)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lockfile", type=Path, nargs="+")
    parser.add_argument("--index", default=INDEX, help="base URL of the sparse index")
    args = parser.parse_args()
    crates = {crate for path in args.lockfile for crate in locked(path.read_text(encoding="utf-8"))}
    if not crates:
        sys.exit("No crates.io packages in the lockfiles")
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        checks = {crate: pool.submit(yanked, args.index, *crate) for crate in sorted(crates)}
    bad = []
    for (name, version), check in checks.items():
        try:
            if check.result():
                bad.append(f"{name} {version} is yanked")
        except (OSError, ValueError, KeyError, StopIteration) as error:
            bad.append(f"{name} {version} could not be checked: {error!r}")
    if bad:
        sys.exit("\n".join(bad))
    print(f"{len(crates)} crates checked, none yanked")


if __name__ == "__main__":
    main()
