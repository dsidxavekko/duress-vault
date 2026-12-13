"""Report compressed asset sizes and uncompressed native library sizes in bytes."""
import argparse
import json
from pathlib import Path
from zipfile import ZipFile


def measure(directory):
    sizes = {}
    for platform, extension in (("android", "aar"), ("ios", "zip"), ("dart", "zip")):
        matches = list(directory.glob(f"duress-{platform}-*.{extension}"))
        if len(matches) != 1:
            raise ValueError(f"expected exactly one {platform} archive")
        archive = matches[0]
        sizes[f"{platform}.{extension}"] = archive.stat().st_size
        with ZipFile(archive) as package:
            for member in package.infolist():
                name = member.filename.removeprefix(archive.stem + "/")
                if name.startswith("DuressFFI.xcframework/"):
                    sizes["ios/XCFramework"] = sizes.get("ios/XCFramework", 0) + member.file_size
                if name.endswith((".so", ".a", ".dylib")):
                    sizes[f"{platform}/{name}"] = member.file_size
    return sizes


def markdown(current, previous):
    print("### Release sizes (bytes)\n")
    print("| Asset | Baseline | Current | Change |\n| --- | ---: | ---: | ---: |")
    growth = []
    for key in sorted(current.keys() | previous.keys()):
        old, new = previous.get(key), current.get(key)
        if old and new is not None and new * 100 > old * 110:
            growth.append(key)
        change = f"{(new / old - 1):+.2%}" if old and new is not None else "—"
        print(f"| `{key}` | {old if old is not None else '—'} | {new if new is not None else '—'} | {change} |")
    if growth:
        print("\n> **Warning** Growth above 10% for " + ", ".join(f"`{key}`" for key in growth))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--baseline", type=Path, help="previous JSON report, switches output to Markdown")
    args = parser.parse_args()
    sizes = measure(args.directory)
    if args.baseline:
        markdown(sizes, json.loads(args.baseline.read_text()))
    else:
        print(json.dumps(sizes, indent=2, sort_keys=True))
