"""Render GitHub release notes from the tagged checkout's CHANGELOG.md."""

import argparse
import re
from pathlib import Path

# Code and escaped characters are matched only to be skipped: a link written inside them is not a link.
CODE_SPAN = r"(?<!`)(?P<ticks>`+)(?!`)(?:[^\n]|\n(?![ \t]*(?:\n|[-*+] |#)))+?(?<!`)(?P=ticks)(?!`)"
MARKDOWN = re.compile(
    r"^[ \t]*(?P<fence>```+(?=[^`\n]*$)|~~~+)(?s:.*?)(?:^[ \t]*(?P=fence)[`~]*[ \t]*$|\Z)"
    r"|\\."
    r"|(?P<text>\[(?:\\.|`[^`\n]*`|\[[^][\n]*\]|[^][\\`])*\]\()"
    r"(?P<path>(?:[\w.-]+/)*[\w.-]+\.md(?:#[^)\n]*)?)\)"
    r"|" + CODE_SPAN,
    re.MULTILINE)


def render(changelog: str, tag: str, repository: str, preview: str | None = None) -> str:
    version = tag.removeprefix("v")
    # Match the entire version so alpha.1 never selects alpha.10 or Unreleased.
    sections = re.split(r"^##[ \t]+(.+)$", changelog, flags=re.MULTILINE)
    heading = re.compile("Unreleased" if preview else re.escape(version) + r" — \d{4}-\d{2}-\d{2}")
    matches = [body.strip() for title, body in zip(sections[1::2], sections[2::2])
               if heading.fullmatch(title.strip())]
    if len(matches) != 1 or not matches[0]:
        raise ValueError(f"Expected one non-empty CHANGELOG.md section for {tag}")

    base = f"https://github.com/{repository}/blob/{preview or tag}"
    # Release descriptions have no repository-relative base for documentation links.
    changes = MARKDOWN.sub(lambda m: f"{m['text']}{base}/{m['path']})" if m["path"] else m[0], matches[0])
    if preview:
        return f"**Dry run for {version}. No signed release.**\n\n{changes}\n\n[Full changelog]({base}/CHANGELOG.md)\n"
    return f"""**Pre-release, not audited. Do not protect real funds with it.** Report vulnerabilities privately: see
[SECURITY.md]({base}/SECURITY.md).

## What's changed

{changes}

[Full changelog]({base}/CHANGELOG.md)

## Downloads

| File | Contents |
| --- | --- |
| `duress-android-{version}.aar` | Android library: Kotlin bindings and `libduress_ffi.so` for arm64-v8a, armeabi-v7a, x86_64. Add JNA (`net.java.dev.jna:jna:5.19.1@aar`) as a dependency. |
| `duress-ios-{version}.zip` | Swift package (`Duress`) with `DuressFFI.xcframework` for iPhone and the simulator (Apple Silicon and Intel Macs); add it as a local package. iOS 15+. |
| `duress-dart-{version}.zip` | Dart/Flutter package `duress` with generated bindings and prebuilt libraries for Android, iOS, macOS (arm64) and Linux (x86_64); use it as a path dependency. `native/SHA256SUMS` lists the libraries inside it. |
| `SHA256SUMS` | SHA-256 of the files above. |
| `duress-vault-{version}.intoto.jsonl` | Signed build provenance (Sigstore bundle) for the three packages. |

Verify the files. The last two commands also check that a file belongs to {tag} and not to another release:

```bash
shasum -a 256 -c SHA256SUMS
gh release verify-asset {tag} <file> --repo {repository}
gh attestation verify <file> --repo {repository} --source-ref refs/tags/v{version} \\
  --signer-workflow {repository}/.github/workflows/release.yml
```

Offline: add `--bundle duress-vault-{version}.intoto.jsonl` to `gh attestation verify`.

How to integrate: [docs/INTEGRATION.md]({base}/docs/INTEGRATION.md).
File format: [docs/SPEC.md]({base}/docs/SPEC.md) (v0.1 draft).
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("repository")
    parser.add_argument("--preview", metavar="COMMIT", help="render Unreleased with links to the dry-run commit")
    args = parser.parse_args()
    changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
    print(render(changelog, args.tag, args.repository, args.preview), end="")
