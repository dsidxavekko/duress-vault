"""Check the same release notes command used by the read-only workflow job."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "release_notes.py"
HEADING = "## 0.1.0-alpha.1 — 2026-12-01"
TAG = "v0.1.0-alpha.1"


def generate(changelog, *options):
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "CHANGELOG.md").write_text(changelog, encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), TAG, "owner/repo", *options],
            cwd=directory, text=True, capture_output=True,
        )


class ReleaseNotes(unittest.TestCase):
    def test_preview_uses_unreleased_and_commit_links(self):
        result = generate(f"## Unreleased\n[Guide](docs/API.md)\n{HEADING}\nOld", "--preview", "abc123")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Dry run", result.stdout)
        self.assertIn("blob/abc123/docs/API.md", result.stdout)
        self.assertNotIn("Old", result.stdout)
        self.assertNotIn("attestation", result.stdout)

    def test_selects_exact_version_and_keeps_markdown(self):
        result = generate(f"""# Changelog
## Unreleased
pending
## 0.1.0-alpha.10 — 2026-12-10
later version
{HEADING}

### Fixed

- Preserve `settings` and $HOME.
- See [guide](docs/API.md#session) and [external](https://example.org/doc.md).

## Older
earlier version
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        notes = result.stdout
        self.assertTrue(notes.startswith("**Pre-release, not audited."))
        self.assertIn("## What's changed\n\n### Fixed\n\n- Preserve `settings` and $HOME.", notes)
        base = f"https://github.com/owner/repo/blob/{TAG}"
        self.assertIn(f"[guide]({base}/docs/API.md#session)", notes)
        self.assertIn("[external](https://example.org/doc.md)", notes)
        self.assertIn(f"[Full changelog]({base}/CHANGELOG.md)", notes)
        self.assertIn("duress-android-0.1.0-alpha.1.aar", notes)
        # Bound to the version: without --source-ref an older release passes as a newer one.
        self.assertIn(f"gh release verify-asset {TAG} <file> --repo owner/repo\n", notes)
        self.assertIn("gh attestation verify <file> --repo owner/repo --source-ref refs/tags/v0.1.0-alpha.1 \\\n"
                      "  --signer-workflow owner/repo/.github/workflows/release.yml\n", notes)
        for other in ("pending", "later version", "earlier version"):
            self.assertNotIn(other, notes)

    def test_only_real_links_are_rewritten(self):
        untouched = [
            r"\[escaped](docs/API.md)",
            "Write `[guide](docs/API.md)` or `` a ` [b](docs/API.md) ``.",
            "```markdown\n[fenced](docs/API.md)\n```",
            "  ~~~~\n  ```\n  [nested fence](docs/API.md)\n  ~~~~",
            "a bare ](docs/API.md) is no link",
        ]
        links = ["[`code` text](docs/A.md)", "- a stray ` tick\n- [after it](docs/B.md), then ` another"]
        result = generate(HEADING + "\n" + "\n\n".join(untouched + links))
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in untouched:
            self.assertIn(text, result.stdout)
        base = f"https://github.com/owner/repo/blob/{TAG}"
        self.assertIn(f"[`code` text]({base}/docs/A.md)", result.stdout)
        self.assertIn(f"[after it]({base}/docs/B.md)", result.stdout)

    def test_last_section_without_final_newline(self):
        result = generate(HEADING + "\n\nFinal entry")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Final entry\n\n[Full changelog]", result.stdout)

    def test_missing_empty_and_duplicate_sections_fail_before_publication(self):
        for changelog in ("## Unreleased\nPending", HEADING + "\n \n## Older\nOld",
                          f"{HEADING}\nFirst\n{HEADING}\nSecond"):
            with self.subTest(changelog=changelog):
                result = generate(changelog)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(TAG, result.stderr)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
