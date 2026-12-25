"""Rules for the GitHub workflows and packaging files that no build would notice. Standard library only."""

import plistlib
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / ".github/workflows").glob("*.yml")}


def jobs(workflow):
    """Job name -> text, by indentation: enough for the layout used in this repository."""
    parts = re.split(r"^  ([\w-]+):\n", WORKFLOWS[workflow].split("\njobs:\n")[1], flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def steps(job):
    lines = "\n".join(line for line in job.splitlines() if not line.lstrip().startswith("#"))
    return re.split(r"^      - ", lines, flags=re.M)[1:]


class ReleaseWorkflow(unittest.TestCase):
    def setUp(self):
        self.jobs = jobs("release.yml")

    def test_nothing_foreign_runs_next_to_the_packed_files(self):
        """The packed files are attested as they are uploaded, so no package or build tool may run before that."""
        package = steps(self.jobs["package"])
        pack = next(i for i, s in enumerate(package) if "package-release.sh" in s)
        upload = next(i for i, s in enumerate(package) if "name: release-dist" in s)
        self.assertEqual(upload, pack + 1)
        for step in package:
            self.assertNotRegex(step, r"setup-dart|test-package|\bdart (pub|run)|gradlew|xcodebuild|cargo ")

    def test_the_library_is_staged_before_it_is_tried_in_an_app(self):
        android = steps(self.jobs["android"])
        upload = next(i for i, s in enumerate(android) if "name: staged-android" in s)
        consumer = next(i for i, s in enumerate(android) if "test-package.sh" in s)
        self.assertLess(upload, consumer)

    def test_publish_checks_the_digest_from_the_packing_job(self):
        publish = steps(self.jobs["publish"])
        check = next(i for i, s in enumerate(publish) if "needs.package.outputs.sums" in s and "sha256sum -c" in s)
        attest = next(i for i, s in enumerate(publish) if "attest-build-provenance" in s)
        self.assertLess(check, attest)
        self.assertNotIn("actions/checkout", self.jobs["publish"])

    def test_every_consumer_must_pass_before_publishing(self):
        needs = re.search(r"needs: \[(.+)\]", self.jobs["publish"])[1].split(", ")
        for name, job in self.jobs.items():
            if name != "publish" and "test-package.sh" in job and "name: staged-" not in job:
                self.assertIn(name, needs)

    def test_tools_are_pinned_and_caches_are_off(self):
        text = WORKFLOWS["release.yml"]
        self.assertNotIn("sdk: stable", text)
        self.assertNotRegex(text, r"actions/cache|rust-cache")
        for step in (s for job in self.jobs.values() for s in steps(job)):
            if "gradle/actions/setup-gradle" in step:
                self.assertIn("cache-disabled: true", step)

    def test_gate_checks_the_tag_and_withdrawn_crates(self):
        self.assertIn("scripts/verify-tag.sh", self.jobs["gate"])
        self.assertIn("scripts/check_yanked.py", self.jobs["gate"])


class Workflows(unittest.TestCase):
    def test_actions_are_pinned_by_commit(self):
        for name, text in WORKFLOWS.items():
            for use in re.findall(r"uses: (\S+)", text):
                if not use.startswith("./"):
                    self.assertRegex(use, r"@[0-9a-f]{40}$", name)

    def test_downloaded_java_must_pass_the_signature_check(self):
        """Without the input, setup-java only warns about a bad signature."""
        found = [(name, step) for name in WORKFLOWS for job in jobs(name).values() for step in steps(job)
                 if "actions/setup-java@" in step]
        self.assertTrue(found)
        for name, step in found:
            self.assertRegex(step, r"(?m)^ +verify-signature: true\b", name)

    def test_ios_downloads_java_only_when_the_image_has_none(self):
        """An outage of the Adoptium API must not fail a runner that already has JDK 21."""
        found = steps(jobs("ios.yml")["ios"])
        image = next(i for i, step in enumerate(found) if re.search(r"(?m)^ +id: jdk$", step))
        download = next(i for i, step in enumerate(found) if "actions/setup-java@" in step)
        self.assertLess(image, download)
        self.assertTrue(found[download].startswith("if: steps.jdk.outputs.found != 'true'\n"))

    def test_documentation_filter_is_shared_with_the_gate(self):
        self.assertIn("scripts/docs-only.sh HEAD", jobs("ci.yml")["changes"])
        for name, text in WORKFLOWS.items():
            self.assertNotRegex(text, r"git diff --name-only", name)

    def test_minimum_rust_for_android_matches_the_build_script(self):
        minor = re.search(r'"\$minor" -lt (\d+)', (ROOT / "scripts/build-android.sh").read_text())[1]
        self.assertIn(f"cargo +1.{minor}.0 check", jobs("ci.yml")["msrv"])


class Repository(unittest.TestCase):
    def git(self, *command):
        return subprocess.run(["git", "-C", ROOT, *command], capture_output=True, text=True)

    def test_private_notes_are_ignored_and_not_tracked(self):
        # The rule must come from the committed file, not from the settings of one clone.
        for path in ("docs/private/note.md", "docs/SECURITY-AUDIT-2000-01-01.md", "docs/STATUS.md"):
            result = self.git("check-ignore", "--no-index", "-v", path)
            self.assertTrue(result.stdout.startswith(".gitignore:"), f"{path}: {result.stdout}")
        self.assertEqual(self.git("ls-files", "docs/private", "docs/SECURITY-AUDIT-*").stdout, "")

    def test_android_rules_keep_the_annotations_jna_reads(self):
        rules = (ROOT / "android/duress/consumer-rules.pro").read_text(encoding="utf-8")
        self.assertRegex(rules, r"(?m)^-keepattributes .*\bRuntimeVisibleAnnotations\b")

    def test_ios_privacy_manifest_declares_file_metadata(self):
        self.assertIn('.process("PrivacyInfo.xcprivacy")', (ROOT / "ios/Package.swift").read_text())
        manifest = plistlib.loads((ROOT / "ios/Sources/Duress/PrivacyInfo.xcprivacy").read_bytes())
        self.assertEqual(manifest["NSPrivacyAccessedAPITypes"], [{
            "NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryFileTimestamp",
            "NSPrivacyAccessedAPITypeReasons": ["C617.1"]}])


if __name__ == "__main__":
    unittest.main()
