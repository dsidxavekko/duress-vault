"""Rules for the GitHub workflows and packaging files that no build would notice. Standard library only."""

import plistlib
import os
import re
import subprocess
import tempfile
import textwrap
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
            if "dart-lang/setup-dart" in step:
                self.assertRegex(step, r"(?m)^ +cache: false\b")

    def test_gate_checks_the_tag_and_withdrawn_crates(self):
        self.assertIn("scripts/verify-tag.sh", self.jobs["gate"])
        self.assertIn("scripts/check_yanked.py", self.jobs["gate"])

    def test_a_tag_must_be_a_version_before_it_is_used(self):
        step = next(s for s in steps(self.jobs["gate"]) if "id: version" in s)
        script = textwrap.dedent(step.split("run: |\n", 1)[1])
        grammar = re.search(r'"\$VERSION" =~ (\S+) \]\]', (ROOT / "scripts/package-release.sh").read_text())[1]
        self.assertIn(f'"$version" =~ {grammar} ]]', script)
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "Cargo.toml").write_text('version = "0.1.0"\n')
            Path(directory, "scripts").mkdir()
            Path(directory, "scripts/release_notes.py").write_text("print('called')\n")

            def run(event, ref):
                Path(directory, "notes.md").unlink(missing_ok=True)
                env = dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_REF_NAME=ref, GITHUB_SHA="abc",
                           GITHUB_REPOSITORY="owner/repo", GITHUB_OUTPUT=str(Path(directory, "output")))
                code = subprocess.run(["bash", "-e", "-c", script], cwd=directory, env=env,
                                      capture_output=True).returncode
                return code, Path(directory, "notes.md").exists()

            for ref in ("v0.1.0", "v0.1.0-alpha.1"):
                self.assertEqual(run("push", ref), (0, True), ref)
            self.assertEqual(run("workflow_dispatch", "main"), (0, True))
            for ref in ("v0.1.0-a/b", "v0.1.0-$(id)", "v0.1.0-a;b", "v0.1.0-", "v0.1.0-a b", "v0.1.0-a\nx=y"):
                self.assertEqual(run("push", ref), (1, False), ref)


class DeviceLog(unittest.TestCase):
    def test_every_attempt_starts_without_a_device_log(self):
        for script, start in (("ci-android-demo.sh", "\nfor attempt in "), ("ci-ios-demo.sh", "\nrun_attempt() {")):
            attempt = (ROOT / "scripts" / script).read_text(encoding="utf-8").split(start, 1)[1]
            self.assertLess(attempt.index("rm -f device.log"), attempt.index("flutter test"), script)

    def test_both_platforms_run_every_scenario_from_one_entry_point(self):
        """Directory discovery launches the app once per file, and every launch can hang on iOS."""
        folder = ROOT / "demo/flutter/integration_test"
        entry = (folder / "android_ci.dart").read_text(encoding="utf-8")
        tests = sorted(folder.glob("*_test.dart"))
        self.assertTrue(tests)
        for test in tests:
            alias = re.search(rf"(?m)^import '{re.escape(test.name)}' as (\w+);$", entry)
            self.assertIsNotNone(alias, test.name)
            self.assertRegex(entry, rf"(?m)^  {alias[1]}\.main\(\);$", test.name)
        self.assertIn("scripts/ci-ios-demo.sh", WORKFLOWS["ios.yml"])
        for script in ("ci-android-demo.sh", "ci-ios-demo.sh"):
            text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
            runs = re.findall(r"(?m)^ *(?:timeout [^#\n]*)?flutter test (?:--no-pub |-v )?(\S+)", text)
            self.assertEqual(runs, ["integration_test/android_ci.dart"], script)


class Workflows(unittest.TestCase):
    def test_actions_are_pinned_by_commit(self):
        for name, text in WORKFLOWS.items():
            for use in re.findall(r"uses: (\S+)", text):
                if not use.startswith("./"):
                    self.assertRegex(use, r"@[0-9a-f]{40}$", name)

    def test_flutter_is_checked_against_a_commit(self):
        """The SDK is cloned by tag and kept in a cache: neither says which commit it is."""
        pins = set()
        for name, text in WORKFLOWS.items():
            clones = text.count("git clone --depth 1 --branch \"$FLUTTER_VERSION\"")
            for job in jobs(name).values():
                for step in steps(job):
                    if "github.com/flutter/flutter.git" in step:
                        check = 'test "$(git -C "$FLUTTER_DIR" rev-parse HEAD)" = "$FLUTTER_COMMIT"'
                        self.assertIn(check, step, name)
                        self.assertLess(step.index(check), step.index('bin/flutter" --version'), name)
            if clones:
                pins.add(tuple(re.findall(r"(?m)^  FLUTTER_(?:VERSION|COMMIT): \"?([\w.]+)", text)))
        self.assertEqual(len(pins), 1)
        self.assertRegex(next(iter(pins))[1], r"^[0-9a-f]{40}$")

    def test_only_main_stores_rust_caches(self):
        """Caches of branches and pull requests can push main's out of the 10 GB the repository has."""
        found = [(name, step) for name in WORKFLOWS for job in jobs(name).values() for step in steps(job)
                 if "Swatinem/rust-cache@" in step]
        self.assertTrue(found)
        for name, step in found:
            self.assertRegex(step, r"(?m)^ +save-if: (false|\$\{\{ github\.ref == 'refs/heads/main' \}\})$", name)

    def test_the_dart_sdk_is_not_cached(self):
        """setup-dart caches it unless told not to: about 250 MB per platform to save a short download."""
        found = [(name, step) for name in WORKFLOWS for job in jobs(name).values() for step in steps(job)
                 if "dart-lang/setup-dart@" in step]
        self.assertTrue(found)
        for name, step in found:
            self.assertRegex(step, r"(?m)^ +cache: false\b", name)

    def test_ci_result_waits_for_every_job(self):
        """CI result is the required check: a job it does not wait for can fail unnoticed."""
        found = jobs("ci.yml")
        needs = re.search(r"(?m)^    needs: \[(.*)\]$", found["result"])[1].split(", ")
        self.assertEqual(set(needs), set(found) - {"result"})

    def test_every_job_has_a_time_limit(self):
        """GitHub lets a stuck job run for 6 hours. A job that calls a reusable workflow cannot set a limit."""
        for name in WORKFLOWS:
            for job, text in jobs(name).items():
                if not re.search(r"(?m)^    uses:", text):
                    self.assertRegex(text, r"(?m)^    timeout-minutes: [1-9]\d*( +#.*)?$", f"{name}: {job}")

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
