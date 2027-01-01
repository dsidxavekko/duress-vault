"""scripts/daytona-ci.py with a stand-in for the Daytona SDK: no account, no network."""
import contextlib
import importlib.util
import io
import os
import shlex
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


class NotFoundError(Exception):
    """What the API raised for an image that was never imported (run 53129074267), not ImageNotFoundError."""


def run(check="rust", *, known=True, state="started", reason="exited", exit_code=0, error=None):
    """The exit status of main() (or the exception it raised), the v2 client and the printed text."""
    client = mock.Mock()
    image = types.SimpleNamespace(status="ready", error=None)
    client.images.get.side_effect = None if known else NotFoundError()
    client.images.get.return_value = client.images.pull.return_value = image
    sandbox = client.create.return_value
    sandbox.state = state
    sandbox.process.run.return_value = types.SimpleNamespace(output="::error::x\n", reason=reason, exit_code=exit_code)
    sandbox.process.run.side_effect = error
    sdk = types.ModuleType("daytona")
    sdk.Daytona = lambda config: types.SimpleNamespace(v2=client)
    sdk.DaytonaConfig = dict
    v2 = types.ModuleType("daytona.v2")
    v2.NotFoundError, v2.Resources = NotFoundError, dict
    v2.ImageNotFoundError = type("ImageNotFoundError", (NotFoundError,), {})
    env = {"GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": "1", "DAYTONA_API_KEY": "test",
           "DAYTONA_CHECK": check}
    spec = importlib.util.spec_from_file_location("daytona_ci", ROOT / "scripts/daytona-ci.py")
    script = importlib.util.module_from_spec(spec)
    out = io.StringIO()
    with mock.patch.dict(sys.modules, {"daytona": sdk, "daytona.v2": v2}), mock.patch.dict(os.environ, env), \
            contextlib.redirect_stdout(out):
        spec.loader.exec_module(script)
        try:
            status = script.main()
        except (Exception, SystemExit) as exception:
            status = exception
    return status, client, out.getvalue()


class DaytonaCheck(unittest.TestCase):
    def test_cost_is_bounded_by_the_server(self):
        """v2 deletes a sandbox after 5 minutes by default, and one core is 2 vCPUs."""
        for check, minutes in (("rust", 20), ("v1-writers", 30), ("timing-repeat", 30), ("model-soak", 30)):
            _, client, _ = run(check)
            options = client.create.call_args.kwargs
            self.assertEqual(options["lifecycle_policy"],
                             {"timeout_seconds": minutes * 60, "on_timeout": "delete", "idle_expiry_seconds": -1})
            self.assertEqual((options["resources"]["cpu"], options["resources"]["cpu_max"]), (2, 2))
            limit = client.create.return_value.process.run.call_args.kwargs["execution_timeout"]
            self.assertEqual(limit, (minutes - 5) * 60)

    def test_result_is_the_exit_code(self):
        self.assertEqual(run()[0], 0)
        self.assertEqual(run(exit_code=101)[0], 101)

    def test_a_command_that_did_not_end_by_itself_fails(self):
        for reason in ("timed_out", "lost", "signaled", "failed", "unknown"):
            for code in (None, 0):
                self.assertEqual(run(reason=reason, exit_code=code)[0], 1, reason)
        self.assertEqual(run(exit_code=None)[0], 1)

    def test_sandbox_is_always_deleted(self):
        for options in ({}, {"exit_code": 1}, {"state": "queued"}, {"error": RuntimeError("connection lost")}):
            status, client, _ = run(**options)
            client.delete.assert_called_once()
            self.assertEqual(status == 0, options == {}, options)

    def test_image_is_imported_once_and_pinned(self):
        _, client, _ = run()
        client.images.pull.assert_not_called()
        _, client, _ = run(known=False)
        self.assertRegex(client.images.pull.call_args.args[0], r"@sha256:[0-9a-f]{64}$")
        self.assertEqual(client.images.pull.call_args.kwargs["name"], client.create.call_args.args[0])
        # Run 53131182359: "region_id 'eu' is too broad for an image; name a narrower region".
        self.assertRegex(client.images.pull.call_args.kwargs["builder_sandbox"]["region"], r"^eu-[a-z]+-[a-z]+-\d$")
        self.assertEqual(client.create.call_args.kwargs["region"], "eu")

    def test_remote_script_is_valid_and_keeps_the_installer_name(self):
        """rustup-init saved as tmp.XXXX stops with "unknown proxy name: 'tmp'"."""
        for check in ("rust", "v1-writers", "timing-repeat", "model-soak"):
            command = shlex.split(run(check)[1].create.return_value.process.run.call_args.args[0])
            self.assertEqual(command[:2], ["bash", "-c"])
            self.assertEqual(subprocess.run(["bash", "-n", "-c", command[2]], capture_output=True).returncode, 0, check)
            self.assertRegex(command[2], r'(?m)^rustup_init="[^"\n]*/rustup-init"')

    def test_remote_output_cannot_be_a_workflow_command(self):
        self.assertNotRegex(run()[2], r"(?m)^::")


if __name__ == "__main__":
    unittest.main()
