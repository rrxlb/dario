import io
import json
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from apple_test_binary import build, report_resources, select


def artifact(name="claude", kind="bin", test=True):
    return dict(reason="compiler-artifact", profile={"test": test},
                executable=__file__, target={"name": name, "kind": [kind]})


def simulate_build(popen, *outcomes):
    def launch(command, stdout):
        stdout.write(json.dumps(artifact()).encode())
        return popen.return_value

    popen.side_effect = launch
    popen.return_value.__enter__.return_value.wait.side_effect = outcomes


class AppleTestBinary(unittest.TestCase):
    def test_only_the_test_executable_is_selected(self):
        messages = [artifact(test=False), artifact(), {"reason": "build-finished"}]
        self.assertEqual(select(messages), Path(__file__).resolve())

    def test_missing_unexpected_or_multiple_tests_fail_closed(self):
        for messages in ([], [artifact(test=False)], [artifact("other")],
                         [artifact(kind="test")], [artifact(), artifact("extra", "test")]):
            with self.subTest(messages=messages), self.assertRaises(ValueError):
                select(messages)

    @patch("apple_test_binary.report_resources")
    @patch("apple_test_binary.subprocess.Popen")
    def test_long_build_is_sampled_without_restarting_cargo(self, popen, report):
        simulate_build(popen, subprocess.TimeoutExpired("cargo", 60), 0)
        self.assertEqual(build("ci"), Path(__file__).resolve())
        popen.assert_called_once()
        command = popen.call_args.args[0]
        self.assertEqual(command[command.index("--jobs") + 1], "2")
        self.assertEqual(command[command.index("--target") + 1], "aarch64-apple-darwin")
        self.assertIn("--locked", command)
        self.assertIn("--no-run", command)
        self.assertEqual(report.call_count, 2)

    @patch("apple_test_binary.report_resources")
    @patch("apple_test_binary.subprocess.Popen")
    def test_failed_build_cannot_publish_an_earlier_artifact(self, popen, report):
        simulate_build(popen, 101)
        with self.assertRaises(subprocess.CalledProcessError) as failure:
            build("release")
        self.assertEqual(failure.exception.returncode, 101)

    def test_diagnostics_are_private_and_do_not_pollute_the_path(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        samples = ["used = 1M", "1024 /bin/rustc\n2048 rustc\n256 private-marker\n",
                   subprocess.TimeoutExpired("sysctl", 5)]
        with redirect_stdout(stdout), redirect_stderr(stderr), \
                patch("apple_test_binary.subprocess.check_output", side_effect=samples):
            report_resources(60)
            report_resources(120)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("rustc RSS 3 MiB", stderr.getvalue())
        self.assertNotIn("private-marker", stderr.getvalue())
        self.assertIn("sample unavailable", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
