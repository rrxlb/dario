import argparse
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import build_dist
from assemble import PLATFORMS


class DistributionBuildTests(unittest.TestCase):
    def test_all_targets_have_a_warning_budget(self):
        self.assertEqual(set(build_dist.WARNING_LIMIT), set(PLATFORMS))
        for platform in PLATFORMS:
            limit = build_dist.WARNING_LIMIT[platform]
            build_dist.check_warnings(platform, limit)
            with self.assertRaisesRegex(RuntimeError, "exceeded"):
                build_dist.check_warnings(platform, limit + 1)

    def test_distribution_profile_and_linux_floor_are_preserved(self):
        triple = "x86_64-unknown-linux-gnu"
        command = build_dist.command(triple, True, "2.28")
        self.assertEqual(command[:2], ["cargo-zigbuild", "zigbuild"])
        self.assertEqual(command[command.index("--target") + 1], triple + ".2.28")
        self.assertIn(triple, build_dist.command(triple, True, ""))
        with self.assertRaises(ValueError):
            build_dist.command(triple, False, "2.28")
        native = build_dist.command("aarch64-apple-darwin", False, "")
        self.assertEqual(native[:2], ["cargo", "build"])
        self.assertNotIn("--config", native)
        experiment = build_dist.command("aarch64-apple-darwin", False, "", 16)
        self.assertIn("profile.dist.package.claude-code-rust.codegen-units=16", experiment)
        with self.assertRaises(ValueError):
            build_dist.command(triple, True, "2.28", 16)
        for args in [native, command]:
            self.assertIn("--locked", args)
            self.assertEqual(args[args.index("--profile") + 1], "dist")
            self.assertEqual(args[args.index("--bin") + 1], "claude")

    def test_failed_compiler_cannot_pass_with_a_preexisting_executable(self):
        args = argparse.Namespace(platform="linux-x64", target="test", zig=False, glibc="", units=None)
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 101)):
            with self.assertRaises(subprocess.CalledProcessError):
                build_dist.build(args)

    def test_count_only_application_warnings_and_require_successful_artifact(self):
        output = io.StringIO()
        binary = Path("target/example/dist/claude")
        warning = dict(level="warning", code={"code": "dead_code"}, rendered="warning\n")
        messages = [
            dict(reason="compiler-message", target={"name": "dep"}, message=warning),
            dict(reason="compiler-message", target={"name": "claude"}, message=warning),
            dict(reason="compiler-artifact", target={"name": "dep"}, fresh=True),
            dict(reason="compiler-artifact", target={"name": "claude"}, fresh=False,
                 executable=str(binary)),
            dict(reason="build-finished", success=True),
        ]

        def read(items):
            return build_dist.summarize(map(json.dumps, items), binary, output)

        self.assertEqual(read(messages), (1, 1, {"dead_code": 1}))
        self.assertEqual(output.getvalue(), "warning\nwarning\n")
        messages[0]["target"]["name"] = "dario_html"
        self.assertEqual(read(messages), (1, 1, {"dead_code": 2}))
        for invalid in (messages[:-1], messages[-1:], messages[:-1] + [
                dict(reason="build-finished", success=False)]):
            with self.assertRaises(RuntimeError):
                read(invalid)
        messages[3]["executable"] = "target/example/ci/claude"
        with self.assertRaises(RuntimeError):
            read(messages)
