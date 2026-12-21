"""Build the native distribution binary and account for compiler work."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from assemble import PLATFORMS

# Pinned compiler, production CLI and its internal libraries. Exclude vendor
# diagnostics from the budget but always emit them to the build log.
INTERNAL_TARGETS = {"claude", "dario_html", "dario_unicode"}
WARNING_LIMIT = {
    "win32-x64": 936, "win32-arm64": 936,
    "darwin-x64": 840, "darwin-arm64": 840,
    "linux-x64": 814, "linux-arm64": 814,
    "linux-x64-musl": 816, "linux-arm64-musl": 816,
}


def command(target, zig, glibc, units=None):
    if glibc and not zig:
        raise ValueError("A glibc floor requires cargo-zigbuild")
    args = ["cargo-zigbuild", "zigbuild"] if zig else ["cargo", "build", "--timings"]
    if units is not None:
        if zig or units not in (1, 8, 16, 32):
            raise ValueError("Unsupported native benchmark configuration")
        args.extend(["--config", f"profile.dist.package.claude-code-rust.codegen-units={units}"])
    return args + ["--locked", "--profile", "dist", "--bin", "claude", "--target",
                   target + ("." + glibc if glibc else ""), "--message-format=json"]


def summarize(messages, binary, diagnostics):
    warnings = Counter()
    reused = compiled = 0
    found = finished = False
    for line in messages:
        message = json.loads(line)
        reason = message["reason"]
        if reason == "compiler-message":
            diagnostic = message["message"]
            if diagnostic.get("rendered"):
                diagnostics.write(diagnostic["rendered"])
            if message["target"]["name"] in INTERNAL_TARGETS and diagnostic["level"] == "warning":
                code = diagnostic.get("code") or {}
                warnings[code.get("code", "other")] += 1
        elif reason == "compiler-artifact":
            if message["fresh"]:
                reused += 1
            else:
                compiled += 1
            if (message["target"]["name"] == "claude" and message.get("executable")
                    and Path(message["executable"]).resolve() == binary.resolve()):
                found = True
        elif reason == "build-finished":
            finished = message["success"]
    if not found or not finished:
        raise RuntimeError("Missing successful Cargo build for the expected distribution executable")
    return compiled, reused, warnings


def check_warnings(platform, count):
    excess = count - WARNING_LIMIT[platform]
    if excess > 0:
        raise RuntimeError(f"CLI warnings exceeded the {platform} limit by {excess}")


def build(args):
    binary = Path("target") / args.target / "dist" / ("claude.exe" if os.name == "nt" else "claude")
    start = time.monotonic()
    with tempfile.TemporaryFile() as messages:
        # Keep Cargo's progress on stderr. No shell, no pipeline, no masking a
        # failed compiler with a successful formatter or an old executable.
        status = subprocess.run(command(args.target, args.zig, args.glibc, args.units), stdout=messages)
        messages.seek(0)
        if status.returncode:
            for line in messages:
                try:
                    error = json.loads(line).get("message", {}).get("rendered")
                except (ValueError, AttributeError):
                    error = line.decode(errors="replace")
                if error:
                    print(error, file=sys.stderr)
            raise subprocess.CalledProcessError(status.returncode, status.args)
        compiled, reused, warnings = summarize(messages, binary, sys.stderr)
    elapsed = time.monotonic() - start
    count = sum(warnings.values())
    limit = WARNING_LIMIT[args.platform]
    report = [
        f"### Distribution build ({args.platform})",
        f"- Build time {elapsed:.1f} s",
        f"- Cargo artifacts compiled {compiled}, reused {reused}",
        f"- Executable size {binary.stat().st_size:,} bytes",
        f"- CLI warnings {count} / {limit} ({dict(warnings)})",
    ]
    if sys.platform in ("darwin", "linux"):
        import resource
        scale = 1024**2 if sys.platform == "darwin" else 1024
        rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        report.append(f"- Child process peak RSS {rss / scale:.0f} MiB")
    text = "\n".join(report) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(text)
    check_warnings(args.platform, count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--zig", action="store_true")
    parser.add_argument("--glibc", default="")
    parser.add_argument("--units", type=int, help="Override CLI codegen units for native benchmarks")
    sys.stderr.reconfigure(encoding="utf-8")
    build(parser.parse_args())
