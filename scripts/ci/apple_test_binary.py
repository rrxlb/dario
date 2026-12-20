"""Build the ARM64 test harness on macOS. Only the verified path goes to stdout."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


def select(messages):
    # Refuse to silently drop new integration or library test targets.
    tests = [
        item for item in messages
        if item.get("reason") == "compiler-artifact"
        and item["profile"]["test"] and item.get("executable")
    ]
    if len(tests) != 1 or tests[0]["target"]["name"] != "claude" or tests[0]["target"]["kind"] != ["bin"]:
        raise ValueError("Expected exactly one CLI test binary. Check all Cargo test targets.")
    return Path(tests[0]["executable"]).resolve(strict=True)


def report_resources(elapsed):
    # Sample the host without logging other processes' arguments or environment.
    try:
        free = shutil.disk_usage(".").free / 2**30
        swap = subprocess.check_output(
            ["sysctl", "-n", "vm.swapusage"], text=True, timeout=5
        ).strip()
        processes = subprocess.check_output(
            ["ps", "-A", "-o", "rss=,comm="], text=True, timeout=5
        )
        rustc_kib = sum(
            int(fields[0]) for line in processes.splitlines()
            if len(fields := line.split(None, 1)) == 2 and Path(fields[1]).name == "rustc"
        )
        message = f"rustc RSS {rustc_kib / 1024:.0f} MiB, disk free {free:.1f} GiB, swap {swap}"
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # Diagnostics must never decide whether a valid build passes.
        message = f"resource sample unavailable ({type(error).__name__})"
    print(f"Apple test build +{elapsed}s: {message}", file=sys.stderr, flush=True)


def build(profile):
    # Leave CPU headroom for the hosted runner during LLVM code generation.
    # Keep the full target set so new test targets cannot silently disappear.
    command = [
        "/usr/bin/time", "-l", "nice", "-n", "10", "cargo", "test", "--locked",
        "--profile", profile, "--jobs", "2", "--target", "aarch64-apple-darwin",
        "--no-run", "--message-format=json-render-diagnostics",
    ]
    report_resources(0)
    start = time.monotonic()
    # A file keeps verbose Cargo output from blocking while we sample the host.
    with tempfile.TemporaryFile() as messages:
        with subprocess.Popen(command, stdout=messages) as process:
            while True:
                try:
                    status = process.wait(timeout=60)
                    break
                except subprocess.TimeoutExpired:
                    report_resources(int(time.monotonic() - start))
        if status:
            raise subprocess.CalledProcessError(status, command)
        messages.seek(0)
        return select(json.loads(line) for line in messages)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("ci", "release"))
    print(build(parser.parse_args().profile))
