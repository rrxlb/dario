"""Run one complementary slice of the same native Rust test executable."""
import argparse
import os
import subprocess

# Deep workflow inputs and runner lifecycle timeouts dominate different
# portions of the suite. A test matching both goes to the workflows job.
WORKFLOW = "workflow"
RUNNER = "runner::work::"
SUITES = {
    "workflows": [WORKFLOW],
    "runner": [RUNNER, "--skip", WORKFLOW],
    "core": ["--skip", WORKFLOW, "--skip", RUNNER],
}


def list_tests(binary, filters):
    output = subprocess.check_output([binary, "--list", *filters], text=True)
    return [line for line in output.splitlines() if line.endswith(": test")]


def check_partition(binary):
    # Verify libtest's actual selection, including ignored tests. Compare
    # sorted lists, not sets, so a test appearing twice also fails the job.
    tests = list_tests(binary, [])
    groups = [list_tests(binary, args) for args in SUITES.values()]
    if not all(groups) or sorted(tests) != sorted(test for group in groups for test in group):
        raise ValueError("Apple test groups must cover the full suite exactly once")
    print(f"Verified {len(tests)} tests across {len(groups)} groups", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("suite", choices=SUITES)
    args = parser.parse_args()
    check_partition(args.binary)
    os.execv(args.binary, [args.binary, *SUITES[args.suite]])
