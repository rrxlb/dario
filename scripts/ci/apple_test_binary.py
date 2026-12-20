"""Select exactly the CLI test harness from Cargo's machine-readable build."""
import json
from pathlib import Path
import sys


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


if __name__ == "__main__":
    print(select(json.loads(line) for line in sys.stdin))
