"""Exercise one native distribution binary without a user profile or network."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def exercise(source, version, home, previous=None):
    windows = os.name == "nt"
    suffix = ".exe" if windows else ""
    dest = home / "local bin"
    profile = home / "profile"
    dest.mkdir()
    profile.mkdir(mode=0o700)
    cli = dest / ("dario" + suffix)
    alias = dest / ("claude" + suffix)
    alias.write_bytes(b"existing install")
    env = {name: os.environ[name] for name in (
        "PATH", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "ProgramFiles", "LANG",
    ) if name in os.environ}
    env.update(
        HOME=str(home), USERPROFILE=str(home), TMPDIR=str(home), TMP=str(home), TEMP=str(home),
        LOCALAPPDATA=str(home), APPDATA=str(home), XDG_CONFIG_HOME=str(home),
        CLAUDE_CONFIG_DIR=str(profile), CLAUDE_SECURESTORAGE_CONFIG_DIR=str(profile),
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", CLAUDE_CODE_DISABLE_AUTOUPDATER="1",
    )

    def run(*args, expected=0):
        result = subprocess.run(args, cwd=home, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=90, text=True, encoding="utf-8",
                                errors="replace")
        require(result.returncode == expected,
                f"{Path(args[0]).name} {args[1]} exited {result.returncode}: {result.stderr[:400]}")
        return result.stdout, result.stderr

    if windows:
        installer = ["pwsh.exe", "-NoProfile", "-NonInteractive", "-File", ROOT / "install.ps1",
                     "-Dir", dest, "-NoPathUpdate"]
        install = [*installer, "-NoAliasClaude", "-Local"]
        uninstall = [*installer, "-Uninstall"]
    else:
        installer = ["sh", ROOT / "install.sh", "--dir", dest]
        install = [*installer, "--no-alias-claude", "--local"]
        uninstall = [*installer, "--uninstall"]

    first, initial_version = previous or (source, version)
    run(*install, first)
    require(run(cli, "--version")[0].split()[0] == initial_version, "Unexpected installed version")
    require(run(cli, "--help")[0].startswith("Usage: dario "), "Root help missing")
    require("auth" in run(cli, "auth", "--help")[0], "Authentication help missing")
    require("Hardened execution      on" in run(cli, "security", "status")[0], "Hardening disabled")
    settings = json.loads(run(cli, "security", "export")[0])
    require(settings["network"] == "approved" and settings["automaticUpdates"] is False,
            "Unexpected initial policy")
    settings["network"] = "offline"
    policy = profile / "security.json"
    policy.write_text(json.dumps(settings), encoding="utf-8")
    policy.chmod(0o600)
    run(*install, home / "missing-upgrade", expected=1)
    require(run(cli, "--version")[0].split()[0] == initial_version, "Failed upgrade broke the CLI")
    require(json.loads(run(cli, "security", "export")[0]) == settings, "Failed upgrade changed policy")
    run(*install, source)
    require(run(cli, "--version")[0].split()[0] == version, "Upgrade did not install the selected version")
    require(json.loads(run(cli, "security", "export")[0]) == settings, "Upgrade changed policy")
    for args in (("--help",), ("--version",), ("security", "diagnose")):
        run(cli, *args)
    for args in (("--continue",), ("--settings-schema",), ("auth", "login")):
        _, error = run(cli, *args, expected=1)
        require("Offline mode blocks" in error, "Offline launch was not refused")

    policy.write_text('{"unknown":"private-test-marker"}', encoding="utf-8")
    out, error = run(cli, "--help", expected=1)
    require(not out and "Cannot load security.json" in error and "private-test-marker" not in error,
            "Invalid policy did not fail privately")
    policy.write_text(json.dumps(settings), encoding="utf-8")
    require(json.loads(run(cli, "security", "export")[0]) == settings, "Policy restoration failed")
    run(*uninstall)
    require(not cli.exists() and alias.read_bytes() == b"existing install" and policy.is_file(),
            "Uninstall must remove only Dario")
    print("Passed install, upgrade, profile isolation, offline guards and uninstall")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("version")
    parser.add_argument("--upgrade-from", nargs=2, metavar=("BINARY", "VERSION"),
                        help="Install a trusted older build first, then upgrade in place")
    args = parser.parse_args()
    previous = None
    if args.upgrade_from:
        old, old_version = args.upgrade_from
        previous = (Path(old).resolve(strict=True), old_version)
    with tempfile.TemporaryDirectory(prefix="dario-release-") as tmp:
        exercise(args.binary.resolve(strict=True), args.version, Path(tmp).resolve(), previous)
