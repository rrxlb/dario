# Testing Dario Code

[Back to Dario Code](../README.md) · [Security and privacy](security.md)

## Measuring local CLI performance

Build the CLI in release mode. From the repository root, run the benchmark with Python 3.9 or later. On Windows, use `python` and `target/release/claude.exe`.

```sh
cargo build --locked --release --bin claude
python3 scripts/bench_runtime.py --runs 50 target/release/claude
```

To compare builds, pass a saved baseline executable followed by the new one. The script verifies that each command produces identical output before alternating builds. It reports median elapsed time from launch to exit and median peak memory per process (working set on Windows, RSS on Linux and macOS).

Each sample starts a new process with a warm file cache. The benchmark uses a temporary profile and an 8,000-row synthetic audit log. It covers help, version and security commands. It does not measure interactive prompt readiness or model inference.

## Measuring release builds

Use the [release rehearsal](../scripts/release/README.md#rehearse-without-publishing) for end-to-end validation. Measure dispatch through successful assembly, including runner queues, cache transfers, all native checks and artifact uploads. The longest parallel build determines the earliest possible assembly start. Compare the macOS ARM64 compile and native verification jobs together.

Each release build reports elapsed time, Cargo artifacts reused and rebuilt, executable bytes and compiler diagnostics. Unix jobs also report the child process memory high-water mark. The platform-specific warning limits in [build_dist.py](../scripts/release/build_dist.py) cover the CLI and the two internal libraries. Keep third-party diagnostics visible and lower the limits as warnings are resolved. Previews measure seven fresh launches per command on each native system.

The separate [Distribution benchmark](../.github/workflows/dist-benchmark.yml) workflow compares ThinLTO configurations on both native Macs. It uses an isolated dependency cache and uploads only Cargo timing reports, retained for three days. It has no signing or publishing step and cannot qualify a release. Compare identical toolchains, record cold versus warm cache results, and review startup time, memory and binary size before changing distribution settings.

## Testing

Run these checks from the repository root with Bash or Git Bash. The installer test uses a temporary directory and leaves your PATH alone. On Windows it requires PowerShell 7 (`pwsh.exe`). The security regression suite uses a temporary profile. It covers security settings, network approvals, offline startup, upload consent, Git history scanning, audit log privacy, launch policy, workspace boundaries, plugin and MCP approvals, credential routing, storage failures, redirects, SDK log redaction and release verification.

```sh
bash scripts/test-install.sh
bash scripts/test-security.sh
```

The manual [CI workflow](../.github/workflows/ci.yml) runs Clippy alongside the test builds. Windows x64 and Linux x64 each run both Clippy passes in release mode on a separate runner. An Intel Mac uses the Apple SDK to build the ARM64 test executable while Apple Silicon runners lint both targets. Three native Apple Silicon jobs verify the checksum and architecture, then run the workflow tests, runner lifecycle tests and remaining tests in parallel. Each job checks that the groups cover the full test list exactly once. The runner lifecycle job also runs the security regressions and installer checks.

Windows x64 and Apple Silicon default to the `ci` test profile. It skips optimization of the CLI test harness, keeps optimized dependencies and uses release assertion and overflow settings. Select `release` under `windows_profile` or `macos_profile` to compare fully optimized test builds. Linux tests use `release`. Shipping builds use `dist`.

The ARM64 test build uses two Cargo jobs at reduced CPU priority to leave room for the hosted runner. During compilation, check the minute-by-minute samples of aggregate rustc resident memory, available disk and system swap in the build log. A missing sample is informational. A failed compiler still fails the job. If GitHub reports a runner disconnect, rerun the compile job to rebuild the artifact and run all three dependent suites on fresh runners.

Measure total CI time from workflow dispatch to completion, including queue time. For Apple Silicon, measure from the earliest ARM64 lint or build start through the last ARM64 job finish, including the artifact transfer. Compare cache hits and check test names and outcomes for both the security and full suites.

The [Security workflow](../.github/workflows/security.yml) runs on pushes to `main`, weekly and on demand. It checks dependency advisories and sources, scans Git history for secrets, checks Rust code with Semgrep and Clippy, and runs the security suite on Linux. Its isolated HTTPS test uses two loopback listeners, a disposable certificate authority and synthetic credentials. See the [security test guide](../tests/security/README.md) for the 12 required scenarios and instructions for replaying a fuzz run.

Test the release gates and assembly with Python 3.9 or later, Git with SSH signing support, OpenSSH, OpenSSL 3 and zstd on your PATH. The tests use temporary repositories, disposable keys and synthetic files. They cover tag identity, approval, branch movement, preview completeness and altered artifacts.

```sh
python3 -B -m unittest discover -s scripts/release -p 'test_*.py' -v
```

Run the full Rust test suite separately.

```sh
cargo test --locked --bin claude
```
