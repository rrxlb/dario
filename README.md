# Dario Code

[rrxlb/dario](https://github.com/rrxlb/dario) is a security-focused fork of Dario Code, a native Rust CLI compatible with Claude Code 2.1.346. It supports project `CLAUDE.md` files, tools, hooks, skills and MCP servers. The CLI runs without Node.js or Bun.

## Install from source

Build from this repository to get the fork’s changes. There are no prebuilt binaries on the [fork’s releases page](https://github.com/rrxlb/dario/releases) yet.

Install Git, Rust 1.100 or later and a C/C++ toolchain. Use Xcode Command Line Tools on macOS, GCC or Clang on Linux, or Visual Studio Build Tools with the C++ workload on Windows. The CI toolchain is Rust 1.100.1.

### macOS and Linux

```sh
git clone https://github.com/rrxlb/dario.git
cd dario
cargo build --release --locked --bin claude &&
  sh install.sh --local target/release/claude --no-alias-claude
export PATH="$HOME/.local/bin:$PATH"
dario --version
```

The installer puts `dario` in `~/.local/bin`. Add that directory to your shell profile to keep it on your PATH.

### Windows PowerShell

```powershell
git clone https://github.com/rrxlb/dario.git
Set-Location dario
cargo build --release --locked --bin claude
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
.\install.ps1 -Local .\target\release\claude.exe -NoAliasClaude
dario --version
```

The installer adds `%LOCALAPPDATA%\dario\bin` to your user PATH. Open a new terminal if an existing session cannot find `dario`.

### Sign in and choose a profile

Run `dario auth login` to sign in, then run `dario` from your project. Use `dario --continue` to resume your most recent Dario session. The commands above leave an existing `claude` executable alone.

Dario defaults to `~/.dario/`, with global settings in `~/.dario/.claude.json`. Existing Claude Code logins, key approvals and sessions are not imported automatically. If you already set `CLAUDE_CONFIG_DIR` or `CLAUDE_SECURESTORAGE_CONFIG_DIR`, check those overrides before signing in. Use a separate directory for each profile.

| Platform | Default login storage |
| --- | --- |
| Windows | Windows Credential Manager |
| macOS | macOS Keychain |
| Linux | Secret Service via `/usr/bin/secret-tool` (install `libsecret-tools` on Debian or Ubuntu) |

On Linux, unlock your desktop keyring before signing in. A failed secure write leaves plaintext storage disabled. On Linux hosts without a keyring, you can explicitly select file storage by setting `DARIO_ALLOW_PLAINTEXT_CREDENTIALS=1` in the launch environment. This writes unencrypted secrets to `.credentials.json` with mode `0600`. Use the same storage setting for login, normal use and logout.

For a custom API gateway, supply `ANTHROPIC_BASE_URL` and its dedicated key or token together in one trusted source, such as the launch environment. Use HTTPS for remote gateways. HTTP is limited to loopback for development. Project settings cannot supply credential helpers or change authentication destinations.

### Update or uninstall

The installers accept only a local binary that you trust. They no longer download releases or honor `DARIO_REPO` or `DARIO_VERSION`. Both stage the file beside the destination before replacing it.

Source builds have self-updates disabled. To update a clean checkout, run `git pull --ff-only` from the repository directory and repeat the build and local installation steps for your platform. Close running Dario sessions before replacing the binary.

To remove Dario, run `sh install.sh --uninstall` on macOS or Linux, or `.\install.ps1 -Uninstall` in PowerShell from this checkout. The installer leaves profile data in place. Sign out first if you want to remove your saved login.

### Signed releases

Publishing is currently disabled until a fork public key and release approvals are configured. The [release checklist](scripts/release/README.md) covers the signing keys, GitHub protections and verification commands.

Release builds can update only from `rrxlb/dario`. The updater checks the signed manifest before downloading the binary. It rejects a different repository, version, platform or binary name, older or equal versions, and metadata older than 30 days or more than five minutes in the future. It checks the byte count and SHA-256 digest before replacing the executable. A failed replacement leaves the existing executable in place. If Windows locks the running executable, close Dario and use the local installer.

## Hardened execution

Dario starts in hardened mode. Launch it from the project directory and use `--add-dir` only for other directories you trust. File tools check the requested path and its resolved destination, including the parent of a new file. The workspace boundary and protected paths apply even in `bypassPermissions` mode.

| Platform | Agent shell commands and local MCP servers |
| --- | --- |
| Linux | Requires working user namespaces, Bubblewrap (`bwrap`) and `socat`. On Debian or Ubuntu, install the `bubblewrap` and `socat` packages. |
| macOS | Requires a working `sandbox-exec` backend. |
| Native Windows | Local command execution is refused. Direct file tools still work. Use a Linux installation inside WSL if its sandbox prerequisites are available. |

Shell commands still go through permission checks. Dario refuses sandbox bypass requests and skips shell startup snapshots. It passes a small set of environment variables to sandboxed processes. Keep tokens out of command arguments.

Dario protects credential directories, common browser databases, shell startup files, `.dario`, `.claude`, `.mcp.json`, `.env` and `.env.*`. Before launching a command it scans the workspace to mask existing sensitive entries. An unreadable directory, more than 250,000 entries or more than 1,024 masks stops the launch. Use a smaller project root if necessary. Masks describe the filesystem at launch. Keep secrets outside the workspace, especially while a command is running.

### Grant network access

For example, merge this into your **user** settings at `~/.dario/settings.json` to allow the listed HTTPS destination for WebFetch and the sandbox proxy. Project settings cannot widen this list. Denials take precedence. These settings govern tool traffic separately from model requests and sign-in.

```json
{
  "sandbox": {
    "network": {
      "allowedDomains": ["docs.example.org:443"]
    }
  }
}
```

### Approve extensions at launch

Hardened mode accepts declarative plugins only. Enable the plugin in your user settings and review its `.claude-plugin/plugin.json`. The only supported `permissions` value is the object shown under the plugin ID below. The ID and declaration must match the approval. Missing, changed or unsupported permissions prevent loading. Project and plugin skills cannot preapprove tools. Inline shell substitutions, plugin modules, plugin executable paths, plugin language servers, Code Mode and project or plugin hooks are disabled. Treat user, command-line and managed hooks as trusted host code.

These examples use a POSIX shell. Replace the examples with reviewed IDs and destinations. Omit either variable to keep the corresponding extensions disabled.

```sh
DARIO_PLUGIN_PERMISSIONS='{"example@market":{"filesystem":["workspace:read"],"network":[],"credentials":[],"shell":false}}' \
DARIO_MCP_SERVERS='{"docs":"https://docs.example.org/mcp","local":["/usr/bin/example-server","serve"]}' \
dario
```

MCP approvals must match the configured server name and exact HTTPS endpoint or absolute program path and arguments. HTTPS endpoints also need network approval. Redirects, custom headers, header helpers, environment overrides and plugin launchers are refused. Use a trusted, separately installed executable. Replacing a binary at the same path does not invalidate the approval.

### Compatibility mode

For a trusted project that requires legacy execution, run `DARIO_SECURITY_MODE=compatibility dario` in a POSIX shell. In PowerShell, use a temporary process environment as shown below. Compatibility mode can allow unsandboxed commands and restores legacy extension permissions. Avoid setting it globally.

```powershell
$previous = $env:DARIO_SECURITY_MODE
try {
    $env:DARIO_SECURITY_MODE = 'compatibility'
    dario
} finally {
    $env:DARIO_SECURITY_MODE = $previous
}
```

## Privacy and network activity

Ordinary model calls still send your prompt and the context needed to answer it to the configured provider. Check the local policy and recent activity without signing in.

| Command | Purpose |
| --- | --- |
| `dario security configure` | Review, change and save the user security policy in a terminal |
| `dario security export` | Print the six saved preferences as JSON, using defaults for a new profile |
| `dario security status` | Execution mode, optional upload policy and startup preferences |
| `dario security audit-log` | Local decisions as JSON Lines, oldest first |
| `dario security network` | Allowed and refused operations by host and approximate approved payload sizes |
| `dario security diagnose` | Status, readable audit record count and the platform's native sandbox backend |

### Configure security

Run `dario security configure` in a terminal. Enter a number and press Enter to change a setting. Option 2 cycles through the three network modes. Use `preview` to inspect the proposed JSON, `copy` to copy it, or `q` to cancel. Only `save` writes the proposal. Restart existing sessions and background workers to pick up changes.

| Network mode | Behavior |
| --- | --- |
| Approved (default) | Keep the configured provider and enforce the hardened tool allowlist and MCP grants. An explicit compatibility launch can relax tool restrictions. |
| Ask | Enforce hardening and require `open` plus Enter on first use of each permitted model, WebFetch or HTTP MCP origin. Approval is per process, service, scheme, host and port. Without an interactive terminal, the request is blocked. |
| Offline | Allow only `dario security` commands, `--help` and `--version` and their short forms. Dario has no local inference mode, so it blocks sessions and helpers at startup. Run `dario security configure` again to leave offline mode. |

Ask adds a prompt to those three request paths. Sign-in, background services, sandboxed commands and uploads retain their own controls. A connection approval never authorizes an optional upload.

- **Require sandbox** overrides `DARIO_SECURITY_MODE=compatibility`. With the switch off, normal launches still use hardened execution.
- **Plugins** allows plugins subject to the existing launch policy. Turning it off blocks installed and inline plugin loading and automatic plugin and skill sync.
- **Feedback** and **cloud uploads** allow Dario to request consent. Turn them off to block those requests entirely. The cloud setting covers repository bundles, cloud sessions and Remote Control. File attachments retain their separate approval.
- **Verified automatic updates** defaults to off. The background updater can check signed releases and verify already staged binaries only on eligible native installations. Source builds without a configured signing key and release channel cannot enable this option.

Credential origin verification, unsafe redirect blocking and release signature checks are mandatory. The editor uses the active user profile (`~/.dario/security.json` by default, or an absolute `CLAUDE_CONFIG_DIR`). Project settings cannot change these preferences. A missing file preserves the existing grant and consent requirements. Dario refuses to start with a malformed or unsafe profile. To recover, correct the file using a trusted editor. Use a regular, single-link file and a real profile directory. On Unix, keep the file at mode `0600` and the directory at `0700`, both owned by you.

### Optional uploads

Before sending feedback, repository bundles, cloud session content, published artifact data or file attachments, Dario checks the destination and scans for recognizable credentials. The approval prompt shows the host, scope, size and scan result. Type `send` and press Enter to proceed. Press Escape in the interactive UI to decline. An unanswered UI prompt expires after two minutes. Without an interactive terminal, optional uploads are refused.

- The upload policy permits HTTPS to `api.anthropic.com`. Remote Control workers also support the approved Anthropic staging host. A worker approval covers future updates for that connection. Updates are still scanned and the worker stops if a check fails.
- Repository scans inspect the actual Git pack in a temporary repository without a checkout. The count represents distinct file contents across history. A removed credential can still be present in a previous commit. An incomplete scan, more than 500,000 objects or more than 128 MiB of expanded inspection output blocks the upload.
- File attachments are limited to 30 MiB so Dario can inspect and reuse the same bytes for retries. Review binary files, images and archives yourself. Pattern matching can miss secrets and can flag harmless examples.

### Local audit log

The active profile stores `network-audit.jsonl` (normally `~/.dario/network-audit.jsonl`). The file restarts at 1 MiB. Entries contain a Unix timestamp in seconds, hostname, purpose, approximate KiB, decision and an authentication indicator. Headers, paths, query strings, request bodies and file names are excluded. A failed audit write blocks optional uploads.

The log covers the model request path, WebFetch, remote MCP connection decisions and the optional uploads listed above. Counts represent decisions. A retry can reuse an approval, and an approved request can still fail. Child-process network traffic and unrelated system activity are outside its scope. Treat the hostname history as private.

### Background traffic

Optional startup fetches, automatic plugin marketplace updates and skill synchronization are off by default. For a single launch, set `DARIO_BACKGROUND_FETCH=1` for optional discovery, changelog and account refreshes or `DARIO_PLUGIN_SYNC=1` for plugin and skill synchronization. Set these variables in a trusted launch environment. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` takes precedence over both. Authentication, policy checks and provider operations can still require network access.

## What is included

- Interactive and fullscreen terminal UI, prompt history search, `/diff`, `/compact`, `/rewind`, `/agents`, `/workflows`, `/mcp`, `/plugin`, `/schedule`, `/config`, and screen-reader mode.
- Built-in tools (`Read`, `Edit`, `Write`, `Bash`, `Glob`, `Grep`, `NotebookEdit`, `WebFetch`, `WebSearch`, `Task`, `Cron*`, `Monitor`) with embedded `bfs`, `ugrep`, and `ripgrep`.
- Permission modes (`default`, `acceptEdits`, `plan`, `dontAsk`, `auto`, `bypassPermissions`), Bash AST safety analysis, OS sandboxing (`sandbox-exec` on macOS, `bwrap`/`socat` on Linux), and hooks.
- MCP client and server (`stdio`, SSE, Streamable HTTP, OAuth/XAA, connector tasks), plugins, marketplaces, skills, mods, Code Mode, Remote Control, and macOS Computer Use.
- First-party Anthropic API, Amazon Bedrock, Google Vertex AI, and Microsoft Foundry providers.

## Deliberate differences

- **No telemetry.** All Anthropic telemetry, analytics, and remote GrowthBook feature-flag fetches are stripped.
- **Safer crash recovery.** Before any tool with side effects runs, Dario writes a durable safety marker and audit entry so a crash leaves the call marked pending rather than letting `--resume` silently drop or rerun it. `~/.dario/.claude.json` uses `F_FULLFSYNC` on macOS.
- **Stricter file deny rules.** `Write(...)` deny rules are enforced rather than advisory, `Edit(...)` deny rules follow symlinks to their real target, and bare `Edit` / `Edit(*)` denies also block Bash file redirections.
- **No on-disk PowerShell command staging on Windows.** Pre-started PowerShell helpers receive commands over a private pipe instead of a signed file in `session-env/`.
- **Branding.** Welcome banners and window titles identify the binary as `Dario Code`.

## Measuring local CLI performance

Build the CLI in release mode. From the repository root, run the benchmark with Python 3.9 or later. On Windows, use `python` and `target/release/claude.exe`.

```sh
cargo build --locked --release --bin claude
python3 scripts/bench_runtime.py --runs 50 target/release/claude
```

To compare builds, pass a saved baseline executable followed by the new one. The script verifies that each command produces identical output before alternating builds. It reports median elapsed time from launch to exit and median peak memory per process (working set on Windows, RSS on Linux and macOS).

Each sample starts a new process with a warm file cache. The benchmark uses a temporary profile and an 8,000-row synthetic audit log. It covers help, version and security commands. It does not measure interactive prompt readiness or model inference.

## Upstream benchmarks

These results were reported by the original Dario project before this fork’s security changes. Paired offline runs (`--model haiku`, excluding model inference time) against Claude Code 2.1.346 across 42 workloads on three hosts: macOS arm64 (Mac Studio), Linux arm64, and Linux x86_64. Dario was faster with lower peak memory across all 126 host-workload pairs.

### Core workloads (macOS arm64 medians)

| Workload | Dario Code | Claude Code 2.1.346 | Speedup / savings |
| --- | ---: | ---: | ---: |
| First prompt (`tui-startup`) | 70.8 ms | 111.0 ms | 1.6x faster (3.4x less RSS) |
| Resume 2,002 messages (`resume-large`) | 139.3 ms | 159.5 ms | 1.15x faster (1.6x less RSS) |
| Open `agents` view with 5 sessions | 49.2 ms | 93.7 ms | 1.9x faster |
| 5-agent message relay (`a2a-dm-5`) | 415.7 ms | 6,083.0 ms | 14.6x faster |
| Glob 1,500 files (`tool-glob-1500`) | 110.6 ms | 221.8 ms | 2.0x faster |
| Grep 1,500 files (`tool-grep-1500`) | 212.3 ms | 358.2 ms | 1.7x faster |
| Read 20 files (`tool-read-20`) | 181.6 ms | 307.1 ms | 1.7x faster |
| Edit 20 files (`tool-edit-20`) | 227.9 ms | 319.7 ms | 1.4x faster |
| 3 background sessions idle for 30 s (CPU) | 80 ms | 350 ms | 4.4x less CPU |
| 3 background sessions idle for 30 s (RSS) | 284.9 MiB | 1,031.6 MiB | 3.6x less memory |
| CLI version exit (`version`, RSS) | 17.7 MiB | 90.6 MiB | 5.1x less memory |

On Linux arm64 and x86_64, `tui-startup` drops to 32.8 ms (vs 102.7 ms on arm64) and common file tools (`glob`, `grep`, `read`) run 2.5x to 2.9x faster.

### macOS Computer Use (paired against 2.1.346)

| Operation | Dario Code | Claude Code 2.1.346 | Speedup |
| --- | ---: | ---: | ---: |
| Helper spawn (`cu-helper-spawn`) | 15.3 ms | 160.1 ms | 10.5x faster |
| Standalone MCP to 41 tools | 153.0 ms | 334.9 ms | 2.2x faster |
| List windows (`app_list_windows`) | 19.0 ms | 37.5 ms | 2.0x faster |
| Screenshot scale 1 (`app_screenshot`) | 161.7 ms | 235.1 ms | 1.45x faster |
| Background click (`app_click`) | 138.7 ms | 196.3 ms | 1.4x faster |
| Background scroll (`app_scroll`) | 34.0 ms | 74.5 ms | 2.2x faster |

Peak RSS during live Computer Use sessions sits around 98 to 113 MiB, compared to 264 to 335 MiB in Claude Code 2.1.346.

## Testing

Run these checks from the repository root with Bash or Git Bash. The installer test uses a temporary directory and leaves your PATH alone. On Windows it requires PowerShell 7 (`pwsh.exe`). The security regression suite uses a temporary profile. It covers security settings, network approvals, offline startup, upload consent, Git history scanning, audit log privacy, launch policy, workspace boundaries, plugin and MCP approvals, credential routing, storage failures, redirects, SDK log redaction and release verification.

```sh
bash scripts/test-install.sh
bash scripts/test-security.sh
```

The manual [CI workflow](.github/workflows/ci.yml) runs Clippy alongside the test builds. Windows x64 and Linux x64 each run both Clippy passes in release mode on a separate runner. An Intel Mac uses the Apple SDK to build the ARM64 test executable while Apple Silicon runners lint both targets. Three native Apple Silicon jobs verify the checksum and architecture, then run the workflow tests, runner lifecycle tests and remaining tests in parallel. Each job checks that the groups cover the full test list exactly once. The runner lifecycle job also runs the security regressions and installer checks.

Windows x64 and Apple Silicon default to the `ci` test profile. It skips optimization of the CLI test harness, keeps optimized dependencies and uses release assertion and overflow settings. Select `release` under `windows_profile` or `macos_profile` to compare fully optimized test builds. Linux tests use `release`. Shipping builds use `dist`.

Measure total CI time from workflow dispatch to completion, including queue time. For Apple Silicon, measure from the earliest ARM64 lint or build start through the last ARM64 job finish, including the artifact transfer. Compare cache hits and check test names and outcomes for both the security and full suites.

The [Security workflow](.github/workflows/security.yml) runs on pushes to `main`, weekly and on demand. It checks dependency advisories and sources, scans Git history for secrets, checks Rust code with Semgrep and Clippy, and runs the security suite on Linux. Its isolated HTTPS test uses two loopback listeners, a disposable certificate authority and synthetic credentials. See the [security test guide](tests/security/README.md) for the 12 required scenarios and instructions for replaying a fuzz run.

Test release assembly with Python 3.9 or later, OpenSSL 3 and zstd on your PATH. The tests create disposable keys and small files for each platform, then verify that altered files are rejected.

```sh
python3 -B scripts/release/test_release.py
```

Run the full Rust test suite separately.

```sh
cargo test --locked --bin claude
```

## Contributing

[Issues](https://github.com/rrxlb/dario/issues) and [pull requests](https://github.com/rrxlb/dario/pulls) are welcome. Include the command, flags, and minimal reproducer for bug reports. Changes should not weaken existing permission or sandbox checks.

## License

MIT. See [Cargo.toml](Cargo.toml).

Dario Code is an independent open-source project. It is not affiliated with, sponsored by, or endorsed by Anthropic.
