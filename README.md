<h1 align="center">Dario Code</h1>

<p align="center">
  A native Rust coding assistant with workspace boundaries, upload controls and a local network audit.
</p>

<p align="center">
  <a href="https://github.com/rrxlb/dario/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/rrxlb/dario/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/rrxlb/dario/actions/workflows/security.yml"><img alt="Security" src="https://github.com/rrxlb/dario/actions/workflows/security.yml/badge.svg?branch=main"></a>
</p>

<p align="center">
  <a href="#macos-and-linux"><strong>Install on macOS or Linux</strong></a> &nbsp; · &nbsp;
  <a href="#windows-powershell"><strong>Install on Windows</strong></a> &nbsp; · &nbsp;
  <a href="#privacy-controls">Privacy</a> &nbsp; · &nbsp;
  <a href="#performance">Performance</a>
</p>

![Excerpt of dario security status on a fresh profile. Hardened execution is on, optional uploads require confirmation, and background fetch and plugin sync are off.](docs/terminal.svg)

This [fork of Dario](https://github.com/dario-codes/dario) puts security and privacy first. Use it to explore a codebase, review a diff, edit files and resume work across sessions. It supports Claude Code 2.1.346 conventions such as `CLAUDE.md`, skills and MCP servers. The CLI runs without Node.js or Bun.

**Model requests send your prompt and relevant context to your configured provider.** You can inspect the policy before signing in, require a prompt for new origins, or block sessions entirely with offline mode.

## Install from source

**[v2.1.347](CHANGELOG.md) is in testing.** This fork has no published binaries yet. Build from the locked dependencies with the commands below. They leave any existing `claude` command alone. Unsigned workflow artifacts are for verification only.

Future [manifest-only releases](scripts/release/README.md#choose-a-signing-mode) carry signed file checksums. They lack Windows Authenticode, Apple Developer ID and notarization. If your OS blocks a download, build from source and leave your security settings intact.

Install Git, Rust 1.100 or later and a C/C++ toolchain. Use Xcode Command Line Tools on macOS, GCC or Clang on Linux, or Visual Studio Build Tools with the C++ workload on Windows.

### macOS and Linux

```sh
git clone https://github.com/rrxlb/dario.git
cd dario
cargo build --release --locked --bin claude &&
  sh install.sh --local target/release/claude --no-alias-claude
export PATH="$HOME/.local/bin:$PATH"
dario --version
```

Keep `~/.local/bin` on your PATH in your shell profile. For agent shell commands and local MCP servers, macOS needs `sandbox-exec`. Linux needs working user namespaces, Bubblewrap and `socat`. On Debian or Ubuntu, install `bubblewrap` and `socat` plus `libsecret-tools` for desktop keyring access.

### Windows PowerShell

```powershell
git clone https://github.com/rrxlb/dario.git
Set-Location dario
cargo build --release --locked --bin claude
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
.\install.ps1 -Local .\target\release\claude.exe -NoAliasClaude
& "$env:LOCALAPPDATA\dario\bin\dario.exe" --version
```

Open a new terminal to pick up the user PATH change. **Hardened mode on native Windows blocks agent shell commands and local MCP servers.** Direct file tools still work. For sandboxed shell access, install the Linux build inside WSL with the prerequisites above.

### First session

In a project you trust, check the defaults, sign in and start Dario.

```sh
dario security status
dario auth login
dario
```

Try asking *Which files handle authentication, and what tests cover them?* Use `/diff` to inspect edits or `dario --continue` to resume your most recent session.

Dario uses `~/.dario/` by default. Existing Claude Code logins, approvals and sessions stay separate. Check any `CLAUDE_CONFIG_DIR` and `CLAUDE_SECURESTORAGE_CONFIG_DIR` overrides before signing in. See [profiles, keyrings and custom gateways](docs/security.md#profiles-and-credentials).

<details>
<summary><strong>Update or uninstall</strong></summary>

Self-updates are disabled for source builds. Close Dario, run `git pull --ff-only` in a clean checkout and repeat the build and local install steps. The installers accept a trusted local binary and stage it beside the destination before replacing it.

To uninstall, run `sh install.sh --uninstall` or `.\install.ps1 -Uninstall` from the checkout. Your profile stays in place. Sign out first to remove saved credentials.

</details>

## Privacy controls

Run `dario security configure` to review the six preferences. Enter `2` to cycle network modes, `preview` to inspect the JSON and `save` to apply it to future sessions. Use `q` to discard changes.

| Mode | What happens |
| --- | --- |
| **Approved** · default | Use the configured provider. Hardened tools follow network allowlists and MCP grants. |
| **Ask** | Approve each permitted model, WebFetch or HTTP MCP origin on first use in each process. Unattended requests are blocked. |
| **Offline** | Only security commands, help and version are available. Model sessions, sign-in and helpers are blocked. |

- **Files and commands** · File tools check both the requested path and the resolved destination. Shell commands require a supported sandbox. See [workspace protection and extension grants](docs/security.md#hardened-execution).
- **Uploads** · Repository bundles, feedback and attachments have separate consent checks. Approval for a connection never grants upload consent.
- **Network history** · `dario security network` summarizes recorded decisions by host. `dario security audit-log` prints local JSON Lines. The log excludes request bodies and headers. It does not cover child-process traffic.
- **Recovery** · Dario records pending side effects before running tools so you can inspect interrupted work on resume.

[All security settings](docs/security.md) · [Network allowlists](docs/security.md#grant-network-access) · [Plugin and MCP approvals](docs/security.md#approve-extensions-at-launch)

## Performance

On Windows x64, printing an 8,000-entry audit log took **18.99 ms** after the runtime changes, down from **30.32 ms**. Version and status took slightly longer. The table includes all eight commands.

| Command | Before | After | Peak memory, before → after |
| --- | ---: | ---: | ---: |
| `--help` | 14.33 ms | 12.50 ms | 11.67 → 9.36 MiB |
| `-h` | 17.90 ms | 12.71 ms | 15.20 → 9.36 MiB |
| `auth --help` | 14.20 ms | 12.19 ms | 11.68 → 9.37 MiB |
| `security network` | 21.73 ms | 16.40 ms | 10.63 → 9.71 MiB |
| `security diagnose` | 22.05 ms | 16.44 ms | 10.73 → 9.73 MiB |
| `security audit-log` | 30.32 ms | 18.99 ms | 10.63 → 9.81 MiB |
| `--version` | 12.46 ms | 12.63 ms | 9.30 → 9.27 MiB |
| `security status` | 12.04 ms | 12.31 ms | 9.35 → 9.32 MiB |

Medians from 50 launches per command per release build, alternating the baseline and [optimized code](https://github.com/rrxlb/dario/commit/23500041dad1ae470f8fed0a3064a6c9942d8d43). Each process used a temporary profile, a warm file cache and synthetic audit data. Times cover launch through exit. Memory is peak working set. These tests exclude interactive readiness and model inference.

[Reproduce the measurements](docs/testing.md#measuring-local-cli-performance) · [Upstream benchmarks](https://github.com/dario-codes/dario#benchmarks) cover a separate build and different workloads.

## Development

[Testing guide](docs/testing.md) · [Security regressions](tests/security/README.md) · [Changelog](CHANGELOG.md) · [Release checklist](scripts/release/README.md)

[Issues](https://github.com/rrxlb/dario/issues) and [pull requests](https://github.com/rrxlb/dario/pulls) are welcome. Include a minimal example with sensitive data removed. Keep permission checks and sandbox boundaries intact.

[MIT](Cargo.toml) · Dario Code is an independent open-source project with no affiliation with or endorsement from Anthropic.
