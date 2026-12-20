# Security and privacy

[Back to Dario Code](../README.md) · [Testing](testing.md) · [Release checklist](../scripts/release/README.md)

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

## Profiles and credentials

Run `dario auth login` to sign in, then run `dario` from your project. Use `dario --continue` to resume your most recent Dario session.

Dario defaults to `~/.dario/`, with global settings in `~/.dario/.claude.json`. Existing Claude Code logins, key approvals and sessions are not imported automatically. If you already set `CLAUDE_CONFIG_DIR` or `CLAUDE_SECURESTORAGE_CONFIG_DIR`, check those overrides before signing in. Use a separate directory for each profile.

| Platform | Default login storage |
| --- | --- |
| Windows | Windows Credential Manager |
| macOS | macOS Keychain |
| Linux | Secret Service via `/usr/bin/secret-tool` (install `libsecret-tools` on Debian or Ubuntu) |

On Linux, unlock your desktop keyring before signing in. A failed secure write leaves plaintext storage disabled. On Linux hosts without a keyring, you can explicitly select file storage by setting `DARIO_ALLOW_PLAINTEXT_CREDENTIALS=1` in the launch environment. This writes unencrypted secrets to `.credentials.json` with mode `0600`. Use the same storage setting for login, normal use and logout.

For a custom API gateway, supply `ANTHROPIC_BASE_URL` and its dedicated key or token together in one trusted source, such as the launch environment. Use HTTPS for remote gateways. HTTP is limited to loopback for development. Project settings cannot supply credential helpers or change authentication destinations.

## Signed releases

Publishing is currently disabled until a fork public key and release approvals are configured. The [release checklist](../scripts/release/README.md) covers the signing keys, GitHub protections and verification commands.

Release builds can update only from `rrxlb/dario`. The updater checks the signed manifest before downloading the binary. It rejects a different repository, version, platform or binary name, older or equal versions, and metadata older than 30 days or more than five minutes in the future. It checks the byte count and SHA-256 digest before replacing the executable. A failed replacement leaves the existing executable in place. If Windows locks the running executable, close Dario and use the local installer.
