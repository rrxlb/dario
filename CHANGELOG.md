# Changelog

## 2.1.347 (unreleased)

This fork currently supports local installation from source. Unsigned workflow previews are for verification only.

### Security and privacy

- An explicit manifest-only release mode requires authorization in the signed tag and workflow. Platform builds reject manifest-only updates. Local setup creates separate encrypted keys for tags and manifests.
- Hardened execution checks workspace boundaries and resolved file paths. Native Windows blocks local agent commands and local MCP servers in hardened mode.
- Network preferences support approved destinations, per-origin prompts and offline startup. Optional uploads require separate consent.
- Profiles default to `~/.dario`. Credential routing, redirect checks and keyring handling limit where credentials can be used.
- A bounded local audit log records network decisions. Optional background fetches and plugin synchronization default to off.

### Performance and reliability

- The self-hosted runner reports occupied health ports and falls back to IPv4 when IPv6 is unavailable.
- Apple Silicon CI records compiler memory use and retries interrupted artifact transfers once.
- Static help and streaming audit processing reduce startup work and memory use. See the [paired measurements](README.md#performance).
- Native distribution builds exercise the local installer, upgrades, offline restrictions, invalid policy handling and uninstall in isolated profiles.
- Full previews check all eight platform builds against the manifests, checksums and both artifact layouts. Publication requires successful CI and Security runs on the selected commit alongside the [signing and review prerequisites](scripts/release/README.md).
