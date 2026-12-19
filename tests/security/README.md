# Security regression tests

Run `bash scripts/test-security.sh` from the repository root. It uses an isolated home and one test thread. The tests in this directory compile into the CLI test binary so they can use its real request builder and permission checks. The existing focused tests stay beside the Rust code they exercise.

## Required outcomes

| Scenario | Test or fixture |
| --- | --- |
| Stored credential used with a custom endpoint | `stored_credentials_are_bound_to_their_own_origin` rejects the endpoint |
| Redirect to another origin | `isolated_transport` requires zero connections to the second HTTPS port |
| HTTPS redirect to HTTP | `isolated_transport` requires zero downgrade connections |
| Project attempts to change authentication destination | `folder_settings_cannot_change_provider_or_transport_trust` filters project overrides |
| Approved plugin tries to access an SSH key | `isolated_transport` checks the workspace file policy against a synthetic SSH file and a readable control |
| Symlink leads outside the workspace | `existing_and_future_link_targets_are_checked_and_cycles_fail_closed` and the Unix transport fixture deny access |
| Credential storage fails | `failed_keychain_operations_never_use_the_plaintext_file` rules out plaintext fallback |
| Debug log includes credential data | `sdk_logs_hide_opaque_headers_and_all_values_of_repeated_headers` checks redaction |
| Cloud upload lacks authorization | `process_policy_blocks_noninteractive_uploads_and_minimizes_logs` checks consent and destination |
| Signature is absent | `fork_updates_reject_rollback_invalid_keys_and_untrusted_metadata` rejects a null signature |
| Download checksum is wrong | `github_release_binary_replace_verifies_sha256_before_swapping` preserves the current binary |
| Downgrade is offered | `fork_updates_reject_rollback_invalid_keys_and_untrusted_metadata` rejects older versions |

## Reproduce a run

Mutation tests parse URLs and shell text and check permission decisions without executing generated commands. A normal run uses 512 cases. The Security workflow uses the numeric GitHub Actions run ID as its seed. Replace the example seed with that ID to repeat the same 8,192 cases.

```sh
DARIO_FUZZ_SEED=123456 DARIO_FUZZ_CASES=8192 bash scripts/test-security.sh --release
```

The live transport test is marked ignored for ordinary Cargo runs because it needs its own servers. The Linux Security job runs it explicitly before the other tests. On a disposable Linux VM with Python 3, OpenSSL 3, iproute2, util-linux, strace and passwordless sudo, run the following command as an unprivileged user.

```sh
DARIO_TEST_ISOLATED=1 bash scripts/test-security.sh --release
```

Only network namespace setup needs elevation. The runner brings up loopback and drops privileges before executing the test. The Python harness supplies a temporary profile, a local CA and a synthetic key. It verifies four authenticated POSTs with the expected body, checks the second listener for any connection and rejects unexpected IP destinations in the trace. The monitor records connection metadata only.

For a local loopback test without namespace isolation, pass the compiled Rust test executable printed by `cargo test --locked --bin claude --no-run` to `python3 -B tests/security/network.py`. Use `--openssl PATH` when OpenSSL is outside PATH.

## Scanner policy

- `cargo audit --deny unsound` fails on vulnerabilities and unsoundness advisories. Maintenance notices remain visible.
- `cargo deny --locked check bans sources` rejects wildcard dependencies, banned versions and unapproved registries or Git sources.
- Gitleaks scans history with redaction. The baseline contains individual fingerprints from the original import. Review any new finding before changing it. Never paste a real secret into an incident report or test.
- The local Semgrep rules flag disabled certificate checks, automatic credential redirects and selected direct credential logging patterns. Run `python3 tests/security/scanners.py` with Semgrep and Gitleaks on PATH to check detection on generated samples.
