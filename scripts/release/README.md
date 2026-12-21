# Releasing Dario Code

**v2.1.347 is unreleased.** Do not create its tag until both public keys are pinned, credentials for the chosen signing mode are provisioned and the final commit passes all checks. Release tags are immutable. Leave the existing `v2.1.346` tag alone.

## Choose a signing mode

Both release modes require an owner-signed tag, approval and signed manifests covering every binary. The selected mode is part of each signed manifest.

| Mode | Requirements and user experience |
| --- | --- |
| `platform` (default) | Windows Authenticode, Apple Developer ID and notarization. Missing certificates stop the release. |
| `manifest-only` (explicit opt-in) | No platform certificates. Windows may show an unknown publisher. macOS may block downloaded binaries. Keep source installation available. |

The no-cost option requires a matching declaration in the signed tag **and** the workflow choice. It never enables npm publishing. A platform build refuses manifest-only updates. A manifest-only build can upgrade to a platform release. Previews cannot update.

## Rehearse without publishing

On `main`, run **CI** and the manual **Release** workflow. The push starts **Security**. For a full unsigned rehearsal, leave the confirmation blank and all switches off.

```sh
gh workflow run release.yml --repo rrxlb/dario --ref main \
  -f publish=false -f allow_partial=false -f npm=false
```

All eight platforms run native checks for installation, failed replacement, upgrade, offline restrictions, policy recovery and removal. The Apple Silicon binary compiles on an Intel Mac with more memory, using the ARM64 target and the existing ThinLTO profile. A native Apple Silicon job checks the host, architecture and SHA-256 from that same workflow run before executing the binary. The temporary `untested-darwin-arm64` artifact is ineligible for assembly. The native job uploads the verified binary as `unsigned-darwin-arm64` only after its checks pass.

The assembler checks decompression, both artifact layouts, the original binaries, manifests and `SHA256SUMS`. The preview uses read-only permissions and skips release approval, signing, GitHub publication and npm. Unsigned artifacts are for testing only. A partial preview cannot qualify with missing builds.

To exercise a genuine version change locally, use two trusted builds from separate checkouts. The harness installs in a temporary directory and isolates the profile.

```sh
python3 -B scripts/release/smoke.py target/release/claude 2.1.347 \
  --upgrade-from /path/to/previous/claude 2.1.346
```

## Solo-maintainer safeguards

| Boundary | Required state |
| --- | --- |
| Repository | `rrxlb/dario` with protected `main`. Direct fast-forward pushes remain available. Block deletion and force-pushes. |
| Tags | Only the owner may create `v*` tags. Separate rules block updates and deletion without a bypass. |
| Release environment | Only tags matching `v*.*.*`. Require the sole reviewer `rrxlb` and a wait of at least five minutes. Permit self-review for this solo process. |
| Intent | The owner must manually dispatch on the exact stable version tag and enter the full 40-character commit ID. Only the owner can rerun publication. |
| Evidence | Latest CI, Security and eight-platform preview on that exact `main` commit must pass. The signed tag must name the version and directly reference the same commit. |
| Approval | The workflow checks GitHub's review record for an explicit owner approval on this run and environment before signing and before creating a release. A missing review fails the check. |

The same GitHub account starts and approves the run. Protect it with strong two-factor authentication and review the commit from a trusted device before approving. Keep the tag-signing key separate from GitHub and the manifest key. These controls cannot prevent a repository administrator from changing settings or replacing the workflow. Review the diff, especially workflows, signing scripts and public key changes, before signing any tag.

## Provision before the first release

### Create encrypted keys locally

Run these commands from a trusted checkout in a private terminal with Python 3.9+, OpenSSH and OpenSSL 3. On Windows the tool can use the OpenSSL bundled with Git for Windows. Use a private folder outside any repository, shared folder or cloud sync service.

```sh
python -B scripts/release/setup_keys.py create
```

Enter two different strong passphrases at the private prompts. The tool creates a new `~/.dario-release` directory and refuses to reuse one. Pass `--directory PATH` to both commands to use another location. Keep independent encrypted backups of `tag` (Ed25519) and `manifest.pem` (RSA 3072). Save the two displayed public fingerprints separately. Keep the tag key offline between releases. Neither command uploads credentials.

```sh
python -B scripts/release/setup_keys.py pin
git diff -- scripts/release/tag-signer.pub scripts/release/manifest-public.pem
```

Compare the fingerprints before typing `PIN`. Only the two public pins should change. The tool refuses to replace existing keys. Review and commit the public pins, then repeat CI, Security and the full preview on the updated commit. If any key is exposed or lost, stop and review key rotation before making another release.

### Production credentials

If you used the setup tool, steps 1 and 2 below describe the keys it generated. Only the manifest secret is needed for manifest-only publication.

1. Keep a dedicated SSH signing key offline or on a security key. Put only its OpenSSH public key type and base64 data in [tag-signer.pub](tag-signer.pub), without a comment. Supported types are `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`. Git verifies the tag against that single allowed signer. Never upload the private tag key to Actions.
2. Generate a separate RSA manifest key outside the checkout using 3072 or 4096 bits. Export only its public key with `openssl pkey -in <private-key-path> -pubout -out scripts/release/manifest-public.pem`. Compare both key fingerprints independently, back up private keys safely and commit only the reviewed public keys. The placeholders block publication. The manifest placeholder also disables self-updates.
3. Verify the repository rules and environment restrictions above before provisioning secrets. Use the `release` environment only. Never store private keys or certificates in the checkout, repository variables, workflow logs, build caches or artifacts.

| Operation | Required environment secrets |
| --- | --- |
| Windows Authenticode (platform only) | `WINDOWS_CERTIFICATE_PFX` (base64), `WINDOWS_CERTIFICATE_PASSWORD` |
| Apple Developer ID (platform only) | `MACOS_CERTIFICATE_P12` (base64), `MACOS_CERTIFICATE_PASSWORD`, optional `MACOS_SIGNING_IDENTITY` |
| Apple notarization (platform only) | `APPLE_API_KEY_P8`, `APPLE_API_KEY_ID`, `APPLE_API_ISSUER_ID` |
| Manifests for all platforms | `MANIFEST_SIGNING_KEY` (private RSA PEM) |

After verifying the pins and the `release` environment, provision the manifest key separately. The signing job needs the decrypted private RSA PEM. Use a secure direct pipe into [GitHub CLI secret input](https://cli.github.com/manual/gh_secret_set) scoped to `--repo rrxlb/dario --env release`. Never print the decrypted key, save it in the checkout or upload the SSH key. Keep both passphrases out of command arguments, logs and chat.

## Publish only after explicit authorization

1. Finish the release notes. Verify the stable version in `Cargo.toml` and `Cargo.lock`, both key fingerprints, and all three successful workflows on the current protected `main` commit. A change to `main` requires fresh checks.
2. After authorization, create an annotated SSH-signed tag with the offline key. For the no-cost option, include exactly one line reading `Dario-Signing-Mode: manifest-only` in the signed message. Omit that line for platform signing. Sign the exact reviewed commit, verify the tag locally, then push only that tag. A tag push alone does not publish.
3. In **Release**, select the protected tag, select the matching `signing_mode`, enter the reviewed commit under `confirm_commit`, check `publish` and keep `allow_partial` and `npm` off. Check the actor, tag, mode, commit and build results before approving the environment. Review each subsequent approval request on the same run. Stop if anything changes.
4. The workflow builds fresh binaries, applies the selected signing policy and signs both manifests. It verifies the downloaded release assets and rechecks the protected commit, tag and approvals before creating a new GitHub release. Existing releases are never overwritten.
5. If a check fails, inspect the failure before retrying. Never move a tag. If code or key changes are needed after tagging, use a new version and repeat the checks.

Optional npm publishing requires repository variables `NPM_SCOPE` and `NPM_TRUSTED_PUBLISHING=true` and a trusted publisher for each package. It uses the verified release assets.

## Verify independently

From a checkout with a previously trusted fork public key, download all flat release assets to an empty directory. Use Python 3.9 or newer and OpenSSL 3. Supply the expected full commit ID from the reviewed tag. The verifier defaults to platform signing. Add `--signing-mode manifest-only` only when the reviewed tag explicitly authorizes it. This verifies publisher-signed metadata and file integrity. Platform identity and notarization are checked separately by the operating system.

```sh
python3 scripts/release/verify.py ./assets-to-check 2.1.347 "$(git rev-parse 'v2.1.347^{commit}')"
```

The verifier requires both manifest signatures, the exact platform set, matching sizes and digests, and a matching `SHA256SUMS`. Release metadata expires after 30 days with five minutes of future clock skew allowed. A stale release or key rotation may require a fresh source build. Never bypass verification by treating a downloaded executable as a trusted local build.
