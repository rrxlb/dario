# Releasing Dario Code

**v2.1.347 is unreleased.** Do not create its tag until both public keys are pinned, credentials are provisioned and the final commit passes all checks. Release tags are immutable. Leave the existing `v2.1.346` tag alone.

## Rehearse without publishing

On `main`, run **CI** and the manual **Release** workflow. The push starts **Security**. For a full unsigned rehearsal, leave the confirmation blank and all switches off.

```sh
gh workflow run release.yml --repo rrxlb/dario --ref main \
  -f publish=false -f allow_partial=false -f npm=false
```

Each of the eight native builds checks installation, failed replacement, upgrade, offline restrictions, policy recovery and removal. The assembler checks decompression, both artifact layouts, the original binaries, manifests and `SHA256SUMS`. The preview uses read-only permissions and skips release approval, signing, GitHub publication and npm. Unsigned artifacts are for testing only. A partial preview cannot qualify with missing builds.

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

1. Keep a dedicated SSH signing key offline or on a security key. Put only its OpenSSH public key type and base64 data in [tag-signer.pub](tag-signer.pub), without a comment. Supported types are `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`. Git verifies the tag against that single allowed signer. Never upload the private tag key to Actions.
2. Generate a separate RSA manifest key outside the checkout using 3072 or 4096 bits. Export only its public key with `openssl pkey -in <private-key-path> -pubout -out scripts/release/manifest-public.pem`. Compare both key fingerprints independently, back up private keys safely and commit only the reviewed public keys. The placeholders block publication. The manifest placeholder also disables self-updates.
3. Verify the repository rules and environment restrictions above before provisioning secrets. Use the `release` environment only. Never store private keys or certificates in the checkout, repository variables, workflow logs, build caches or artifacts.

| Operation | Required environment secrets |
| --- | --- |
| Windows Authenticode | `WINDOWS_CERTIFICATE_PFX` (base64), `WINDOWS_CERTIFICATE_PASSWORD` |
| Apple Developer ID | `MACOS_CERTIFICATE_P12` (base64), `MACOS_CERTIFICATE_PASSWORD`, optional `MACOS_SIGNING_IDENTITY` |
| Apple notarization | `APPLE_API_KEY_P8`, `APPLE_API_KEY_ID`, `APPLE_API_ISSUER_ID` |
| Manifests for all platforms | `MANIFEST_SIGNING_KEY` (private RSA PEM) |

## Publish only after explicit authorization

1. Finish the release notes. Verify the stable version in `Cargo.toml` and `Cargo.lock`, both key fingerprints, and all three successful workflows on the current protected `main` commit. A change to `main` requires fresh checks.
2. After authorization, create an annotated SSH-signed tag with Git's SSH signing format and the offline key. Sign the exact reviewed commit, verify the tag locally, then push only that tag. A tag push alone does not publish.
3. In **Release**, select the protected tag, enter the reviewed commit under `confirm_commit`, check `publish` and keep `allow_partial` and `npm` off. Check the actor, tag, commit and build results before approving the environment. Review each subsequent approval request on the same run. Stop if anything changes.
4. The workflow builds fresh binaries, signs Windows and macOS, requires Apple notarization and signs both manifests. It verifies the downloaded release assets and rechecks the protected commit, tag and approvals before creating a new GitHub release. Existing releases are never overwritten.
5. If a check fails, inspect the failure before retrying. Never move a tag. If code or key changes are needed after tagging, use a new version and repeat the checks.

Optional npm publishing requires repository variables `NPM_SCOPE` and `NPM_TRUSTED_PUBLISHING=true` and a trusted publisher for each package. It uses the verified release assets.

## Verify independently

From a checkout with a previously trusted fork public key, download all flat release assets to an empty directory. Use Python 3.9 or newer and OpenSSL 3. Supply the expected full commit ID from the reviewed tag.

```sh
python3 scripts/release/verify.py ./assets-to-check 2.1.347 "$(git rev-parse 'v2.1.347^{commit}')"
```

The verifier requires both manifest signatures, the exact platform set, matching sizes and digests, and a matching `SHA256SUMS`. Release metadata expires after 30 days with five minutes of future clock skew allowed. A stale release or key rotation may require a fresh source build. Never bypass verification by treating a downloaded executable as a trusted local build.
