# Releasing Dario Code

Use the **Release** workflow with `publish` off for an unsigned preview. It builds the eight targets from the selected commit and can assemble partial results with `allow_partial`. Leave `allow_partial` and `npm` off for a full rehearsal. Preview artifacts are unsigned, for testing only. Every build installs its own CLI in a temporary directory and checks version, help, profile persistence, offline refusals, malformed settings and removal. After compression and round-trip checks, the preview checker compares both layouts with the original builds, checks the two manifests and recomputes `SHA256SUMS`. These checks verify consistency within a run. Only the signed verifier can establish publisher identity.

## Before the first release

1. Protect `main` and the `v*` tags. Restrict who can create release tags and block tag updates and deletions. The release workflow requires a protected tag pointing to the current protected `main` commit and successful **CI** and **Security** runs for that exact commit.
2. Create a [GitHub environment](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) named `release`. Restrict it to release tags, add required reviewers and enable **Prevent self-review**. Do not provision signing secrets if these protections are unavailable.
3. Generate a dedicated RSA key pair outside the checkout. Use a 3072-bit or 4096-bit key. Export just the public key in SPKI PEM format with `openssl pkey -in <private-key-path> -pubout -out scripts/release/manifest-public.pem`. Independently confirm the fingerprint and review the key change before tagging. The checked-in placeholder disables self-updates.
4. Store the private PEM as `MANIFEST_SIGNING_KEY` in the `release` environment only. Keep private keys and certificates out of the repository, caches and artifacts. Provision the other environment secrets below.

| Signing operation | Environment secrets |
| --- | --- |
| Windows Authenticode | `WINDOWS_CERTIFICATE_PFX` (base64), `WINDOWS_CERTIFICATE_PASSWORD` |
| Apple Developer ID | `MACOS_CERTIFICATE_P12` (base64), `MACOS_CERTIFICATE_PASSWORD`, optional `MACOS_SIGNING_IDENTITY` |
| Apple notarization | `APPLE_API_KEY_P8`, `APPLE_API_KEY_ID`, `APPLE_API_ISSUER_ID` |
| All eight targets, including Linux | `MANIFEST_SIGNING_KEY` |

## Publish

Check **Security** and run **CI** on `main`. After it passes, tag that commit with the exact stable version from `Cargo.toml`, such as `v2.1.346`. Dispatch **Release** on that tag with `publish` enabled. Leave `allow_partial` off. Check the commit and CI results before approving the environment jobs.

The build jobs use read-only access. Separate jobs sign Windows and macOS executables and require successful Apple notarization. The assembly job signs the manifests covering both the plain and zstd-compressed binaries. The publishing job verifies the downloaded files again and creates a new release. It never overwrites an existing release. A tag push alone does not publish.

Optional npm publishing requires the repository variables `NPM_SCOPE` and `NPM_TRUSTED_PUBLISHING=true` and a trusted publisher for each package. Enable `npm` only when those are configured. Packaging uses the same verified files as the GitHub release.

## Verify independently

From a checkout with a previously trusted fork public key, download all the flat release assets to an empty directory. Supply the version without `v` and the expected full commit ID from the reviewed tag.

```sh
python3 scripts/release/verify.py ./assets-to-check 2.1.346 "$(git rev-parse 'v2.1.346^{commit}')"
```

Use Python 3.9 or newer and OpenSSL 3. The verifier requires both manifest signatures, the exact platform set, matching sizes and digests, and a matching `SHA256SUMS`. Release metadata expires after 30 days, with five minutes of future clock skew allowed. A stale release or a signing key rotation may require a fresh source build. Never bypass a verification failure by treating a downloaded executable as a trusted local build.
