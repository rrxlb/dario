#!/usr/bin/env python3
"""Assemble a claude-rust release from the per-platform build outputs.

Input: a directory holding `<platform>/claude` (`claude.exe` on Windows) for
each platform built. Output, under `--out`:

  bucket/latest                                   version pointer
  bucket/<version>/manifest.json                  (+ .raw-sig.json when signed)
  bucket/<version>/manifest.zst.json              (+ .raw-sig.json when signed)
  bucket/<version>/<platform>/claude[.exe]
  bucket/<version>/<platform>/claude[.exe].zst
  assets/                                         the same files, flat-named for
                                                  a GitHub Release, plus SHA256SUMS
  summary.md                                      table for the run summary

This is the layout the reference installer reads from
`https://downloads.claude.ai/claude-code-releases`. Offsets are into the
2.1.337 darwin-arm64 executable:

  343282260  release root `Jn`
  343282488  `Qn`: `<root>/latest` (or `stable`) holds the bare version
  343272561  sidecar schema `wn`; 343272670 manifest schema `je`
  343273214  verifier `Ke`; 343214330 signed prefix `Osd`
  343292647  `manifest.zst.json` fetched beside `manifest.json`
  343294102  binary URL `<root>/<version>/<platform>/<binary>`; 343294786 `.zst`
  343302940  `p3o`: `claude.exe` on win32, `claude` elsewhere
  343266960  `LQe`: platform key `<os>-<arch>[-musl]`

The manifests carry the keys of the published 2.1.337 manifests in the same
order. The macOS `claude.app.tar.zst` bundle (`bundle` entry, 343278187) is
Anthropic's app-bundle install path and is not produced.

Signing: release builds require MANIFEST_SIGNING_KEY_FILE to match the pinned
RSA public key. Only --preview may build unsigned artifacts. Each signed
manifest gets a `.raw-sig.json` sidecar: RSASSA-PKCS1-v1_5 over SHA-512 of
`b"claude-code-manifest-v1\\0" + manifest bytes`, with `publicKeySha256` the
SHA-256 of the key's SPKI DER encoding.

Requires Python 3.9+, zstd and OpenSSL 3 on PATH.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Order of the published 2.1.337 manifest's `platforms` object.
PLATFORMS = [
    "darwin-arm64",
    "darwin-x64",
    "linux-arm64",
    "linux-x64",
    "linux-arm64-musl",
    "linux-x64-musl",
    "win32-x64",
    "win32-arm64",
]

SIGNED_PREFIX = b"claude-code-manifest-v1\0"
SIDECAR_SCHEMA = 1
SIDECAR_ALGORITHM = "RSASSA-PKCS1-v1_5-SHA512"
PUBLIC_KEY = Path(__file__).with_name("manifest-public.pem")
REPOSITORY = "rrxlb/dario"
SIGNING_MODES = ("platform", "manifest-only")
UPSTREAM_HASH = "89a24e2e18d2f8fa4627a0a47cf76c3682aef237b60d2cd115d6f5202e2e9896"


def pinned_hash(public_key: Path) -> str:
    pem = public_key.read_bytes()
    if not pem.startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise SystemExit("No fork release public key provisioned")
    der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(public_key), "-outform", "DER"],
        capture_output=True, check=True,
    ).stdout
    fingerprint = hashlib.sha256(der).hexdigest()
    if fingerprint == UPSTREAM_HASH:
        raise SystemExit("The upstream key cannot sign fork releases")
    return fingerprint


def validate_release(version: str, commit: str, build_date: str) -> None:
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise ValueError("Use an exact stable crate version for releases")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected a full Git commit ID")
    built = datetime.fromisoformat(build_date.replace("Z", "+00:00"))
    if built.utcoffset() != timedelta(0):
        raise ValueError("Expected a UTC build date")
    age = datetime.now(timezone.utc) - built
    if not -timedelta(minutes=5) <= age <= timedelta(days=30):
        raise ValueError("Release metadata outside its validity window")


def binary_name(platform: str) -> str:
    """`p3o`: `claude.exe` for win32 platforms, `claude` elsewhere."""
    return "claude.exe" if platform.startswith("win32") else "claude"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest_bytes(document: dict) -> bytes:
    """`JSON.stringify(document, null, 2) + "\\n"`, as the published files are."""
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def compress(source: Path, target: Path, level: int) -> None:
    subprocess.run(
        ["zstd", f"-{level}", "-T0", "-q", "-f", "-o", str(target), str(source)],
        check=True,
    )
    # Round-trip check: the installer verifies the decompressed bytes against
    # the plain manifest's checksum, so a bad frame would fail every install.
    with tempfile.TemporaryDirectory() as scratch:
        back = Path(scratch) / "roundtrip"
        subprocess.run(["zstd", "-d", "-q", "-f", "-o", str(back), str(target)], check=True)
        if sha256_file(back) != sha256_file(source):
            raise SystemExit(f"zstd round trip changed {source}")


class Signer:
    def __init__(self, key_file: Path):
        expected = pinned_hash(PUBLIC_KEY)
        # Inspect only the public portion. Never export private key components.
        text = subprocess.run(
            ["openssl", "pkey", "-in", str(key_file), "-noout", "-text_pub"],
            check=True, capture_output=True, text=True,
        ).stdout
        if not re.search(r"Public-Key: \((?:2048|3072|4096|8192) bit\)", text) or "modulus:" not in text.lower():
            raise SystemExit("Expected an RSA signing key supported by the updater")
        self.key_file = key_file
        spki = subprocess.run(
            ["openssl", "pkey", "-in", str(key_file), "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        self.public_key_sha256 = hashlib.sha256(spki).hexdigest()
        if self.public_key_sha256 != expected:
            raise SystemExit("Signing key does not match the pinned public key")
        self.public_pem = subprocess.run(
            ["openssl", "pkey", "-in", str(key_file), "-pubout"],
            check=True,
            capture_output=True,
        ).stdout

    def sidecar(self, payload: bytes) -> bytes:
        message = SIGNED_PREFIX + payload
        signature = subprocess.run(
            ["openssl", "dgst", "-sha512", "-sign", str(self.key_file)],
            input=message,
            check=True,
            capture_output=True,
        ).stdout
        self._verify(message, signature)
        document = {
            "schema": SIDECAR_SCHEMA,
            "algorithm": SIDECAR_ALGORITHM,
            "signature": base64.b64encode(signature).decode("ascii"),
            "publicKeySha256": self.public_key_sha256,
        }
        return (json.dumps(document, separators=(",", ":")) + "\n").encode("ascii")

    def _verify(self, message: bytes, signature: bytes) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            pub = Path(scratch) / "pub.pem"
            sig = Path(scratch) / "sig.bin"
            pub.write_bytes(self.public_pem)
            sig.write_bytes(signature)
            subprocess.run(
                ["openssl", "dgst", "-sha512", "-verify", str(pub), "-signature", str(sig)],
                input=message,
                check=True,
                capture_output=True,
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dist", type=Path, required=True, help="directory with <platform>/claude[.exe]")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--build-date", required=True, help="ISO 8601 UTC, e.g. 2026-12-04T05:05:48Z")
    parser.add_argument("--preview", action="store_true", help="unsigned build for testing only")
    parser.add_argument("--signing-mode", choices=SIGNING_MODES, default="platform")
    parser.add_argument("--sdk-compat", type=Path, help="JSON file whose object becomes `sdkCompat`")
    parser.add_argument("--allow-partial", action="store_true", help="accept a subset of the 8 platforms")
    parser.add_argument("--zstd-level", type=int, default=19)
    args = parser.parse_args()
    try:
        validate_release(args.version, args.commit, args.build_date)
    except ValueError as error:
        parser.error(str(error))
    if args.allow_partial and not args.preview:
        raise SystemExit("Only previews may be partial")
    if args.preview and args.signing_mode != "platform":
        raise SystemExit("Unsigned previews cannot request manifest-only publication")

    present = [p for p in PLATFORMS if (args.dist / p / binary_name(p)).is_file()]
    missing = [p for p in PLATFORMS if p not in present]
    strays = sorted(
        entry.name for entry in args.dist.iterdir()
        if entry.is_dir() and not entry.name.startswith(".") and entry.name not in PLATFORMS
    )
    if strays:
        raise SystemExit(f"unknown platform directories in {args.dist}: {', '.join(strays)}")
    if not present:
        raise SystemExit(f"no platform binaries under {args.dist}")
    if missing and not args.allow_partial:
        raise SystemExit(f"missing platform binaries: {', '.join(missing)}")

    sdk_compat = None
    if args.sdk_compat is not None:
        sdk_compat = json.loads(args.sdk_compat.read_text(encoding="utf-8"))
        if not isinstance(sdk_compat, dict):
            raise SystemExit(f"{args.sdk_compat} must hold a JSON object")

    key_file = os.environ.get("MANIFEST_SIGNING_KEY_FILE")
    if not args.preview and not key_file:
        raise SystemExit("A manifest signing key is required for releases")
    signer = None if args.preview else Signer(Path(key_file))

    if args.out.exists() or args.out.is_symlink():
        raise SystemExit("Output directory already exists. Choose a new directory.")
    bucket = args.out / "bucket"
    release = bucket / args.version
    assets = args.out / "assets"
    release.mkdir(parents=True)
    assets.mkdir(parents=True)

    plain: dict[str, dict] = {}
    packed: dict[str, dict] = {}
    rows = []
    flat: list[tuple[Path, str]] = []
    for platform in present:
        name = binary_name(platform)
        source = args.dist / platform / name
        if source.is_symlink() or source.parent.is_symlink() or not 0 < source.stat().st_size <= (1 << 30):
            raise SystemExit(f"Invalid source binary for {platform}")
        target_dir = release / platform
        target_dir.mkdir()
        binary = target_dir / name
        shutil.copy2(source, binary)
        if not platform.startswith("win32"):
            binary.chmod(0o755)
        zst = target_dir / f"{name}.zst"
        compress(binary, zst, args.zstd_level)

        checksum, size = sha256_file(binary), binary.stat().st_size
        plain[platform] = {"binary": name, "checksum": checksum, "size": size}
        packed[platform] = {"binary": zst.name, "checksum": sha256_file(zst), "size": zst.stat().st_size}
        rows.append((platform, size, checksum))

        suffix = ".exe" if name.endswith(".exe") else ""
        flat.append((binary, f"claude-{platform}{suffix}"))
        flat.append((zst, f"claude-{platform}{suffix}.zst"))

    def document(platforms: dict) -> dict:
        doc = {
            "version": args.version,
            "repository": REPOSITORY,
            "manifestSignatureEnforcement": "always",
            "signingMode": "preview" if args.preview else args.signing_mode,
            "commit": args.commit,
            "buildDate": args.build_date,
            "platforms": platforms,
        }
        if sdk_compat is not None:
            doc["sdkCompat"] = sdk_compat
        return doc

    for file_name, platforms in (("manifest.json", plain), ("manifest.zst.json", packed)):
        payload = manifest_bytes(document(platforms))
        path = release / file_name
        path.write_bytes(payload)
        flat.append((path, file_name))
        if signer is not None:
            sidecar = release / f"{file_name}.raw-sig.json"
            sidecar.write_bytes(signer.sidecar(payload))
            flat.append((sidecar, sidecar.name))

    (bucket / "latest").write_text(args.version, encoding="ascii")

    for source, name in flat:
        shutil.copy2(source, assets / name)
    sums = "".join(f"{sha256_file(assets / name)}  {name}\n" for _, name in sorted(flat, key=lambda item: item[1]))
    (assets / "SHA256SUMS").write_bytes(sums.encode("ascii"))

    lines = [
        f"### Dario Code {args.version}",
        "",
        "| Platform | Size (bytes) | SHA-256 |",
        "| --- | ---: | --- |",
        *(f"| `{p}` | {size} | `{checksum}` |" for p, size, checksum in rows),
        "",
    ]
    if signer is not None and args.signing_mode == "manifest-only":
        lines[2:2] = [
            "**Manifest-only release.** Verify the signed manifests before installation. "
            "Windows builds lack Authenticode signatures. macOS builds lack Developer ID "
            "signatures and Apple notarization. Your operating system may warn or block launch.",
            "",
        ]
    if missing:
        lines.append(f"**Partial release:** no binary for {', '.join(f'`{p}`' for p in missing)}.")
        lines.append("")
    if signer is not None:
        lines.append(f"Manifests signed; key `publicKeySha256` = `{signer.public_key_sha256}`.")
    else:
        lines.append("Unsigned preview. Do not distribute.")
    (args.out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
