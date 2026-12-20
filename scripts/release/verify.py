"""Verify the exact files to be published against the fork's signed manifests."""

import argparse
import base64
import json
import subprocess
import tempfile
from pathlib import Path

from assemble import (
    PLATFORMS, PUBLIC_KEY, REPOSITORY, SIDECAR_ALGORITHM, SIDECAR_SCHEMA, SIGNING_MODES,
    SIGNED_PREFIX, binary_name, pinned_hash, sha256_file, validate_release,
)


def verified_document(path: Path, key: Path, fingerprint: str) -> dict:
    payload = path.read_bytes()
    sidecar = json.loads(path.with_name(path.name + ".raw-sig.json").read_bytes())
    if (sidecar.get("schema") != SIDECAR_SCHEMA
            or sidecar.get("algorithm") != SIDECAR_ALGORITHM
            or sidecar.get("publicKeySha256") != fingerprint):
        raise ValueError(f"Unexpected signing metadata for {path.name}")
    with tempfile.TemporaryDirectory() as tmp:
        signature = Path(tmp) / "signature"
        signature.write_bytes(base64.b64decode(sidecar["signature"], validate=True))
        subprocess.run(
            ["openssl", "dgst", "-sha512", "-verify", str(key), "-signature", str(signature)],
            input=SIGNED_PREFIX + payload, check=True, capture_output=True,
        )
    return json.loads(payload)


def verify(assets: Path, version: str, commit: str, key: Path = PUBLIC_KEY, *,
           signing_mode: str = "platform") -> None:
    if signing_mode not in SIGNING_MODES:
        raise ValueError("Unknown release signing mode")
    fingerprint = pinned_hash(key)
    files = list(assets.iterdir())
    if any(p.is_symlink() or not p.is_file() for p in files):
        raise ValueError("Unexpected files in release")
    expected = set()
    build_date = None
    for suffix, name in [("", "manifest.json"), (".zst", "manifest.zst.json")]:
        doc = verified_document(assets / name, key, fingerprint)
        expected.update((name, name + ".raw-sig.json"))
        if (doc["repository"] != REPOSITORY or doc["version"] != version
                or doc.get("signingMode") != signing_mode
                or doc["commit"] != commit or doc["manifestSignatureEnforcement"] != "always"
                or set(doc["platforms"]) != set(PLATFORMS)):
            raise ValueError(f"Wrong release identity, policy or platform set in {name}")
        validate_release(version, commit, doc["buildDate"])
        if build_date is not None and build_date != doc["buildDate"]:
            raise ValueError("Release manifests have different build dates")
        build_date = doc["buildDate"]
        for platform in PLATFORMS:
            row = doc["platforms"][platform]
            binary = binary_name(platform)
            asset = assets / f"claude-{platform}{Path(binary).suffix}{suffix}"
            expected.add(asset.name)
            if (row["binary"] != binary + suffix or row["size"] != asset.stat().st_size
                    or not row["size"] or row["checksum"] != sha256_file(asset)):
                raise ValueError(f"Invalid release asset: {asset.name}")

    if {p.name for p in files} != expected | {"SHA256SUMS"}:
        raise ValueError("Unexpected files in release")
    sums = "".join(f"{sha256_file(assets / name)}  {name}\n" for name in sorted(expected))
    if (assets / "SHA256SUMS").read_bytes() != sums.encode("ascii"):
        raise ValueError("SHA256SUMS does not match the signed release")


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("assets", type=Path)
    args.add_argument("version")
    args.add_argument("commit")
    args.add_argument("--signing-mode", choices=SIGNING_MODES, default="platform")
    options = args.parse_args()
    verify(options.assets, options.version, options.commit, signing_mode=options.signing_mode)
