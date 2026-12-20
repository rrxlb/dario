"""Check unsigned build outputs against the current run. Never authorize an install."""
import argparse
import json
from pathlib import Path

from assemble import PLATFORMS, REPOSITORY, binary_name, sha256_file, validate_release


def check_dir(root, names):
    if root.is_symlink() or not root.is_dir() or {p.name for p in root.iterdir()} != set(names):
        raise ValueError(f"Unexpected preview layout: {root}")


def check_file(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"Invalid preview file: {path}")


def check_preview(dist, output, version, commit, build_date, allow_partial=False):
    validate_release(version, commit, build_date)
    platforms = {name for name in PLATFORMS if (dist / name).is_dir()}
    if not platforms or (not allow_partial and platforms != set(PLATFORMS)):
        raise ValueError("Incomplete preview")
    check_dir(dist, platforms)
    assets = output / "assets"
    bucket = output / "bucket"
    release = bucket / version
    check_dir(bucket, {"latest", version})
    check_file(bucket / "latest")
    if (bucket / "latest").read_bytes() != version.encode("ascii"):
        raise ValueError("Unexpected preview version pointer")
    check_dir(release, platforms | {"manifest.json", "manifest.zst.json"})
    checksums = {}
    for suffix in ("", ".zst"):
        name = f"manifest{suffix}.json"
        manifest = assets / name
        check_file(manifest)
        check_file(release / name)
        if manifest.read_bytes() != (release / name).read_bytes():
            raise ValueError(f"Manifest copies disagree: {name}")
        checksums[name] = sha256_file(manifest)
        doc = json.loads(manifest.read_bytes())
        if (doc["repository"] != REPOSITORY or doc["commit"] != commit or doc["version"] != version
                or doc["buildDate"] != build_date or doc["manifestSignatureEnforcement"] != "always"
                or doc["signingMode"] != "preview" or set(doc["platforms"]) != platforms):
            raise ValueError(f"Wrong preview metadata: {name}")
        for platform in sorted(platforms):
            binary = binary_name(platform)
            if not suffix:
                check_dir(dist / platform, {binary})
                check_dir(release / platform, {binary, binary + ".zst"})
            filename = f"claude-{platform}{Path(binary).suffix}{suffix}"
            flat = assets / filename
            nested = release / platform / (binary + suffix)
            check_file(flat)
            check_file(nested)
            digest = sha256_file(flat)
            if doc["platforms"][platform] != {
                "binary": binary + suffix, "size": flat.stat().st_size, "checksum": digest
            } or sha256_file(nested) != digest:
                raise ValueError(f"Invalid preview asset: {filename}")
            if not suffix:
                source = dist / platform / binary
                check_file(source)
                if sha256_file(source) != digest:
                    raise ValueError(f"Preview does not match build: {platform}")
            checksums[filename] = digest
    check_dir(assets, set(checksums) | {"SHA256SUMS"})
    check_file(assets / "SHA256SUMS")
    expected = "".join(f"{checksums[name]}  {name}\n" for name in sorted(checksums))
    if (assets / "SHA256SUMS").read_bytes() != expected.encode("ascii"):
        raise ValueError("Preview checksums disagree")
    return len(platforms)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("version")
    parser.add_argument("commit")
    parser.add_argument("build_date")
    parser.add_argument("--allow-partial", action="store_true")
    count = check_preview(**vars(parser.parse_args()))
    print(f"Verified unsigned preview for {count} platforms. Do not distribute.")
