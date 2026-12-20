"""Exercise the release boundary with disposable keys and tiny offline artifacts."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import assemble
from verify import verify
from check_preview import check_preview


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.key = self.root / "test.pem"
        self.public = self.root / "public.pem"
        self.dist = self.root / "dist"
        self.out = self.root / "out"
        self.version = "2.1.400"
        self.commit = "a" * 40
        self.date = datetime.now(timezone.utc).isoformat()
        for platform in assemble.PLATFORMS:
            binary = self.dist / platform / assemble.binary_name(platform)
            binary.parent.mkdir(parents=True)
            binary.write_bytes(platform.encode())

    def make_key(self, key):
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(self.public)],
            check=True, capture_output=True,
        )

    def build(self, *extra):
        args = ["assemble", "--dist", str(self.dist), "--out", str(self.out),
                "--version", self.version, "--commit", self.commit, "--build-date", self.date, *extra]
        key = str(self.key) if self.key.exists() else ""
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(sys, "argv", args))
            stack.enter_context(patch.dict(os.environ, {"MANIFEST_SIGNING_KEY_FILE": key}))
            stack.enter_context(patch.object(assemble, "PUBLIC_KEY", self.public))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(assemble.main(), 0)
        return self.out / "assets"

    def test_release_metadata_requires_a_stable_version_commit_and_recent_utc_date(self):
        now = datetime.now(timezone.utc)
        for version, commit, date in [
            ("v2.1.400", self.commit, self.date),
            (self.version, "main", self.date),
            (self.version, self.commit, "2026-01-01"),
            (self.version, self.commit, (now - timedelta(days=31)).isoformat()),
            (self.version, self.commit, (now + timedelta(minutes=6)).isoformat()),
        ]:
            with self.subTest(version=version, commit=commit, date=date):
                with self.assertRaises(ValueError):
                    assemble.validate_release(version, commit, date)

    def test_preview_never_loads_a_signing_key_or_replaces_existing_files(self):
        self.key.write_bytes(b"not a real key")
        assets = self.build("--preview")
        self.assertFalse(list(assets.glob("*.raw-sig.json")))
        with self.assertRaisesRegex(SystemExit, "already exists"):
            self.build("--preview")
        self.assertTrue((assets / "manifest.json").is_file())

    def test_preview_checks_both_layouts_and_exact_build_identity(self):
        assets = self.build("--preview")

        def check():
            return check_preview(self.dist, self.out, self.version, self.commit, self.date)

        self.assertEqual(check(), len(assemble.PLATFORMS))
        with self.assertRaisesRegex(ValueError, "metadata"):
            check_preview(self.dist, self.out, self.version, "b" * 40, self.date)
        for path in [
            assets / "SHA256SUMS", assets / "manifest.json",
            assets / "claude-win32-arm64.exe.zst",
            self.out / "bucket" / "latest",
            self.out / "bucket" / self.version / "darwin-x64" / "claude",
            self.dist / "linux-arm64" / "claude",
        ]:
            with self.subTest(path=path):
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with self.assertRaises(ValueError):
                    check()
                path.write_bytes(original)
        (assets / "manifest.json.raw-sig.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "layout"):
            check()

    def test_partial_preview_must_be_explicit_at_both_stages(self):
        target = self.dist / "win32-arm64"
        (target / "claude.exe").unlink()
        target.rmdir()
        with self.assertRaises(SystemExit):
            self.build("--preview")
        self.build("--preview", "--allow-partial")
        args = self.dist, self.out, self.version, self.commit, self.date
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            check_preview(*args)
        self.assertEqual(check_preview(*args, allow_partial=True), len(assemble.PLATFORMS) - 1)

    def test_unsigned_builds_are_preview_only(self):
        with self.assertRaisesRegex(SystemExit, "signing key is required"):
            self.build()
        with self.assertRaisesRegex(SystemExit, "partial"):
            self.build("--allow-partial")
        self.assertFalse(self.out.exists())
        assets = self.build("--preview")
        self.assertFalse(list(assets.glob("*.raw-sig.json")))
        self.make_key(self.key)
        with self.assertRaises(FileNotFoundError):
            verify(assets, self.version, self.commit, self.public)

    def test_manifest_only_still_requires_a_signature_and_explicit_verification(self):
        mode = ("--signing-mode", "manifest-only")
        with self.assertRaisesRegex(SystemExit, "signing key is required"):
            self.build(*mode)
        with self.assertRaisesRegex(SystemExit, "Unsigned previews"):
            self.build("--preview", *mode)
        self.make_key(self.key)
        assets = self.build(*mode)
        args = (assets, self.version, self.commit, self.public)
        with self.assertRaisesRegex(ValueError, "policy"):
            verify(*args)
        verify(*args, signing_mode="manifest-only")
        notes = (self.out / "summary.md").read_text(encoding="utf-8")
        for text in ("Manifest-only release", "Authenticode", "Apple notarization"):
            self.assertIn(text, notes)
        for name in ("manifest.json", "manifest.zst.json"):
            self.assertEqual(json.loads((assets / name).read_bytes())["signingMode"], "manifest-only")
        (assets / "manifest.zst.json.raw-sig.json").unlink()
        with self.assertRaises(FileNotFoundError):
            verify(*args, signing_mode="manifest-only")

    def test_rejects_unpinned_signing_key(self):
        self.make_key(self.key)
        self.make_key(self.root / "other.pem")
        with self.assertRaisesRegex(SystemExit, "does not match"):
            self.build()
        self.assertFalse(self.out.exists())

    def test_verified_assets_are_bound_to_this_commit_and_platform(self):
        self.make_key(self.key)
        assets = self.build()
        verify(assets, self.version, self.commit, self.public)
        with self.assertRaisesRegex(ValueError, "policy"):
            verify(assets, self.version, self.commit, self.public, signing_mode="manifest-only")
        with self.assertRaises(ValueError):
            verify(assets, self.version, "b" * 40, self.public)
        for name in ["claude-linux-x64", "claude-win32-arm64.exe.zst", "SHA256SUMS", "manifest.json"]:
            path = assets / name
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.assertRaises((ValueError, subprocess.CalledProcessError), msg=name):
                verify(assets, self.version, self.commit, self.public)
            path.write_bytes(original)
        (assets / "unexpected").write_text("extra")
        with self.assertRaisesRegex(ValueError, "Unexpected files"):
            verify(assets, self.version, self.commit, self.public)
        (assets / "unexpected").unlink()
        sidecar = assets / "manifest.json.raw-sig.json"
        data = json.loads(sidecar.read_bytes())
        data["publicKeySha256"] = "0" * 64
        sidecar.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "Unexpected signing metadata"):
            verify(assets, self.version, self.commit, self.public)


if __name__ == "__main__":
    unittest.main()
