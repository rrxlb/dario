"""Local key setup tests. All keys are disposable and never leave the test folder."""
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import setup_keys


class KeySetupTests(unittest.TestCase):
    def test_short_mismatched_or_multiline_passphrases_are_refused(self):
        phrase = secrets.token_hex(16)
        for prompts in [["short"], [" " * 16], [phrase + "\n"], [phrase, phrase + "x"]]:
            with patch.object(setup_keys.getpass, "getpass", side_effect=prompts), self.assertRaises(ValueError):
                setup_keys.passphrase()
        with patch.object(setup_keys.getpass, "getpass", side_effect=[phrase, phrase]):
            self.assertEqual(setup_keys.passphrase(), phrase.encode() + b"\n")

    def test_refuses_worktrees_and_existing_folders(self):
        with self.assertRaises(ValueError):
            setup_keys.check_location(setup_keys.ROOT / "target" / "keys")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            with self.assertRaises(FileExistsError):
                setup_keys.private_directory(path)
            (path / ".git").touch()
            with self.assertRaises(ValueError):
                setup_keys.check_location(path / "keys")

    def test_refuses_empty_ssh_passphrase(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "tag"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                           check=True, capture_output=True)
            with self.assertRaisesRegex(ValueError, "empty tag passphrase"):
                setup_keys.check_encrypted_tag(key)

    def test_private_files_stay_encrypted_and_only_public_keys_are_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "keys"
            setup_keys.private_directory(folder)
            # This random password is for the one-use test key only.
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", secrets.token_hex(16),
                            "-C", "discard-this-comment", "-f", str(folder / "tag")],
                           check=True, capture_output=True)
            setup_keys.check_encrypted_tag(folder / "tag")
            password = secrets.token_hex(24).encode() + b"\n"
            setup_keys.manifest_pair(folder, password)
            private = folder / "manifest.pem"
            recovered = subprocess.check_output(
                ["openssl", "pkey", "-in", str(private), "-passin", "stdin", "-pubout"],
                input=password,
            )
            self.assertEqual(recovered.replace(b"\r\n", b"\n"),
                             (folder / "manifest-public.pem").read_bytes().replace(b"\r\n", b"\n"))
            with self.assertRaises(subprocess.CalledProcessError):
                subprocess.run(["openssl", "pkey", "-in", str(private), "-passin", "stdin", "-noout"],
                               input=b"wrong\n", check=True, capture_output=True)
            with self.assertRaises(ValueError):
                setup_keys.manifest_pair(folder, password)
            tag, pem = setup_keys.public_material(folder)
            self.assertNotIn(b"discard-this-comment", tag)
            self.assertTrue(pem.startswith(b"-----BEGIN PUBLIC KEY-----"))
            tag_pin = Path(tmp) / "tag-signer.pub"
            pem_pin = Path(tmp) / "manifest-public.pem"
            tag_pin.write_bytes(b"# No release tag signer provisioned")
            pem_pin.write_bytes(b"# No release key provisioned")
            with patch.object(setup_keys, "TAG_SIGNER", tag_pin), patch.object(setup_keys, "PUBLIC_KEY", pem_pin):
                setup_keys.pin(tag, pem)
                self.assertEqual(tag_pin.read_bytes(), tag)
                self.assertEqual(pem_pin.read_bytes(), pem)
                with self.assertRaisesRegex(ValueError, "existing pin"):
                    setup_keys.pin(tag, b"replacement")
                self.assertEqual(pem_pin.read_bytes(), pem)


if __name__ == "__main__":
    unittest.main()
