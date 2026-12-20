"""Interactive, local-only Dario release key setup. Never uploads or tags."""
import argparse
import getpass
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import warnings

from assemble import PUBLIC_KEY, pinned_hash
from policy import TAG_SIGNER, require

ROOT = Path(__file__).resolve().parents[2]
DEFAULT = Path.home() / ".dario-release"


def check_location(path):
    path = path.expanduser().resolve()
    require(path != ROOT and ROOT not in path.parents, "Choose a directory outside the checkout")
    require(not any((parent / ".git").exists() for parent in (path, *path.parents)),
            "Private keys cannot be stored in a Git working tree")
    return path


def private_directory(path):
    # Never reuse an existing directory, even after a failed setup.
    path.mkdir(mode=0o700, exist_ok=False)
    if os.name == "nt":
        system = Path(os.environ["SystemRoot"]) / "System32"
        sid = subprocess.check_output([
            str(system / "WindowsPowerShell/v1.0/powershell.exe"), "-NoProfile", "-NonInteractive",
            "-Command", "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
        ], text=True).strip()
        require(sid.startswith("S-1-"), "Cannot determine the current Windows account")
        subprocess.run([str(system / "icacls.exe"), str(path), "/inheritance:r",
                        "/grant:r", f"*{sid}:(OI)(CI)F"], check=True, capture_output=True)


def passphrase():
    # Never fall back to visible input when the terminal cannot hide a password.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        phrase = getpass.getpass("New manifest passphrase (different from the tag key): ")
        require(len(phrase.strip()) >= 16 and len(phrase.encode()) <= 512
                and not any(c in phrase for c in "\r\n\0"),
                "Use at least 16 characters on a single line, up to 512 UTF-8 bytes")
        require(phrase == getpass.getpass("Repeat manifest passphrase: "), "Passphrases differ")
    return phrase.encode() + b"\n"


def manifest_pair(folder, password):
    private = folder / "manifest.pem"
    public = folder / "manifest-public.pem"
    require(not private.exists() and not public.exists(), "Manifest key files already exist")
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                    "-aes-256-cbc", "-pass", "stdin", "-out", str(private)],
                   input=password, check=True, capture_output=True)
    require(private.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"),
            "OpenSSL did not produce an encrypted private key")
    subprocess.run(["openssl", "pkey", "-in", str(private), "-passin", "stdin",
                    "-pubout", "-out", str(public)], input=password, check=True, capture_output=True)


def check_encrypted_tag(private):
    unlocked = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", str(private)],
                              stdin=subprocess.DEVNULL, capture_output=True)
    require(unlocked.returncode != 0, "An empty tag passphrase is not allowed")


def create(folder):
    private_directory(folder)
    # Partial keys and an accidentally unencrypted SSH key stay in the private
    # staging directory until cleanup. Never put the passphrase in argv.
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        stage = Path(tmp)
        tag = stage / "tag"
        print("Choose a strong, nonempty passphrase for your offline SSH tag key.")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-a", "100",
                        "-C", "dario-release", "-f", str(tag)], check=True)
        check_encrypted_tag(tag)
        print("Unlock the new tag key once to verify it before saving.")
        derived = subprocess.check_output(["ssh-keygen", "-y", "-f", str(tag)])
        require(derived.split()[:2] == (stage / "tag.pub").read_bytes().split()[:2],
                "Tag key does not match its public key")
        manifest_pair(stage, passphrase())
        for name in ("tag", "tag.pub", "manifest.pem", "manifest-public.pem"):
            (stage / name).rename(folder / name)


def public_material(folder):
    # Re-encode the public PEM and discard the SSH comment. No arbitrary bytes
    # from a supplied key directory should ever be copied into the checkout.
    tag_pub = folder / "tag.pub"
    parts = tag_pub.read_bytes().split()
    require(len(parts) >= 2 and parts[0] == b"ssh-ed25519", "Expected an Ed25519 public key")
    tag = b" ".join(parts[:2]) + b"\n"
    fingerprint = subprocess.check_output(["ssh-keygen", "-lf", "-"], input=tag).split()[1]
    public = folder / "manifest-public.pem"
    pem = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(public), "-pubout"])
    print("Tag key fingerprint", fingerprint.decode("ascii"))
    print("Manifest SPKI SHA-256", pinned_hash(public))
    return tag, pem.replace(b"\r\n", b"\n")


def pin(tag, pem):
    pairs = [(TAG_SIGNER, tag), (PUBLIC_KEY, pem)]
    for path, data in pairs:
        require(not path.is_symlink() and path.is_file(), f"Invalid pin destination {path.name}")
        existing = path.read_bytes().replace(b"\r\n", b"\n")
        require(existing.startswith(b"# No release ") or existing == data,
                f"Refusing to replace an existing pin in {path.name}")
    for path, data in pairs:
        path.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "pin"))
    parser.add_argument("--directory", type=Path, default=DEFAULT)
    args = parser.parse_args()
    require(sys.stdin.isatty() and sys.stdout.isatty() and not os.environ.get("CI"),
            "Run in your own interactive terminal outside CI")
    if os.name == "nt" and not shutil.which("openssl"):
        git_bin = Path(os.environ["ProgramFiles"]) / "Git/usr/bin"
        os.environ["PATH"] += os.pathsep + str(git_bin)
    require(shutil.which("openssl") and shutil.which("ssh-keygen"), "Install OpenSSL 3 and OpenSSH")
    folder = check_location(args.directory)
    if args.command == "create":
        create(folder)
        public_material(folder)
        print(f"Saved keys in {folder}. Back up both encrypted keys and keep the tag key offline.")
    else:
        material = public_material(folder)
        require(input("Compare both fingerprints to your trusted backup. Type PIN to continue: ") == "PIN",
                "Cancelled without changing pins")
        pin(*material)
        print("Review the two public files before committing. No secrets uploaded.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError, getpass.GetPassWarning) as error:
        sys.exit(f"Key setup stopped: {error}")
