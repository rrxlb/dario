"""Positive controls so a scanner cannot pass simply by inspecting no files."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def check_semgrep():
    config = Path(__file__).with_name("semgrep.yml").resolve()
    with tempfile.TemporaryDirectory() as directory:
        sample = Path(directory) / "api.rs"
        sample.write_text("""
fn example(client: Client, api_key: String) {
    client.danger_accept_invalid_certs(true);
    client.redirect(reqwest::redirect::Policy::limited(3));
    dbg!(api_key);
}""", encoding="utf-8")
        result = subprocess.run(
            ["semgrep", "scan", "--config", str(config), "--metrics=off",
             "--disable-version-check", "--strict", "--no-git-ignore", "--json", "api.rs"],
            cwd=directory, capture_output=True, check=True, timeout=90,
        )
    report = json.loads(result.stdout)
    found = {item["check_id"].split(".")[-1] for item in report["results"]}
    if report["errors"] or found != {"dario-transport-verification",
                                     "dario-credential-redirects", "dario-secret-logging"}:
        raise RuntimeError(f"Unexpected Semgrep control results {sorted(found)}")


def check_gitleaks():
    # Generate the marker in memory so it never needs a baseline exception.
    # Fixed character distribution keeps the entropy test reproducible.
    marker = hashlib.sha256(b"Dario Gitleaks positive control").hexdigest()[:48]
    sample = f'api_key = "{marker}"\n'
    result = subprocess.run(
        ["gitleaks", "stdin", "--no-banner", "--redact=100", "--exit-code=23"],
        input=sample, text=True, capture_output=True, timeout=30,
    )
    if result.returncode != 23:
        raise RuntimeError("Gitleaks positive control failed")


if __name__ == "__main__":
    check_semgrep()
    check_gitleaks()
    print("All scanner controls passed")
