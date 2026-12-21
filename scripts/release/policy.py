"""Read-only release gates. Never run signing or publication from this module."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from assemble import PLATFORMS, PUBLIC_KEY, REPOSITORY, SIGNING_MODES, pinned_hash

OWNER = "rrxlb"
OWNER_ID = 196592715
TAG_SIGNER = Path(__file__).with_name("tag-signer.pub")
TAG_PATTERN = "v*.*.*"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def api(path):
    return json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{REPOSITORY}/{path}"], timeout=45,
    ))


def check_request(env, version, commit):
    require(env.get("SIGNING_MODE") in SIGNING_MODES, "Unknown signing mode")
    require(re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version),
            "Expected a stable version")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) and env.get("CONFIRM_COMMIT") == commit,
            "Enter the complete reviewed commit ID to publish")
    require(env.get("GITHUB_REPOSITORY") == REPOSITORY
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_ACTOR_ID") == str(OWNER_ID)
            and env.get("GITHUB_TRIGGERING_ACTOR") == OWNER,
            "Only the owner can start or rerun a release")
    require(env.get("GITHUB_REF") == f"refs/tags/v{version}"
            and env.get("GITHUB_REF_PROTECTED") == "true"
            and env.get("ALLOW_PARTIAL") == "false",
            "Publication requires the exact protected version tag and all platforms")


def check_environment(environment, policies):
    rules = environment["protection_rules"]
    reviewers = [rule for rule in rules if rule["type"] == "required_reviewers"]
    require(len(reviewers) == 1 and reviewers[0]["prevent_self_review"] is False,
            "Expected the solo release approval policy")
    users = reviewers[0]["reviewers"]
    require(len(users) == 1 and users[0]["type"] == "User"
            and users[0]["reviewer"]["id"] == OWNER_ID, "Expected only the repository owner")
    require(any(r["type"] == "wait_timer" and r["wait_timer"] >= 5 for r in rules),
            "Release wait timer must be at least five minutes")
    require(environment["name"] == "release"
            and environment["deployment_branch_policy"] == {
                "protected_branches": False, "custom_branch_policies": True}
            and policies["total_count"] == 1
            and [(p["type"], p["name"]) for p in policies["branch_policies"]] == [("tag", TAG_PATTERN)],
            "Release deployments must be restricted to version tags")


def check_approval(reviews, environment_id):
    relevant = [review for review in reviews if any(
        e["id"] == environment_id and e["name"] == "release" for e in review["environments"]
    )]
    require(relevant and all(review["state"] == "approved" and review["user"]["id"] == OWNER_ID
                             for review in relevant),
            "Missing explicit owner approval for this release environment and run")


def check_preview(jobs):
    expected = {"prepare", "compile (darwin-arm64)", "assemble"} | {
        f"build ({platform})" for platform in PLATFORMS
    }
    successful = {job["name"] for job in jobs if job["conclusion"] == "success"}
    require(successful == expected and all(j["conclusion"] in ("success", "skipped") for j in jobs),
            "The latest main preview must successfully build and assemble all eight platforms")


def check_main(commit):
    branch = api("branches/main")
    require(branch["protected"] is True and branch["commit"]["sha"] == commit,
            "Protected main must still point to the reviewed commit")
    for workflow in ("ci.yml", "security.yml", "release.yml"):
        query = f"head_sha={commit}&branch=main&per_page=1"
        runs = api(f"actions/workflows/{workflow}/runs?{query}")["workflow_runs"]
        require(runs and runs[0]["head_sha"] == commit and runs[0]["head_branch"] == "main"
                and runs[0]["path"] == f".github/workflows/{workflow}"
                and runs[0]["status"] == "completed" and runs[0]["conclusion"] == "success",
                f"Latest {workflow} run on this main commit must have passed")
        if workflow == "release.yml":
            require(runs[0]["event"] == "workflow_dispatch", "Expected a manual preview")
            page = api(f"actions/runs/{runs[0]['id']}/jobs?per_page=100")
            require(page["total_count"] == len(page["jobs"]), "Incomplete preview job list")
            check_preview(page["jobs"])


def verify_tag(repo, tag, commit, key, signing_mode="platform"):
    # Git verifies the signature. Check the signed object's *internal* tag name
    # too, since a different ref can point at an otherwise valid signed object.
    require(re.fullmatch(r"(?:ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]+={0,2}", key),
            "Pin one reviewed Ed25519 SSH public key without comments")
    ref = f"refs/tags/{tag}"
    header = f"object {commit}\ntype commit\ntag {tag}\n".encode("ascii")
    data = subprocess.check_output(["git", "cat-file", "tag", ref], cwd=repo)
    require(data.startswith(header) and b"\n-----BEGIN SSH SIGNATURE-----\n" in data,
            "Expected an annotated SSH-signed tag for the reviewed version and commit")
    with tempfile.TemporaryDirectory() as tmp:
        signers = Path(tmp).resolve() / "allowed_signers"
        signers.write_bytes(f'{OWNER} namespaces="git" {key}\n'.encode("ascii"))
        subprocess.run(["git", "-c", f"gpg.ssh.allowedSignersFile={signers.as_posix()}",
                        "-c", "gpg.minTrustLevel=fully", "verify-tag", ref],
                       cwd=repo, check=True, capture_output=True)
    # The workflow choice alone cannot opt a tag out of platform signing.
    message = data.split(b"\n\n", 1)[1].split(b"-----BEGIN SSH SIGNATURE-----", 1)[0]
    declarations = [line for line in message.splitlines()
                    if line.lower().startswith(b"dario-signing-mode:")]
    require(signing_mode in SIGNING_MODES and
            ((not declarations and signing_mode == "platform") or
             declarations == [f"Dario-Signing-Mode: {signing_mode}".encode("ascii")]),
            "Signing mode must match the signed tag message")


def enforce(version, commit, approved):
    check_request(os.environ, version, commit)
    pinned_hash(PUBLIC_KEY)
    environment = api("environments/release")
    check_environment(environment, api("environments/release/deployment-branch-policies"))
    if approved:
        check_approval(api(f"actions/runs/{os.environ['GITHUB_RUN_ID']}/approvals"), environment["id"])
    check_main(commit)
    tag = f"v{version}"
    ref = f"refs/tags/{tag}"
    with tempfile.TemporaryDirectory() as tmp:
        # Fetch the annotated object independently of checkout's detached HEAD.
        subprocess.run(["git", "init", "--quiet", "--bare"], cwd=tmp, check=True)
        subprocess.run(["git", "fetch", "--quiet", "--no-tags", "--depth=1",
                        f"https://github.com/{REPOSITORY}.git", f"{ref}:{ref}"],
                       cwd=tmp, check=True, timeout=60)
        verify_tag(tmp, tag, commit, TAG_SIGNER.read_text(encoding="ascii").strip(),
                   os.environ["SIGNING_MODE"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("commit")
    parser.add_argument("--approved", action="store_true")
    args = parser.parse_args()
    enforce(args.version, args.commit, args.approved)
    print(f"Release checks passed for v{args.version} at {args.commit}")
