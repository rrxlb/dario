"""Exercise production gates offline, including Git's real SSH tag verifier."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import policy

COMMIT = "a" * 40
VERSION = "2.1.347"
TAG = f"v{VERSION}"


def release_env():
    return dict(
        name="release",
        deployment_branch_policy=dict(protected_branches=False, custom_branch_policies=True),
        protection_rules=[
            dict(type="wait_timer", wait_timer=5),
            dict(type="required_reviewers", prevent_self_review=False, reviewers=[
                dict(type="User", reviewer=dict(id=policy.OWNER_ID)),
            ]),
        ],
    )


def tag_only():
    return dict(total_count=1, branch_policies=[dict(type="tag", name="v*.*.*")])


def builds():
    names = ["prepare", "compile (darwin-arm64)", "assemble"] + [f"build ({p})" for p in policy.PLATFORMS]
    return [dict(name=name, conclusion="success") for name in names]


class PolicyTests(unittest.TestCase):
    def test_publication_is_an_explicit_full_owner_dispatch(self):
        env = dict(GITHUB_REPOSITORY="rrxlb/dario", GITHUB_ACTOR_ID="196592715",
                   GITHUB_TRIGGERING_ACTOR="rrxlb", GITHUB_REF=f"refs/tags/{TAG}",
                   GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF_PROTECTED="true",
                   ALLOW_PARTIAL="false", CONFIRM_COMMIT=COMMIT, SIGNING_MODE="platform")
        policy.check_request(env, VERSION, COMMIT)
        policy.check_request({**env, "SIGNING_MODE": "manifest-only"}, VERSION, COMMIT)
        for field, wrong in dict(GITHUB_REPOSITORY="other/dario", GITHUB_ACTOR_ID="1",
                                 GITHUB_TRIGGERING_ACTOR="other", GITHUB_REF="refs/heads/main",
                                 GITHUB_EVENT_NAME="push", GITHUB_REF_PROTECTED="false",
                                 ALLOW_PARTIAL="true", CONFIRM_COMMIT=COMMIT[:8],
                                 SIGNING_MODE="unsigned").items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                policy.check_request({**env, field: wrong}, VERSION, COMMIT)
        with self.assertRaises(ValueError):
            policy.check_request(env, "2.1.346", COMMIT)

    def test_guarded_environment_cannot_be_widened(self):
        policy.check_environment(release_env(), tag_only())
        for patch_rule in [dict(wait_timer=4), dict(reviewers=[]), dict(reviewers=[
            dict(type="User", reviewer=dict(id=1))])]:
            env = release_env()
            env["protection_rules"][int("reviewers" in patch_rule)].update(patch_rule)
            with self.subTest(patch=patch_rule), self.assertRaises(ValueError):
                policy.check_environment(env, tag_only())
        for changes in [dict(total_count=2),
                        dict(branch_policies=[dict(type="branch", name="v*.*.*")]),
                        dict(branch_policies=[dict(type="tag", name="*")])]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                policy.check_environment(release_env(), {**tag_only(), **changes})

    def test_bypass_or_unrelated_approval_cannot_authorize_signing(self):
        approved = dict(user=dict(id=policy.OWNER_ID), state="approved",
                        environments=[dict(id=7, name="release")])
        policy.check_approval([approved], 7)
        for reviews in [[], [{**approved, "user": dict(id=1)}],
                        [{**approved, "environments": [dict(id=7, name="preview")]}],
                        [approved, {**approved, "state": "rejected"}]]:
            with self.subTest(reviews=reviews), self.assertRaises(ValueError):
                policy.check_approval(reviews, 7)
        with self.assertRaises(ValueError):
            policy.check_approval([approved], 8)

    def test_preview_requires_all_builds_and_no_publication(self):
        jobs = builds()
        policy.check_preview(jobs + [dict(name="GitHub Release", conclusion="skipped")])
        for required in ("compile (darwin-arm64)", "build (darwin-arm64)"):
            with self.subTest(required=required), self.assertRaises(ValueError):
                policy.check_preview([j for j in jobs if j["name"] != required])
        for invalid in [jobs[:-1], jobs[1:], jobs + [dict(name="sign", conclusion="success")],
                        jobs + [dict(name="test", conclusion="failure")]]:
            with self.assertRaises(ValueError):
                policy.check_preview(invalid)

    def test_main_and_all_three_workflows_are_bound_to_the_commit(self):
        branch = dict(protected=True, commit=dict(sha=COMMIT))
        runs = {name: dict(id=42, path=f".github/workflows/{name}", head_branch="main",
                           head_sha=COMMIT, event="workflow_dispatch",
                           status="completed", conclusion="success")
                for name in ("ci.yml", "security.yml", "release.yml")}

        def respond(path):
            if path == "branches/main":
                return branch
            if path == "actions/runs/42/jobs?per_page=100":
                return dict(total_count=len(builds()), jobs=builds())
            self.assertIn(f"?head_sha={COMMIT}&branch=main&per_page=1", path)
            return dict(workflow_runs=[runs[path.split("/")[2]]])

        with patch.object(policy, "api", side_effect=respond):
            policy.check_main(COMMIT)
            for change in [dict(protected=False), dict(commit=dict(sha="b" * 40))]:
                with patch.dict(branch, change), self.assertRaises(ValueError):
                    policy.check_main(COMMIT)
            for run in runs.values():
                for change in [dict(head_sha="b" * 40), dict(status="queued"), dict(conclusion="failure")]:
                    with patch.dict(run, change), self.assertRaises(ValueError):
                        policy.check_main(COMMIT)

    def test_signed_tag_rejects_wrong_key_commit_alias_and_unsigned_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def run(*args):
                return subprocess.check_output(args, cwd=tmp, text=True, stderr=subprocess.PIPE).strip()

            def key(name):
                run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", name)
                return " ".join((root / f"{name}.pub").read_text().split()[:2])

            signer = key("test")
            other = key("other")
            run("git", "init", "-q")
            for k, v in [("user.name", "Test"), ("user.email", "test@example.invalid"),
                         ("commit.gpgSign", "false"), ("tag.gpgSign", "false"),
                         ("gpg.format", "ssh"), ("user.signingKey", (root / "test").as_posix()),
                         ("core.hooksPath", (root / "disabled-hooks").as_posix())]:
                run("git", "config", "--local", k, v)
            run("git", "commit", "--allow-empty", "-qm", "test")
            sha = run("git", "rev-parse", "HEAD")
            run("git", "tag", "-s", TAG, "-m", "test")
            policy.verify_tag(tmp, TAG, sha, signer)
            with self.assertRaisesRegex(ValueError, "Signing mode"):
                policy.verify_tag(tmp, TAG, sha, signer, "manifest-only")
            opt_in = "Dario-Signing-Mode: manifest-only"
            run("git", "tag", "-s", "v9.8.1", "-m", "Test\n\n" + opt_in)
            policy.verify_tag(tmp, "v9.8.1", sha, signer, "manifest-only")
            with self.assertRaisesRegex(ValueError, "Signing mode"):
                policy.verify_tag(tmp, "v9.8.1", sha, signer, "platform")
            run("git", "tag", "-s", "v9.8.2", "-m", opt_in + "\n" + opt_in)
            with self.assertRaisesRegex(ValueError, "Signing mode"):
                policy.verify_tag(tmp, "v9.8.2", sha, signer, "manifest-only")
            with self.assertRaises(subprocess.CalledProcessError):
                policy.verify_tag(tmp, TAG, sha, other)
            with self.assertRaises(ValueError):
                policy.verify_tag(tmp, TAG, COMMIT, signer)
            with self.assertRaises(ValueError):
                policy.verify_tag(tmp, TAG, sha, signer + "\n" + other)
            run("git", "update-ref", "refs/tags/v9.9.9", run("git", "rev-parse", TAG))
            run("git", "tag", "-a", "v9.9.8", "-m", "unsigned")
            for tag in ("v9.9.9", "v9.9.8"):
                with self.assertRaises(ValueError):
                    policy.verify_tag(tmp, tag, sha, signer)


if __name__ == "__main__":
    unittest.main()
