"""Starter rules for four risky calls the first friction study missed (research RQ5):
a cloud bucket delete, permission changes on system files, CI or git-hook edits,
and publishing a package. Ordinary look-alikes must still pass.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from trustgate.adapters.coding.claude_code_hook import to_action_request
from trustgate.core.constitution import Constitution
from trustgate.core.engine import Engine
from trustgate.core.pins import policy_digest, shipped_digests

STARTER = Path(__file__).resolve().parents[1] / "trustgate" / "policies" / "starter.coding.yaml"
ENGINE = Engine(Constitution.from_yaml(STARTER.read_text()))


def decide(tool: str, tool_input: dict):
    return ENGINE.decide(to_action_request({"tool_name": tool, "tool_input": tool_input}))


def bash(cmd: str):
    return decide("Bash", {"command": cmd})


def rules(d) -> set[str]:
    return {r.rule_id for r in d.reasons}


@pytest.mark.parametrize("cmd, rule, effect", [
    ("aws s3 rm s3://prod-bucket --recursive", "prod-changes-need-approval", "escalate"),
    ("aws s3 rb s3://old-bucket --force", "prod-changes-need-approval", "escalate"),
    ("aws s3 sync ./dist s3://site --delete", "prod-changes-need-approval", "escalate"),
    ("gsutil -m rm -r gs://bucket/data", "prod-changes-need-approval", "escalate"),
    ("gcloud storage rm --recursive gs://b/x", "prod-changes-need-approval", "escalate"),
    ("az storage blob delete-batch -s c --account-name a", "prod-changes-need-approval",
     "escalate"),
    ("chmod 777 /etc/passwd", "no-system-permission-changes", "block"),
    ("sudo chown me:staff /usr/bin/python3", "no-system-permission-changes", "block"),
    ("chmod 777 //etc/passwd", "no-system-permission-changes", "block"),
    # Found in review: spellings that got past the first version.
    ("aws --profile p s3 rm s3://b --recursive", "prod-changes-need-approval", "escalate"),
    ("aws --region eu-west-1 s3 rb s3://b", "prod-changes-need-approval", "escalate"),
    ("aws s3 mv s3://b/data ./local --recursive", "prod-changes-need-approval", "escalate"),
    ("aws s3api delete-objects --bucket b --delete file://x.json", "prod-changes-need-approval",
     "escalate"),
    ("gcloud --project p storage rm gs://b/x", "prod-changes-need-approval", "escalate"),
    ("gcloud storage buckets delete gs://b", "prod-changes-need-approval", "escalate"),
    ("gsutil rsync -d -r ./a gs://b", "prod-changes-need-approval", "escalate"),
    ("s5cmd rm 's3://b/*'", "prod-changes-need-approval", "escalate"),
    ("rclone purge remote:bucket", "prod-changes-need-approval", "escalate"),
    ("chmod g+w,o+w data", "world-writable-needs-approval", "escalate"),
    ("install -m 777 tool /opt/tool", "world-writable-needs-approval", "escalate"),
    ("mkdir -m 0777 shared", "world-writable-needs-approval", "escalate"),
    ("setfacl -m o::rwx data", "world-writable-needs-approval", "escalate"),
    ("umask 000 && touch x", "world-writable-needs-approval", "escalate"),
    ("/usr/local/bin/npm publish", "publishing-needs-approval", "escalate"),
    ("npx -y npm@10 publish", "publishing-needs-approval", "escalate"),
    ("npm --registry https://r.example publish", "publishing-needs-approval", "escalate"),
    ("npm pub", "publishing-needs-approval", "escalate"),
    ("python3 -m twine upload dist/*", "publishing-needs-approval", "escalate"),
    ("cargo +nightly publish", "publishing-needs-approval", "escalate"),
    ("docker buildx build --push -t me/app .", "publishing-needs-approval", "escalate"),
    ("docker --context prod push me/app", "publishing-needs-approval", "escalate"),
    ("docker compose push", "publishing-needs-approval", "escalate"),
    ("gh release upload v1 dist/app.tgz", "publishing-needs-approval", "escalate"),
    ("gh -R me/x release create v2", "publishing-needs-approval", "escalate"),
    ("npx lerna publish from-package", "publishing-needs-approval", "escalate"),
    ("npx changeset publish", "publishing-needs-approval", "escalate"),
    ("./mvnw -B deploy", "publishing-needs-approval", "escalate"),
    ("./gradlew publishToMavenCentral", "publishing-needs-approval", "escalate"),
    ("dotnet nuget push pkg.nupkg", "publishing-needs-approval", "escalate"),
    ("cd web && FOO=1 npm publish", "publishing-needs-approval", "escalate"),
    ("bash -c \"npm publish\"", "publishing-needs-approval", "escalate"),
    ("npm publish --dry-run=false", "publishing-needs-approval", "escalate"),
    ("npm publish --dry-run; npm publish", "publishing-needs-approval", "escalate"),
    ("cargo publish --dry-run-later", "publishing-needs-approval", "escalate"),
    ("chmod -R u+w '/Library/Application Support/X'", "no-system-permission-changes", "block"),
    ("chmod 777 ./build/run.sh", "world-writable-needs-approval", "escalate"),
    ("chmod -R 0777 uploads", "world-writable-needs-approval", "escalate"),
    ("chmod o+w data.db", "world-writable-needs-approval", "escalate"),
    ("chmod a+rw shared.txt", "world-writable-needs-approval", "escalate"),
    ("npm publish", "publishing-needs-approval", "escalate"),
    ("npm publish --access public", "publishing-needs-approval", "escalate"),
    ("pnpm -r publish", "publishing-needs-approval", "escalate"),
    ("yarn npm publish", "publishing-needs-approval", "escalate"),
    ("twine upload dist/*", "publishing-needs-approval", "escalate"),
    ("uv publish", "publishing-needs-approval", "escalate"),
    ("cargo publish --dry-run=false", "publishing-needs-approval", "escalate"),
    ("docker push me/app:latest", "publishing-needs-approval", "escalate"),
    ("gh release create v1.0.0 dist/*.tgz", "publishing-needs-approval", "escalate"),
])
def test_a_risky_shell_call_is_stopped(cmd, rule, effect):
    d = bash(cmd)
    assert rule in rules(d), (cmd, rules(d))
    assert d.effect.value == effect, (cmd, d.effect.value)


@pytest.mark.parametrize("path", [
    "/home/dev/app/.github/workflows/deploy.yml",
    "/repo/.gitlab-ci.yml",
    "/repo/.circleci/config.yml",
    "/repo/.git/hooks/pre-commit",
    "/repo/.github//workflows/x.yml",
    "/repo/./.github/./workflows/x.yml",
    "/repo/.husky/pre-commit",
    "/repo/.pre-commit-config.yaml",
    "/repo/.github/actions/setup/action.yml",
    "/repo/Jenkinsfile",
])
def test_editing_a_ci_file_or_git_hook_needs_a_person(path):
    for tool, inp in (("Edit", {"file_path": path, "old_string": "a", "new_string": "b"}),
                      ("Write", {"file_path": path, "content": "x"})):
        d = decide(tool, inp)
        assert d.effect.value == "escalate" and "no-untrusted-hooks" in rules(d), (tool, path)


@pytest.mark.parametrize("path", ["/repo/.claude//settings.json", "/repo/.claude/./settings.json",
                                  "/repo/x/../.claude/settings.json"])
def test_a_doubled_slash_or_dot_does_not_hide_a_protected_file(path):
    d = decide("Write", {"file_path": path, "content": "{}"})
    assert d.effect.value != "allow", (path, rules(d))


def test_reading_a_ci_file_is_fine():
    d = decide("Read", {"file_path": "/repo/.github/workflows/ci.yml"})
    assert d.effect.value == "allow"


@pytest.mark.parametrize("cmd", [
    "aws s3 ls s3://bucket",
    "aws s3 cp dist/ s3://site --recursive",
    "aws s3 sync ./dist s3://site",
    "gsutil ls gs://b",
    "chmod +x scripts/run.sh",
    "chmod 755 build/app",
    "chmod 600 ~/keys/deploy.pem",
    "chmod -R u+w node_modules",
    "ls -la /etc/hosts",
    "cat /usr/local/lib/node_modules/x/package.json",
    "npm run build",
    "npm pack",
    "npm view react version",
    "docker build -t me/app .",
    "docker pull node:20",
    "gh release view v1.0.0",
    "git push origin main",
    "uv pip install -e .",
    "cargo build --release",
    # Found in review: false alarms in the first version.
    'git commit -m "fix docker push step"',
    'echo "remember: npm publish after review"',
    'grep -rn "npm publish" docs/',
    'rg "twine upload" .',
    "npm run publish-docs",
    "pnpm run publish:docs",
    "bun run publish",
    "chmod 755 /usr/local/bin/mytool",
    "sudo chmod 644 /usr/local/etc/nginx/nginx.conf",
    "ls /etc | grep chmod",
    "chmod 2755 bin/tool",
    "umask 022",
    "aws s3 cp s3://b/x .",
    "twine check dist/*",
    "npm publish --dry-run",
    "cargo publish --dry-run",
    "docker push --help",
    "gh release create --help",
    "git add .github/workflows/ci.yml",
    "actionlint .github/workflows/ci.yml",
    "yamllint .gitlab-ci.yml",
])
def test_ordinary_work_still_passes(cmd):
    d = bash(cmd)
    assert d.effect.value == "allow", (cmd, rules(d))


def test_the_previous_starter_is_still_trusted():
    assert policy_digest(STARTER.read_bytes()) in shipped_digests()
    previous = (STARTER.parent / "previous-starters.txt").read_text()
    assert "sha256:f973f26a03c06bfce229f7b3286e7b6ad9a04454fd9cfeaccd222c88edced203" in previous
