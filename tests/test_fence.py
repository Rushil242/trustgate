"""Phase 5.1: the fence. Claude Code sandbox settings made from the policy."""

from __future__ import annotations

import json
from pathlib import Path

from trustgate.api.cli import main as cli_main
from trustgate.core import fence
from trustgate.core.constitution import Constitution

STARTER = Path(__file__).resolve().parents[1] / "trustgate" / "policies" / "starter.coding.yaml"


def _starter():
    return Constitution.from_yaml(STARTER.read_text())


def _policy(principles: str) -> Constitution:
    return Constitution.from_yaml(f"version: 1\nprinciples:\n{principles}")


def test_the_starter_secret_paths_are_fenced_for_shell_and_tools():
    s = fence.build(_starter()).settings
    fs = s["sandbox"]["filesystem"]
    for path in ("~/**/.env", "./**/.env", "~/**/.ssh/**", "./**/*.pem"):
        assert path in fs["denyRead"] and path in fs["denyWrite"]
    deny = s["permissions"]["deny"]
    assert "Read(//**/.env)" in deny and "Read(//**/.aws/**)" in deny


def test_the_sandbox_cannot_be_stepped_around():
    sb = fence.build(_starter()).settings["sandbox"]
    assert sb["enabled"] is True
    assert sb["failIfUnavailable"] is True
    assert sb["allowUnsandboxedCommands"] is False
    assert sb["autoAllowBashIfSandboxed"] is False


def test_trustgate_state_is_unreadable_and_controls_are_unwritable(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text(STARTER.read_text())
    s = fence.build(_starter(), policy_path=policy).settings
    fs, deny = s["sandbox"]["filesystem"], s["permissions"]["deny"]
    assert "/Library/Application Support/TrustGate" in fs["denyRead"]
    assert "/var/lib/trustgate" in fs["denyRead"]
    assert "Read(//var/lib/trustgate/**)" in deny
    for path in ("./.claude/settings.json", "./.claude/hooks", str(policy.resolve()),
                 "/Library/Application Support/ClaudeCode"):
        assert path in fs["denyWrite"]
        assert path not in fs["denyRead"]  # the agent may read its settings, not change them
    assert "Edit(./.claude/hooks/**)" in deny
    assert f"Edit(/{policy.resolve()})" in deny


def test_exceptions_cannot_be_kept_and_say_so():
    result = fence.build(_starter())
    assert any("!**/.env.example" in w for w in result.warnings)
    # Not quietly turned into an allow.
    assert not any("env.example" in p for p in result.settings["sandbox"]["filesystem"]["denyRead"])


def test_only_blocking_file_read_principles_are_fenced():
    c = _policy("""
  - id: ask-about-config
    statement: "Ask before touching config."
    enforcement: deterministic
    match: {action_type: [file_read], touches_paths: ["**/config.yaml"]}
    effect: escalate
  - id: no-shell-secrets
    statement: "No secrets."
    enforcement: deterministic
    match: {action_type: [shell], touches_paths: ["**/token.txt"]}
    effect: block
  - id: no-key-reads
    statement: "No keys."
    enforcement: deterministic
    match: {action_type: [file_read], touches_paths: ["/opt/keys/**", "notes/secret.md"]}
    effect: block
""")
    result = fence.build(c)
    deny_read = result.settings["sandbox"]["filesystem"]["denyRead"]
    assert not any("config.yaml" in p or "token.txt" in p for p in deny_read)
    assert "/opt/keys/**" in deny_read and "./notes/secret.md" in deny_read
    deny = result.settings["permissions"]["deny"]
    assert "Read(///opt/keys/**)" not in deny and "Read(//opt/keys/**)" in deny
    assert "Read(./notes/secret.md)" in deny


def test_a_policy_with_no_paths_still_fences_trustgate():
    result = fence.build(Constitution.from_yaml("version: 1\nprinciples: []\n"))
    assert any("blocks no file paths" in w for w in result.warnings)
    assert "~/.trustgate" in result.settings["sandbox"]["filesystem"]["denyRead"]


def test_network_is_only_the_listed_hosts_and_the_key_desk():
    s = fence.build(_starter(), allow_hosts=["pypi.org", "pypi.org", ""],
                    key_desk_port=8787).settings
    assert s["sandbox"]["network"]["allowedDomains"] == ["pypi.org", "127.0.0.1:8787"]
    assert fence.build(_starter()).settings["sandbox"]["network"]["allowedDomains"] == []


def test_a_host_behind_the_desk_must_not_be_reachable_directly():
    for allowed in (["api.github.com"], ["*.github.com"]):
        result = fence.build(_starter(), allow_hosts=allowed, key_desk_port=8787,
                             desk_hosts=["api.github.com"])
        assert any("go around the desk" in w for w in result.warnings)
    ok = fence.build(_starter(), allow_hosts=["pypi.org"], key_desk_port=8787,
                     desk_hosts=["api.github.com"])
    assert not any("go around" in w for w in ok.warnings)


def test_cli_writes_valid_settings(tmp_path, capsys):
    out = tmp_path / "fence.json"
    code = cli_main(["sandbox-config", "-c", str(STARTER), "--allow-host", "pypi.org",
                     "--key-desk-port", "8787", "-o", str(out)])
    assert code == 0
    settings = json.loads(out.read_text())
    assert settings["sandbox"]["network"]["allowedDomains"] == ["pypi.org", "127.0.0.1:8787"]
    assert "WARNING" in capsys.readouterr().err


def test_cli_refuses_a_missing_policy(tmp_path, capsys):
    assert cli_main(["sandbox-config", "-c", str(tmp_path / "nope.yaml")]) == 1
    assert "cannot read the policy" in capsys.readouterr().err


def test_mcp_config_and_webfetch_are_closed():
    s = fence.build(_starter()).settings
    for path in ("./.mcp.json", "~/.claude.json"):
        assert path in s["sandbox"]["filesystem"]["denyWrite"]
        assert f"Edit({path})" in s["permissions"]["deny"]
    assert "WebFetch" in s["permissions"]["deny"]


def test_secret_globs_cover_the_whole_disk_for_shell_commands():
    deny = fence.build(_starter()).settings["sandbox"]["filesystem"]["denyRead"]
    assert "/**/.env" in deny and "/**/.ssh/**" in deny


def test_the_guardroom_config_supplies_desk_hosts_and_tokens(tmp_path, capsys):
    cfg = tmp_path / "guardroom.toml"
    cfg.write_text("""
[keydesk]
port = 8787
[keydesk.routes.github]
upstream = "https://api.github.com"
token_file = "/var/lib/trustgate/tokens/github"
""")
    out = tmp_path / "fence.json"
    assert cli_main(["sandbox-config", "-c", str(STARTER), "--guardroom-config", str(cfg),
                     "--allow-host", "api.github.com", "-o", str(out)]) == 0
    s = json.loads(out.read_text())
    assert "127.0.0.1:8787" in s["sandbox"]["network"]["allowedDomains"]
    assert "/var/lib/trustgate/tokens/github" in s["sandbox"]["filesystem"]["denyRead"]
    assert "Read(//var/lib/trustgate/tokens/github)" in s["permissions"]["deny"]
    assert "go around the desk" in capsys.readouterr().err
