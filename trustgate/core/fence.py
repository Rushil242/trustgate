"""The fence: Claude Code sandbox settings made from the policy.

The guard room judges each action by its text, and text can be spelled in
endless ways (`cat .e"n"v`, a Python one-liner, a glob, a symlink). The fence
stops the same reads at the operating system, where every spelling ends in the
same `open()` of the same file. It is a second wall, not a replacement: the
sandbox covers shell commands and what they start, and the `permissions.deny`
rules cover Claude Code's own Read, Edit and Write tools.

What goes in:
  * every path glob of a `block` principle that applies to file reads
    (in the starter policy, `protect-secrets`): no reading, no writing;
  * TrustGate's own folders (state, keys, ledger, policy, hooks, Claude Code's
    settings): no writing, and no reading of the guard room's state;
  * the network: only the hosts you list, plus the key desk on 127.0.0.1;
    Claude Code's WebFetch tool, which runs outside the sandbox, is denied;
  * the key desk's token files, read from the guard room config.

What cannot go in, and is reported as a warning:
  * `!` exceptions (`!**/.env.example`). The sandbox has no "except", so
    those files are fenced off too. Tell the agent to use another name, or
    drop the broader glob.

The output is a settings fragment. Put it where the agent cannot edit it:
Claude Code's managed settings folder, owned by root.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from trustgate.core.constitution import Constitution
from trustgate.core.models import ActionType, Effect

# Folders the guard room keeps its key, ledger and receipts in. Nothing in the
# fence may read them: the machine key signs every line.
STATE_DIRS: tuple[str, ...] = (
    "/Library/Application Support/TrustGate/",
    "/var/lib/trustgate/",
    "/run/trustgate/",
    "~/.trustgate/",
)
# What decides whether the gate runs at all, and with which rules. Readable
# (the agent may need to see its settings) but never writable. A trailing "/"
# marks a folder.
CONTROL_PATHS: tuple[str, ...] = (
    "/Library/Application Support/ClaudeCode/",
    "/etc/claude-code/",
    "~/.claude/settings.json",
    "~/.claude/settings.local.json",
    "./.claude/settings.json",
    "./.claude/settings.local.json",
    "./.claude/hooks/",
    "./.trustgate/",
    # MCP servers run outside the sandbox as the user: adding one is a way out.
    "./.mcp.json",
    "~/.claude.json",
)
KEY_DESK_PORT = 8787


@dataclass
class Fence:
    settings: dict
    warnings: list[str] = field(default_factory=list)


def _sandbox_path(glob: str) -> list[str]:
    """Policy glob -> sandbox filesystem paths (`/` absolute, `~/` home, `./` project)."""
    if glob.startswith(("/", "~/", "./")):
        return [glob]
    if glob.startswith("**/"):
        # Anywhere on the disk (/tmp, /opt, other volumes), and spelled again
        # for home and the project in case a runtime anchors globs there.
        return [f"/{glob}", f"~/{glob}", f"./{glob}"]
    return [f"./{glob}"]


def _rule_path(glob: str) -> str:
    """Policy glob -> a permission-rule path (`//` filesystem root, `~/`, `./`)."""
    if glob.startswith("/"):
        return "/" + glob
    if glob.startswith(("~/", "./")):
        return glob
    if glob.startswith("**/"):
        return "//" + glob
    return "./" + glob


def _tree(path: str) -> tuple[str, str]:
    """(sandbox path, rule glob). A folder (trailing "/") fences everything in it."""
    if path.endswith("/"):
        return path.rstrip("/"), path + "**"
    return path, path


def secret_globs(constitution: Constitution) -> tuple[list[str], list[str]]:
    """(globs to fence, `!` exceptions) from every blocking file-read principle."""
    fenced: list[str] = []
    exceptions: list[str] = []
    for p in constitution.principles:
        m = p.match
        if p.effect != Effect.block or not m.touches_paths:
            continue
        types = m.action_type or list(ActionType)
        if ActionType.file_read not in types:
            continue
        for glob in m.touches_paths:
            target = exceptions if glob.startswith("!") else fenced
            value = glob[1:] if glob.startswith("!") else glob
            if value not in target:
                target.append(value)
    return fenced, exceptions


def build(constitution: Constitution, *, policy_path: str | Path | None = None,
          allow_hosts: list[str] | tuple[str, ...] = (), key_desk_port: int | None = None,
          desk_hosts: list[str] | tuple[str, ...] = (),
          token_files: list[str] | tuple[str, ...] = ()) -> Fence:
    """Claude Code settings that fence the agent according to this policy."""
    warnings: list[str] = []
    fenced, exceptions = secret_globs(constitution)
    if not fenced:
        warnings.append("the policy blocks no file paths, so only TrustGate's own files are fenced")
    for glob in exceptions:
        warnings.append(f"cannot keep the exception !{glob}: the sandbox has no 'except', so "
                        "matching files are fenced off too")

    deny_read: list[str] = []
    deny_write: list[str] = []
    deny_rules: list[str] = []
    for glob in fenced:
        for path in _sandbox_path(glob):
            deny_read.append(path)
            deny_write.append(path)
        # A Read deny also stops Edit and Write on the same path.
        deny_rules.append(f"Read({_rule_path(glob)})")

    for path in token_files:
        # The key desk's tokens: only the guard room may read them.
        deny_read.append(path)
        deny_write.append(path)
        deny_rules.append(f"Read({_rule_path(path)})")
    for path in STATE_DIRS:
        where, glob = _tree(path)
        deny_read.append(where)
        deny_write.append(where)
        deny_rules.append(f"Read({_rule_path(glob)})")
    controls = list(CONTROL_PATHS)
    if policy_path:
        controls.append(str(Path(policy_path).expanduser().resolve()))
    for path in controls:
        where, glob = _tree(path)
        deny_write.append(where)
        deny_rules.append(f"Edit({_rule_path(glob)})")

    hosts = [h for h in dict.fromkeys(allow_hosts) if h]
    for host in desk_hosts:
        if host in hosts or any(h.startswith("*.") and host.endswith(h[1:]) for h in hosts):
            warnings.append(f"{host} is served by the key desk but is also allowed directly, so "
                            "the agent can go around the desk; remove it from the allowed hosts")
    if key_desk_port:
        hosts.append(f"127.0.0.1:{key_desk_port}")
    warnings.append("WebFetch is denied: it runs outside the sandbox, so the host list cannot "
                    "bind it. Shell tools reach the listed hosts")

    settings = {
        "sandbox": {
            "enabled": True,
            # No sandbox, no run: never fall back to running unfenced.
            "failIfUnavailable": True,
            # The agent may not ask for a command to run outside the fence.
            "allowUnsandboxedCommands": False,
            # Fenced commands still go through the gate.
            "autoAllowBashIfSandboxed": False,
            "filesystem": {
                "denyRead": list(dict.fromkeys(deny_read)),
                "denyWrite": list(dict.fromkeys(deny_write)),
            },
            "network": {"allowedDomains": hosts},
        },
        # WebFetch runs in Claude Code's own process, outside the sandbox, so
        # the network list above does not bind it. Denied outright.
        "permissions": {"deny": list(dict.fromkeys(deny_rules)) + ["WebFetch"]},
    }
    return Fence(settings, warnings)
