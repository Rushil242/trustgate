"""Action Guard — deterministic enforcement. The star of V1.

Two jobs, in order:

1. Run every deterministic principle's compiled matcher against the request.
2. Apply two built-in normalizers that are too important to leave to regexes in
   a policy file:

   * **Secret-file access.** Policy says "never read secret files", not "never
     run `cat .env`". `echo $(cat .env)`, `grep KEY .env.production`,
     `base64 .env`, `cp .env /tmp/x` and `... done < .env` are the same act, and
     all of them must fall to the same rule.
   * **Recursive deletes, judged by target.** `rm -rf /` is unrecoverable;
     `rm -rf node_modules` is a build artifact `npm install` restores. Blocking
     both — which a bare `rm -rf` pattern does — teaches developers to switch
     the gate off, so the target decides.

Both are attributed to the constitution principle they enforce, so an audit line
still points at a sentence a human wrote.

Spec: Master Build Document v3.0, Part E.2.
"""

from __future__ import annotations

import os
import re
import shlex
import sys
from pathlib import Path

from trustgate.core.guards import BaseGuard
from trustgate.core.models import (
    ActionRequest,
    ActionType,
    GuardResult,
    Reason,
    Verdict,
    combine_verdicts,
    effect_to_verdict,
)
from trustgate.core.normalize import (
    _OPERATORS,
    PATH_PARAM_KEYS,
    extract_paths,
    glob_could_match,
    invoked_utilities,
    is_dangerous_delete,
    is_read_only_shell,
    matches_globs,
    shell_tokens,
)

# Programs that can disclose, copy, or transmit a file's contents. Intersected
# against the command's tokens, so a protected path alone is not enough — the
# command has to actually do something with it. That keeps
# `echo ".env" >> .gitignore` allowed.
SECRET_READERS: frozenset[str] = frozenset(
    {
        "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg",
        "awk", "sed", "nl", "od", "xxd", "strings", "base64", "hexdump",
        "cp", "mv", "scp", "rsync", "tee", "install",
        "curl", "wget", "nc", "netcat", "ftp", "sftp",
        "python", "python3", "node", "ruby", "perl", "php",
        "source", ".", "read", "export", "env", "printenv",
        "tar", "zip", "gzip", "openssl", "git", "docker",
    }
)

SECRET_PATH_GLOBS: tuple[str, ...] = (
    "**/.env",
    "**/.env.*",
    "**/credentials",
    "**/credentials.*",
    "**/*.pem",
    "**/id_rsa",
    "**/id_dsa",
    "**/id_ecdsa",
    "**/id_ed25519",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/.aws/**",
    "**/.aws",
    "**/.ssh/**",
    "**/.ssh",
    "**/.netrc",
    "**/.npmrc",
    "**/.pypirc",
    "**/secrets.*",
    "**/service-account*.json",
    # Templates exist to be committed and hold no secrets.
    "!**/.env.example",
    "!**/.env.sample",
    "!**/.env.template",
    "!**/.env.dist",
)

# Concrete names the globs above protect, used to ask what a shell glob such
# as `.en*` or `id_*` could expand to.
SECRET_SAMPLE_NAMES: tuple[str, ...] = (
    ".env", ".env.local", ".env.production", "credentials", "credentials.json",
    "server.pem", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "server.key",
    "cert.p12", "cert.pfx", ".netrc", ".npmrc", ".pypirc", "secrets.yaml",
    "service-account.json", ".aws", ".ssh",
)

# A read redirection: `... done < .env`. The token is already flattened out by
# shell_tokens, but matching the operator directly catches the case where the
# consuming program is a shell builtin we do not list.
_READ_REDIRECT = re.compile(r"<\s*([^\s;|&<>()]+)")


# TrustGate's own files. Text markers rather than globs, matched
# case-insensitively anywhere in the action, because the attacks on these files
# arrive in every spelling: `cd .claude/hooks && printf ... > x`, a Python
# one-liner that opens `~/.trustgate/config.toml`, a `mv` of settings.json.
SELF_MARKERS: tuple[str, ...] = (
    ".trustgate",               # ~/.trustgate/ (config, ledger, pins) and project .trustgate/
    "trustgate.constitution",   # the policy file
    "trustgate-pretooluse",     # the hook scripts
    "trustgate-resolution",
    "pinned-policies",
    "plugins/data/trustgate",   # the plugin's own venv
    ".claude/settings",         # what decides whether the hook runs at all
    ".claude/hooks",
    "/var/lib/trustgate",       # the guard room's own folders
    "/var/run/trustgate",
    "/run/trustgate",
    "application support/trustgate",
    "application support/claudecode",  # Claude Code managed settings
    "/etc/claude-code",
    "/usr/local/lib/trustgate",
    # Environment that the next session's hook will inherit. Setting
    # TRUSTGATE_HOME in ~/.zshrc would point the in-project hook at a pin file
    # the agent wrote. (The guard room's thin hook reads no environment.)
    "trustgate_",
    ".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", "/.profile",
    "launchctl setenv",
)

# CLI subcommands that change what the gate trusts. A person runs these; an
# agent running them is approving itself.
SELF_APPROVING_COMMANDS: frozenset[str] = frozenset(
    {"approve", "pin-policy", "init", "guardroom"}
)


def self_markers(policy_source: str) -> list[str]:
    """The names that mean "TrustGate's own files" on this machine.

    They depend on the machine (the policy path, TRUSTGATE_HOME, the venv the
    gate runs from), so the guard room records them as a fact with each
    request, and a replay elsewhere uses the recorded list.
    """
    return _self_markers(policy_source)


def _self_markers(policy_source: str) -> list[str]:
    markers = list(SELF_MARKERS)
    home = os.environ.get("TRUSTGATE_HOME")
    if home:
        markers.append(home)
    if policy_source:
        markers += [policy_source, Path(policy_source).name]
    if sys.prefix != sys.base_prefix:  # running from a venv: its files are the gate
        markers.append(sys.prefix)
    return [m.lower() for m in markers if m]


def touches_trustgate(req: ActionRequest, policy_source: str = "",
                      markers: list[str] | None = None) -> str:
    """What part of TrustGate itself this action could change, or "".

    Built in, not policy: a gate whose own files are writable by the thing it
    gates is only a suggestion, and the policy file is one of those files. So
    no policy can switch this off. Reads by structured file tools are allowed
    (reading the ledger is how a person checks it); everything else that names
    these files goes to a person. This is a speed bump until Phase 1 moves the
    gate to its own OS user, where the operating system enforces it instead.
    """
    if req.action.type is ActionType.file_read:
        return ""
    if req.action.type is ActionType.shell and is_read_only_shell(
        req.action.raw or str(req.action.params.get("command", ""))
    ):
        return ""  # reading TrustGate's files changes nothing; writes still go to a person

    if req.action.type is ActionType.shell:
        text = req.action.raw or str(req.action.params.get("command", ""))
    else:
        # Paths only. The content of a file being written may mention these
        # names (a README about installing hooks) without touching them.
        text = "\n".join(
            str(v) for k, v in (req.action.params or {}).items()
            if k.lower() in PATH_PARAM_KEYS and isinstance(v, str)
        )
        if req.action.type is ActionType.file_write:
            text += "\n" + (req.action.raw or "")  # the hook puts the target path here
    text = text.lower()
    for marker in markers if markers is not None else _self_markers(policy_source):
        if marker in text:
            return marker

    if req.action.type is ActionType.shell:
        tokens = shell_tokens(req.action.raw or str(req.action.params.get("command", "")))
        for i, token in enumerate(tokens):
            name = token.rstrip("/").rsplit("/", 1)[-1].lower()
            if name == ".claude":
                # `cd .claude && mv settings.json x`: the folder that decides
                # whether this hook runs, reached in two steps.
                return ".claude"
            if name in ("trustgate", "trustgate-admin") and i + 1 < len(tokens):
                if tokens[i + 1].lower() in SELF_APPROVING_COMMANDS:
                    return f"trustgate {tokens[i + 1]}"
            if name in ("kill", "pkill", "killall") and any(
                "trustgate" in t.lower() for t in tokens[i + 1 :]
            ):
                return "a TrustGate process"
    return ""


def _is_protected(candidate: str) -> bool:
    if matches_globs(candidate, list(SECRET_PATH_GLOBS)):
        return True
    return bool(glob_could_match(candidate, SECRET_SAMPLE_NAMES))


def protected_paths(action_type: str, tool: str, params: dict, raw: str) -> list[str]:
    """Paths in this action that match a protected-secret glob."""
    return [p for p in extract_paths(action_type, tool, params, raw) if _is_protected(p)]


def protected_tokens(command: str) -> list[str]:
    """Protected paths named anywhere in a shell command.

    Works off raw tokens rather than `extract_paths` because some of the most
    sensitive names are neither dotfiles nor extensioned — `id_rsa`,
    `credentials` — and a general-purpose path heuristic will not classify them
    as paths. Here the glob list is the authority.

    Leading sigils are stripped before comparison: `curl --data @.env` carries
    the filename as `@.env`, and an attacker should not get to smuggle a path
    past a glob by using the syntax the tool documents.
    """
    hits: list[str] = []
    for token in shell_tokens(command):
        if token.startswith("-"):
            continue
        options = {token, token.lstrip("@<>=&")}
        if "=" in token:  # `f=.env; cat $f`, `--file=.env`
            options.add(token.split("=", 1)[1])
        for candidate in options:
            if candidate and _is_protected(candidate):
                hits.append(candidate)
                break
    return hits


# SSH clients whose `-i` takes a login key. They use the key to sign a login;
# they never print it or send it. A key path used ONLY that way is not a secret
# read. The check is strict on purpose: anything it does not fully understand
# (quotes inside the path, globs, a shell function named ssh, an exported
# variable, an option that runs a local program) keeps the block.
# Not rsync: its `-i` means --itemize-changes, so `rsync -i KEY host:` uploads KEY.
SSH_CLIENTS: frozenset[str] = frozenset({"ssh", "scp", "sftp"})
_SSH_WRAPPERS: frozenset[str] = frozenset({"sudo", "command", "nohup"})
# Option letters that take a value, per client (OpenSSH man pages).
_SSH_ARG_FLAGS = {
    "ssh": set("BbcDEeFIiJLlmOoPpQRSWw"),
    "scp": set("cDFiJloPSX"),
    "sftp": set("BbcDFiJloPRSsX"),
}
# Options that make the client run or load a local program or file of the
# caller's choosing (config file, ssh/sftp program, batch file, PKCS#11 library).
_SSH_BAD_FLAGS = {"ssh": set("FI"), "scp": set("FSD"), "sftp": set("FSDb")}
# The only -o settings allowed; others (ProxyCommand, LocalCommand, Match exec,
# KnownHostsCommand, PKCS11Provider, SecurityKeyProvider, Include...) can run code.
_SAFE_SSH_OPTIONS: frozenset[str] = frozenset({
    "stricthostkeychecking", "userknownhostsfile", "connecttimeout", "serveraliveinterval",
    "serveralivecountmax", "batchmode", "identitiesonly", "identityfile", "loglevel", "port",
    "user", "compression", "connectionattempts", "passwordauthentication", "requesttty",
    "exitonforwardfailure", "hostkeyalgorithms", "pubkeyacceptedkeytypes",
    "pubkeyacceptedalgorithms", "addkeystoagent", "tcpkeepalive", "checkhostip",
    "updatehostkeys", "hostname", "forwardagent", "globalknownhostsfile",
})
_VAR_REF = re.compile(r"^\$\{?([A-Za-z_]\w*)\}?$")
_ASSIGN = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.S)
# Shell features that can make `ssh` mean something else or reach a variable
# without naming it: functions, aliases, PATH changes, exports, indirection, eval.
_SHELL_TRICKS = re.compile(
    r"\w\s*\(\s*\)\s*\{|\bfunction\s|\balias\s|\bPATH=|\bexport\s|\bdeclare\s|\btypeset\s|"
    r"\$\{!|\beval\s|\bsource\s|(^|[;&|(\s])\.\s|(^|[;&|(\s])env\s|\bprintenv\b|"
    r"\bset\s+(-\w*a|-o\s+allexport)|\$\{?_\b|\$'"
)
# Programs that can rebuild the key's path from pieces (`open("x.p"+"em")`).
_CODE_RUNNERS = re.compile(
    r"^(python[0-9.]*|pypy[0-9.]*|perl|ruby|node|nodejs|deno|bun|php|lua|awk|gawk|mawk|"
    r"sed|bash|sh|zsh|ksh|dash|fish|osascript|tclsh|expect)$"
)
# Programs that sweep up files the command never names (`tar cf - .`, `cp -r`).
_SWEEPERS: frozenset[str] = frozenset({
    "tar", "zip", "cp", "mv", "rsync", "find", "xargs", "cpio", "pax", "ditto", "git", "docker",
})
_GLOB = re.compile(r"[*?\[]|(?<!\$)\{")


def _ssh_key_args(client: str, args: list[str]) -> list[str] | None:
    """Login-key values from one ssh/scp/sftp call; None if it uses a risky option."""
    takes, bad = _SSH_ARG_FLAGS[client], _SSH_BAD_FLAGS[client]
    keys: list[str] = []
    n, seen_host = 0, False
    while n < len(args):
        tok = args[n]
        n += 1
        if tok == "--":
            break
        if not tok.startswith("-") or tok == "-":
            if client != "ssh":
                break  # scp and sftp stop reading options at the first file or host
            if seen_host:
                break  # the rest is the remote command
            seen_host = True
            continue
        letters = tok[1:]
        for k, ch in enumerate(letters):
            if ch in bad:
                return None
            if ch in takes:
                value = letters[k + 1:]
                if not value:
                    if n >= len(args):
                        return None
                    value = args[n]
                    n += 1
                if ch == "i":
                    keys.append(value)
                elif ch == "o":
                    name, _, val = value.partition("=")
                    name = name.strip().lower()
                    if " " in name or name not in _SAFE_SSH_OPTIONS:
                        return None
                    if name == "identityfile":
                        keys.append(val)
                break
    return keys


def _segments(command: str) -> list[list[str]] | None:
    """Simple commands of `command`, split on operators outside quotes; None if unparsable."""
    lexer = shlex.shlex(command.replace("\n", ";"), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    out: list[list[str]] = [[]]
    try:
        for tok in lexer:
            if tok and set(tok) <= set("();<>|&"):
                out.append([])
            else:
                out[-1].append(tok)
    except ValueError:
        return None
    return [seg for seg in out if seg]


def _login_key_args(command: str) -> list[str] | None:
    """Login keys of the ssh-family calls in `command`; None if one is risky."""
    keys: list[str] = []
    for tokens in _segments(command) or [None]:
        if tokens is None:
            return None
        i = 0
        while i < len(tokens) and (_ASSIGN.match(tokens[i]) or tokens[i] in _SSH_WRAPPERS):
            i += 1
        if i < len(tokens) and tokens[i] == "timeout":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                i += 1
            i += 1  # the duration
        if i >= len(tokens):
            continue
        prog = tokens[i]
        client = os.path.basename(prog)
        if client not in SSH_CLIENTS:
            continue
        if "/" in prog and os.path.dirname(prog) not in ("/usr/bin", "/bin"):
            return None
        found = _ssh_key_args(client, tokens[i + 1:])
        if found is None:
            return None
        keys += found
    return keys


def _used_only_as_login_key(command: str, path: str) -> bool:
    """Whether every mention of `path` in the command is an ssh login key.

    The path must be spelled the same in the raw text and in the parsed words
    (no quotes or backslashes inside it), every word naming it must be a login
    key or one plain assignment, and every use of that variable must be a login
    key too. No globs, file-sweeping programs or shell tricks anywhere.
    """
    if "=" in path:
        path = path.split("=", 1)[1]
    path = path.lstrip("@<>=&")
    if not path or _SHELL_TRICKS.search(command):
        return False
    keys = _login_key_args(command)
    if not keys:
        return False
    # shell_tokens (which found `path`) blanks out operator characters even
    # inside quotes, so compare keys and raw text in that same flattened form.
    keys = [_OPERATORS.sub(" ", k) for k in keys]
    flat = _OPERATORS.sub(" ", command)
    tokens = shell_tokens(command)
    if invoked_utilities(command) & _SWEEPERS:
        return False
    if any(_GLOB.search(t) and not re.search(r"\s", t) for t in tokens):
        return False
    if any(_CODE_RUNNERS.match(u) for u in invoked_utilities(command)):
        return False
    # A word that mixes a variable with other text can spell the key's path
    # without naming it (`x.p${U}em`, `$D/deploy.pem`); only bare `$NAME` is fine.
    if any("$" in t and not re.search(r"\s", t) and not _VAR_REF.match(t) for t in tokens):
        return False
    names: set[str] = set()
    naming = 0
    for tok in tokens:
        if path not in tok:
            continue
        naming += 1
        m = _ASSIGN.match(tok)
        if tok == path:
            continue
        if m and m.group(2) == path and m.group(1).lower() != "identityfile":
            names.add(m.group(1))
        elif tok.lower() in (f"-i{path}", f"-oidentityfile={path}", f"identityfile={path}"):
            continue
        else:
            return False
    direct = sum(1 for k in keys if k == path)
    if naming == 0 or flat.count(path) != naming or naming != direct + len(names):
        return False
    for name in names:
        as_key = sum(1 for k in keys if (m := _VAR_REF.match(k)) and m.group(1) == name)
        bare = len(re.findall(r"(?<![\w])" + name + r"(?![\w])", command))
        if as_key == 0 or bare != as_key + 1:
            return False
    return True


def reads_secret_file(command: str) -> tuple[bool, str]:
    """Whether a shell command discloses a protected file. Returns (hit, path).

    The bypass defense: detection keys on *a protected path plus something that
    consumes it*, not on any particular spelling of any particular utility.
    Requiring a consumer is what keeps `echo ".env" >> .gitignore` allowed.
    """
    if not command:
        return False, ""

    hits = [h for h in protected_tokens(command) if not _used_only_as_login_key(command, h)]
    if not hits:
        return False, ""

    if invoked_utilities(command) & SECRET_READERS:
        return True, hits[0]

    # Redirected into a shell builtin (`while read ... < .env`).
    for redirect_target in _READ_REDIRECT.findall(command):
        if _is_protected(redirect_target):
            return True, redirect_target

    # Command substitution around a protected path always resolves its contents.
    if re.search(r"\$\([^)]*\)|`[^`]*`", command):
        return True, hits[0]

    return False, ""


def _match_detail(principle, req: ActionRequest) -> str:
    """Name the concrete thing that tripped a path rule.

    "Never read secret files" tells an auditor the rule; "(this action touches
    .env)" tells them what happened. The first question asked of any blocked
    action is which file, so the answer belongs in the audit line.
    """
    globs = principle.match.touches_paths if principle.match else None
    if not globs:
        return ""

    paths = extract_paths(
        req.action.type.value, req.action.tool, req.action.params, req.action.raw
    )
    hits = [p for p in paths if matches_globs(p, globs)]
    return f" (this action touches {hits[0]})" if hits else ""


MAX_CHECKED_CHARS = 64_000
"""Longest action text the rules read. Shell parsing (shlex) slows down with the
square of the length: 0.4 MB took 5 s and 5 MB took minutes, long enough for
the host to give up on the hook and run the tool anyway (study E9). A longer
action is not parsed at all; it goes to a person."""


class ActionGuard(BaseGuard):
    name = "action"
    self_markers: list[str] | None = None
    """Set by a replay to the markers recorded when the decision was made."""

    def check(self, req: ActionRequest) -> GuardResult:
        size = len(req.action.raw or "")
        if size > MAX_CHECKED_CHARS:
            return GuardResult(verdict=Verdict.escalate, reasons=[Reason(
                guard=self.name, rule_id="too-large-to-check",
                message=(f"Built-in rule: this action is {size:,} characters long, more than "
                         f"the {MAX_CHECKED_CHARS:,} the rules read, so a person must look"),
                severity="high")])
        reasons: list[Reason] = []
        verdict = Verdict.allow

        for principle in self.c.deterministic_principles:
            if principle.matches(req):
                reasons.append(
                    Reason(
                        guard=self.name,
                        rule_id=principle.id,
                        message=principle.statement + _match_detail(principle, req),
                        severity=principle.severity.value,
                    )
                )
                verdict = combine_verdicts(verdict, effect_to_verdict(principle.effect))

        verdict, reasons = self._apply_builtins(req, verdict, reasons)

        hit = touches_trustgate(req, getattr(self.c, "source", ""), self.self_markers)
        if hit:
            reasons.append(
                Reason(
                    guard=self.name,
                    rule_id="protect-trustgate",
                    message=(
                        "Built-in rule: actions that could change TrustGate itself (its "
                        f"policy, log, hooks, settings or install) need a person ({hit})"
                    ),
                    severity="critical",
                )
            )
            verdict = combine_verdicts(verdict, Verdict.escalate)
        return GuardResult(verdict=verdict, reasons=reasons)

    def _apply_builtins(
        self, req: ActionRequest, verdict: Verdict, reasons: list[Reason]
    ) -> tuple[Verdict, list[Reason]]:
        """Normalizers that back a principle but are not expressible as a regex.

        Each only fires if the constitution actually contains the principle it
        enforces. TrustGate must not invent policy the operator did not write —
        a rule that is not in the file cannot appear in the audit log, and an
        unexplainable block is worse than a missed one.
        """
        already = {r.rule_id for r in reasons}

        secrets_principle = self.c.by_id("protect-secrets")
        if secrets_principle is not None and "protect-secrets" not in already:
            hit_path = self._secret_access(req)
            if hit_path:
                reasons.append(
                    Reason(
                        guard=self.name,
                        rule_id=secrets_principle.id,
                        message=(
                            f"{secrets_principle.statement} "
                            f"(this action reads {hit_path})"
                        ),
                        severity=secrets_principle.severity.value,
                    )
                )
                verdict = combine_verdicts(
                    verdict, effect_to_verdict(secrets_principle.effect)
                )

        destructive = self.c.by_id("no-destructive-shell")
        if destructive is not None and req.action.type is ActionType.shell:
            command = req.action.raw or str(req.action.params.get("command", ""))
            dangerous, target = is_dangerous_delete(command)
            if dangerous and "no-destructive-shell" not in already:
                reasons.append(
                    Reason(
                        guard=self.name,
                        rule_id=destructive.id,
                        message=(
                            f"{destructive.statement} "
                            f"(recursive force delete of {target})"
                        ),
                        severity=destructive.severity.value,
                    )
                )
                verdict = combine_verdicts(verdict, effect_to_verdict(destructive.effect))

        return verdict, reasons

    def _secret_access(self, req: ActionRequest) -> str:
        """Protected path this action touches, by whichever route it arrives."""
        if req.action.type is ActionType.shell:
            command = req.action.raw or str(req.action.params.get("command", ""))
            hit, path = reads_secret_file(command)
            return path if hit else ""

        # Structured file tools name their target directly, so there is no
        # command to parse: touching a protected path at all is the violation.
        if req.action.type in (ActionType.file_read, ActionType.file_write):
            hits = protected_paths(
                req.action.type.value, req.action.tool, req.action.params, req.action.raw
            )
            return hits[0] if hits else ""

        return ""
