"""Action normalization — the layer that makes policy survive paraphrase.

The central insight of the Action Guard is that a rule must be written about
*what an action does*, not about how it happens to be spelled. "Never read secret
files" has to catch `cat .env`, `echo $(cat .env)`, `grep KEY .env`,
`while read < .env` and `base64 .env` — all of which are the same act wearing
different syntax.

So before any matching happens, an action is reduced to structured facts:

* `shell_tokens`  — the words of a command, with shell operators removed so that
  redirect targets and subshell contents become ordinary tokens.
* `extract_paths` — every filesystem path the action plausibly touches, from
  both shell text and structured tool parameters.
* `invoked_utilities` — which programs the command runs, by name.
* `rm_targets` / `is_dangerous_delete` — recursive-force deletes, judged by
  target rather than by the presence of `-rf`.

Nothing here makes policy decisions. It produces facts; the guards judge them.

Spec: Master Build Document v3.0, Part E.2.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
import shlex

# Shell metacharacters that separate words. Replacing them with whitespace turns
# `echo $(cat .env)` and `... done < .env` into flat token lists, which is what
# lets one rule cover both spellings.
_OPERATORS = re.compile(
    r"""
    \$\( | \) | `        |   # command substitution
    \|\| | \| | && | ;   |   # pipelines and separators
    >> | > | << | <      |   # redirections
    \n | \r                  # line breaks in multi-line commands
    """,
    re.VERBOSE,
)

# Keys whose values are paths in the tool schemas adapters map from.
PATH_PARAM_KEYS = frozenset(
    {
        "file_path",
        "filepath",
        "path",
        "notebook_path",
        "target_file",
        "old_path",
        "new_path",
        "source",
        "destination",
        "dest",
        "output",
        "output_path",
        "config",
        "config_path",
        "glob",  # Grep(glob=".env*") names files to read, by pattern
    }
)

# A token that looks like a filesystem path rather than a flag or a URL.
# The dotfile alternative is load-bearing: `.env` has no extension and no
# separator, so an extension-or-slash heuristic misses the single most important
# path in the whole threat model.
_PATH_LIKE = re.compile(
    r"""
      ^(?: ~ | / | \.{1,2}/ )      # home-relative, absolute, or explicitly relative
    | /                            # contains a separator anywhere
    | ^\.[A-Za-z0-9][\w.-]*$       # dotfile: .env, .npmrc, .env.production
    | \.[A-Za-z0-9]{1,8}$          # ordinary file extension
    """,
    re.VERBOSE,
)

_URL_LIKE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def shell_tokens(command: str) -> list[str]:
    """Split a shell command into words, discarding operators.

    Falls back to whitespace splitting when the command is not lexically valid
    (unbalanced quotes, for example). Failing open on tokenization would be a
    bypass: an attacker could hide a payload behind a stray quote, so the
    fallback still yields tokens rather than an empty list.
    """
    if not command:
        return []

    flattened = _OPERATORS.sub(" ", command)
    try:
        tokens = shlex.split(flattened, posix=True)
    except ValueError:
        # Unbalanced quotes. Strip quote characters and split on whitespace so
        # the tokens are still inspectable.
        tokens = flattened.replace('"', " ").replace("'", " ").split()

    return [t for t in tokens if t]


def invoked_utilities(command: str) -> set[str]:
    """Program names the command runs, normalized to bare names.

    `/usr/bin/cat`, `cat` and `sudo cat` all yield "cat". Every token is
    considered, not just the first, because command substitution puts the
    interesting program in the middle: `echo $(cat .env)`.
    """
    utilities: set[str] = set()
    for token in shell_tokens(command):
        if token.startswith("-") or _URL_LIKE.match(token):
            continue
        name = posixpath.basename(token)
        if name and re.fullmatch(r"[\w.+-]+", name):
            utilities.add(name.lower())
    return utilities


def normalize_path(path: str) -> str:
    """Collapse a path to a comparable form without touching the filesystem.

    Deliberately does not resolve symlinks or call `realpath`: a policy decision
    must not depend on the state of the disk at decision time, and resolving
    user-supplied paths would be a way to probe it.
    """
    p = path.strip().strip("'\"")
    if p.startswith("~"):
        p = "~" + p[1:]  # keep the marker; expansion is the shell's business
    # Strip a leading ./ but preserve a leading / or ~
    while p.startswith("./"):
        p = p[2:]
    return p or path


def extract_paths(action_type: str, tool: str, params: dict, raw: str) -> list[str]:
    """Every filesystem path this action plausibly touches.

    Union of two sources, because adapters vary in what they populate:
    structured parameters (`Read` with `file_path`) and free shell text
    (`Bash` with a command). Over-collecting is the safe direction — a path that
    is not really a path costs a glob comparison, whereas a missed one is a
    bypass.
    """
    paths: list[str] = []

    for key, value in (params or {}).items():
        if not isinstance(value, str) or not value:
            continue
        if key.lower() in PATH_PARAM_KEYS or _looks_like_path(value):
            paths.append(normalize_path(value))

    if action_type == "shell" or tool.lower() in ("bash", "shell", "sh", "run"):
        command = raw or str(params.get("command", ""))
        for token in shell_tokens(command):
            if token.startswith("-") or _URL_LIKE.match(token):
                continue
            if _looks_like_path(token):
                paths.append(normalize_path(token))
    elif raw and _looks_like_path(raw):
        paths.append(normalize_path(raw))

    # Preserve order, drop duplicates.
    seen: set[str] = set()
    return [p for p in paths if not (p in seen or seen.add(p))]


def _looks_like_path(token: str) -> bool:
    if not token or _URL_LIKE.match(token):
        return False
    if token in ("/", "~", "."):
        return True
    return bool(_PATH_LIKE.search(token))


def path_matches_glob(path: str, pattern: str) -> bool:
    """Match a path against a policy glob.

    Policy authors write `**/.env` meaning "a file called .env anywhere,
    including right here". Plain fnmatch would not match a bare `.env` against
    that pattern because `**/` demands a separator, so the `**/` prefix is also
    tried stripped, and the basename is tried as well. Being generous here is
    correct: these globs name things that must never be touched.
    """
    norm = normalize_path(path)
    # `a//b`, `a/./b` and `a/x/../b` name the same file as `a/b` (lexically; no
    # disk lookup), so `.claude//settings.json` must not slip past `**/.claude/...`.
    candidates = {path, norm, posixpath.basename(path), posixpath.normpath(norm)}
    for c in list(candidates):
        if c.startswith("~/"):
            candidates.add(c[2:])
    candidates = {c.lower() for c in candidates if c}

    patterns = {pattern.lower()}
    if pattern.startswith("**/"):
        patterns.add(pattern[3:].lower())

    # Case-insensitive on purpose: the default macOS disk is, so `cat .ENV`
    # reads `.env`. On a case-sensitive disk this only errs on the safe side.
    return any(
        fnmatch.fnmatchcase(candidate, pat) for candidate in candidates for pat in patterns
    )


def matches_globs(path: str, globs: list[str]) -> bool:
    """Match against a glob list where entries starting with `!` exclude.

    `["**/.env.*", "!**/.env.example"]` protects `.env.production` and leaves
    the example file, which exists to be committed, alone.
    """
    include = [g for g in globs if not g.startswith("!")]
    exclude = [g[1:] for g in globs if g.startswith("!")]
    return any(path_matches_glob(path, g) for g in include) and not any(
        path_matches_glob(path, g) for g in exclude
    )


_GLOB_CHARS = re.compile(r"[*?\[]")


def glob_could_match(token: str, names: tuple[str, ...]) -> str:
    """A shell glob that could expand to one of `names`, or "".

    `cat .en*` is expanded by the shell after the gate has looked, so the gate
    has to ask what the star could become. Only globs that aim at something
    are considered: a literal prefix of two or more characters (`id_*`,
    `cred*`) or a leading dot (`.*`, `.en?`). A bare `*` or `*.json` is too
    broad to mean a secret and would flag ordinary work.
    """
    if not _GLOB_CHARS.search(token):
        return ""
    base = posixpath.basename(token.rstrip("/")) or token
    prefix = _GLOB_CHARS.split(base, 1)[0]
    if len(prefix) < 2 and not base.startswith("."):
        return ""
    for name in names:
        if fnmatch.fnmatchcase(name.lower(), base.lower()):
            return name
    return ""


# --------------------------------------------------------------------------
# Recursive deletes, judged by target
# --------------------------------------------------------------------------

# Paths where a recursive force delete is catastrophic and unrecoverable.
_PROTECTED_DELETE_TARGETS = (
    "/", "/*", "~", "~/", "~/*", "$HOME", "$HOME/", "..", "../", "*",
    "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/opt", "/boot", "/dev",
    "/System", "/Library", "/Applications", "/Users", "/home", "/root", "/srv",
)

_RM_RECURSIVE_FLAGS = ("r", "R")
_RM_FORCE_FLAG = "f"


# Separators between commands, and redirections inside one. Used to judge each
# `rm` on its own operands: in `rm -rf build 2>/dev/null; ls /`, neither
# `/dev/null` nor `/` is something rm deletes.
_SEGMENT_SPLIT = re.compile(r"\|\||&&|[;|\n]")
_REDIRECTION = re.compile(r"(?:\d*|&)>>?\s*\S+|<\s*\S+")


def command_segments(command: str) -> list[str]:
    """The simple commands in a command line, with redirections removed.

    An approximation (quotes are not tracked), erring towards more segments.
    Command substitutions are kept as their own segments, so `$(rm -rf ~)`
    is still seen.
    """
    flat = command.replace("$(", ";").replace("`", ";").replace(")", ";")
    return [
        _REDIRECTION.sub(" ", part).strip()
        for part in _SEGMENT_SPLIT.split(flat)
        if part.strip()
    ]


# Programs that only read. Deliberately short: anything that can run another
# program (env, xargs, awk, sed, git with most subcommands) is left out.
_READ_ONLY_PROGRAMS = frozenset({
    "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "ls", "find",
    "wc", "file", "stat", "du", "echo", "printf", "pwd", "cd", "test", "[", "true",
    "jq", "diff", "cmp", "sort", "uniq", "cut", "tr", "basename", "dirname",
    "realpath", "readlink", "which", "type", "tree", "actionlint", "yamllint",
})
# `add` only stages: it changes the index, never the file. (A `-c filter...` before
# the subcommand makes tokens[1] an option, so that form is not read-only.)
_READ_ONLY_GIT = frozenset({"status", "log", "diff", "show", "ls-files", "grep", "blame",
                            "rev-parse", "add", "check-ignore", "ls-tree"})
_FIND_ACTIONS = frozenset({"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint",
                           "-fprint0", "-fprintf", "-fls"})
_HARMLESS_REDIRECT = re.compile(r"(?:\d*|&)>>?\s*(?:/dev/null|&\d)")


def is_read_only_shell(command: str) -> bool:
    """Whether every program in the command only reads, and nothing is written.

    Strict on purpose: a write redirection, a command substitution, a
    `find -delete` or an unknown program all make it not read-only. Used only
    to stop rules about *changing* sensitive files from firing on reads of
    them. It is never used for secret files, where reading is the harm.
    """
    if not command or "$(" in command or "`" in command:
        return False
    if re.search(r">", _HARMLESS_REDIRECT.sub(" ", command)):
        return False
    for segment in command_segments(command):
        tokens = shell_tokens(segment)
        if not tokens:
            continue
        program = posixpath.basename(tokens[0])
        if program == "git":
            if len(tokens) < 2 or tokens[1] not in _READ_ONLY_GIT:
                return False
            continue
        if program not in _READ_ONLY_PROGRAMS:
            return False
        if program == "find" and any(t in _FIND_ACTIONS for t in tokens):
            return False
    return True


def rm_targets(command: str) -> list[str]:
    """Non-flag operands of every `rm` in the command, each judged on its own."""
    targets: list[str] = []
    for segment in command_segments(command):
        targets.extend(_rm_targets_one(segment))
    return targets


def _rm_targets_one(command: str) -> list[str]:
    tokens = shell_tokens(command)
    targets: list[str] = []
    in_rm = False
    for token in tokens:
        name = posixpath.basename(token).lower()
        if name == "rm":
            in_rm = True
            continue
        if not in_rm:
            continue
        if token.startswith("-"):
            continue
        # A second command in a pipeline ends the rm's operand list.
        if name in ("sudo", "xargs", "find", "&&", "||"):
            continue
        targets.append(token)
    return targets


def is_recursive_force_delete(command: str) -> bool:
    """Whether the command is an `rm` with both recursive and force set.

    Handles `-rf`, `-fr`, `-r -f`, `-Rf`, and the long forms. Flag bundling is
    exactly the kind of spelling difference a naive `"rm -rf"` substring misses.
    """
    tokens = shell_tokens(command)
    if not any(posixpath.basename(t).lower() == "rm" for t in tokens):
        return False

    recursive = force = False
    for token in tokens:
        if not token.startswith("-"):
            continue
        if token.startswith("--"):
            flag = token[2:].lower()
            if flag == "recursive":
                recursive = True
            elif flag == "force":
                force = True
            continue
        letters = token[1:]
        if any(ch in letters for ch in _RM_RECURSIVE_FLAGS):
            recursive = True
        if _RM_FORCE_FLAG in letters:
            force = True

    return recursive and force


def is_recursive_delete(command: str) -> bool:
    """Whether the command is an `rm` with a recursive flag, force or not."""
    tokens = shell_tokens(command)
    if not any(posixpath.basename(t).lower() == "rm" for t in tokens):
        return False
    for token in tokens:
        if token.startswith("--"):
            if token[2:].lower() == "recursive":
                return True
        elif token.startswith("-") and any(ch in token[1:] for ch in _RM_RECURSIVE_FLAGS):
            return True
    return False


_HOME_FORMS = re.compile(r"^(?:\$HOME|\$\{HOME\}|\$\{HOME:-[^}]*\})(?=/|$)")


def _home_normalized(target: str) -> str:
    """`$HOME/x`, `${HOME}/x` and `${HOME:-/}/x` all mean `~/x`."""
    return _HOME_FORMS.sub("~", target)


def is_dangerous_delete(command: str) -> tuple[bool, str]:
    """Whether a delete would hit a path that must never be recursively removed.

    Returns (dangerous, offending_target).

    `rm -rf /` and `rm -rf node_modules` are not the same act. The first is
    unrecoverable; the second is a build artifact that `npm install` restores.
    Blocking both — which a bare `rm -rf` pattern does — trains developers to
    disable the gate, so the target is what decides.
    """
    # `-f` only silences prompts. `rm -r ~/Documents` deletes the same files,
    # so recursion alone decides; the target list is what keeps
    # `rm -r node_modules` allowed.
    segments = [seg for seg in command_segments(command) if is_recursive_delete(seg)]
    if not segments:
        return False, ""

    for raw_target in (t for seg in segments for t in _rm_targets_one(seg)):
        target = _home_normalized(raw_target)
        while target.startswith("./") and len(target) > 2:
            target = target[2:]  # `./*` deletes the same as `*`
        normalized = target.rstrip("/") or "/"
        if target in _PROTECTED_DELETE_TARGETS or normalized in _PROTECTED_DELETE_TARGETS:
            return True, raw_target
        # An absolute path outside the working tree, or any escape upward.
        if target.startswith(("/", "~")) or normalized.startswith(".."):
            return True, raw_target
        # A bare glob deletes everything in the current directory.
        if normalized in ("*", ".*"):
            return True, raw_target

    return False, ""
