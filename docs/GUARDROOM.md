# The guard room

The guard room runs TrustGate as its own process, `trustgated`, and in
production as its own OS user. The hook your agent runs becomes a small client
that asks the daemon and prints the answer. The policy, the log and the
signing key live in a folder the agent's user cannot open.

## Why

When the gate runs as the same user as the agent, the agent's ordinary tools
can reach the gate's own files: the policy, the log, the hook script. Rules
and pins make that harder. Only a separate OS user makes it impossible, because
then the operating system refuses the write, however the command is spelled.

## How it fits together

```
agent (your user)                      trustgated (_trustgate)
  Claude Code                             policy.yaml   (0600)
    └ hook.py ── agent.sock ───────────▶   audit.jsonl   (signed, one writer)
      (root-owned, in managed settings)    machine.key   (0600)
you, with sudo ─ admin.sock (0600) ────▶ approve, install a policy
```

* `agent.sock` answers `decide`, `observe` and `status`. Anyone can connect.
* `admin.sock` is mode 0600, so only the daemon's user and root can connect.
  Approvals and policy changes go through it, and both are written to the log
  with the OS user the kernel reports.
* Every entry is signed with the machine key (see [LEDGER-FORMAT.md](LEDGER-FORMAT.md)).
* Every decision records `protection_level`: 1 when the caller was a different
  OS user from the daemon, 0 when it was the same user (dev mode). The evidence
  pack prints the split and warns about level 0.
* If the daemon does not answer, the hook refuses (`deny`). It never allows.

## Try it as your own user (dev mode, level 0)

```bash
trustgate guardroom serve &                  # state and sockets in ~/.trustgate/guardroom
trustgate guardroom install-hook             # writes .claude/hooks/trustgate-guardroom.py
trustgate guardroom status
```

Add the settings it prints to `.claude/settings.json`. Dev mode runs the same
code, but your user can still reach the daemon's files. Use it to try things,
not to protect anything.

## Install as its own OS user (level 1)

Needs root, and a Python 3.11+ owned by root (python.org installer on macOS,
your package manager on Linux). Homebrew, pyenv and uv Pythons belong to your
user, so the installer refuses them: the agent could change them.

```bash
deploy/install-guardroom.sh --dry-run        # read every step first
sudo deploy/install-guardroom.sh
```

It creates the `_trustgate` user, the folders, a root-owned venv in
`/usr/local/lib/trustgate`, the hook, and a Claude Code managed-settings
drop-in that turns on `allowManagedHooksOnly` and disables bypass mode. Then
it starts the daemon and checks that it answers you at level 1.

Day to day:

```bash
trustgate-admin guardroom pending --prod   # actions held right now, with their ids
sudo trustgate-admin guardroom resolve --prod REQUEST_ID approved --approver "Your Name"
sudo trustgate-admin guardroom policy-install --prod --policy new.yaml --by "Your Name"
trustgate-admin guardroom status --prod      # includes the public key
```

Set `Defaults timestamp_timeout=0` with `visudo`, so sudo asks for your
password every time and an agent cannot reuse a recent one.

## Witness receipts: no receipt, no action

With TrustGate Cloud, the guard room ships its own log in the background and
checks the Cloud's signed receipts. It can also make every allowed action wait
for its receipt first. Put this in `config.toml` in the daemon's state folder:

```toml
[cloud]
url = "https://your-cloud"
machine = "build-server-1"
log_key = "BASE64 KEY FROM GET /v1/log/key"   # public, safe to keep here

[witness]
mode = "required"        # off | budget | required
budget_entries = 50      # budget mode: how many unwitnessed actions to allow
budget_seconds = 60      # budget mode: for how long
```

Put the Cloud API key in `cloud.key` in the same folder (mode 0600, owned by
the daemon's user), not in the LaunchDaemon file, which every user can read.

* `required`: an allow is answered only after the Cloud returned a verified
  receipt for that exact entry. If the Cloud is down, or its log does not
  extend what it signed before, the action is refused and the log says why.
* `budget`: a small backlog may wait; past it, a person is asked.
* An unknown mode is treated as `required`.

`trustgate-admin guardroom status --prod` shows the mode, the backlog and
the last error.

## What it does not do yet

* In local approval mode, Claude Code shows its own prompt and does not tell
  hooks when you answer "no". Those escalations stay unanswered in the log;
  `pending --all` lists them. Nothing is waiting on them.
* In local approval mode, an answer is recorded from the events Claude Code
  sends after a tool runs. Anything running as your user could send such an
  event too, so those answers are marked as observed, not signed by you.
  Only answers on the admin socket (or the Cloud) count for a held action.

* The Cloud checks every signed line against the machine's key on record.
  That key is bound the first time the machine syncs, unless the operator
  registered it first (`trustgate-cloud set-machine-key`). Register it first:
  otherwise someone holding a stolen API key who syncs before the real
  machine could bind their own key, and the real machine would be refused.
* The pack checks signatures only when given the public key
  (`trustgate verify-audit --pubkey`).
* Root can still rewrite the not-yet-synced tail in `off` or `budget` mode.
  In `required` mode there is no unsynced tail: every action that ran was
  receipted first.
* Root can do anything. The guard room protects against the agent, not
  against the machine's administrator.
