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

### Heartbeats

The daemon writes a signed `alive` line every `heartbeat_seconds` (default
60, set under `[witness]`). The evidence pack and the verifier list every gap
longer than twice that as a silent period: a time the gate may have been off.
The Cloud also shows, by its own clock, when a machine went quiet.

### A second witness

One Cloud log could show different histories to different readers. Anyone can
run a second witness that co-signs a checkpoint only if it extends the last
one it signed:

```bash
TRUSTGATE_CLOUD_KEY=tgk_... trustgate cosign --url https://your-cloud \
  --name audit-firm --log-key BASE64_LOG_KEY --watch 60
```

A fork is refused, saved as evidence, and the command exits 2.

## Signed yes: an approval that cannot be faked

A typed name proves nothing: anything that can reach the form can type it. For
the actions that matter, list the people who may approve, with their keys, in
the policy. Then the gate holds the action until a valid signature arrives.

```yaml
approvers:
  priya:                       # a passkey (Touch ID, phone, security key)
    type: webauthn
    public_key: "BASE64 SPKI"  # printed by the Cloud's /review/enroll page
    rp_id: cloud.example.com
    origins: ["https://cloud.example.com"]
  arjun:                       # a key file, for people without a passkey
    type: ed25519
    public_key: "BASE64"       # printed by `trustgate approver-key`
principles:
  - id: drop-database
    statement: Dropping a database needs two people.
    enforcement: deterministic
    effect: escalate
    approvers: [arjun, priya]  # optional: narrows who may approve this rule
    need: 2                    # optional: how many different people
    match: {action_type: [shell], any_pattern: ["dropdb\\b"]}
```

How it works:

1. The gate builds an **effect card** from facts only: machine, request id,
   tool, the action text, its hash, the rules, the policy hash, who may
   approve, how many are needed, and an expiry. The card's hash is the
   challenge.
2. The person reads the card and signs that hash, on their own device.
3. The gate checks: a key listed in the policy, the right card, not expired,
   different people, enough of them. Only then does the action run. Anything
   else is no answer, and an unanswered action expires into a refusal.

With TrustGate Cloud, the reviewer opens `/review`, sees the card and approves
with their passkey. The Cloud stores the signature; the gate checks it again.
The Cloud is never trusted to decide.

Without the Cloud, with a key file:

```bash
trustgate approver-key --key ~/approver.key --name arjun     # once, on arjun's own device
trustgate-admin guardroom card --prod REQUEST_ID > card.json
trustgate sign-card card.json --key ~/approver.key --name arjun -o yes.json
sudo trustgate-admin guardroom resolve --prod REQUEST_ID approved --signed-yes yes.json
```

Keep the key file off the machine the agent runs on. A key the agent's user
can read lets the agent approve itself.

A denial never needs a signature. Rules with no approvers keep working as
before: a person on the admin socket names themselves.

## Evidence bundle and offline check

A bundle is one file an auditor can check with no access to your systems:

```bash
sudo trustgate-admin bundle --prod --since 2026-12-01 -o evidence.tgz
trustgate verify-bundle evidence.tgz --machine-key BASE64 \
  --log-key trustgate.cloud/log=BASE64 --witness audit-firm=BASE64
```

The verifier prints seven checks, each PASS, FAIL or NOT PROVEN:

| # | Check |
|---|---|
| 1 | every line is signed by the machine key |
| 2 | the hash chain is unbroken, and the files match the manifest |
| 3 | every line has a witness receipt, and the receipts agree (no fork) |
| 4 | replaying each decision with the kept policy gives the same verdict |
| 5 | every approval that needed a signed yes carries valid signatures; it names the key |
| 6 | every key desk effect follows an allowed, witnessed decision |
| 7 | the heartbeat has no silent periods |

Keys passed on the command line are trusted. Keys read from the bundle itself
are reported with a warning, because whoever made the bundle chose them.

### Proving nothing was cut from the end

A bundle on its own cannot show that lines after its last one were not
deleted. The Cloud can: it signs a *head*, its word on the last line it holds
for a machine. Fetch it with a reviewer key and pass it to the verifier:

```bash
TRUSTGATE_CLOUD_KEY=tgk_... trustgate fetch-head --url https://cloud.example \
  --machine api-1 -o head.txt
trustgate verify-bundle evidence.tgz --log-key trustgate.cloud/log=BASE64 --head head.txt
```

If the head is past the bundle's last line, check 3 fails ("lines were cut").
If the head's hash differs from the bundle's line at that number, it fails
("history rewritten"). Without a head, and with no `--until`, check 3 says
NOT PROVEN for the end of the log.

## The fence: stop secret reads at the operating system

Rules read the text of a command, and a command can be spelled in endless
ways. The fence stops the same reads at the OS, using Claude Code's sandbox.
Make the settings from your policy:

```bash
trustgate sandbox-config -c policy.yaml --allow-host pypi.org \
  --key-desk-port 8787 --desk-host api.github.com -o 60-trustgate-fence.json
sudo cp 60-trustgate-fence.json "/Library/Application Support/ClaudeCode/managed-settings.d/"
```

What it sets:

* every path a blocking file-read rule names (in the starter, `protect-secrets`)
  cannot be read or written by shell commands (`sandbox.filesystem`) or by
  Claude Code's Read, Edit and Write tools (`permissions.deny`);
* the guard room's state folders cannot be read; Claude Code's settings,
  hooks and the policy file cannot be written;
* the network allows only the hosts you list, plus the key desk; Claude
  Code's WebFetch tool runs outside the sandbox, so it is denied outright;
* `.mcp.json` and `~/.claude.json` cannot be written (an MCP server runs
  outside the sandbox);
* with `--guardroom-config`, the key desk's port, hosts and token files come
  from the guard room's config, and the token files are fenced off;
* the sandbox must be available (`failIfUnavailable`) and commands cannot ask
  to run outside it (`allowUnsandboxedCommands: false`).

It warns about what it cannot express: the sandbox has no "except", so
`!**/.env.example` is fenced off along with `.env`. Inside the fence, plain
`trustgate` commands cannot read `~/.trustgate`; use the guard room's CLI as
an admin.

Secrets passed to the agent in environment variables are not files, so the
fence cannot stop `printenv`. Keep tokens out of the agent's environment and
use the key desk.

## The key desk: tokens the agent never holds

The agent calls `http://127.0.0.1:8787/<route>/...`. The desk turns each
request into an action, decides it under the policy, waits for its witness
receipt, adds the real token and forwards it. Then it writes an `effect` line
with the status and a hash of the response. Configure it in the guard room's
config:

```toml
[witness]
mode = "required"        # the desk refuses to forward otherwise

[keydesk]
port = 8787

[keydesk.routes.github]
upstream = "https://api.github.com"
token_file = "/Library/Application Support/TrustGate/state/tokens/github"
# header = "Authorization"   prefix = "Bearer "   (the defaults)
```

The token file must be readable only by the guard room's user; the desk
refuses a token file that others can read. The desk:

* listens on 127.0.0.1 only, and refuses a wrong `Host` header (DNS
  rebinding) and any request from a web page (`Origin`, `Sec-Fetch-*`);
* refuses paths a server might read differently (`..`, `//`, `%2e`, `%2f`,
  `#`, backslashes), so the URL decided is the URL sent;
* forwards only a short list of headers (Accept, Content-Type, User-Agent,
  If-None-Match, If-Modified-Since, X-GitHub-Api-Version), and shows them to
  the gate as part of the action;
* never follows redirects (they would carry the token to another host);
* refuses chunked bodies, drops slow clients after 10 seconds, and serves at
  most 16 requests at a time;
* withholds a response whose body or headers contain the token, as is or
  encoded: base64 at any offset (also split across lines), URL-safe base64,
  hex, percent escapes in any style, JSON and HTML escapes;
* withholds a compressed response (any Content-Encoding but identity), since
  it cannot check it;
* refuses a token shorter than 16 characters, which could not be told apart
  from ordinary text in an answer.

It does not catch a token sent back cut short, split between the body and a
header, or in an encoding it does not know (base32, UTF-16). A hostile
upstream can always leak the token to the caller; the desk only makes an
honest upstream's echo safe.

Any local process that can reach 127.0.0.1 can use the desk; on a shared
machine, other users can too. The policy still decides each request. Block the upstream host in the
fence (leave it out of `--allow-host`), so the desk is the only road.

## Limits on what is checked

* A command or tool input over 64,000 characters is not parsed. It is sent to
  a person (rule `too-large-to-check`). Parsing such inputs took minutes and
  stalled the gate.
* With the witness on, each allowed action waits for one round trip to the
  Cloud (the receipt and the proof that the log only grew come in one reply).

## What it does not do yet

* In local approval mode, Claude Code shows its own prompt and does not tell
  hooks when you answer "no". Those escalations stay unanswered in the log;
  `pending --all` lists them. Nothing is waiting on them.
* In local approval mode, Claude Code's "the tool ran" event is recorded as
  `ran`, with no person named. It never counts as an approval: in an
  unattended run nobody saw anything. Anything running as your user could send
  such an event too. Only answers on the admin socket (or the Cloud) count for
  a held action, and a signed yes where the policy asks for one.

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
