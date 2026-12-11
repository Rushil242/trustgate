# Changelog

All notable changes to this project are documented here.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added (witness, bundle, signed yes)

- **Witness receipts.** The guard room ships its log to the Cloud's Merkle log
  and checks a signed receipt for each entry. `[witness] mode = "required"`
  makes every allowed action wait for its receipt: no receipt, no action.
- **Heartbeats.** A signed `alive` line every minute. The pack, the verifier
  and the Cloud list silent periods, when the gate may have been off.
- **Second witness** (`trustgate cosign`): co-signs a checkpoint only if it
  extends the last one it signed, and refuses a fork.
- **Evidence bundle and offline verifier** (`trustgate bundle`,
  `trustgate verify-bundle`): seven checks, each PASS, FAIL or NOT PROVEN,
  including replaying every decision with the policy it was made under.
- **Signed yes.** Policies can list approvers with passkey or ed25519 keys,
  per rule, with a two-person rule (`need: 2`). The gate holds the action
  until signatures over its effect card arrive and check out. New commands:
  `guardroom card`, `sign-card`, `approver-key`, `guardroom resolve --signed-yes`.
- **The fence** (`trustgate sandbox-config`): Claude Code sandbox settings
  made from the policy. Secret paths and the guard room's state cannot be
  read, settings and hooks cannot be written, and the network reaches only
  listed hosts; WebFetch and MCP config are closed. In a test with our own
  macOS sandbox profile built from these paths, every file-reading spelling
  from our bypass study failed to get the secret (self-measured). A secret in
  an environment variable is not a file and is not covered.
- **Key desk**: a local proxy in the guard room that holds API tokens. Each
  request is decided, waits for its witness receipt, is forwarded with the
  real token and leaves an `effect` line. Verifier check 6 ties every effect
  to a witnessed allow.
  It also withholds an answer that sends the token back encoded (base64 at
  any offset or across lines, hex, URL, JSON or HTML escaping), withholds
  compressed answers it cannot check, and refuses tokens under 16 characters.
- Starter policy: four risky calls the friction study missed are now stopped.
  Cloud storage deletes (aws s3 rm/rb/mv, s3api delete-, gsutil, gcloud storage,
  az storage, s5cmd, rclone) need approval. Changing permissions or owner of
  system folders (/etc, /usr but not /usr/local, /bin, /System, /Library) is
  blocked; making a file writable by everyone (chmod 777, o+w, install -m 777,
  umask 000) needs approval. Publishing a package, image or release (npm, pnpm,
  yarn, bun, twine, poetry, uv, cargo, gem, docker push or --push, gh release,
  lerna, changeset, mvn deploy, gradle publish, nuget) needs approval. These
  patterns only match where a program starts, so the same words in a commit
  message or an echo are not stopped. CI files and git hooks (.github/workflows,
  .github/actions, .gitlab-ci, .circleci, .husky, .pre-commit-config.yaml,
  Jenkinsfile and others) join the files whose edits need approval. The previous
  starter's digest stays trusted.
- `npm publish --dry-run` (and `--help`) pass the publishing rule; `git add`,
  `actionlint` and `yamllint` count as read-only, so staging or linting a CI file
  no longer asks for approval.
- Path rules now also match the cleaned form of a path, so `.claude//settings.json`
  or `a/./b` no longer slips past a protected-file glob.
- `ssh -i KEY`, `scp -i KEY` and `sftp -i KEY` no longer count as reading a
  secret when the key is used only as the login key. Any other mention of the
  key in the same command (cat, a copy, an upload, a redirect, a glob, a sweep by
  tar or cp, a shell function named ssh, an exported variable) still blocks, as
  do ssh options that run or load a local program (-F, -I, scp/sftp -S, -D,
  sftp -b, and every -o setting outside a short safe list). rsync is not covered:
  its -i is not a key.
- Card-number redaction no longer fires on a run of digits inside a UUID or hex
  id. About 1 random UUID in 300 was being redacted as a card, which left an
  honest request out of the evidence bundle.
- **Starter policy**: `no-remote-pipe-to-shell` now looks at every stage of a
  pipeline and through wrappers (`| cat | python3`, `| env bash`, `| xargs`),
  which it used to miss. It still blocks every shell and interpreter fed a
  download, with two narrow exceptions that only read it as data:
  `python -m json.tool`, and `python -c` with one quoted program that names
  nothing able to run code. Downloading to a file and then running that file
  is a different shape that no text rule covers well; the fence is the answer.
  The previous starter's digest stays trusted.
- **Heads** (`trustgate fetch-head`, `verify-bundle --head`): the Cloud's
  signed word on a machine's last line. A bundle with lines cut from its end,
  or a rewritten tail, now fails check 3 instead of passing.

### Changed

- **A tool that ran is no longer an approval.** Claude Code's PostToolUse
  event after an escalation is recorded as outcome `ran`, with no person
  named and `gated: false`. Before, it was recorded as `approved` by the OS
  user, even in unattended runs where nobody saw anything.
- **Very large inputs go to a person.** Text over 64,000 characters is not
  parsed (rule `too-large-to-check`). A 5 MB command used to stall the gate.
- **One round trip per witnessed action.** The Cloud sends the consistency
  proof with the receipts. At 100 ms of network delay a decision takes about
  210 ms, down from about 420 ms (self-measured).
- **Faster offline check.** Replay parses each kept policy once: about 28 s
  per 100,000 lines, down from about 6 minutes (self-measured).

### Added (guard room)

- **`trustgated`, the guard room** (`trustgate guardroom serve`): the gate as its
  own process, owning the policy, the log and a signing key. Two Unix sockets;
  the OS file mode decides who may approve. See `docs/GUARDROOM.md`.
- **Thin hook**: standard library only, run with `python -I`, socket path baked
  in, refuses when the daemon does not answer. A full hook call drops from
  about 160 ms to about 17 ms.
- **Signed ledger, version 2**: Ed25519 machine key, integer-only entries, a
  one-page format (`docs/LEDGER-FORMAT.md`) with fixed test vectors.
  `trustgate verify-audit --pubkey` checks signatures.
- **Policy changes are log entries**, with who made them, and the evidence
  pack lists them. Every decision records its protection level.
- **Installer for a separate OS user** (`deploy/install-guardroom.sh`) with a
  LaunchDaemon, a systemd unit and Claude Code managed settings.

### Security

- **Parallel hooks no longer break the log.** Each write takes a file lock and
  reads the end of the file, so the chain stays intact and the hook no longer
  slows down as the log grows.
- **Approvals are harder to fake.** With TrustGate Cloud configured, only the
  Cloud's answer counts, never a line in the local file. Locally, an answer
  must sit in an intact chain.
- **Pinned policy.** The hook trusts a policy file only if its hash was pinned
  with `trustgate pin-policy`, or it is an unchanged shipped starter. An
  unpinned policy still blocks; anything else goes to a person.
- **TrustGate protects its own files.** A built-in rule that no policy can
  remove sends actions on the policy, `~/.trustgate`, the hooks, `.claude`
  settings and the install to a person, as well as self-approving CLI commands.
- **Hook scripts run Python with `-P`,** so a `trustgate/` folder in a project
  cannot stand in for the real package.
- **The fake judge counts as no judge.** The shipped config now behaves exactly
  like the red-team suite: uncertainty goes to a person instead of being allowed.
- **No regex stall.** HTML comments are scanned in linear time, with a 50 ms
  budget for the whole Context Guard.
- **Money rules fail closed.** A threshold field that is not a plain number, or
  is missing on a named tool, goes to a person. Policies can say
  `unknown_tools: escalate`; the voice starter does.
- **More spellings covered:** case-insensitive paths, shell globs such as
  `.en*`, `rm -r` without `-f`, `$HOME` forms, force pushes in every spelling,
  `| /bin/sh`, `sh -c "$(curl ...)"`, `bash <(curl ...)`, lower-case SQL.
- **More secrets redacted in the log:** `-p<password>`, `Bearer` tokens,
  `--password`, and `NAME_PASSWORD=` style values.

### Changed

- Every decision records `policy_digest`, `action_digest` and `engine_version`.
  The evidence pack shows a policy history and warns when the policy changed
  during the period or was not the one applied.
- In a fleet pack, a reviewer's name comes only from the Cloud's own record.
- Fewer false alarms: README text, `.gitignore` edits, `.env.example`, commit
  messages and requests to localhost no longer ask for approval.
- README, threat model and pack wording now state the current limits plainly.

### Added

- **Break TrustGate challenge** (`CHALLENGE.md`): rules, scope, Hall of Fame
  and scoreboard for outside attempts to get an action past the default rules.
- **One-file community attacks** in `redteam/community/`. `trustgate test`
  loads every file for the surface being tested, lists an outside attack that
  gets through under "BYPASS FOUND" with its author, and marks it as a
  "Bypass found" error on GitHub pull requests. A malformed file is reported by
  name instead of crashing. New flags: `--community-dir`, `--no-community`.
- **"I broke it" issue form** for bypass reports.
- **Claude Code plugin** in `plugins/trustgate/`, with a marketplace file at
  `.claude-plugin/marketplace.json`. Installs the engine on first session start
  and asks about every action until the install works, so it never fails open.

### Changed

- `SECURITY.md` now separates public findings (gaps in the default rules, via
  the challenge) from private ones (failing open, crashes, secrets in the log,
  undetected log edits).
- Every mention of the 41/41 red-team result says it is self-measured.
- The CHANGELOG and README no longer describe TrustGate Cloud as hosted. It is
  built and runs locally, and is set up directly with each team in early access.

### Fixed

- The README claimed `echo ".env" >> .gitignore` is allowed. It is blocked by
  the starter `protect-secrets` rule; the README now says so as a known false
  positive.

## [0.2.0] — 2026-10-03

The release where TrustGate stops being only a gate and starts producing the
proof. Built around one situation: a deal sitting in procurement while a
customer's security team asks what your AI agent is allowed to do.

### Added

- **`trustgate sync`** ships the local ledger to TrustGate Cloud, a separate
  store for a copy of the log. The cloud is built and runs locally today; it is
  not a hosted service yet, and is set up directly with each team in early
  access. Reads the ledger file rather than hooking the engine, so a
  slow or unreachable cloud never slows an agent; entries queue on disk. Stdlib
  only. The API key is read from `TRUSTGATE_CLOUD_KEY` and never from a config
  file. A refused history exits 2 and is never retried blindly.
- **Fleet approval** — with a cloud configured, remote approval waits on the
  fleet inbox, and the reviewer's answer is also written into the machine's own
  chain as a gated resolution.
- **Sample evidence pack** in `docs/sample/`, generated by the real command.
- **Evidence pack** — `trustgate evidence` turns the ledger into a document you
  can hand to a customer's security team. Self-contained HTML (prints to PDF),
  Markdown for pasting into a questionnaire reply, or JSON. Lists the controls
  in force with their plain-English statements, every blocked action, every
  escalation with who answered and whether that answer held the action, the
  chain verification result, and a mapping of common review questions to what
  the ledger can and cannot evidence.
- **Remote approval mode** — `approval.mode = "remote"` makes the gate wait for
  a named person to answer in the console before the action proceeds. Off by
  default. `trustgate init` now sizes the `PreToolUse` hook timeout above the
  approval window, since Claude Code kills a hook at its configured timeout and
  a short budget turns a waiting gate into a silent fallback to the local prompt.

- **Escalations now record their answer.** The ledger previously held the
  question ("a human must decide this") and never the outcome, so it could not
  answer the thing an auditor actually asks. A new `resolution` entry is
  appended into the same hash chain carrying the outcome, who answered, and how
  that was established.
- **Resolution hook for Claude Code** — registered by `trustgate init` on
  `PostToolUse`, `PostToolUseFailure` and `PermissionDenied`, matched to the
  original decision by `tool_use_id`. Writes nothing for actions that were never
  escalated. Never blocks and always exits 0.
- **`trustgate pending`** — lists escalations nobody answered, and exits
  non-zero when any are open. An unanswered escalation is a finding: the system
  asked for a decision and did not get one.
- `Context.correlation_id` carries the surface's own id for an action, so a
  later event can be matched back to the decision that escalated it.

### Notable design decisions

- **An unclassifiable answer is recorded as `unknown`, never as `approved`.**
  We observe the human's answer through Claude Code's events rather than owning
  the prompt, and `PostToolUseFailure` does not distinguish a refusal from an
  ordinary error. A wrong `unknown` costs an auditor one question; a wrong
  `approved` puts a person's name against a decision they never made.
- **Denial phrases must name the user.** An end-to-end run caught
  `EACCES: permission denied` being filed as a human refusal, because
  "permission denied" is the POSIX error string. Any phrase an operating system
  can emit on its own is excluded by rule.
- **Evidence pack summary said "Escalateed".** Fixed before it reached anyone.
- **Approver `method` is recorded next to the outcome.** "the tool subsequently
  ran, so permission was granted" is weaker evidence than "a named person
  clicked approve", and an auditor is entitled to see which one they have.

## [0.1.0] — first public release

The first version where TrustGate actually enforces policy end to end.

### Added

- **Core engine (PDP)** — guard pipeline with precedence, short-circuit on hard
  block, and fail-safe on every unresolved path.
- **Constitution** — YAML policy language with plain-English statements and
  three enforcement modes (`deterministic`, `reasoning`, `both`). Compiled
  matchers for surface, action type, tool, regex patterns, path globs, and
  numeric thresholds.
- **Five guards** — Context (injection heuristics), Action (destructive
  commands + secret-file access), Secret (literal credentials), Supply-chain
  (hook/MCP digest manifest), Constitution (LLM judge).
- **Tamper-evident audit ledger** — hash-chained JSONL with `verify-audit`
  detecting modification, deletion, reordering, and forged appends.
- **Claude Code adapter** — `PreToolUse` hook plus `trustgate init` installer
  that merges into `settings.json` and backs up before writing.
- **Voice adapter** — `guard_tool` decorator and `guarded_dispatch` gateway,
  with in-process and HTTP decision clients.
- **Red-team suite** — 41 adversarial payloads and 24 controls across both
  surfaces, CI-gated on zero misses and zero false positives.
- **CLI** — `init`, `check`, `approve`, `validate`, `test`, `serve`,
  `verify-audit`. HTTP Decision API and Docker image.
- Provider-agnostic LLM judge: `fake` (default, offline), OpenRouter, Groq,
  Anthropic, or any OpenAI-compatible local server.

### Notable design decisions

- **Recursive deletes are judged by target, not pattern.** A bare `rm -rf` rule
  also blocks `rm -rf node_modules`; a gate that blocks routine work gets
  switched off.
- **The Context Guard never hard-blocks.** Injection heuristics fire on innocent
  prose, so a hit returns `uncertain` and routes to a judgment.
- **Unresolved uncertainty escalates.** If a guard is unsure and no judge is
  available, the action goes to a human rather than through.

Sixteen documented departures from the original build specification are recorded
in [`DEVIATIONS.md`](DEVIATIONS.md), including one where the specified hook
response format would have made the gate report success while enforcing nothing.
