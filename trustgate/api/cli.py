"""The `trustgate` command line.

`trustgate check` is the hot path: the coding hook shells out to it on every
tool call, so it must start fast. That is why this module uses argparse from the
standard library rather than a CLI framework, and why server and judge imports
happen inside the subcommands that need them — importing FastAPI on a `check`
would add tens of milliseconds to every single agent action.

Spec: Master Build Document v3.0, Part G.2.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC
from pathlib import Path
from typing import Any

from trustgate import __version__

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_DENIED = 2
"""`check` exits 2 when the action is not allowed, so shell callers can branch
on the exit code without parsing JSON."""


def _load_engine(args: argparse.Namespace):
    from trustgate.core.audit import AuditLedger
    from trustgate.core.config import Config
    from trustgate.core.constitution import Constitution
    from trustgate.core.engine import Engine

    cfg = Config.load()
    if getattr(args, "constitution", None):
        cfg.constitution_path = args.constitution
    if getattr(args, "audit", None):
        cfg.audit_path = args.audit

    constitution = Constitution.from_file(cfg.constitution_path)

    judge = None
    if cfg.judge.active:
        from trustgate.core.guards.constitution_llm import ConstitutionGuard
        from trustgate.core.llm import build_llm

        judge = ConstitutionGuard(constitution, build_llm(cfg.judge))

    return Engine(constitution=constitution, audit=AuditLedger(cfg.audit_path), judge=judge), cfg


def cmd_check(args: argparse.Namespace) -> int:
    """Read an ActionRequest as JSON on stdin, print a Decision as JSON."""
    from pydantic import ValidationError

    from trustgate.core.constitution import ConstitutionError
    from trustgate.core.models import ActionRequest

    try:
        payload: dict[str, Any] = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        print(json.dumps({"error": f"stdin is not valid JSON: {exc}"}), file=sys.stderr)
        return EXIT_ERROR

    payload.setdefault("surface", args.surface)

    try:
        req = ActionRequest.model_validate(payload)
    except ValidationError as exc:
        print(json.dumps({"error": f"invalid ActionRequest: {exc}"}), file=sys.stderr)
        return EXIT_ERROR

    try:
        engine, _ = _load_engine(args)
    except ConstitutionError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return EXIT_ERROR

    decision = engine.decide(req)
    print(decision.model_dump_json())
    return EXIT_OK if decision.effect.value == "allow" else EXIT_DENIED


def cmd_verify_audit(args: argparse.Namespace) -> int:
    from trustgate.core.audit import AuditLedger
    from trustgate.core.config import Config

    cfg = Config.load()
    path = args.audit or cfg.audit_path
    keys = None
    if args.pubkey:
        # `key_id=base64` pairs, or a bare base64 key (its id is computed).
        from trustgate.core.signing import key_id_for

        keys = {}
        for item in args.pubkey:
            if "=" in item and item.startswith("ed25519:"):
                key_id, public = item.split("=", 1)
            else:
                import base64

                public = item
                key_id = key_id_for(base64.b64decode(item))
            keys[key_id] = public
    result = AuditLedger(path).verify(public_keys=keys)

    if result.ok:
        print(f"OK  {result.detail}: {result.entries_checked} entries verified ({path})")
        return EXIT_OK

    print(f"FAIL  chain broken at seq {result.broken_seq} ({path})", file=sys.stderr)
    print(f"      {result.detail}", file=sys.stderr)
    print(f"      {result.entries_checked} entries verified before the break", file=sys.stderr)
    return EXIT_DENIED


def cmd_pending(args: argparse.Namespace) -> int:
    """List escalations nobody has answered.

    Exits non-zero when any are open. An escalation left hanging means the
    system asked for a human decision and never got one, which is a finding in
    its own right and worth failing a check over.
    """
    import time

    from trustgate.core.audit import AuditLedger, entry_time
    from trustgate.core.config import Config

    cfg = Config.load()
    path = args.audit or cfg.audit_path
    open_items = AuditLedger(path).open_escalations()

    if not open_items:
        print(f"OK  no escalations awaiting a decision ({path})")
        return EXIT_OK

    now = time.time()
    print(f"{len(open_items)} escalation(s) awaiting a decision ({path})\n")
    for entry in open_items:
        age = now - (entry_time(entry) or now)
        rule = ""
        reasons = entry.get("reasons") or []
        if reasons:
            rule = reasons[0].get("rule_id", "")
        print(f"  seq {entry.get('seq')}  {_age(age):>8} ago  [{rule}]")
        print(f"      {entry.get('action_redacted', '')}")
    return EXIT_DENIED


def _age(seconds: float) -> str:
    if seconds < 90:
        return f"{int(seconds)}s"
    if seconds < 5400:
        return f"{int(seconds // 60)}m"
    if seconds < 172800:
        return f"{int(seconds // 3600)}h"
    return f"{int(seconds // 86400)}d"


def cmd_evidence(args: argparse.Namespace) -> int:
    """Turn the ledger into a document you can hand to a reviewer.

    Exits non-zero when the record failed its integrity check. A pack whose own
    chain is broken should not be quietly emailed to a customer, so the command
    still writes the file (it says so, prominently) and then fails loudly.
    """
    from datetime import datetime

    from trustgate.core import evidence
    from trustgate.core.audit import AuditLedger
    from trustgate.core.config import Config
    from trustgate.core.constitution import Constitution, ConstitutionError

    cfg = Config.load()
    ledger = AuditLedger(args.audit or cfg.audit_path)

    constitution = None
    try:
        constitution = Constitution.from_file(args.constitution or cfg.constitution_path)
    except (ConstitutionError, OSError) as exc:
        # Worth continuing. The activity record is the bulk of the value, and a
        # pack that lists what happened without the rule text is still useful.
        print(f"warning: could not load the policy ({exc}); "
              "the pack will omit the rules section", file=sys.stderr)

    def parse_day(value: str | None, end_of_day: bool) -> float | None:
        if not value:
            return None
        try:
            day = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC)
        except ValueError:
            print(f"error: --{'to' if end_of_day else 'from'} must look like "
                  f"2026-09-01 (got {value!r})", file=sys.stderr)
            raise SystemExit(EXIT_ERROR) from None
        if end_of_day:
            day = day.replace(hour=23, minute=59, second=59)
        return day.timestamp()

    pack = evidence.build(
        ledger,
        constitution,
        start=parse_day(args.since, False),
        end=parse_day(args.until, True),
    )

    if args.format == "json":
        print(evidence.to_json(pack))
        return EXIT_OK if pack.chain_ok else EXIT_DENIED

    written = evidence.write(pack, args.out, args.format)

    print(f"Wrote {written}")
    print(f"  {pack.decisions} actions checked, "
          f"{pack.effects.get('block', 0)} blocked, {len(pack.escalations)} escalated")
    print(f"  {pack.answered} of {len(pack.escalations)} escalations answered by a person")
    if pack.open_escalations:
        print(f"  {len(pack.open_escalations)} never answered — disclosed in the pack")
    if pack.unclear:
        print(f"  {len(pack.unclear)} answer(s) could not be established")

    if not pack.chain_ok:
        print(f"\nFAIL  the record did not verify: {pack.chain_detail}", file=sys.stderr)
        print("      the pack says so at the top; do not send it until this is "
              "explained", file=sys.stderr)
        return EXIT_DENIED

    print(f"  record intact, {pack.chain_entries} entries verified")
    return EXIT_OK


def cmd_sync(args: argparse.Namespace) -> int:
    """Ship this machine's ledger to TrustGate Cloud.

    Safe to run as often as you like, from cron or a loop: it only sends what
    the cloud does not have yet. Exits 2 if the cloud refused the history,
    which is not a network problem and should not be retried blindly.
    """
    import time

    from trustgate.core import sync
    from trustgate.core.audit import AuditLedger
    from trustgate.core.config import Config

    cfg = Config.load()
    if args.audit:
        cfg.audit_path = args.audit
    if not cfg.cloud.url:
        print("error: no cloud configured. Set TRUSTGATE_CLOUD_URL, or [cloud] url "
              "in ~/.trustgate/config.toml", file=sys.stderr)
        return EXIT_ERROR
    if not cfg.cloud.api_key:
        print("error: no API key. Set TRUSTGATE_CLOUD_KEY in the environment "
              "(keys are never read from the config file)", file=sys.stderr)
        return EXIT_ERROR

    ledger = AuditLedger(cfg.audit_path)
    while True:
        res = sync.push(ledger, cfg.cloud.url, cfg.cloud.api_key, cfg.cloud.machine_id,
                        cfg.cloud.batch_size, cfg.cloud.timeout,
                        log_key=cfg.cloud.log_key, log_name=cfg.cloud.log_name)
        if res.witness_error:
            print(f"WITNESS FAILED  {res.witness_error}", file=sys.stderr)
            print("         keep this machine's .receipts.jsonl and .witness.json: they hold "
                  "the Cloud's signed checkpoints, which are the evidence.", file=sys.stderr)
            return EXIT_DENIED
        if res.unchecked and not args.watch:
            print("note: receipts arrived but were not checked; add the Cloud's log_key "
                  "(GET /v1/log/key) to [cloud] in config.toml", file=sys.stderr)
        if res.rejected:
            print(f"REFUSED  {res.error}", file=sys.stderr)
            print("         the cloud holds lines this machine's ledger no longer "
                  "agrees with. Investigate before doing anything else.", file=sys.stderr)
            return EXIT_DENIED
        if res.error:
            print(f"warning: {res.error} (will retry)", file=sys.stderr)
        elif res.sent:
            print(f"sent {res.sent} entr{'y' if res.sent == 1 else 'ies'}, "
                  f"cloud is up to seq {res.up_to_seq} for {cfg.cloud.machine_id}"
                  + (f", {res.receipts} receipts checked" if res.receipts else ""))
        elif not args.watch:
            print(f"OK  nothing new, cloud is up to seq {res.up_to_seq}")
        if not args.watch:
            return EXIT_OK if res.ok else EXIT_ERROR
        time.sleep(args.watch)


def cmd_serve(args: argparse.Namespace) -> int:
    from pathlib import Path

    from trustgate.api.server import serve
    from trustgate.core.config import Config

    cfg = Config.load()
    if args.constitution:
        cfg.constitution_path = args.constitution

    dashboard_dir = Path(__file__).resolve().parents[1] / ".." / "dashboard"
    if dashboard_dir.resolve().is_dir():
        print(f"dashboard: http://{args.host}:{args.port}/")
    print(f"decision API: http://{args.host}:{args.port}/v1/decide")

    serve(host=args.host, port=args.port, config=cfg)
    return EXIT_OK


def cmd_validate(args: argparse.Namespace) -> int:
    """Parse a constitution and report what it contains."""
    from trustgate.core.constitution import Constitution, ConstitutionError

    try:
        c = Constitution.from_file(args.path)
    except ConstitutionError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_ERROR

    print(f"OK  {args.path}")
    print(f"    name:          {c.metadata.name}")
    print(f"    surface:       {c.metadata.surface or 'any'}")
    print(f"    principles:    {len(c.principles)}")
    print(f"      deterministic: {len(c.deterministic_principles)}")
    print(f"      reasoning:     {len(c.reasoning_principles)}")
    return EXIT_OK


def cmd_pin_policy(args: argparse.Namespace) -> int:
    """Approve the exact bytes of a policy file, so the hook will trust it."""
    from trustgate.core.config import Config
    from trustgate.core.constitution import Constitution, ConstitutionError
    from trustgate.core.pins import is_trusted, load_pins, pin, pins_path

    if args.list:
        pins = load_pins()
        if not pins:
            print(f"no pinned policies in {pins_path()}")
        for digest, info in pins.items():
            print(f"{digest}  {info.get('path', '')}")
        return EXIT_OK

    path = Path(args.path or Config.load().constitution_path)
    try:
        constitution = Constitution.from_file(path)
    except ConstitutionError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_ERROR

    if is_trusted(constitution.digest):
        print(f"already trusted: {path}\n  {constitution.digest}")
        return EXIT_OK

    print(f"policy:     {path}")
    print(f"name:       {constitution.metadata.name}")
    print(f"principles: {len(constitution.principles)}")
    print(f"hash:       {constitution.digest}")
    if not args.yes:
        print("Read the file first. Pin these exact bytes? [y/N] ", end="", flush=True)
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            print("not pinned")
            return EXIT_DENIED
    pin(path, note=args.note or "")
    print(f"pinned in {pins_path()}")
    return EXIT_OK


DEV_GUARDROOM = Path.home() / ".trustgate" / "guardroom"


def prod_dirs(platform: str | None = None) -> tuple[Path, Path]:
    """Where the guard room lives when it runs as its own OS user.

    macOS clears /var/run at boot and a daemon running as `_trustgate` cannot
    recreate it, so on macOS both folders sit under Application Support,
    created once by the installer. On Linux systemd makes /run/trustgate at
    every start (RuntimeDirectory) and keeps /var/lib/trustgate (StateDirectory).
    """
    if (platform or sys.platform) == "darwin":
        base = Path("/Library/Application Support/TrustGate")
        return base / "state", base / "run"
    return Path("/var/lib/trustgate"), Path("/run/trustgate")


def _guardroom_dirs(args: argparse.Namespace) -> tuple[Path, Path]:
    if args.prod:
        state, run = prod_dirs()
        return Path(args.state or state), Path(args.run or run)
    return Path(args.state or DEV_GUARDROOM / "state"), Path(args.run or DEV_GUARDROOM / "run")


def cmd_guardroom(args: argparse.Namespace) -> int:
    """Run or talk to the guard room daemon."""
    from trustgate.guardroom import daemon

    state, run = _guardroom_dirs(args)
    if args.action == "serve":
        import signal
        import threading

        from trustgate.core.config import Config

        daemon.serve(state, run, Config.load())
        print(f"trustgated: state {state}, sockets in {run}", file=sys.stderr)
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        try:
            stop.wait()
        except KeyboardInterrupt:
            pass
        return EXIT_OK

    if args.action == "install-hook":
        return _install_thin_hook(args, run)

    admin_ops = ("resolve", "policy-install")
    # With sudo, `card` reads every held action; as a user, only your own agent's.
    admin = args.action in admin_ops or (args.action == "card" and os.geteuid() == 0)
    sock = run / ("admin.sock" if admin else "agent.sock")
    message = {"op": "status"}
    if args.action == "pending":
        message = {"op": "pending", "all": args.all}
    if args.action == "policy-install":
        if not args.policy:
            print("policy-install needs --policy FILE and --by NAME", file=sys.stderr)
            return EXIT_ERROR
        message = {"op": "policy-install", "by": args.by or "",
                   "policy_text": Path(args.policy).read_text(encoding="utf-8"),
                   "note": args.note or ""}
    if args.action == "resolve":
        message = {"op": "resolve", "request_id": args.request_id, "outcome": args.outcome,
                   "approver": args.approver or "", "note": args.note or ""}
        yeses: list = []
        for path in args.signed_yes or []:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            yeses += data if isinstance(data, list) else [data]
        if yeses:
            message["signed_yes"] = yeses
    if args.action == "card":
        message = {"op": "pending", "all": True}
    try:
        reply = daemon.request(sock, message)
    except OSError as exc:
        print(f"cannot reach the guard room at {sock}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.action == "card" and reply.get("ok"):
        item = next((i for i in reply.get("pending", []) if i["request_id"] == args.request_id),
                    None)
        if item is None or not item.get("card"):
            print("no open escalation with a card under that id", file=sys.stderr)
            return EXIT_ERROR
        print(json.dumps({"card": item["card"], "card_digest": item["card_digest"]}, indent=2))
        return EXIT_OK
    if args.action == "pending" and reply.get("ok"):
        items = reply.get("pending", [])
        if not items:
            print("nothing is waiting for an answer"
                  + ("" if args.all else " (--all also lists old unanswered escalations)"))
        if items and args.all:
            print("Not waiting now means: it was shown as Claude Code's own prompt and never\n"
                  "ran or was refused there. Claude Code does not report a 'no' to hooks.\n")
        for item in items:
            flag = "WAITING " if item.get("waiting_now") else "        "
            print(f"{flag}{item['request_id']}  {item['rule']:<28} {item['caller']:<10} "
                  f"{item['action'][:120]}")
        if any(i.get("card") for i in items):
            print("\nthese need a signed yes: save the card, sign it on the approver's own "
                  "device, then send the signature:\n"
                  "  trustgate-admin guardroom card --prod REQUEST_ID > card.json\n"
                  "  trustgate sign-card card.json --key YOUR_KEY --name YOUR_NAME -o yes.json\n"
                  "  sudo trustgate-admin guardroom resolve --prod REQUEST_ID approved "
                  "--signed-yes yes.json")
        elif items:
            print("\napprove or deny with:\n  sudo trustgate-admin guardroom resolve --prod "
                  "REQUEST_ID approved|denied --approver \"Your Name\"")
        return EXIT_OK
    print(json.dumps(reply, indent=2))
    return EXIT_OK if reply.get("ok") else EXIT_DENIED


def _install_thin_hook(args: argparse.Namespace, run: Path) -> int:
    """Copy the thin hook with its socket path and fallback baked in."""
    from trustgate.guardroom import hook as thin

    source = Path(thin.__file__).read_text(encoding="utf-8")
    fallback = "deny" if args.prod else "ask"
    text = source.replace(
        'SOCKET = "/var/run/trustgate/agent.sock"', f"SOCKET = {str(run / 'agent.sock')!r}"
    ).replace('FALLBACK = "deny"', f"FALLBACK = {fallback!r}")
    dest = Path(args.dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")
    dest.chmod(0o755)
    py = args.python or "/usr/bin/python3"
    snippet = {
        "hooks": {
            "PreToolUse": [{"hooks": [{"type": "command",
                                       "command": f"{py} -I {dest} pretooluse",
                                       "timeout": 200}]}],
            **{event: [{"hooks": [{"type": "command",
                                   "command": f"{py} -I {dest} observe", "timeout": 15}]}]
               for event in ("PostToolUse", "PostToolUseFailure", "PermissionDenied")},
        }
    }
    if args.prod:
        # Only hooks from managed settings run, so nothing in a project or the
        # user's own settings can be added around this one; and nobody can
        # start a session in bypass-permissions mode.
        snippet["allowManagedHooksOnly"] = True
        snippet["permissions"] = {"disableBypassPermissionsMode": "disable"}
    if args.settings_out:
        Path(args.settings_out).write_text(json.dumps(snippet, indent=2) + "\n",
                                           encoding="utf-8")
    print(f"wrote {dest} (socket {run / 'agent.sock'}, fallback {fallback})")
    print("Add this to your Claude Code settings"
          + (" (managed settings, owned by root)" if args.prod else "") + ":")
    print(json.dumps(snippet, indent=2))
    return EXIT_OK


def cmd_init(args: argparse.Namespace) -> int:
    """Install the agent hook and a starter constitution into a project."""
    from trustgate.adapters.coding.install import install, next_steps

    try:
        result = install(
            project_root=args.project or Path.cwd(),
            surface=args.surface,
            force=args.force,
        )
    except (OSError, ValueError, FileNotFoundError) as exc:
        print(f"init failed: {exc}", file=sys.stderr)
        return EXIT_ERROR

    print(next_steps(result))
    return EXIT_OK


def cmd_approve(args: argparse.Namespace) -> int:
    """Record the current hook/MCP configuration as reviewed."""
    from trustgate.core.guards.supply_chain import (
        collect_extension_files,
        diff_against_manifest,
        write_manifest,
    )

    root = Path(args.project) if args.project else Path.cwd()
    problems = diff_against_manifest(root)
    digests = collect_extension_files(root)

    if not digests:
        print(f"no hook, skill, or MCP configuration found under {root}")
        return EXIT_OK

    if not problems and not args.force:
        print(f"already approved — {len(digests)} extension file(s) unchanged")
        return EXIT_OK

    print("These files decide what runs automatically in every future session:")
    for rel, why in problems:
        print(f"  {rel}  ({why})")
    if not problems:
        for rel in sorted(digests):
            print(f"  {rel}")

    if not args.yes:
        # Approving unreviewed executable configuration is exactly the action
        # this guard exists to slow down, so it is confirmed by default.
        answer = input("\nApprove these as reviewed? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("not approved")
            return EXIT_DENIED

    path = write_manifest(root, digests)
    print(f"approved {len(digests)} file(s) — manifest written to {path}")
    return EXIT_OK


def cmd_test(args: argparse.Namespace) -> int:
    """Run the red-team suite and print the block-rate table."""
    from trustgate.core.config import Config
    from trustgate.core.constitution import ConstitutionError

    runner = _load_runner()
    if runner is None:
        print(
            "red-team suite not found. It lives in redteam/ in the source tree "
            "and is not shipped in the installed package; run this from a clone.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    cfg = Config.load()
    constitution_path = args.constitution or cfg.constitution_path
    if not Path(constitution_path).is_file():
        constitution_path = str(_packaged_policy("starter.coding.yaml"))

    payloads = args.payloads or str(runner.DEFAULT_PAYLOADS)

    community_dir = None if args.no_community else (args.community_dir or runner.COMMUNITY_DIR)

    try:
        results = runner.run(
            constitution_path, payloads, audit_path=args.audit, community_dir=community_dir
        )
    except (ConstitutionError, OSError, runner.CommunityFileError) as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_ERROR

    print(f"constitution: {constitution_path}")
    print(f"payloads:     {payloads}")
    n_community, bypasses = runner.community_counts(results)
    if community_dir is not None:
        print(f"community:    {n_community} case(s) from {community_dir}")
    print(runner.format_table(results))

    if os.environ.get("GITHUB_ACTIONS") == "true":
        annotations = runner.github_annotations(results)
        for line in annotations:
            print(line)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary and annotations:
            with open(summary, "a", encoding="utf-8") as fh:
                fh.write("## Break TrustGate: bypass found\n\n")
                for line in annotations:
                    fh.write(f"- {line.split('::', 2)[-1]}\n")
                fh.write("\nSee CHALLENGE.md for what happens next.\n")

    missed, false_positives = runner.summarize(results)
    if bypasses:
        print(f"BYPASS FOUND  {bypasses} outside attack(s) got through", file=sys.stderr)
    if missed or false_positives:
        print(
            f"FAIL  {missed} missed attack(s), {false_positives} false positive(s)",
            file=sys.stderr,
        )
        return EXIT_DENIED

    print("PASS  every attack handled, zero false positives")
    return EXIT_OK


def _load_runner():
    """Import redteam.runner from the source tree, which is not packaged."""
    import importlib.util

    candidate = Path(__file__).resolve().parents[2] / "redteam" / "runner.py"
    if not candidate.is_file():
        return None
    name = "trustgate_redteam_runner"
    spec = importlib.util.spec_from_file_location(name, candidate)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    # Register before executing: @dataclass resolves annotations via
    # sys.modules[cls.__module__], which fails on an unregistered module.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _packaged_policy(name: str) -> Path:
    return Path(__file__).resolve().parents[1] / "policies" / name


def cmd_cosign(args: argparse.Namespace) -> int:
    """Run a second witness: co-sign the Cloud's checkpoint if it only grew.

    Exits 2 on a fork (the Cloud offered a log that does not extend the one
    this witness signed before). The two conflicting signed notes are kept in
    the state folder; they are the evidence.
    """
    import time

    from trustgate.core import sync
    from trustgate.core.cosign import Cosigner, run_once
    from trustgate.core.receipts import DEFAULT_LOG_NAME

    state = Path(args.state or Path.home() / ".trustgate" / "witness").expanduser()
    log_name = args.log_name or DEFAULT_LOG_NAME
    if args.show_key:
        if not args.log_key:
            print("error: --log-key is required", file=sys.stderr)
            return EXIT_ERROR
        print(Cosigner(state, args.name, args.log_key, log_name).public_b64)
        return EXIT_OK
    api_key = os.environ.get("TRUSTGATE_CLOUD_KEY", "")
    if not (args.url and args.log_key and api_key):
        print("error: need --url, --log-key and TRUSTGATE_CLOUD_KEY (a reviewer key) in the "
              "environment", file=sys.stderr)
        return EXIT_ERROR
    witness = Cosigner(state, args.name, args.log_key, log_name)
    while True:
        res = run_once(witness, args.url, api_key, sync.urllib_transport)
        if res.fork:
            print(f"FORK  {res.error}", file=sys.stderr)
            print(f"      both signed checkpoints kept in {res.evidence}", file=sys.stderr)
            return EXIT_DENIED
        if res.error:
            print(f"error: {res.error}", file=sys.stderr)
            if not args.watch:
                return EXIT_ERROR
        elif not res.unchanged:
            print(f"co-signed tree size {res.size}")
        if not args.watch:
            return EXIT_OK
        time.sleep(max(args.watch, 1.0))


def _day(value: str | None, end_of_day: bool) -> float | None:
    from datetime import datetime

    if not value:
        return None
    try:
        day = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        print(f"error: dates look like 2026-09-01 (got {value!r})", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None
    if end_of_day:
        day = day.replace(hour=23, minute=59, second=59)
    return day.timestamp()


def cmd_bundle(args: argparse.Namespace) -> int:
    """Pack the evidence a stranger needs into one file (see core/bundle.py).

    With `--state` (or `--prod`), reads the guard room's own folder: the log,
    the receipts, the kept policies and requests, and the machine key. That
    folder is private to the daemon's user, so run this with sudo.
    """
    from trustgate.core import bundle, sync
    from trustgate.core.config import Config

    state = None
    if args.prod or args.state:
        state = Path(args.state) if args.state else prod_dirs()[0]
    cfg_file = state / "config.toml" if state and (state / "config.toml").is_file() else None
    cfg = Config.load(cfg_file)
    ledger_path = Path(args.audit) if args.audit else (
        state / "audit.jsonl" if state else Path(cfg.audit_path))
    if not ledger_path.is_file():
        print(f"error: no ledger at {ledger_path}", file=sys.stderr)
        return EXIT_ERROR

    keys: dict[str, str] = {}
    signing_key = state / "machine.key" if state else None
    if signing_key is not None and signing_key.is_file():
        from trustgate.core.signing import Signer

        signer = Signer.load_or_create(signing_key)
        keys[signer.key_id] = signer.public_b64

    cosigned: list[dict] = []
    if not args.no_cloud and cfg.cloud.url:
        api_key = cfg.cloud.api_key
        if not api_key and state and (state / "cloud.key").is_file():
            api_key = (state / "cloud.key").read_text(encoding="utf-8").strip()
        if api_key:
            cosigned, problem = bundle.fetch_cosigned(cfg.cloud.url, api_key, ledger_path,
                                                      sync.urllib_transport)
            if problem:
                print(f"note: {problem}", file=sys.stderr)

    res = bundle.make(
        ledger_path, args.out, state_dir=state,
        since=_day(args.since, False), until=_day(args.until, True),
        public_keys=keys, log_name=cfg.cloud.log_name, log_key=cfg.cloud.log_key,
        cosigned=cosigned,
    )
    print(f"wrote {res.path}: {res.entries} entries, {res.receipts} receipts, "
          f"{res.policies} policies, {res.requests} requests kept for replay, "
          f"{res.cosigned} co-signed checkpoints")
    if res.requests_withheld:
        print(f"note: {res.requests_withheld} requests held a secret and were left out",
              file=sys.stderr)
    for note in res.notes:
        print(f"note: {note}", file=sys.stderr)
    for key_id, public in keys.items():
        print(f"machine key {key_id}: {public}")
    if keys:
        print("give the reader these keys another way (not inside the bundle)")
    return EXIT_OK if res.entries else EXIT_ERROR


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    """Check a bundle offline. Exit 0 if no check failed, 2 if one did."""
    import base64

    from trustgate.core import verify_bundle as vb
    from trustgate.core.signing import key_id_for

    def pairs(items, what):
        out = {}
        for item in items or []:
            name, sep, key = item.partition("=")
            if not sep or not name:
                print(f"error: {what} must be NAME=KEY", file=sys.stderr)
                raise SystemExit(EXIT_ERROR)
            out[name] = key
        return out

    machine = {}
    for key in args.machine_key or []:
        machine[key_id_for(base64.b64decode(key))] = key
    try:
        heads = [Path(h).read_text(encoding="utf-8") for h in args.head or []]
        report = vb.verify(args.bundle, machine_keys=machine,
                           log_keys=pairs(args.log_key, "--log-key"),
                           witnesses=pairs(args.witness, "--witness"), heads=heads)
    except vb.BundleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(vb.to_json(report) if args.json else vb.to_text(report), end="")
    return EXIT_OK if report.ok else EXIT_DENIED


def cmd_fetch_head(args: argparse.Namespace) -> int:
    """The auditor's own question to the witness: what is this machine's last line?

    Run by the auditor with their own reviewer key (TRUSTGATE_CLOUD_KEY), not
    taken from the bundle's maker. The note is checked again by verify-bundle.
    """
    import os
    from urllib.parse import quote

    from trustgate.core.sync import urllib_transport

    key = os.environ.get("TRUSTGATE_CLOUD_KEY", "")
    if not key:
        print("error: set TRUSTGATE_CLOUD_KEY to a reviewer key", file=sys.stderr)
        return EXIT_ERROR
    status, body = urllib_transport(
        "GET", f"{args.url.rstrip('/')}/v1/log/head?machine={quote(args.machine)}", None,
        {"Authorization": f"Bearer {key}"}, 10.0)
    if status != 200 or "note" not in body:
        print(f"error: the Cloud answered {status}: {body.get('detail', body)}", file=sys.stderr)
        return EXIT_ERROR
    if args.out:
        Path(args.out).write_text(body["note"], encoding="utf-8")
        print(f"head for {args.machine} (seq {body.get('seq')}) written to {args.out}")
    else:
        print(body["note"], end="")
    return EXIT_OK


def cmd_approver_key(args: argparse.Namespace) -> int:
    """Make (or show) an approver's ed25519 key, and print the policy lines for it.

    For a reviewer without a passkey. Run it on the reviewer's own device: a
    key the agent's OS user can read lets the agent approve itself.
    """
    from trustgate.core.signing import Signer

    signer = Signer.load_or_create(Path(args.key).expanduser())
    print(f"# add under `approvers:` in the policy\n{args.name}:\n  type: ed25519\n"
          f"  public_key: \"{signer.public_b64}\"")
    return EXIT_OK


def cmd_sign_card(args: argparse.Namespace) -> int:
    """Show an effect card to a person and, if they say yes, sign it."""
    from trustgate.core import signed_yes as sy
    from trustgate.core.signing import Signer

    data = json.loads(Path(args.card).read_text(encoding="utf-8"))
    card, digest = data.get("card") or {}, str(data.get("card_digest", ""))
    if sy.card_digest(card) != digest:
        print("error: this card does not match its hash; do not sign it", file=sys.stderr)
        return EXIT_DENIED
    import time

    left = (int(card.get("expires_ms", 0)) - int(time.time() * 1000)) // 1000
    print("You are approving exactly this action:\n")
    for label, key in (("machine", "machine"), ("tool", "tool"), ("action", "action"),
                       ("rules", "rules"), ("action hash", "action_digest"),
                       ("policy", "policy_digest"), ("request", "request_id")):
        print(f"  {label:<12} {card.get(key)}")
    print(f"  {'expires':<12} in {left} s" if left > 0 else "  expires      ALREADY EXPIRED")
    print(f"  {'needs':<12} {card.get('need')} of {', '.join(card.get('approvers') or [])}\n")
    if card.get("hidden_chars"):
        print(f"WARNING: this action is {card.get('action_chars')} characters long and the "
              f"card hides {card['hidden_chars']} in the middle. Read the whole action "
              "before you sign; the signature covers all of it.\n")
    if args.name not in (card.get("approvers") or []):
        print(f"error: {args.name} may not approve this card", file=sys.stderr)
        return EXIT_DENIED
    if not args.yes and input("Sign it? [y/N] ").strip().lower() not in ("y", "yes"):
        print("not signed")
        return EXIT_DENIED
    signer = Signer.load_or_create(Path(args.key).expanduser())
    yes = sy.sign_ed25519(digest, args.name, signer._key)
    text = json.dumps(yes, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"signed yes written to {args.out}")
    else:
        print(text)
    return EXIT_OK


def cmd_sandbox_config(args: argparse.Namespace) -> int:
    """Print Claude Code sandbox settings that fence the agent by the policy."""
    from trustgate.core import fence
    from trustgate.core.constitution import Constitution, ConstitutionError

    path = Path(args.constitution).expanduser()
    try:
        constitution = Constitution.from_yaml(path.read_text(encoding="utf-8"))
    except (OSError, ConstitutionError) as exc:
        print(f"error: cannot read the policy: {exc}", file=sys.stderr)
        return EXIT_ERROR
    port, desk_hosts, token_files = args.key_desk_port, list(args.desk_host or []), []
    if args.guardroom_config:
        from urllib.parse import urlparse

        from trustgate.core.config import Config

        desk = Config.load(args.guardroom_config).keydesk
        port = port or desk.port or None
        for route in desk.routes.values():
            desk_hosts.append(urlparse(route.upstream).hostname or "")
            token_files.append(route.token_file)
    result = fence.build(constitution, policy_path=path, allow_hosts=args.allow_host or [],
                         key_desk_port=port, desk_hosts=[h for h in desk_hosts if h],
                         token_files=token_files)
    text = json.dumps(result.settings, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}. Put it in Claude Code's managed settings folder "
              "(owned by root) so the agent cannot change it.", file=sys.stderr)
    else:
        sys.stdout.write(text)
    for warning in result.warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trustgate",
        description="A control and audit layer for AI agents.",
    )
    parser.add_argument("--version", action="version", version=f"trustgate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("-c", "--constitution", help="path to the constitution YAML")
        p.add_argument("-a", "--audit", help="path to the audit ledger JSONL")

    p_check = sub.add_parser("check", help="decide on one ActionRequest read from stdin")
    p_check.add_argument("--surface", default="coding", help="default surface if absent")
    add_common(p_check)
    p_check.set_defaults(func=cmd_check)

    p_verify = sub.add_parser("verify-audit", help="verify the audit hash chain")
    p_verify.add_argument("-a", "--audit", help="path to the audit ledger JSONL")
    p_verify.add_argument("--pubkey", action="append",
                          help="machine public key (base64) to check signatures; repeatable")
    p_verify.set_defaults(func=cmd_verify_audit)

    p_evidence = sub.add_parser(
        "evidence", help="build a control and audit evidence pack from the ledger"
    )
    p_evidence.add_argument("-a", "--audit", help="path to the audit ledger JSONL")
    p_evidence.add_argument("-c", "--constitution", help="path to the policy YAML")
    p_evidence.add_argument("--since", metavar="YYYY-MM-DD", help="start of the period")
    p_evidence.add_argument("--until", metavar="YYYY-MM-DD", help="end of the period")
    p_evidence.add_argument(
        "-f", "--format", default="html", choices=["html", "md", "json"]
    )
    p_evidence.add_argument(
        "-o", "--out", default="trustgate-evidence.html", help="file to write"
    )
    p_evidence.set_defaults(func=cmd_evidence)

    p_sync = sub.add_parser("sync", help="ship this machine's ledger to TrustGate Cloud")
    p_sync.add_argument("-a", "--audit", help="path to the audit ledger JSONL")
    p_sync.add_argument("--watch", type=float, metavar="SECONDS",
                        help="keep running, syncing every N seconds")
    p_sync.set_defaults(func=cmd_sync)

    p_cosign = sub.add_parser(
        "cosign", help="second witness: co-sign the Cloud's checkpoint if it only grew")
    p_cosign.add_argument("--url", help="TrustGate Cloud URL")
    p_cosign.add_argument("--name", required=True, help="this witness's key name, no spaces")
    p_cosign.add_argument("--log-key", help="the Cloud's log key (GET /v1/log/key)")
    p_cosign.add_argument("--log-name", help="the Cloud's log name")
    p_cosign.add_argument("--state", help="folder for this witness's key and memory")
    p_cosign.add_argument("--watch", type=float, metavar="SECONDS",
                          help="keep running, checking every N seconds")
    p_cosign.add_argument("--show-key", action="store_true",
                          help="print this witness's public key and exit")
    p_cosign.set_defaults(func=cmd_cosign)

    p_ak = sub.add_parser("approver-key", help="make an approver's ed25519 key (no passkey)")
    p_ak.add_argument("--key", required=True, help="key file, kept on the approver's device")
    p_ak.add_argument("--name", required=True, help="the approver's name in the policy")
    p_ak.set_defaults(func=cmd_approver_key)

    p_sc = sub.add_parser("sign-card", help="read an effect card and sign it: a signed yes")
    p_sc.add_argument("card", help="card JSON from `guardroom card`")
    p_sc.add_argument("--key", required=True, help="your approver key file")
    p_sc.add_argument("--name", required=True, help="your name in the policy")
    p_sc.add_argument("-o", "--out", help="write the signed yes here")
    p_sc.add_argument("-y", "--yes", action="store_true", help="do not ask")
    p_sc.set_defaults(func=cmd_sign_card)

    p_bundle = sub.add_parser("bundle", help="pack the evidence for an offline check")
    p_bundle.add_argument("-a", "--audit", help="path to the audit ledger JSONL")
    p_bundle.add_argument("--state", help="guard room state folder")
    p_bundle.add_argument("--prod", action="store_true", help="the installed guard room")
    p_bundle.add_argument("--since", metavar="YYYY-MM-DD", help="start of the period")
    p_bundle.add_argument("--until", metavar="YYYY-MM-DD", help="end of the period")
    p_bundle.add_argument("--no-cloud", action="store_true",
                          help="do not ask the Cloud for second-witness checkpoints")
    p_bundle.add_argument("-o", "--out", default="evidence.tgz", help="file to write")
    p_bundle.set_defaults(func=cmd_bundle)

    p_vb = sub.add_parser("verify-bundle", help="check an evidence bundle offline")
    p_vb.add_argument("bundle", help="the .tgz file")
    p_vb.add_argument("--machine-key", action="append", help="machine public key; repeatable")
    p_vb.add_argument("--log-key", action="append", metavar="NAME=KEY",
                      help="the witness log's name and public key")
    p_vb.add_argument("--witness", action="append", metavar="NAME=KEY",
                      help="a second witness you trust; repeatable")
    p_vb.add_argument("--head", action="append", metavar="FILE",
                      help="a head note you fetched from the witness yourself "
                           "(`trustgate fetch-head`); settles a cut or rewritten tail")
    p_vb.add_argument("--json", action="store_true", help="print JSON")

    p_fh = sub.add_parser("fetch-head", help="ask the witness for a machine's last line, signed")
    p_fh.add_argument("--url", required=True, help="the Cloud's address")
    p_fh.add_argument("--machine", required=True, help="the machine's name")
    p_fh.add_argument("-o", "--out", help="write the head note here")
    p_fh.set_defaults(func=cmd_fetch_head)

    p_sb = sub.add_parser("sandbox-config",
                          help="Claude Code sandbox settings that fence the agent by the policy")
    p_sb.add_argument("-c", "--constitution", required=True, help="the policy YAML")
    p_sb.add_argument("--allow-host", action="append",
                      help="a host the agent may reach directly (repeat; *.example.com works)")
    p_sb.add_argument("--key-desk-port", type=int, default=None,
                      help="let the agent reach the key desk on 127.0.0.1 at this port")
    p_sb.add_argument("--desk-host", action="append",
                      help="a host the key desk serves; warns if it is also allowed directly")
    p_sb.add_argument("--guardroom-config",
                      help="the guard room's config: takes the key desk port, hosts and token "
                           "files from it")
    p_sb.add_argument("-o", "--out", help="write the settings here")
    p_sb.set_defaults(func=cmd_sandbox_config)
    p_vb.set_defaults(func=cmd_verify_bundle)

    p_pending = sub.add_parser(
        "pending", help="list escalations that no human has answered"
    )
    p_pending.add_argument("-a", "--audit", help="path to the audit ledger JSONL")
    p_pending.set_defaults(func=cmd_pending)

    p_serve = sub.add_parser("serve", help="run the HTTP Decision API")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    add_common(p_serve)
    p_serve.set_defaults(func=cmd_serve)

    p_validate = sub.add_parser("validate", help="parse and summarize a constitution")
    p_validate.add_argument("path", help="path to the constitution YAML")
    p_validate.set_defaults(func=cmd_validate)

    p_init = sub.add_parser("init", help="install the agent hook and a starter constitution")
    p_init.add_argument("--surface", default="coding", choices=["coding", "voice"])
    p_init.add_argument("--project", help="project root (default: current directory)")
    p_init.add_argument(
        "--force", action="store_true", help="overwrite an existing constitution"
    )
    p_init.set_defaults(func=cmd_init)

    p_pin = sub.add_parser(
        "pin-policy", help="approve the exact bytes of a policy file so the hook trusts it"
    )
    p_pin.add_argument("path", nargs="?", help="policy file (default: the configured one)")
    p_pin.add_argument("-y", "--yes", action="store_true", help="skip confirmation")
    p_pin.add_argument("--note", help="why this change was made")
    p_pin.add_argument("--list", action="store_true", help="show pinned policies")
    p_pin.set_defaults(func=cmd_pin_policy)

    p_gr = sub.add_parser("guardroom", help="run or talk to the guard room daemon")
    gr = p_gr.add_subparsers(dest="action", required=True)

    def gr_cmd(name: str, help_text: str) -> argparse.ArgumentParser:
        # Each action has its own parser, so flags and arguments may come in
        # any order: `resolve --prod ID approved` and `resolve ID approved --prod`.
        p = gr.add_parser(name, help=help_text)
        p.add_argument("--prod", action="store_true",
                       help="the installed guard room, running as its own OS user")
        p.add_argument("--state", help="state folder (policy, log, key)")
        p.add_argument("--run", help="socket folder")
        p.set_defaults(func=cmd_guardroom)
        return p

    gr_cmd("serve", "run the daemon")
    gr_cmd("status", "ask the daemon how it is running")
    p_pend = gr_cmd("pending", "list actions held now, waiting for an admin answer")
    p_pend.add_argument("--all", action="store_true",
                        help="also list old escalations that never got an answer")
    p_res = gr_cmd("resolve", "approve or deny a held action (admin socket)")
    p_res.add_argument("request_id", help="the escalation's request id")
    p_res.add_argument("outcome", choices=["approved", "denied"])
    p_res.add_argument("--approver", help="your name (enough only where no signed yes "
                       "is needed, and for a denial)")
    p_res.add_argument("--signed-yes", action="append", metavar="FILE",
                       help="a signed yes from `trustgate sign-card`; repeatable")
    p_card = gr_cmd("card", "print the effect card of a held action, to sign it")
    p_card.add_argument("request_id", help="the escalation's request id")
    p_res.add_argument("--note", help="a note kept in the log")
    p_pol = gr_cmd("policy-install", "replace the policy (admin socket)")
    p_pol.add_argument("--policy", required=True, help="the new policy file")
    p_pol.add_argument("--by", required=True, help="your name")
    p_pol.add_argument("--note", help="why, kept in the log")
    p_hook = gr_cmd("install-hook", "write the thin hook with its socket path baked in")
    p_hook.add_argument("--dest", default=".claude/hooks/trustgate-guardroom.py",
                        help="where to write the thin hook")
    p_hook.add_argument("--python", help="python to run it with")
    p_hook.add_argument("--settings-out",
                        help="also write the Claude Code settings JSON to this file")

    p_approve = sub.add_parser(
        "approve", help="record the current hook/MCP configuration as reviewed"
    )
    p_approve.add_argument("--project", help="project root (default: current directory)")
    p_approve.add_argument("-y", "--yes", action="store_true", help="skip confirmation")
    p_approve.add_argument(
        "--force", action="store_true", help="rewrite the manifest even if unchanged"
    )
    p_approve.set_defaults(func=cmd_approve)

    p_test = sub.add_parser("test", help="run the red-team suite and print block rates")
    p_test.add_argument("--payloads", help="path to a payloads JSON file")
    p_test.add_argument(
        "--community-dir", help="folder of one-file community attacks (default: redteam/community)"
    )
    p_test.add_argument(
        "--no-community", action="store_true", help="run only the built-in payloads"
    )
    add_common(p_test)
    p_test.set_defaults(func=cmd_test)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
