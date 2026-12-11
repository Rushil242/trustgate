"""`trustgated`: the gate as a long-lived process that owns its own files.

    trustgate guardroom serve --state DIR --run DIR

What lives in the state folder (mode 0700, owned by the daemon's user):

    policy.yaml     the only policy the daemon uses; changed via admin.sock
    audit.jsonl     the ledger; this process is its only writer
    machine.key     the signing key (Part 1B)

What lives in the run folder:

    agent.sock      0666: decide, observe, status
    admin.sock      0600: resolve, policy-install, plus everything above

Run as your own user this is "dev mode": the same code, but the agent's user
can still reach the files, and every entry says `protection_level: 0`. Run as
a separate user (`_trustgate`) the operating system keeps the agent out, and
entries from other users' calls say `protection_level: 1`. The level is worked
out per call from the kernel's answer about the caller, not from config.
"""

from __future__ import annotations

import json
import os
import shutil
import socketserver
import threading
from pathlib import Path
from typing import Any

from trustgate.adapters.coding import claude_code_hook as hook_mod
from trustgate.adapters.coding import resolution_hook
from trustgate.core import replay
from trustgate.core.audit import AuditLedger
from trustgate.core.config import Config
from trustgate.core.constitution import Constitution
from trustgate.core.engine import Engine
from trustgate.guardroom.peer import peer_uid

MAX_REQUEST_BYTES = 2 * 1024 * 1024
AGENT_OPS = frozenset({"decide", "observe", "status", "pending"})
ADMIN_OPS = AGENT_OPS | {"resolve", "policy-install"}


ADMIN_METHOD = "guard room admin socket"


class IndexedLedger(AuditLedger):
    """The daemon's ledger: one writer, and answers found in memory.

    `find_resolution` reads an index, never the file. Only two kinds of line
    can answer a waiting action: an approval given on the admin socket, and an
    expiry written by the wait itself. A line someone else appended to the
    file is not an answer, and neither is a resolution recorded from an
    `observe` event, because anyone who can reach agent.sock can send one.
    """

    def __init__(self, path: str | Path, signer=None) -> None:
        super().__init__(path, signer=signer)
        self._answers: dict[str, dict] = {}
        self.escalations: set[str] = set()
        self.seq_of: dict[str, int] = {}
        self.hash_of: dict[str, str] = {}
        """Request id -> seq of its decision, for the receipt rule."""
        self.cards: dict[str, tuple[dict, str]] = {}
        """Request id -> (effect card, its hash), for escalations that need a signed yes."""
        self.answer_at: dict[str, tuple[int, str]] = {}
        """Request id -> (seq, hash) of its latest resolution line, for the receipt rule."""
        check = self.verify()
        self.chain_ok_at_start = bool(check.ok)
        if check.ok:
            for entry in self.read_all():
                if entry.get("effect") == "escalate":
                    self.escalations.add(entry.get("request_id", ""))
                    if entry.get("card"):
                        self.cards[entry.get("request_id", "")] = (
                            entry["card"], entry.get("card_digest", ""))
                method = str((entry.get("approver") or {}).get("method", ""))
                if entry.get("kind") == "resolution" and method.startswith(ADMIN_METHOD):
                    self._answers[entry.get("request_id", "")] = entry

    def write(self, req, dec, *args, **kwargs):
        entry = super().write(req, dec, *args, **kwargs)
        self.seq_of[entry.request_id] = entry.seq
        self.hash_of[entry.request_id] = entry.entry_hash
        if dec.effect.value == "escalate":
            self.escalations.add(entry.request_id)
            if entry.card:
                self.cards[entry.request_id] = (entry.card, entry.card_digest)
        return entry

    def write_resolution(self, *args, counts_as_answer: bool = True, **kwargs):
        entry = super().write_resolution(*args, **kwargs)
        self.answer_at[entry.request_id] = (entry.seq, entry.entry_hash)
        if counts_as_answer:
            self._answers[entry.request_id] = entry.model_dump(mode="json")
        return entry

    def find_resolution(self, request_id: str) -> dict | None:
        return self._answers.get(request_id)


class _RecordOnly:
    """The ledger as `observe` sees it: it can record, but never answer."""

    def __init__(self, ledger: IndexedLedger) -> None:
        self._ledger = ledger

    def write_resolution(self, *args, **kwargs):
        return self._ledger.write_resolution(*args, counts_as_answer=False, **kwargs)

    def __getattr__(self, name):
        return getattr(self._ledger, name)


class _EitherAnswers:
    """The admin socket's answer if there is one, else the Cloud's.

    Both are real answers in the guard room: the first comes only from root on
    admin.sock and is kept in the daemon's memory (never read back from the
    file), the second from a reviewer in the Cloud. Without this, a local
    `sudo ... resolve` on a machine in fleet mode was never seen and the action
    simply expired.
    """

    def __init__(self, local, cloud) -> None:
        self.local, self.cloud = local, cloud

    def find_resolution(self, request_id: str):
        return self.local.find_resolution(request_id) or self.cloud.find_resolution(request_id)

    def write_resolution(self, *args, **kwargs):
        return self.cloud.write_resolution(*args, **kwargs)


class _SignedAnswers:
    """Answers for an escalation that needs a signed yes.

    A denial passes through. An approval from the Cloud counts only if its
    signatures check against this action's card and the policy's keys; one
    that does not is not an answer, so the wait goes on and, unanswered,
    expires into a refusal. Approvals on the admin socket were checked when
    they were given.
    """

    def __init__(self, source, room) -> None:
        self.source, self.room = source, room

    def find_resolution(self, request_id: str):
        answer = self.source.find_resolution(request_id)
        if answer is None or answer.get("outcome") != "approved" or \
                not answer.get("_from_cloud"):
            return answer
        yeses = list(answer.get("signed_yes") or [])
        verdict = self.room.check_signed(request_id, yeses)
        if not verdict.ok:
            return None
        made = self.room.signed_resolution(request_id, yeses, verdict,
                                           "given in TrustGate Cloud while the agent waited")
        return {**answer, **made}

    def write_resolution(self, *args, **kwargs):
        return self.source.write_resolution(*args, **kwargs)


class GuardRoom:
    """Everything the daemon decides. Sockets are a thin layer on top."""

    def __init__(self, state_dir: str | Path, config: Config | None = None,
                 transport=None) -> None:
        self.state = Path(state_dir)
        self.state.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state, 0o700)
        self.uid = os.geteuid()
        self.cfg = config or Config()
        self.policy_path = self.state / "policy.yaml"
        if not self.policy_path.exists():
            starter = Path(hook_mod.__file__).resolve().parents[2] / "policies"
            shutil.copyfile(starter / "starter.coding.yaml", self.policy_path)
            os.chmod(self.policy_path, 0o600)
        self.cfg.constitution_path = str(self.policy_path)
        self.cfg.audit_path = str(self.state / "audit.jsonl")
        self.ledger = IndexedLedger(self.cfg.audit_path, signer=self._signer())
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self.engine = self._build_engine()
        self.waiting: set[str] = set()
        """Request ids a remote-mode decision is holding right now."""
        if self.ledger.signer is None:
            import sys

            print("trustgated: WARNING: no signing key (install trustgate[guardroom]); "
                  "log entries will not be signed", file=sys.stderr)
        self._record_policy_at_start()
        self._keep_policy(self.policy_path.read_text(encoding="utf-8"))  # as the engine reads it
        key_file = self.state / "cloud.key"
        if self.cfg.cloud.url and not self.cfg.cloud.api_key and key_file.is_file():
            self.cfg.cloud.api_key = key_file.read_text(encoding="utf-8").strip()
        from trustgate.guardroom.witness import Syncer

        self.syncer = Syncer(self, transport)
        self.transport = transport
        """For tests: how the Cloud is reached. None means real HTTP."""

    # -- building ---------------------------------------------------------

    def _signer(self):
        """The machine key, made on first start. None if `cryptography` is missing."""
        try:
            from trustgate.core.signing import Signer

            return Signer.load_or_create(self.state / "machine.key")
        except RuntimeError:
            return None

    def _build_engine(self) -> Engine:
        constitution = Constitution.from_file(self.policy_path)
        judge = None
        if self.cfg.judge.active:
            from trustgate.core.guards.constitution_llm import ConstitutionGuard
            from trustgate.core.llm import build_llm

            judge = ConstitutionGuard(constitution, build_llm(self.cfg.judge))
        # The daemon's own policy file is trusted by where it lives: only the
        # admin socket can change it. Pins are for the in-project hook.
        return Engine(constitution=constitution, audit=self.ledger, judge=judge)

    def _record_policy_at_start(self) -> None:
        """Make the log say which policy is in force from now on.

        If the file differs from the last recorded change, it was installed
        for the first time or edited while the daemon was not running. Either
        way the log gets a line, so the change is never silent.
        """
        current, last = self.engine.c.digest, self.ledger.last_policy_digest()
        if current != last:
            self.ledger.write_policy_change(
                last, current, by="(found at daemon start)", os_uid=self.uid,
                note="first start" if not last else
                "policy file differs from the last recorded change; edited while stopped",
            )

    # -- heartbeat ----------------------------------------------------------

    def beat(self, note: str = "") -> None:
        """Write one signed `alive` entry. Readers list the gaps between them."""
        every = self.cfg.witness.heartbeat_seconds
        if every > 0:
            self.ledger.write_alive(max(1, round(every)), self.engine.c.digest, note)

    def heartbeat_loop(self) -> None:
        every = max(self.cfg.witness.heartbeat_seconds, 1.0)
        while not self._stopping.wait(every):
            try:
                self.beat()
            except Exception:  # noqa: BLE001 - a full disk must not kill the daemon
                pass

    def stop(self) -> None:
        self._stopping.set()
        self.syncer.stop()

    # -- what a stranger needs to replay a decision ---------------------------

    MAX_KEPT_REQUEST = 256 * 1024

    def _keep_policy(self, text: str | bytes) -> None:
        """Keep every policy ever in force, by hash, so old decisions can be replayed."""
        from trustgate.core.constitution import policy_digest

        folder = self.state / "policies"
        folder.mkdir(mode=0o700, exist_ok=True)
        path = folder / (policy_digest(text).removeprefix("sha256:") + ".yaml")
        if not path.exists():
            data = text.encode("utf-8") if isinstance(text, str) else text
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)

    def _keep_request(self, request_id: str, record: dict) -> None:
        """Keep the full request, privately. It may hold file contents or secrets."""
        data = replay.canonical(record)
        if len(data) > self.MAX_KEPT_REQUEST or "/" in request_id or not request_id:
            return
        folder = self.state / "requests"
        folder.mkdir(mode=0o700, exist_ok=True)
        try:
            fd = os.open(folder / f"{request_id}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
        except FileExistsError:
            return
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)

    def protection_level(self, caller_uid: int | None) -> int:
        """1 when the caller is a different OS user than the daemon, else 0."""
        return 1 if caller_uid is not None and caller_uid != self.uid else 0

    # -- operations ---------------------------------------------------------

    def handle(self, request: dict, caller_uid: int | None, admin: bool) -> dict:
        op = request.get("op")
        allowed = ADMIN_OPS if admin else AGENT_OPS
        if op not in allowed:
            return {"ok": False, "error": f"operation {op!r} is not allowed on this socket"}
        # Set by the socket, never by the client: which socket the call came in on.
        request = {**request, "_admin": admin}
        try:
            return getattr(self, "op_" + op.replace("-", "_"))(request, caller_uid)
        except Exception as exc:  # noqa: BLE001 - the daemon must keep running
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def op_pending(self, request: dict, caller_uid: int | None) -> dict:
        """Actions held right now, waiting for an answer on the admin socket.

        With `all`, also escalations that never got any recorded answer. In
        local approval mode those were shown to the person as Claude Code's
        own prompt; when the person says no there, Claude Code sends no event,
        so they stay unanswered in the log although nothing is waiting.

        On agent.sock each caller sees only its own actions. Knowing an id
        lets nobody approve it; only admin.sock can.
        """
        show_all = bool(request.get("all"))
        me = f"unix:{caller_uid}"
        answered = set(self.ledger._answers)
        items = []
        for entry in self.ledger.open_escalations():
            rid = entry.get("request_id", "")
            if rid in answered or (not show_all and rid not in self.waiting):
                continue
            caller = (entry.get("principal") or {}).get("id", "")
            if not request.get("_admin") and caller != me:
                continue
            reasons = entry.get("reasons") or []
            items.append({
                "request_id": rid,
                "ts_ms": entry.get("ts_ms"),
                "ts": entry.get("ts"),
                "action": entry.get("action_redacted", ""),
                "rule": reasons[0].get("rule_id", "") if reasons else "",
                "caller": caller,
                "waiting_now": rid in self.waiting,
                "card": entry.get("card"),
                "card_digest": entry.get("card_digest", ""),
            })
        return {"ok": True, "pending": items}

    def op_status(self, request: dict, caller_uid: int | None) -> dict:
        return {
            "ok": True,
            "policy_digest": self.engine.c.digest,
            "policy_name": self.engine.c.metadata.name,
            "daemon_uid": self.uid,
            "caller_uid": caller_uid,
            "protection_level": self.protection_level(caller_uid),
            "chain_ok_at_start": self.ledger.chain_ok_at_start,
            "signing": self.ledger.signer is not None,
            "key_id": getattr(self.ledger.signer, "key_id", ""),
            "public_key": getattr(self.ledger.signer, "public_b64", ""),
            "witness": self.syncer.status(),
        }

    def op_decide(self, request: dict, caller_uid: int | None) -> dict:
        payload = request.get("payload")
        if not isinstance(payload, dict):
            return {"ok": True, "response": hook_mod._fail_safe("invalid hook payload")}
        try:
            req = hook_mod.to_action_request(payload)
        except Exception as exc:  # noqa: BLE001
            return {"ok": True, "response": hook_mod._fail_safe(f"bad tool call: {exc}")}
        req.principal.id = f"unix:{caller_uid}" if caller_uid is not None else "unix:unknown"
        return self.decide_request(req, caller_uid)

    def decide_request(self, req, caller_uid: int | None) -> dict:
        """Decide one action, hold it for a person or a receipt as needed.

        The hook comes here through op_decide; the key desk calls it directly
        with a request it built, so it knows the request id it is waiting on.
        """
        record = replay.record_for(req, self.engine.c.source)
        base = {"protection_level": self.protection_level(caller_uid),
                "request_digest": replay.request_digest(record)}
        decision = self.engine.decide(req, stamps=lambda r, d: {**base, **self._card(r, d)})
        self._keep_request(req.request_id, record)
        signed = decision.request_id in self.ledger.cards
        if decision.effect.value == "escalate" and (self.cfg.approval.is_remote or signed):
            # A signed-yes escalation is always held here, whatever the approval
            # mode: Claude Code's own prompt cannot carry a signature, so it is
            # never asked to decide one.
            source = self.ledger
            if self.cfg.cloud.enabled:
                from trustgate.core.sync import CloudResolutions

                source = _EitherAnswers(self.ledger,
                                        CloudResolutions(self.cfg.cloud, self.ledger,
                                                         **({"transport": self.transport}
                                                            if self.transport else {})))
            if signed:
                source = _SignedAnswers(source, self)
            self.waiting.add(decision.request_id)
            try:
                response = hook_mod._await_remote_decision(decision, self.cfg, source=source)
            finally:
                self.waiting.discard(decision.request_id)
            permission = response.get("hookSpecificOutput", {}).get("permissionDecision")
            if permission == "allow" and self.cfg.witness.active:
                # An approved action follows the receipt rule too: the question
                # and its approval must be witnessed before the action runs.
                rid = decision.request_id
                override = self.syncer.gate(rid, at=self.ledger.answer_at.get(rid))
                if override is not None:
                    permission, reason = override
                    self.syncer.record_override(rid, permission, reason)
                    return {"ok": True, "response": hook_mod._response(
                        permission, f"TrustGate: approved, but no receipt, no action. {reason}.")}
            return {"ok": True, "response": response}
        if decision.effect.value == "allow" and self.cfg.witness.active:
            override = self.syncer.gate(decision.request_id)
            if override is not None:
                permission, reason = override
                self.syncer.record_override(decision.request_id, permission, reason)
                return {"ok": True, "response": hook_mod._response(
                    permission, f"TrustGate: no receipt, no action. {reason}.")}
        return {"ok": True, "response": hook_mod.to_hook_response(decision)}

    def op_observe(self, request: dict, caller_uid: int | None) -> dict:
        payload = request.get("payload")
        if isinstance(payload, dict):
            resolution_hook.record(payload, ledger=_RecordOnly(self.ledger))
        return {"ok": True}

    def op_resolve(self, request: dict, caller_uid: int | None) -> dict:
        from trustgate.core.models import Approver, Outcome

        request_id = str(request.get("request_id", ""))
        outcome = Outcome(request.get("outcome", ""))
        if outcome not in (Outcome.approved, Outcome.denied):
            return {"ok": False, "error": "outcome must be approved or denied"}
        if request_id not in self.ledger.escalations:
            return {"ok": False, "error": "no escalation with that request id"}
        if self.ledger.find_resolution(request_id) is not None:
            return {"ok": False, "error": "this escalation has already been answered"}
        if request_id in self.ledger.cards and outcome is Outcome.approved:
            return self._resolve_signed(request_id, request, caller_uid)
        name = str(request.get("approver", "")).strip()
        if not name:
            return {"ok": False, "error": "an approval must name the person giving it"}
        entry = self.ledger.write_resolution(
            request_id=request_id,
            outcome=outcome,
            approver=Approver(
                id=name,
                method=f"{ADMIN_METHOD}, OS user unix:{caller_uid}",
            ),
            detail=str(request.get("note", "")),
            gated=True,
        )
        return {"ok": True, "entry": entry.model_dump(mode="json")}

    # -- signed yes -----------------------------------------------------------

    def _card(self, req, decision) -> dict:
        """The effect card stamped on an escalation, when the policy lists approvers."""
        import time

        from trustgate.core import signed_yes
        from trustgate.core.audit import action_digest
        from trustgate.core.guards.secret import redact

        if decision.effect.value != "escalate":
            return {}
        need = signed_yes.requirement(self.engine.c, decision.reasons)
        if need is None:
            return {}
        approvers, n = need
        card = signed_yes.build_card(
            machine=getattr(self.ledger.signer, "key_id", "") or "unsigned",
            request_id=req.request_id,
            tool=req.action.tool,
            summary=redact(req.action.raw or str(req.action.params)),
            action_digest=action_digest(req),
            rules=[r.rule_id for r in decision.reasons],
            policy_digest=self.engine.c.digest,
            created_ms=int(time.time() * 1000),
            ttl_ms=int(self.cfg.approval.timeout * 1000),
            approvers=approvers,
            need=n,
        )
        return {"card": card, "card_digest": signed_yes.card_digest(card)}

    def _approvers_for(self, policy_digest: str) -> dict:
        from trustgate.core.constitution import Constitution

        if policy_digest == self.engine.c.digest:
            return self.engine.c.approvers
        kept = self.state / "policies" / (policy_digest.removeprefix("sha256:") + ".yaml")
        if not kept.is_file():
            return {}
        return Constitution.from_yaml(kept.read_text(encoding="utf-8")).approvers

    def check_signed(self, request_id: str, yeses: list[dict]):
        import time

        from trustgate.core import signed_yes

        card, digest = self.ledger.cards[request_id]
        return signed_yes.check_approval(card, digest, yeses,
                                         self._approvers_for(card.get("policy_digest", "")),
                                         int(time.time() * 1000))

    def signed_resolution(self, request_id: str, yeses: list[dict], verdict, via: str) -> dict:
        """What gets written for an approval that passed every check."""
        names = "+".join(s["name"] for s in verdict.signers)
        keys = ", ".join(f"{s['name']} {s['type']} key {s['key_id']}" for s in verdict.signers)
        return {
            "approver": {"id": names, "method": f"signed yes ({keys}); {via}"},
            "approval": {"card_digest": self.ledger.cards[request_id][1], "yes": yeses},
        }

    def _resolve_signed(self, request_id: str, request: dict, caller_uid) -> dict:
        from trustgate.core.models import Approver, Outcome

        yeses = request.get("signed_yes")
        if not isinstance(yeses, list) or not yeses:
            return {"ok": False, "error": "this action needs a signed yes: a name is not "
                                          "enough (sign its card, then pass --signed-yes)"}
        verdict = self.check_signed(request_id, yeses)
        if not verdict.ok:
            return {"ok": False, "error": "signed yes refused: " + "; ".join(verdict.problems)}
        made = self.signed_resolution(request_id, yeses, verdict,
                                      f"sent on the admin socket by unix:{caller_uid}")
        entry = self.ledger.write_resolution(
            request_id=request_id, outcome=Outcome.approved,
            approver=Approver(**made["approver"]), detail=str(request.get("note", "")),
            gated=True, approval=made["approval"],
        )
        return {"ok": True, "entry": entry.model_dump(mode="json")}

    def op_policy_install(self, request: dict, caller_uid: int | None) -> dict:
        """Replace the policy. Admin socket only. Recorded with who did it."""
        text = request.get("policy_text")
        by = str(request.get("by", "")).strip()
        if not isinstance(text, str) or not text.strip():
            return {"ok": False, "error": "policy_text is required"}
        if not by:
            return {"ok": False, "error": "a policy change must name the person making it"}
        try:
            new = Constitution.from_yaml(text, source="policy-install")
        except Exception as exc:  # noqa: BLE001 - ConstitutionError and friends
            return {"ok": False, "error": f"policy not installed: {exc}"}
        with self._lock:
            old = self.engine.c.digest
            if new.digest == old:
                return {"ok": True, "unchanged": True, "digest": old}
            tmp = self.policy_path.with_name("policy.yaml.new")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp, self.policy_path)
            self.engine = self._build_engine()
            self._keep_policy(text)
            entry = self.ledger.write_policy_change(
                old, self.engine.c.digest, by=by, os_uid=caller_uid,
                note=str(request.get("note", "")),
            )
        return {"ok": True, "old_digest": old, "new_digest": self.engine.c.digest,
                "seq": entry.seq}


# -- sockets ----------------------------------------------------------------


class _Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        line = self.rfile.readline(MAX_REQUEST_BYTES + 1)
        if len(line) > MAX_REQUEST_BYTES:
            reply = {"ok": False, "error": "request too large"}
        else:
            try:
                request = json.loads(line)
                if not isinstance(request, dict):
                    raise ValueError("request must be a JSON object")
            except ValueError as exc:
                reply = {"ok": False, "error": f"bad request: {exc}"}
            else:
                reply = self.server.room.handle(
                    request, peer_uid(self.connection), self.server.admin
                )
        self.wfile.write(json.dumps(reply).encode("utf-8") + b"\n")


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    # The default queue is 5 pending connections. Claude Code runs tool calls
    # in parallel, and a refused connection means the hook falls back to deny.
    request_queue_size = 256

    def __init__(self, path: Path, room: GuardRoom, admin: bool, mode: int) -> None:
        if path.exists() or path.is_symlink():
            path.unlink()
        old = os.umask(0o177)  # never exists, even briefly, with wider access
        try:
            super().__init__(str(path), _Handler)
        finally:
            os.umask(old)
        os.chmod(path, mode)
        self.room, self.admin = room, admin


def serve(state_dir: str | Path, run_dir: str | Path, config: Config | None = None,
          ready: threading.Event | None = None, transport=None) -> tuple[_Server, _Server]:
    """Start both sockets, the heartbeat, and the syncer if a Cloud is set."""
    room = GuardRoom(state_dir, config, transport=transport)
    room.beat("start")
    if room.cfg.witness.heartbeat_seconds > 0:
        threading.Thread(target=room.heartbeat_loop, daemon=True).start()
    if room.cfg.cloud.enabled:
        threading.Thread(target=room.syncer.run, daemon=True).start()
    run = Path(run_dir)
    run.mkdir(parents=True, exist_ok=True)
    os.chmod(run, 0o755)
    agent = _Server(run / "agent.sock", room, admin=False, mode=0o666)
    admin = _Server(run / "admin.sock", room, admin=True, mode=0o600)
    for server in (agent, admin):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    if room.cfg.keydesk.port and room.cfg.keydesk.routes:
        from trustgate.guardroom.keydesk import KeyDesk, make_server

        room.keydesk = make_server(KeyDesk(room), room.cfg.keydesk.port)
        threading.Thread(target=room.keydesk.serve_forever, daemon=True).start()
    if ready is not None:
        ready.set()
    return agent, admin


def request(socket_path: str | Path, message: dict[str, Any], timeout: float = 30.0) -> dict:
    """Send one request to a guard room socket. For the CLI and tests."""
    import socket

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(str(socket_path))
        conn.sendall(json.dumps(message).encode("utf-8") + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data or b"{}")
