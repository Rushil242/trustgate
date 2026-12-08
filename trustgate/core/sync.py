"""Shipping the local ledger to TrustGate Cloud.

The local ledger proves a record was not *edited*. It cannot prove a record was
not *deleted*: truncate the file and the shorter chain still verifies. A copy
held by someone other than the person being audited closes that gap, because
the cloud already has the lines that went missing and will refuse a history
that disagrees with them.

Sync reads the ledger file rather than hooking the engine, on purpose. The
engine runs on every agent action and must never wait on a network. Reading the
file afterwards means a slow or absent cloud costs the agent nothing: entries
queue up on disk, exactly as they always have, and go out when they can.

Stdlib only (urllib), so the core stays free of HTTP dependencies.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from trustgate.core import checkpoint as cp
from trustgate.core.audit import AuditLedger
from trustgate.core.receipts import (
    DEFAULT_LOG_NAME,
    ReceiptError,
    verify_batch,
    verify_extends,
)

# (method, url, payload or None, headers, timeout) -> (status, parsed body)
Transport = Callable[[str, str, dict | None, dict, float], tuple[int, dict]]


def urllib_transport(
    method: str, url: str, payload: dict | None, headers: dict, timeout: float
) -> tuple[int, dict]:
    """Default transport. Turns every failure into a status code, never raises."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            body = resp.read().decode("utf-8") or "{}"
            return resp.status, json.loads(body)
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8") or "{}")
        except (ValueError, OSError):
            return exc.code, {}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return 0, {"detail": f"could not reach the cloud: {exc}"}


@dataclass
class Cursor:
    """How far this machine has already shipped. Stored next to the ledger.

    Losing it is harmless: the cloud reports where it is up to and sync resumes
    from there. Its only job is to avoid re-sending the whole file every time.
    """

    path: Path
    seq: int = -1
    entry_hash: str = ""

    @classmethod
    def for_ledger(cls, ledger: AuditLedger) -> Cursor:
        path = ledger.path.with_name(ledger.path.name + ".sync-cursor.json")
        cur = cls(path=path)
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                cur.seq = int(data.get("seq", -1))
                cur.entry_hash = str(data.get("entry_hash", ""))
            except (ValueError, OSError):
                pass
        return cur

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps({"seq": self.seq, "entry_hash": self.entry_hash}), encoding="utf-8"
        )


@dataclass
class SyncResult:
    sent: int = 0
    up_to_seq: int = -1
    error: str = ""
    rejected: bool = False
    """The cloud refused this machine's history. Not a network blip: it means
    the local ledger disagrees with lines the cloud already holds."""
    witness_error: str = ""
    """The Cloud's receipts or checkpoints did not check out: it may have
    rewritten or forked its log. Evidence, not a blip; never retried quietly."""
    receipts: int = 0
    unchecked: bool = False
    """Receipts arrived but no Cloud log key is configured to check them."""

    @property
    def ok(self) -> bool:
        return not self.error


def push(
    ledger: AuditLedger,
    url: str,
    api_key: str,
    machine: str,
    batch_size: int = 200,
    timeout: float = 5.0,
    transport: Transport = urllib_transport,
    _resynced: bool = False,
    log_key: str = "",
    log_name: str = DEFAULT_LOG_NAME,
    public_key: str = "",
) -> SyncResult:
    """Send every entry the cloud does not have yet. Never raises."""
    result = SyncResult()
    cursor = Cursor.for_ledger(ledger)
    result.up_to_seq = cursor.seq

    try:
        entries = ledger.read_all()
    except (OSError, ValueError) as exc:
        result.error = f"could not read the ledger: {exc}"
        return result

    if cursor.seq >= 0 and cursor.entry_hash:
        # The Cloud already confirmed the line at cursor.seq. If the local
        # ledger no longer holds that exact line, it was rewritten here.
        here = next((e for e in entries if int(e.get("seq", -1)) == cursor.seq), None)
        if here is None or here.get("entry_hash") != cursor.entry_hash:
            result.error = (f"the local ledger no longer holds the entry the Cloud confirmed at "
                            f"seq {cursor.seq}: it was rewritten or truncated on this machine")
            result.rejected = True
            return result

    pending = [e for e in entries if int(e.get("seq", -1)) > cursor.seq]
    if not pending:
        return result

    headers = {"Authorization": f"Bearer {api_key}"}
    endpoint = url.rstrip("/") + "/v1/ingest"

    for start in range(0, len(pending), max(batch_size, 1)):
        batch = pending[start : start + batch_size]
        payload = {"machine": machine, "entries": batch}
        if public_key:
            # The machine's own signing key, so the Cloud can check that every
            # signed line really came from this machine.
            payload["public_key"] = public_key
        previous = last_checkpoint(ledger) if log_key else ""
        if previous:
            # Ask for the consistency proof in the same reply (one round trip,
            # not two). It is checked below exactly as if fetched on its own.
            payload["since_size"] = cp.Checkpoint.parse(cp.split_note(previous)[0]).size
        status, body = transport("POST", endpoint, payload, headers, timeout)

        if status == 200:
            cursor.seq = int(body.get("last_seq", batch[-1]["seq"]))
            cursor.entry_hash = str(body.get("last_hash", batch[-1].get("entry_hash", "")))
            cursor.save()
            result.sent += int(body.get("accepted", len(batch)))
            result.up_to_seq = cursor.seq
            try:
                taken = take_receipts(ledger, body, batch, machine, url, headers, timeout,
                                      transport, log_key, log_name)
            except ReceiptError as exc:
                result.witness_error = str(exc)
                result.error = f"witness check failed: {exc}"
                return result
            if taken is None:
                result.unchecked = result.unchecked or "receipts" in body
            else:
                result.receipts += taken
            continue

        expected = body.get("expected_seq")
        if status == 409 and expected is not None and not _resynced and not body.get("rewritten"):
            # The cloud is somewhere other than our cursor thinks: usually a
            # lost cursor file or a lost response. Move to where it is, once.
            cursor.seq = int(expected) - 1
            cursor.entry_hash = str(body.get("last_hash", ""))
            cursor.save()
            again = push(
                ledger, url, api_key, machine, batch_size, timeout, transport, _resynced=True,
                log_key=log_key, log_name=log_name, public_key=public_key,
            )
            again.sent += result.sent
            return again

        result.error = str(body.get("detail") or f"cloud returned HTTP {status}")
        result.rejected = status == 409
        return result

    return result


def receipts_path(ledger: AuditLedger) -> Path:
    return ledger.path.with_name(ledger.path.name + ".receipts.jsonl")


def consistency_path(ledger: AuditLedger) -> Path:
    return ledger.path.with_name(ledger.path.name + ".consistency.jsonl")


def witness_state_path(ledger: AuditLedger) -> Path:
    return ledger.path.with_name(ledger.path.name + ".witness.json")


def last_checkpoint(ledger: AuditLedger) -> str:
    """The last signed checkpoint this machine verified, or ""."""
    try:
        return str(json.loads(witness_state_path(ledger).read_text())["checkpoint"])
    except (OSError, ValueError, KeyError):
        return ""


def take_receipts(ledger, body, batch, machine, url, headers, timeout, transport,
                  log_key, log_name) -> int | None:
    """Check and keep the receipts for one accepted batch. Returns how many.

    None when there is nothing to check with (no key configured, or a Cloud
    that sends no receipts). Raises ReceiptError when anything fails: a bad
    signature, a proof that does not place the entry, or a checkpoint that
    does not extend the last one this machine saw.
    """
    if "checkpoint" not in body or not log_key:
        return None
    import base64

    public = base64.b64decode(log_key)
    verified = verify_batch(body, batch, machine, log_name, public)

    previous = last_checkpoint(ledger)
    if previous:
        old = cp.open_checkpoint(previous, {log_name: public}, need={log_name})
        new = verified.checkpoint
        proof: list[str] = []
        sent = body.get("consistency") or {}
        if new.size > old.size and sent.get("old") == old.size and sent.get("new") == new.size:
            proof = [str(p) for p in sent.get("proof", [])]
        elif new.size > old.size:
            status, reply = transport(
                "GET", f"{url.rstrip('/')}/v1/log/consistency?old={old.size}&new={new.size}",
                None, headers, timeout)
            if status != 200:
                raise ReceiptError(f"the Cloud gave no consistency proof (HTTP {status})")
            proof = list(reply.get("proof", []))
        verify_extends(old, new, proof)
        if new.size > old.size:
            # Kept so a bundle can show, offline, that every checkpoint this
            # machine was given extends the one before it.
            with consistency_path(ledger).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"old": previous, "new": verified.note, "proof": proof},
                                    sort_keys=True) + "\n")

    with receipts_path(ledger).open("a", encoding="utf-8") as fh:
        for record in verified.receipts:
            fh.write(json.dumps({**record, "machine": machine, "checkpoint": verified.note},
                                sort_keys=True) + "\n")
    tmp = witness_state_path(ledger).with_suffix(".tmp")
    tmp.write_text(json.dumps({"checkpoint": verified.note}), encoding="utf-8")
    tmp.replace(witness_state_path(ledger))
    return len(verified.receipts)


class CloudResolutions:
    """Asks the cloud whether a reviewer has answered an escalation.

    Shaped like the part of `AuditLedger` that `wait_for_decision` uses, so the
    wait can poll a fleet-wide inbox instead of a local file without the wait
    itself knowing the difference. Every network failure reads as "no answer
    yet", which keeps waiting, and a wait that never gets an answer expires
    into a refusal. Nothing here can turn an outage into an approval.
    """

    def __init__(self, cfg_cloud, ledger: AuditLedger, transport: Transport = urllib_transport):
        self.cloud = cfg_cloud
        self.ledger = ledger
        self.transport = transport
        self.uploaded = False

    def _ensure_uploaded(self) -> None:
        # A reviewer cannot answer an escalation the cloud has never seen.
        if self.uploaded:
            return
        res = push(
            self.ledger,
            self.cloud.url,
            self.cloud.api_key,
            self.cloud.machine_id,
            self.cloud.batch_size,
            self.cloud.timeout,
            self.transport,
            log_key=self.cloud.log_key,
            log_name=self.cloud.log_name,
        )
        self.uploaded = res.ok

    def find_resolution(self, request_id: str) -> dict[str, Any] | None:
        """The Cloud's answer, and only the Cloud's.

        The local ledger is deliberately not consulted. Any process on this
        machine, including the agent being gated, can append a line to that
        file, so a "resolution" found there is a claim by the audited party,
        not an answer from a reviewer. In fleet mode the reviewer is in the
        Cloud, so the Cloud is the only place an answer can come from.
        """
        self._ensure_uploaded()
        url = f"{self.cloud.url.rstrip('/')}/v1/escalations/{request_id}/resolution"
        status, body = self.transport(
            "GET", url, None, {"Authorization": f"Bearer {self.cloud.api_key}"},
            self.cloud.timeout,
        )
        if status != 200 or not body.get("outcome"):
            return None

        return {
            "kind": "resolution",
            "request_id": request_id,
            "outcome": body.get("outcome"),
            "approver": {
                "id": body.get("approver", ""),
                "method": "cloud console: a named reviewer answered while the agent waited",
            },
            "detail": body.get("note", ""),
            "gated": True,
            "signed_yes": list(body.get("signed_yes") or []),
            "_from_cloud": True,
        }

    def write_resolution(self, *args, **kwargs):
        return self.ledger.write_resolution(*args, **kwargs)
