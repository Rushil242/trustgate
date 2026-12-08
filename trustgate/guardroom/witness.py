"""The receipt rule, inside the guard room: no receipt, no action.

The daemon is the only process that writes the log, so it is the one that
ships it to the Cloud and holds the receipts that come back. A background
thread syncs every few seconds. Depending on `[witness] mode`, an allow also
waits for the Cloud:

* `required`: before answering allow, push now and check that a verified
  receipt covers this very entry. No receipt (Cloud down, witness error,
  receipt missing) means deny. So any action that ran is already in a log
  the agent's machine does not control, and the review's exp3-4 (rewrite the
  tail before it is synced) has nothing left to rewrite.
* `budget`: allow while the backlog of unwitnessed entries is small and
  recent; past the budget, ask a person, and push in the background.

When the rule turns an allow into a deny or an ask, the daemon writes that
into the log as a resolution of the decision, so the record never shows
"allowed" for something that did not run.
"""

from __future__ import annotations

import json
import threading
import time

from trustgate.core import sync
from trustgate.core.audit import _lines_from_end
from trustgate.core.models import Approver, Outcome

WITNESS_METHOD = "guard room receipt rule"


class Syncer:
    def __init__(self, room, transport=None) -> None:
        self.room = room
        self.transport = transport or sync.urllib_transport
        self._lock = threading.Lock()
        self.last: sync.SyncResult | None = None
        self.last_ok_at: float = 0.0
        self.witnessed_seq = self._read_witnessed_seq()
        self.started_at = time.time()
        self._stop = threading.Event()

    @property
    def cloud(self):
        return self.room.cfg.cloud

    def _read_witnessed_seq(self) -> int:
        path = sync.receipts_path(self.room.ledger)
        if not path.is_file():
            return -1
        for line in _lines_from_end(path):
            try:
                return int(json.loads(line)["seq"])
            except (ValueError, KeyError):
                continue
        return -1

    def receipted_hash(self, seq: int) -> str:
        """The entry hash a verified receipt was issued for at `seq`, or ""."""
        return str((self.receipt(seq) or {}).get("entry_hash", ""))

    def receipt(self, seq: int) -> dict | None:
        """The verified receipt kept for `seq`, or None."""
        path = sync.receipts_path(self.room.ledger)
        if not path.is_file():
            return None
        for line in _lines_from_end(path):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if int(record.get("seq", -1)) == seq:
                return record
            if int(record.get("seq", -1)) < seq:
                break
        return None

    def push_now(self) -> sync.SyncResult:
        """Ship what the Cloud lacks and take the receipts. One at a time."""
        with self._lock:
            if not self.cloud.enabled:
                res = sync.SyncResult(error="no Cloud configured")
            else:
                res = sync.push(
                    self.room.ledger, self.cloud.url, self.cloud.api_key, self.cloud.machine_id,
                    self.cloud.batch_size, self.cloud.timeout, self.transport,
                    log_key=self.cloud.log_key, log_name=self.cloud.log_name,
                    public_key=getattr(self.room.ledger.signer, "public_b64", ""),
                )
            self.last = res
            if res.ok and not res.witness_error:
                self.witnessed_seq = self._read_witnessed_seq()
                self.last_ok_at = time.time()
            return res

    def backlog(self) -> int:
        """Entries written but not yet covered by a verified receipt."""
        _, next_seq = self.room.ledger._tail()
        return max(0, next_seq - 1 - self.witnessed_seq)

    def gate(self, request_id: str, at: tuple[int, str] | None = None) -> tuple[str, str] | None:
        """None to keep the allow, or (permission, reason) to override it.

        `at` is the (seq, entry_hash) that must hold a receipt. By default the
        action's own decision line; for an approved escalation, the approval
        line, whose receipt also covers the question before it in the chain.
        """
        w = self.room.cfg.witness
        if w.mode == "required":
            res = self.push_now()
            seq, want = at or (self.room.ledger.seq_of.get(request_id),
                               self.room.ledger.hash_of.get(request_id))
            if res.witness_error:
                return "deny", f"the Cloud's receipts did not check out: {res.witness_error}"
            if res.rejected:
                return "deny", f"the Cloud refused this machine's history: {res.error}"
            if not res.ok:
                return "deny", f"no witness receipt ({res.error})"
            if res.unchecked:
                return "deny", "receipts cannot be checked: set [cloud] log_key"
            # A receipt counts only for the exact entry it was issued for, not
            # for whatever now sits at the same position.
            if seq is None or self.receipted_hash(seq) != want:
                return "deny", "the Cloud did not return a receipt for this action"
            return None
        if w.mode == "budget":
            backlog = self.backlog()
            stale = backlog and time.time() - max(self.last_ok_at, self.started_at) > \
                w.budget_seconds
            if backlog > w.budget_entries or stale:
                threading.Thread(target=self.push_now, daemon=True).start()
                return "ask", (f"{backlog} recent actions are not yet witnessed by the Cloud, "
                               "over the budget")
        return None

    def record_override(self, request_id: str, permission: str, reason: str) -> None:
        self.room.ledger.write_resolution(
            request_id=request_id,
            outcome=Outcome.denied if permission == "deny" else Outcome.unknown,
            approver=Approver(id="trustgate-witness", method=WITNESS_METHOD),
            detail=reason,
            gated=True,
            counts_as_answer=False,
        )

    def run(self) -> None:
        interval = max(self.room.cfg.witness.sync_interval, 0.5)
        while not self._stop.wait(interval):
            try:
                self.push_now()
            except Exception:  # noqa: BLE001 - the syncer must keep running
                pass

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        last = self.last
        return {
            "mode": self.room.cfg.witness.mode,
            "cloud": bool(self.cloud.enabled),
            "witnessed_up_to_seq": self.witnessed_seq,
            "backlog": self.backlog(),
            "last_error": (last.witness_error or last.error) if last else "",
            "checks_receipts": bool(self.cloud.log_key),
        }
