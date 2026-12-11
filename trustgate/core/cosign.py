"""A second witness: co-sign the Cloud's checkpoint only if it only grew.

TrustGate Cloud signs checkpoints of each tenant's log. Machines check that
every new checkpoint extends the one before, so the Cloud cannot quietly
rewrite what a machine has seen. But a Cloud working with an operator could
show the machines one log and an auditor another (a "split view").

A second witness closes that. It is a small program run by someone other than
the Cloud, usually the customer's own reviewer. It fetches the latest
checkpoint, checks that it extends the last checkpoint it co-signed (a
consistency proof), and only then adds its own signature line. It never signs
two different trees of the same size, and never a smaller one. A reader who
trusts this witness accepts a checkpoint only with its signature on it, so a
forked log can no longer pass as the real one.

State is one small JSON file per log: the last note this witness signed.
When the Cloud offers a checkpoint that does not extend it, the witness
refuses, keeps both signed notes as evidence, and exits non-zero.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from pathlib import Path

from trustgate.core import checkpoint as cp
from trustgate.core.receipts import DEFAULT_LOG_NAME, ReceiptError, verify_extends


class ForkError(ReceiptError):
    """The log offered does not extend the one this witness signed before."""


@dataclass
class CosignResult:
    note: str = ""
    """The checkpoint with this witness's signature added."""
    size: int = 0
    unchanged: bool = False
    error: str = ""
    fork: bool = False
    evidence: str = ""
    """Path of the saved pair of conflicting notes, when `fork`."""


class Cosigner:
    def __init__(self, state_dir: str | Path, name: str, log_public_b64: str,
                 log_name: str = DEFAULT_LOG_NAME) -> None:
        from trustgate.core.signing import Signer

        cp._check_name(name)
        self.state = Path(state_dir)
        self.state.mkdir(parents=True, exist_ok=True)
        self.name = name
        self.log_name = log_name
        self.log_public = base64.b64decode(log_public_b64, validate=True)
        self.signer = Signer.load_or_create(self.state / "witness.key")

    @property
    def public_b64(self) -> str:
        return self.signer.public_b64

    def _state_file(self, origin: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in origin)
        return self.state / f"last-{safe}.json"

    def last_note(self, origin: str) -> str:
        try:
            return str(json.loads(self._state_file(origin).read_text())["note"])
        except (OSError, ValueError, KeyError):
            return ""

    def cosign(self, note: str, consistency) -> CosignResult:
        """Co-sign `note` if it extends what this witness signed before.

        `consistency(old_size, new_size)` returns the proof (base64 list) from
        the log. It is only asked for when the tree grew.
        """
        try:
            new = cp.open_checkpoint(note, {self.log_name: self.log_public}, need={self.log_name})
        except ValueError as exc:
            return CosignResult(error=f"checkpoint not signed by the log: {exc}")
        if not new.origin.startswith(self.log_name + "/"):
            return CosignResult(error=f"checkpoint is for another log: {new.origin}")

        previous = self.last_note(new.origin)
        if previous:
            old = cp.open_checkpoint(previous, {self.log_name: self.log_public},
                                     need={self.log_name})
            try:
                if new.size == old.size:
                    if new.root != old.root:
                        raise ForkError(f"two different trees of size {new.size}")
                    return CosignResult(note=previous, size=old.size, unchanged=True)
                proof = consistency(old.size, new.size) if new.size > old.size else []
                verify_extends(old, new, proof)
            except ReceiptError as exc:
                path = self._keep_evidence(previous, note, str(exc))
                return CosignResult(error=str(exc), fork=True, evidence=str(path))

        cosigned = cp.add_signature(note, self.name, self.signer)
        tmp = self._state_file(new.origin).with_suffix(".tmp")
        tmp.write_text(json.dumps({"note": cosigned, "size": new.size}), encoding="utf-8")
        tmp.replace(self._state_file(new.origin))
        return CosignResult(note=cosigned, size=new.size)

    def _keep_evidence(self, old_note: str, new_note: str, why: str) -> Path:
        path = self.state / f"fork-{int(time.time() * 1000)}.json"
        path.write_text(json.dumps({"why": why, "signed_before": old_note,
                                    "offered_now": new_note}, indent=2), encoding="utf-8")
        return path


def run_once(cosigner: Cosigner, url: str, api_key: str, transport,
             timeout: float = 10.0) -> CosignResult:
    """Fetch the Cloud's checkpoint, co-sign it if it extends, and post it back."""
    base = url.rstrip("/")
    headers = {"Authorization": f"Bearer {api_key}"}
    status, body = transport("GET", f"{base}/v1/log/checkpoint", None, headers, timeout)
    if status != 200 or not isinstance(body.get("checkpoint"), str):
        return CosignResult(error=f"no checkpoint from the Cloud (HTTP {status})")

    def consistency(old: int, new: int) -> list[str]:
        s, reply = transport("GET", f"{base}/v1/log/consistency?old={old}&new={new}",
                             None, headers, timeout)
        if s != 200:
            raise ReceiptError(f"the Cloud gave no consistency proof (HTTP {s})")
        return list(reply.get("proof", []))

    result = cosigner.cosign(body["checkpoint"], consistency)
    if result.note and not result.unchanged:
        s, reply = transport("POST", f"{base}/v1/log/cosignature",
                             {"note": result.note, "name": cosigner.name,
                              "public_key": cosigner.public_b64}, headers, timeout)
        if s != 200:
            result.error = f"co-signed, but the Cloud did not store it: {reply.get('detail', s)}"
    return result
