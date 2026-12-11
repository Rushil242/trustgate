"""Receipts from a witness: proof that an entry is in a log someone else keeps.

When a machine ships its ledger to TrustGate Cloud, the Cloud adds each entry
as a leaf of a Merkle tree, signs a checkpoint of the tree, and hands back a
receipt per entry: the leaf's index and an inclusion proof. With the Cloud's
public key, anyone can check a receipt without trusting the Cloud, and a
machine can check that every later checkpoint only extended the earlier one.

That second check is what makes the log keeper checkable too. If the Cloud
ever rewrote or forked its log, the next consistency proof would fail, and the
machine that saw the earlier checkpoint holds the signed evidence.

One rule here is shared by the Cloud and every reader: what a leaf is.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from trustgate.core import checkpoint as cp
from trustgate.core import merkle

DEFAULT_LOG_NAME = "trustgate.cloud/log"


class ReceiptError(Exception):
    """A receipt or checkpoint that does not check out. Never ignore one."""


def leaf_data(machine: str, seq: int, entry_hash: str) -> bytes:
    """The bytes a witness log stores for one ledger entry.

    `machine`, then `seq`, then `entry_hash`, one per line. The entry hash
    already commits to the entry's whole content and to its place in the
    machine's chain; the machine and seq say whose chain and where.
    """
    if "\n" in machine:
        raise ValueError("machine names are one line")
    return f"{machine}\n{int(seq)}\n{entry_hash}".encode()


def leaf_for(machine: str, entry: dict) -> bytes:
    return merkle.leaf_hash(leaf_data(machine, int(entry["seq"]), str(entry["entry_hash"])))


def b64(items: list[bytes]) -> list[str]:
    return [base64.b64encode(x).decode() for x in items]


def unb64(items: list[str]) -> list[bytes]:
    try:
        return [base64.b64decode(x, validate=True) for x in items]
    except (ValueError, TypeError) as exc:
        raise ReceiptError(f"proof is not base64: {exc}") from exc


@dataclass
class VerifiedBatch:
    checkpoint: cp.Checkpoint
    note: str
    receipts: list[dict]
    """One record per entry, ready to store: seq, entry_hash, index, proof, tree_size."""


def verify_batch(response: dict, batch: list[dict], machine: str, log_name: str,
                 public_raw: bytes | None) -> VerifiedBatch:
    """Check the witness part of an ingest response against the entries sent.

    Every entry the Cloud accepted must come back with a receipt whose proof
    places exactly that entry under the signed checkpoint. With no public key
    configured, nothing can be checked, so that is an error too: a receipt
    nobody can verify is not a receipt.
    """
    note = response.get("checkpoint")
    receipts = response.get("receipts")
    if not isinstance(note, str) or not isinstance(receipts, list):
        raise ReceiptError("the Cloud returned no checkpoint or receipts")
    if public_raw is None:
        raise ReceiptError("no Cloud log key configured, so receipts cannot be checked")
    try:
        checkpoint = cp.open_checkpoint(note, {log_name: public_raw}, need={log_name})
    except ValueError as exc:
        raise ReceiptError(f"checkpoint rejected: {exc}") from exc
    if not checkpoint.origin.startswith(log_name + "/"):
        raise ReceiptError(f"checkpoint is for another log: {checkpoint.origin}")

    by_seq = {int(e["seq"]): e for e in batch}
    records: list[dict] = []
    for r in receipts:
        try:
            seq, index = int(r["seq"]), int(r["index"])
            proof = unb64(list(r["proof"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise ReceiptError(f"malformed receipt: {exc}") from exc
        entry = by_seq.get(seq)
        if entry is None:
            raise ReceiptError(f"receipt for seq {seq}, which this batch did not send")
        if not merkle.verify_inclusion(leaf_for(machine, entry), index, checkpoint.size,
                                       proof, checkpoint.root):
            raise ReceiptError(f"receipt for seq {seq} does not prove it is in the log")
        records.append({"seq": seq, "entry_hash": entry["entry_hash"], "index": index,
                        "tree_size": checkpoint.size, "proof": r["proof"]})
    return VerifiedBatch(checkpoint=checkpoint, note=note, receipts=records)


def verify_extends(old: cp.Checkpoint, new: cp.Checkpoint, proof_b64: list[str]) -> None:
    """Raise unless `new` only appended to `old` (same log, nothing changed)."""
    if old.origin != new.origin:
        raise ReceiptError(f"log changed identity: {old.origin} -> {new.origin}")
    if new.size < old.size:
        raise ReceiptError(f"log shrank from {old.size} to {new.size} entries")
    if not merkle.verify_consistency(old.size, new.size, old.root, new.root, unb64(proof_b64)):
        raise ReceiptError(
            f"the log at size {new.size} does not extend the one signed at size {old.size}: "
            "it was rewritten or forked"
        )
