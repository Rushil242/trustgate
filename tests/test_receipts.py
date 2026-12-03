"""Phase 2B, engine side: checking a witness's receipts without trusting it.

The Cloud end to end is tested in the private Cloud repo. These pin down the
checks the free engine makes on its own, with a locally built tree.
"""

from __future__ import annotations

import pytest

from trustgate.core import checkpoint as cp
from trustgate.core import merkle
from trustgate.core.receipts import (
    ReceiptError,
    b64,
    leaf_data,
    leaf_for,
    verify_batch,
    verify_extends,
)
from trustgate.core.signing import Signer

NAME = "trustgate.cloud/log"
KEY = Signer.from_seed(bytes([3]) * 32)


def _entries(n, start=0):
    return [{"seq": i, "entry_hash": f"{i:064x}"} for i in range(start, start + n)]


def _log(machine, entries):
    leaves = [leaf_for(machine, e) for e in entries]
    body = cp.Checkpoint(f"{NAME}/t_1", len(leaves), merkle.root(leaves)).body()
    return leaves, cp.sign_note(body, NAME, KEY)


def _response(machine, entries, sent):
    leaves, note = _log(machine, entries)
    index = {e["seq"]: i for i, e in enumerate(entries)}
    return {"checkpoint": note, "receipts": [
        {"seq": e["seq"], "index": index[e["seq"]],
         "proof": b64(merkle.inclusion_proof(leaves, index[e["seq"]]))} for e in sent]}


def test_leaf_data_is_machine_seq_hash():
    assert leaf_data("api-1", 7, "ab") == b"api-1\n7\nab"
    with pytest.raises(ValueError):
        leaf_data("bad\nname", 0, "ab")


def test_a_good_batch_verifies():
    entries = _entries(6)
    got = verify_batch(_response("api-1", entries, entries[3:]), entries[3:], "api-1", NAME,
                       KEY.public_raw)
    assert [r["seq"] for r in got.receipts] == [3, 4, 5] and got.checkpoint.size == 6


def test_a_receipt_is_bound_to_its_machine():
    entries = _entries(3)
    resp = _response("api-1", entries, entries)
    with pytest.raises(ReceiptError, match="does not prove"):
        verify_batch(resp, entries, "worker-2", NAME, KEY.public_raw)


def test_no_key_means_no_trust():
    entries = _entries(1)
    with pytest.raises(ReceiptError, match="no Cloud log key"):
        verify_batch(_response("m", entries, entries), entries, "m", NAME, None)


def test_a_checkpoint_for_another_log_name_is_refused():
    entries = _entries(1)
    leaves = [leaf_for("m", e) for e in entries]
    body = cp.Checkpoint("evil.example/log/t_1", 1, merkle.root(leaves)).body()
    resp = {"checkpoint": cp.sign_note(body, NAME, KEY),
            "receipts": [{"seq": 0, "index": 0, "proof": []}]}
    with pytest.raises(ReceiptError, match="another log"):
        verify_batch(resp, entries, "m", NAME, KEY.public_raw)


def test_growth_shrink_fork_and_identity():
    entries = _entries(9)
    leaves = [leaf_for("m", e) for e in entries]
    old = cp.Checkpoint(f"{NAME}/t_1", 5, merkle.root(leaves[:5]))
    new = cp.Checkpoint(f"{NAME}/t_1", 9, merkle.root(leaves))
    verify_extends(old, new, b64(merkle.consistency_proof(leaves, 5)))

    with pytest.raises(ReceiptError, match="shrank"):
        verify_extends(new, old, [])
    forked = list(leaves)
    forked[2] = merkle.leaf_hash(b"rewritten")
    fork = cp.Checkpoint(f"{NAME}/t_1", 9, merkle.root(forked))
    with pytest.raises(ReceiptError, match="rewritten or forked"):
        verify_extends(old, fork, b64(merkle.consistency_proof(forked, 5)))
    with pytest.raises(ReceiptError, match="changed identity"):
        verify_extends(old, cp.Checkpoint(f"{NAME}/t_2", 9, new.root), [])
    with pytest.raises(ReceiptError, match="not base64"):
        verify_extends(old, new, ["***"])
