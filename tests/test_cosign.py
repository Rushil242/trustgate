"""Phase 2F: a second witness co-signs only checkpoints that extend the last one.

The attacker here is the log keeper (TrustGate Cloud) working with an
operator: it signs a different history and hopes someone will accept it. The
second witness is run by someone else. It refuses any tree that does not
extend the one it signed before, and keeps both signed notes as evidence.
"""

from __future__ import annotations

import json

import pytest

signing = pytest.importorskip("trustgate.core.signing")

from trustgate.core import checkpoint as cp  # noqa: E402
from trustgate.core import merkle  # noqa: E402
from trustgate.core.cosign import Cosigner, run_once  # noqa: E402
from trustgate.core.receipts import DEFAULT_LOG_NAME, b64  # noqa: E402
from trustgate.core.signing import Signer  # noqa: E402

NAME = DEFAULT_LOG_NAME
ORIGIN = f"{NAME}/t_acme"


class Log:
    """A log keeper we control, so it can lie."""

    def __init__(self, key: Signer | None = None) -> None:
        self.key = key or Signer.from_seed(bytes([7]) * 32)
        self.leaves: list[bytes] = []

    def add(self, n: int = 1) -> None:
        for _ in range(n):
            self.leaves.append(merkle.leaf_hash(f"entry {len(self.leaves)}".encode()))

    def note(self, origin: str = ORIGIN) -> str:
        body = cp.Checkpoint(origin, len(self.leaves), merkle.root(self.leaves)).body()
        return cp.sign_note(body, NAME, self.key)

    def consistency(self, old: int, new: int) -> list[str]:
        return b64(merkle.consistency_proof(self.leaves[:new], old))


@pytest.fixture
def log():
    return Log()


@pytest.fixture
def witness(tmp_path, log):
    return Cosigner(tmp_path / "w", "acme-witness", log.key.public_b64)


def trusted(log, witness):
    return {NAME: log.key.public_raw, "acme-witness": witness.signer.public_raw}


def test_first_checkpoint_is_cosigned_and_both_signatures_verify(log, witness):
    log.add(3)
    res = witness.cosign(log.note(), log.consistency)
    assert not res.error and res.size == 3
    assert cp.verified_signers(res.note, trusted(log, witness)) == {NAME, "acme-witness"}


def test_a_grown_log_is_cosigned(log, witness):
    log.add(3)
    witness.cosign(log.note(), log.consistency)
    log.add(5)
    res = witness.cosign(log.note(), log.consistency)
    assert not res.error and res.size == 8
    assert witness.last_note(ORIGIN) == res.note


def test_the_same_tree_again_is_not_signed_twice(log, witness):
    log.add(2)
    first = witness.cosign(log.note(), log.consistency)
    again = witness.cosign(log.note(), log.consistency)
    assert again.unchanged and again.note == first.note


def test_a_different_tree_of_the_same_size_is_a_fork(log, witness, tmp_path):
    log.add(4)
    witness.cosign(log.note(), log.consistency)
    log.leaves[1] = merkle.leaf_hash(b"history rewritten")
    res = witness.cosign(log.note(), log.consistency)
    assert res.fork and not res.note
    kept = json.loads(open(res.evidence).read())
    assert kept["signed_before"] and kept["offered_now"] != kept["signed_before"]


def test_a_rewritten_then_grown_log_is_a_fork(log, witness):
    log.add(4)
    witness.cosign(log.note(), log.consistency)
    log.leaves[0] = merkle.leaf_hash(b"history rewritten")
    log.add(3)
    res = witness.cosign(log.note(), log.consistency)
    assert res.fork and "does not extend" in res.error
    # The witness still remembers the honest tree, not the forged one.
    assert cp.Checkpoint.parse(cp.split_note(witness.last_note(ORIGIN))[0]).size == 4


def test_a_shrunk_log_is_a_fork(log, witness):
    log.add(6)
    witness.cosign(log.note(), log.consistency)
    del log.leaves[3:]
    res = witness.cosign(log.note(), log.consistency)
    assert res.fork and "shrank" in res.error


def test_a_lying_consistency_proof_does_not_help(log, witness):
    log.add(4)
    witness.cosign(log.note(), log.consistency)
    log.leaves[2] = merkle.leaf_hash(b"history rewritten")
    log.add(2)
    honest = Log(log.key)
    honest.add(6)
    res = witness.cosign(log.note(), honest.consistency)  # a proof for another tree
    assert res.fork


def test_a_checkpoint_signed_by_another_key_is_refused(log, witness):
    impostor = Log(Signer.from_seed(bytes([8]) * 32))
    impostor.add(2)
    res = witness.cosign(impostor.note(), impostor.consistency)
    assert res.error and not res.fork and not res.note


def test_a_checkpoint_for_another_log_is_refused(log, tmp_path):
    log.add(1)
    body = cp.Checkpoint("someone.else/log", 1, merkle.root(log.leaves)).body()
    w = Cosigner(tmp_path / "w2", "acme-witness", log.key.public_b64)
    res = w.cosign(cp.sign_note(body, NAME, log.key), log.consistency)
    assert "another log" in res.error


def test_witness_names_with_spaces_are_refused(tmp_path, log):
    with pytest.raises(ValueError):
        Cosigner(tmp_path / "w", "acme witness", log.key.public_b64)


def test_run_once_posts_the_cosigned_note(log, witness):
    log.add(3)
    posted = []

    def transport(method, url, payload, headers, timeout):
        if url.endswith("/v1/log/checkpoint"):
            return 200, {"checkpoint": log.note()}
        if "/v1/log/consistency" in url:
            q = dict(p.split("=") for p in url.split("?", 1)[1].split("&"))
            return 200, {"proof": log.consistency(int(q["old"]), int(q["new"]))}
        posted.append(payload)
        return 200, {"ok": True}

    res = run_once(witness, "http://cloud.test", "tgk_r", transport)
    assert not res.error and posted[0]["name"] == "acme-witness"
    assert posted[0]["public_key"] == witness.public_b64
    assert run_once(witness, "http://cloud.test", "tgk_r", transport).unchanged
    assert len(posted) == 1


def test_sync_keeps_consistency_proofs_for_the_bundle(tmp_path):
    from tests.test_receipt_rule import FakeCloud

    from trustgate.core import sync
    from trustgate.core.audit import AuditLedger
    from trustgate.core.models import Action, ActionRequest, ActionType, Decision, Effect

    cloud = FakeCloud()
    ledger = AuditLedger(tmp_path / "a.jsonl")
    for i in range(3):
        req = ActionRequest(surface="coding",
                            action=Action(type=ActionType.shell, tool="Bash", raw=f"c{i}"))
        ledger.write(req, Decision(request_id=req.request_id, effect=Effect.allow))
        assert sync.push(ledger, "http://cloud.test", "k", "m1", transport=cloud,
                         log_key=cloud.key.public_b64).ok
    lines = sync.consistency_path(ledger).read_text().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    old = cp.Checkpoint.parse(cp.split_note(first["old"])[0])
    new = cp.Checkpoint.parse(cp.split_note(first["new"])[0])
    assert merkle.verify_consistency(old.size, new.size, old.root, new.root,
                                     [__import__("base64").b64decode(p) for p in first["proof"]])
