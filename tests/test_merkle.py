"""Phase 2A: the Merkle tree and signed checkpoints.

Everything later in Phase 2 (receipts, witnesses, the offline verifier)
stands on these two files, so they are tested three ways: against the
published RFC 6962 test vectors, exhaustively for every small tree, and
against the attacks they exist to catch.
"""

from __future__ import annotations

import pytest

from trustgate.core import checkpoint as cp
from trustgate.core import merkle as m
from trustgate.core.signing import Signer

# The 8-leaf test tree used by Certificate Transparency's own tests.
LEAVES = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
          b"\x50\x51\x52\x53\x54\x55\x56\x57",
          bytes(range(0x60, 0x70))]
ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]
HASHED = [m.leaf_hash(x) for x in LEAVES]


def _tree(n):
    return [m.leaf_hash(f"entry {i}".encode()) for i in range(n)]


# -- the published vectors ------------------------------------------------------


@pytest.mark.parametrize("size", range(1, 9))
def test_rfc6962_roots(size):
    assert m.root(HASHED[:size]).hex() == ROOTS[size - 1]


def test_empty_tree_root_is_sha256_of_nothing():
    assert m.root([]).hex().startswith("e3b0c44298fc1c14")


def test_leaves_and_nodes_cannot_be_confused():
    a, b = m.leaf_hash(b"a"), m.leaf_hash(b"b")
    assert m.leaf_hash(a + b) != m.node_hash(a, b)


# -- every small tree, every position -------------------------------------------


def test_every_inclusion_proof_verifies_up_to_40():
    for n in range(1, 41):
        leaves = _tree(n)
        r = m.root(leaves)
        for i in range(n):
            proof = m.inclusion_proof(leaves, i)
            assert m.verify_inclusion(leaves[i], i, n, proof, r), (n, i)


def test_every_consistency_proof_verifies_up_to_40():
    for n in range(1, 41):
        leaves = _tree(n)
        new_root = m.root(leaves)
        for old in range(1, n + 1):
            proof = m.consistency_proof(leaves, old)
            assert m.verify_consistency(old, n, m.root(leaves[:old]), new_root, proof), (old, n)


def test_proofs_are_logarithmic():
    leaves = _tree(1000)
    assert len(m.inclusion_proof(leaves, 517)) <= 10
    assert len(m.consistency_proof(leaves, 333)) <= 2 * 10


# -- the attacks they exist to catch --------------------------------------------


def test_a_changed_entry_fails_inclusion():
    leaves = _tree(13)
    r, proof = m.root(leaves), m.inclusion_proof(leaves, 6)
    assert not m.verify_inclusion(m.leaf_hash(b"forged"), 6, 13, proof, r)


def test_the_right_entry_at_the_wrong_position_fails():
    leaves = _tree(13)
    r, proof = m.root(leaves), m.inclusion_proof(leaves, 6)
    assert not m.verify_inclusion(leaves[6], 7, 13, proof, r)
    # A size that changes the tree's shape fails. (Sizes 13 and 14 give leaf 6
    # the same path, so the proof alone cannot tell them apart: the size is
    # pinned by the signed checkpoint, which signs size and root together.)
    assert not m.verify_inclusion(leaves[6], 6, 7, proof, r)


def test_a_tampered_proof_fails():
    leaves = _tree(13)
    r, proof = m.root(leaves), m.inclusion_proof(leaves, 6)
    for k in range(len(proof)):
        bad = list(proof)
        bad[k] = m.leaf_hash(b"x")
        assert not m.verify_inclusion(leaves[6], 6, 13, bad, r)
    assert not m.verify_inclusion(leaves[6], 6, 13, proof[:-1], r)
    assert not m.verify_inclusion(leaves[6], 6, 13, proof + [r], r)


def test_a_rewritten_history_fails_consistency():
    # The log showed someone 8 entries, then quietly replaced entry 3.
    old = _tree(8)
    forked = list(_tree(12))
    forked[3] = m.leaf_hash(b"terraform destroy was never here")
    proof = m.consistency_proof(forked, 8)
    assert not m.verify_consistency(8, 12, m.root(old), m.root(forked), proof)


def test_a_shrunk_log_fails_consistency():
    leaves = _tree(10)
    assert not m.verify_consistency(10, 8, m.root(leaves), m.root(leaves[:8]), [])


def test_same_size_needs_same_root_and_empty_proof():
    leaves = _tree(5)
    r = m.root(leaves)
    assert m.verify_consistency(5, 5, r, r, [])
    assert not m.verify_consistency(5, 5, r, m.root(_tree(6)[:5][::-1]), [])
    assert not m.verify_consistency(5, 5, r, r, [r])


def test_out_of_range_requests_are_refused():
    leaves = _tree(4)
    with pytest.raises(IndexError):
        m.inclusion_proof(leaves, 4)
    with pytest.raises(ValueError):
        m.consistency_proof(leaves, 0)
    assert not m.verify_inclusion(leaves[0], -1, 4, [], m.root(leaves))
    assert not m.verify_consistency(0, 4, m.root([]), m.root(leaves), [])


# -- signed checkpoints ----------------------------------------------------------


@pytest.fixture
def log_key():
    return Signer.from_seed(bytes(32))


@pytest.fixture
def witness_key():
    return Signer.from_seed(bytes([7]) * 32)


def _note(log_key, size=8):
    body = cp.Checkpoint("trustgate.test/log", size, m.root(HASHED[:size])).body()
    return cp.sign_note(body, "trustgate.test/log", log_key)


def test_checkpoint_body_format(log_key):
    body = cp.Checkpoint("example.com/log", 8, bytes.fromhex(ROOTS[7])).body()
    lines = body.split("\n")
    assert lines[:2] == ["example.com/log", "8"] and lines[3] == ""
    assert cp.Checkpoint.parse(body).root.hex() == ROOTS[7]


def test_signed_checkpoint_round_trip(log_key):
    note = _note(log_key)
    assert note.count("\n\n") == 1 and "— trustgate.test/log " in note
    trusted = {"trustgate.test/log": log_key.public_raw}
    c = cp.open_checkpoint(note, trusted, need={"trustgate.test/log"})
    assert c.size == 8 and c.root.hex() == ROOTS[7]


def test_witness_cosigns_and_both_are_required(log_key, witness_key):
    note = cp.add_signature(_note(log_key), "witness.test/w1", witness_key)
    trusted = {"trustgate.test/log": log_key.public_raw, "witness.test/w1": witness_key.public_raw}
    assert cp.verified_signers(note, trusted) == set(trusted)
    cp.open_checkpoint(note, trusted, need=set(trusted))
    with pytest.raises(ValueError, match="witness.test/w1"):
        cp.open_checkpoint(_note(log_key), trusted, need=set(trusted))


def test_a_changed_size_or_root_breaks_the_signature(log_key):
    note = _note(log_key)
    trusted = {"trustgate.test/log": log_key.public_raw}
    root_b64 = cp.Checkpoint.parse(cp.split_note(note)[0]).body().split("\n")[2]
    other_root = cp.Checkpoint("x", 1, m.root(HASHED[:7])).body().split("\n")[2]
    for forged in (note.replace("\n8\n", "\n9\n", 1), note.replace(root_b64, other_root, 1)):
        assert forged != note
        assert cp.verified_signers(forged, trusted) == set()


def test_a_signature_from_an_unknown_or_impostor_key_counts_for_nothing(log_key, witness_key):
    impostor = cp.sign_note(_note(log_key).split("\n\n")[0] + "\n", "trustgate.test/log",
                            witness_key)
    trusted = {"trustgate.test/log": log_key.public_raw}
    assert cp.verified_signers(impostor, trusted) == set()
    assert cp.verified_signers(_note(log_key), {}) == set()


@pytest.mark.parametrize("bad", [
    "no blank line\n",
    "origin\n8\nroot\n\nnot a signature line\n",
])
def test_malformed_notes_are_refused(bad):
    with pytest.raises(ValueError):
        cp.split_note(bad)


@pytest.mark.parametrize("body", [
    "origin\n08\n" + "A" * 43 + "=\n",       # leading zero
    "origin\n8\nnot-base64!\n",
    "origin\n8\n" + "AAAA\n",                 # wrong length
    "\n8\n" + "A" * 43 + "=\n",               # empty origin
])
def test_malformed_checkpoints_are_refused(body):
    with pytest.raises(ValueError):
        cp.Checkpoint.parse(body)


def test_cached_tree_gives_the_same_answers():
    for n in range(1, 34):
        leaves = _tree(n)
        t = m.Tree(leaves)
        assert t.root() == m.root(leaves)
        for i in range(n):
            assert t.inclusion_proof(i) == m.inclusion_proof(leaves, i)
        for old in range(1, n + 1):
            assert t.consistency_proof(old) == m.consistency_proof(leaves, old)
            assert t.root(old) == m.root(leaves[:old])


def test_cached_tree_is_fast_enough_for_a_witness():
    import time

    t = m.Tree(_tree(100_000))
    started = time.perf_counter()
    t.root()
    proofs = [t.inclusion_proof(i) for i in range(99_800, 100_000)]  # a 200-entry batch
    assert time.perf_counter() - started < 2.0
    assert m.verify_inclusion(t.leaves[99_999], 99_999, 100_000, proofs[-1], t.root())
