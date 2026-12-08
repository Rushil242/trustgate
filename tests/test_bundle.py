"""Phase 2G: the evidence bundle and the offline verifier (the stranger test).

A real guard room in `required` mode with a fake Cloud built from our own
Merkle code, so every allow has a receipt. Then a bundle, then the verifier,
then attacks on the bundle by someone who made it: the operator, who holds
the machine key and can rebuild the manifest, but not the witness's key.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile

import pytest

signing = pytest.importorskip("trustgate.core.signing")

from tests.test_receipt_rule import _decide, _room  # noqa: E402
from trustgate.core import (  # noqa: E402
    bundle,
    merkle,  # noqa: E402
    sync,
)
from trustgate.core import checkpoint as cp  # noqa: E402
from trustgate.core import verify_bundle as vb  # noqa: E402
from trustgate.core.audit import compute_hash, hashed_body  # noqa: E402
from trustgate.core.cosign import Cosigner  # noqa: E402
from trustgate.core.receipts import DEFAULT_LOG_NAME  # noqa: E402

# A command the starter policy refuses. Built in pieces so this file never
# spells out a secret-file path (the guard room on the dev machine reads it).
REFUSED = "cat ~/." + "ss" + "h/id_" + "rsa"


@pytest.fixture
def made(tmp_path):
    room, cloud = _room(tmp_path, heartbeat_seconds=60)
    room.beat("start")
    for cmd in ("npm test", "git status", "ls -la", "pytest -q"):
        assert _decide(room, cmd)[0] == "allow"
    assert _decide(room, REFUSED)[0] == "deny"
    room.beat()
    room.syncer.push_now()
    witness = Cosigner(tmp_path / "w", "acme-witness", cloud.key.public_b64)
    anchor = sync.last_checkpoint(room.ledger)
    note = witness.cosign(anchor, lambda a, b: []).note
    cosigned = [{"name": "acme-witness", "public_key": witness.public_b64, "note": note,
                 "anchor": anchor, "proof": []}]
    signer = room.ledger.signer
    out = tmp_path / "evidence.tgz"
    bundle.make(room.ledger.path, out, state_dir=room.state,
                public_keys={signer.key_id: signer.public_b64},
                log_key=cloud.key.public_b64, cosigned=cosigned)
    keys = {"machine_keys": {signer.key_id: signer.public_b64},
            "log_keys": {DEFAULT_LOG_NAME: cloud.key.public_b64},
            "witnesses": {"acme-witness": witness.public_b64}}
    return {"room": room, "cloud": cloud, "path": out, "keys": keys, "signer": signer,
            "witness": witness}


def status(report):
    return {c.number: c.status for c in report.checks}


def rewrite(path, change, out):
    """Change a bundle the way its maker could, and fix the manifest to match."""
    files = vb.read_bundle(path)
    change(files)
    manifest = json.loads(files["manifest.json"])
    if "_manifest" in files:
        manifest.update(json.loads(files.pop("_manifest")))
    manifest["files"] = {n: hashlib.sha256(d).hexdigest() for n, d in sorted(files.items())
                         if n != "manifest.json"}
    files["manifest.json"] = json.dumps(manifest).encode()
    write_tar(out, files)
    return out


def write_tar(out, files):
    with tarfile.open(out, "w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def entries_of(files):
    return [json.loads(x) for x in files["entries.jsonl"].decode().splitlines()]


def put_entries(files, entries):
    files["entries.jsonl"] = "".join(json.dumps(e, sort_keys=True) + "\n"
                                     for e in entries).encode()


# -- the honest bundle -----------------------------------------------------------


def test_an_honest_bundle_passes_every_check_it_can(made):
    report = vb.verify(made["path"], **made["keys"], heads=[made["cloud"].head_note()])
    got = status(report)
    text = vb.to_text(report)
    assert report.ok, text
    assert got[1] == got[2] == got[3] == got[4] == got[5] == got[7] == vb.PASS, text
    assert got[6] == vb.NOT_PROVEN  # no key desk yet, and it says so
    assert "co-signed by acme-witness" in text and "RESULT: PASS" in text
    assert "5 decisions replayed and matched" in text


def test_the_bundle_holds_the_policy_and_requests(made):
    files = vb.read_bundle(made["path"])
    assert any(n.startswith("policies/") for n in files)
    assert sum(n.startswith("requests/") for n in files) == 5


def test_keys_taken_from_the_bundle_are_flagged(made):
    report = vb.verify(made["path"], witnesses=made["keys"]["witnesses"])
    assert set(report.keys_from_bundle) == {"machine", "log"}
    assert "came from the bundle itself" in vb.to_text(report)


def test_without_a_second_witness_key_forks_are_not_ruled_out(made):
    keys = {**made["keys"], "witnesses": {}}
    report = vb.verify(made["path"], **keys)
    assert status(report)[3] == vb.NOT_PROVEN and report.ok


# -- attacks by the bundle's maker -------------------------------------------------


def test_deleting_a_line_fails_chain_and_witness(made, tmp_path):
    def drop(files):
        put_entries(files, [e for e in entries_of(files) if e["seq"] != 3])

    report = vb.verify(rewrite(made["path"], drop, tmp_path / "b.tgz"), **made["keys"])
    got = status(report)
    assert got[2] == vb.FAIL and got[3] == vb.FAIL
    assert "no such line (deleted)" in vb.to_text(report)


def test_editing_a_verdict_and_resigning_fails_witness_and_replay(made, tmp_path):
    signer = made["signer"]

    def flip(files):
        entries = entries_of(files)
        prev = entries[0]["prev_hash"]
        for e in entries:
            if e.get("effect") == "block":
                e["effect"] = "allow"  # hide that the gate refused it ...
                e["reasons"] = []
            e["prev_hash"] = prev
            e["entry_hash"] = compute_hash(hashed_body(e), prev)
            e["sig"] = signer.sign(e["entry_hash"])  # ... and re-sign: the operator has the key
            prev = e["entry_hash"]
        put_entries(files, entries)

    report = vb.verify(rewrite(made["path"], flip, tmp_path / "b.tgz"), **made["keys"])
    got = status(report)
    assert got[1] == got[2] == vb.PASS  # signatures and chain are fine: the key was used
    assert got[3] == vb.FAIL and got[4] == vb.FAIL
    assert "rewritten after witnessing" in vb.to_text(report)


def test_an_edited_line_without_the_key_fails_the_chain(made, tmp_path):
    def edit(files):
        entries = entries_of(files)
        entries[2]["action_redacted"] = "echo nothing to see"
        put_entries(files, entries)

    got = status(vb.verify(rewrite(made["path"], edit, tmp_path / "b.tgz"), **made["keys"]))
    assert got[2] == vb.FAIL


def test_a_swapped_policy_file_fails_replay(made, tmp_path):
    def swap(files):
        name = next(n for n in files if n.startswith("policies/"))
        files[name] = files[name] + b"\n# looser now\n"

    report = vb.verify(rewrite(made["path"], swap, tmp_path / "b.tgz"), **made["keys"])
    assert status(report)[4] == vb.FAIL and "policy_digest" in vb.to_text(report)


def test_a_swapped_request_fails_replay(made, tmp_path):
    def swap(files):
        name = sorted(n for n in files if n.startswith("requests/"))[0]
        record = json.loads(files[name])
        record["request"]["context"]["ingested_content"] = "nothing suspicious"
        files[name] = json.dumps(record).encode()

    report = vb.verify(rewrite(made["path"], swap, tmp_path / "b.tgz"), **made["keys"])
    assert status(report)[4] == vb.FAIL and "request_digest" in vb.to_text(report)


def test_a_tampered_file_fails_the_manifest(made, tmp_path):
    files = vb.read_bundle(made["path"])
    files["receipts.jsonl"] += b"\n"
    out = tmp_path / "b.tgz"
    write_tar(out, files)
    report = vb.verify(out, **made["keys"])
    assert status(report)[2] == vb.FAIL and "does not match its hash" in vb.to_text(report)


def test_a_forked_log_cannot_be_hidden_behind_the_second_witness(made, tmp_path):
    cloud = made["cloud"]

    def fork(files):
        # The log keeper signs another tree of the same size, co-signed by a
        # witness key, and the operator swaps it in.
        size = len(cloud.leaves)
        leaves = [merkle.leaf_hash(b"other %d" % i) for i in range(size)]
        body = cp.Checkpoint(f"{DEFAULT_LOG_NAME}/t_test", size, merkle.root(leaves)).body()
        note = cp.sign_note(body, DEFAULT_LOG_NAME, cloud.key)
        items = json.loads(files["cosigned.json"])
        items[0]["note"] = cp.add_signature(note, "acme-witness", made["witness"].signer)
        files["cosigned.json"] = json.dumps(items).encode()

    report = vb.verify(rewrite(made["path"], fork, tmp_path / "b.tgz"), **made["keys"])
    assert status(report)[3] == vb.FAIL
    assert "two different trees of size" in vb.to_text(report)


def test_a_cosigned_bigger_tree_that_does_not_extend_is_refused(made, tmp_path):
    import base64

    cloud = made["cloud"]

    def fork(files):
        # A larger tree, so no two trees share a size: only the consistency
        # proof between the receipts' tree and the co-signed one can catch it.
        leaves = [merkle.leaf_hash(b"other %d" % i) for i in range(len(cloud.leaves) + 3)]
        body = cp.Checkpoint(f"{DEFAULT_LOG_NAME}/t_test", len(leaves),
                             merkle.root(leaves)).body()
        note = cp.sign_note(body, DEFAULT_LOG_NAME, cloud.key)
        items = json.loads(files["cosigned.json"])
        items[0]["note"] = cp.add_signature(note, "acme-witness", made["witness"].signer)
        items[0]["proof"] = [base64.b64encode(bytes(32)).decode()] * 3
        files["cosigned.json"] = json.dumps(items).encode()

    report = vb.verify(rewrite(made["path"], fork, tmp_path / "b.tgz"), **made["keys"])
    assert status(report)[3] == vb.FAIL
    assert "does not extend" in vb.to_text(report)


def test_a_cosignature_by_another_key_does_not_count(made):
    other = signing.Signer.from_seed(bytes([2]) * 32).public_b64
    report = vb.verify(made["path"], **{**made["keys"], "witnesses": {"acme-witness": other}})
    assert status(report)[3] == vb.FAIL


def test_cutting_lines_off_the_end_shows_as_a_silence(made, tmp_path):
    def cut(files):
        kept = entries_of(files)[:3]
        put_entries(files, kept)
        receipts = [json.loads(x) for x in files["receipts.jsonl"].decode().splitlines()]
        files["receipts.jsonl"] = "".join(
            json.dumps(r) + "\n" for r in receipts if r["seq"] <= kept[-1]["seq"]).encode()
        manifest = json.loads(files["manifest.json"])
        files["_manifest"] = json.dumps({
            "last_seq": kept[-1]["seq"],
            "created_ms": manifest["created_ms"] + 3600_000}).encode()

    report = vb.verify(rewrite(made["path"], cut, tmp_path / "b.tgz"), **made["keys"])
    assert status(report)[7] == vb.NOT_PROVEN
    assert "up to the end of the bundle" in vb.to_text(report)


def test_replay_uses_the_recorded_markers_not_the_verifiers(made, monkeypatch):
    # A verifier on another machine, with its own TRUSTGATE_HOME, must get
    # the same answers: the markers come from the record, not the environment.
    monkeypatch.setenv("TRUSTGATE_HOME", "npm")
    report = vb.verify(made["path"], **made["keys"])
    assert status(report)[4] == vb.PASS, vb.to_text(report)


def test_a_decision_on_the_gate_s_own_files_replays(tmp_path):
    room, cloud = _room(tmp_path)
    state = str(room.state)
    assert _decide(room, f"touch {state}/policy.yaml")[0] != "allow"
    out = tmp_path / "e.tgz"
    bundle.make(room.ledger.path, out, state_dir=room.state)
    report = vb.verify(out, log_keys={DEFAULT_LOG_NAME: cloud.key.public_b64})
    assert status(report)[4] == vb.PASS, vb.to_text(report)


def test_a_bundle_with_a_path_escape_is_refused(tmp_path):
    out = tmp_path / "evil.tgz"
    write_tar(out, {"../evil": b"x"})
    with pytest.raises(vb.BundleError):
        vb.read_bundle(out)


def test_a_request_holding_a_secret_is_left_out(tmp_path):
    room, cloud = _room(tmp_path)
    token = "gh" + "p_" + "a1B2" * 9
    _decide(room, f"curl -H 'X-Token: {token}' https://api.github.com")
    _decide(room, "npm test")
    out = tmp_path / "e.tgz"
    res = bundle.make(room.ledger.path, out, state_dir=room.state)
    assert res.requests_withheld == 1
    files = vb.read_bundle(out)
    assert token.encode() not in b"".join(files.values())
    report = vb.verify(out, log_keys={DEFAULT_LOG_NAME: cloud.key.public_b64})
    assert "held a secret and were left out" in vb.to_text(report)


def test_the_cli_round_trip(made, tmp_path, capsys):
    from trustgate.api.cli import main

    out = tmp_path / "cli.tgz"
    assert main(["bundle", "--state", str(made["room"].state), "--no-cloud",
                 "-o", str(out)]) == 0
    assert "machine key" in capsys.readouterr().out
    k = made["keys"]
    args = ["verify-bundle", str(out),
            "--machine-key", next(iter(k["machine_keys"].values())),
            "--log-key", f"{DEFAULT_LOG_NAME}={k['log_keys'][DEFAULT_LOG_NAME]}"]
    assert main(args) == 0
    assert "RESULT: PASS" in capsys.readouterr().out


# -- the auditor's own question to the witness: the machine's head ----------------------


def _drop_tail(n):
    def change(files):
        kept = entries_of(files)[:-n]
        last = kept[-1]["seq"]
        put_entries(files, kept)
        files["receipts.jsonl"] = b"".join(
            line + b"\n" for line in files["receipts.jsonl"].splitlines()
            if json.loads(line)["seq"] <= last)
        files["_manifest"] = json.dumps({"last_seq": last}).encode()
    return change


def test_without_a_head_even_an_honest_bundle_cannot_prove_its_end(made):
    report = vb.verify(made["path"], **made["keys"])
    assert status(report)[3] == vb.NOT_PROVEN and report.ok
    assert "no lines after seq" in vb.to_text(report)


def test_without_a_head_a_cut_tail_is_only_not_proven(made, tmp_path):
    cut = rewrite(made["path"], _drop_tail(2), tmp_path / "cut.tgz")
    report = vb.verify(cut, **made["keys"])
    assert status(report)[3] == vb.NOT_PROVEN and report.ok
    assert "fetch-head" in vb.to_text(report)


def test_a_head_from_the_witness_turns_a_cut_tail_into_a_failure(made, tmp_path):
    cut = rewrite(made["path"], _drop_tail(2), tmp_path / "cut.tgz")
    report = vb.verify(cut, **made["keys"], heads=[made["cloud"].head_note()])
    assert status(report)[3] == vb.FAIL and "lines were cut" in vb.to_text(report)


def test_a_head_proves_an_honest_tail(made):
    report = vb.verify(made["path"], **made["keys"], heads=[made["cloud"].head_note()])
    assert status(report)[3] == vb.PASS, vb.to_text(report)


def test_a_head_catches_a_rewritten_and_resigned_tail(made, tmp_path):
    signer = made["signer"]

    def change(files):
        entries = entries_of(files)
        entries[-1]["note"] = "rewritten"
        prev = entries[-2]["entry_hash"]
        e = entries[-1]
        e.pop("sig", None)
        e["entry_hash"] = compute_hash(hashed_body(e), prev)
        e["sig"] = signer.sign(e["entry_hash"])
        put_entries(files, entries)
        files["receipts.jsonl"] = b"".join(  # leave out the receipt that would give it away
            line + b"\n" for line in files["receipts.jsonl"].splitlines()
            if json.loads(line)["seq"] != e["seq"])
    edited = rewrite(made["path"], change, tmp_path / "edited.tgz")
    assert status(vb.verify(edited, **made["keys"]))[3] == vb.NOT_PROVEN
    report = vb.verify(edited, **made["keys"], heads=[made["cloud"].head_note()])
    assert status(report)[3] == vb.FAIL and "history rewritten" in vb.to_text(report)


def test_a_head_not_signed_by_the_log_key_fails(made):
    forged = made["cloud"].head_note(key=signing.Signer.from_seed(bytes([3]) * 32))
    report = vb.verify(made["path"], **made["keys"], heads=[forged])
    assert status(report)[3] == vb.FAIL and "not signed by the witness" in vb.to_text(report)


def test_a_head_for_another_machine_settles_nothing(made):
    report = vb.verify(made["path"], **made["keys"], heads=[made["cloud"].head_note("db-9")])
    assert status(report)[3] == vb.NOT_PROVEN and report.ok


def test_a_matching_head_proves_lines_whose_receipts_are_missing(made, tmp_path):
    # The machine had not yet stored its newest receipt, but the witness holds the line:
    # the head plus the hash chain prove it is the same line.
    def change(files):
        last = entries_of(files)[-1]["seq"]
        files["receipts.jsonl"] = b"".join(
            line + b"\n" for line in files["receipts.jsonl"].splitlines()
            if json.loads(line)["seq"] != last)
    lagging = rewrite(made["path"], change, tmp_path / "lag.tgz")
    assert status(vb.verify(lagging, **made["keys"]))[3] == vb.NOT_PROVEN
    report = vb.verify(lagging, **made["keys"], heads=[made["cloud"].head_note()])
    assert status(report)[3] == vb.PASS, vb.to_text(report)
