"""Phase 2D: the receipt rule in the guard room. No receipt, no action.

A small fake Cloud, built from the engine's own Merkle and checkpoint code,
stands in for TrustGate Cloud (which lives in a private repo). It can be
switched off, forked, or made to refuse a rewritten history.
"""

from __future__ import annotations

import json
import time
from urllib.parse import parse_qs, urlparse

import pytest

from trustgate.core import checkpoint as cp
from trustgate.core import merkle, sync
from trustgate.core.audit import AuditLedger
from trustgate.core.config import Config
from trustgate.core.receipts import b64, leaf_for
from trustgate.core.signing import Signer
from trustgate.guardroom.daemon import GuardRoom

NAME = "trustgate.cloud/log"


class FakeCloud:
    def __init__(self):
        self.key = Signer.from_seed(bytes([9]) * 32)
        self.leaves: list[bytes] = []
        self.held: dict[int, str] = {}  # seq -> entry_hash, one machine
        self.down = False
        self.withhold = False  # accept new lines but give no receipts for them
        self.inline = False  # send the consistency proof in the ingest reply
        self.lie = False  # with inline: send a proof that does not hold
        self.gets = 0  # separate consistency-proof requests

    def note(self):
        body = cp.Checkpoint(f"{NAME}/t_test", len(self.leaves), merkle.root(self.leaves)).body()
        return cp.sign_note(body, NAME, self.key)

    def head_note(self, machine="m1", key=None):
        """This log's signed word on a machine's last line (GET /v1/log/head)."""
        from trustgate.core.head import Head, sign

        seq = max(self.held)
        return sign(Head(f"{NAME}/t_test", machine, seq, self.held[seq], 1), NAME,
                    key or self.key)

    def fork(self):
        self.leaves[0] = merkle.leaf_hash(b"a different history")

    def __call__(self, method, url, payload, headers, timeout):
        if self.down:
            return 0, {"detail": "could not reach the cloud"}
        parsed = urlparse(url)
        if "/v1/escalations/" in parsed.path:
            return 404, {"detail": "no answer in the Cloud"}
        if parsed.path.endswith("/v1/log/consistency"):
            self.gets += 1
            q = {k: int(v[0]) for k, v in parse_qs(parsed.query).items()}
            return 200, {"proof": b64(merkle.consistency_proof(self.leaves[:q["new"]], q["old"]))}
        new = []
        for e in payload["entries"]:
            seq = int(e["seq"])
            if seq in self.held:
                if self.held[seq] != e["entry_hash"]:
                    return 409, {"detail": "history rewritten", "rewritten": True,
                                 "expected_seq": max(self.held) + 1}
                continue
            if seq > 0 and e.get("prev_hash") != self.held.get(seq - 1):
                # Like the real Cloud: a line that does not link to what it holds.
                return 409, {"detail": "history rewritten", "rewritten": True,
                             "expected_seq": max(self.held) + 1}
            self.held[seq] = e["entry_hash"]
            self.leaves.append(leaf_for(payload["machine"], e))
            new.append((seq, len(self.leaves) - 1))
        tree = merkle.Tree(list(self.leaves))
        last = max(self.held)
        reply = {"accepted": len(new), "last_seq": last, "last_hash": self.held[last],
                 "checkpoint": self.note(),
                 "receipts": [] if self.withhold else [
                     {"seq": s, "index": i, "proof": b64(tree.inclusion_proof(i))}
                     for s, i in new]}
        since = int(payload.get("since_size", 0))
        if self.inline and 0 < since < len(self.leaves):
            proof = merkle.consistency_proof(self.leaves, since)
            if self.lie:
                proof = [bytes(32)] * max(len(proof), 1)
            reply["consistency"] = {"old": since, "new": len(self.leaves), "proof": b64(proof)}
        return 200, reply


def _room(tmp_path, mode="required", cloud=None, log_key=True, **witness):
    cfg = Config()
    cfg.cloud.url, cfg.cloud.api_key, cfg.cloud.machine = "http://cloud.test", "tgk_x", "m1"
    cloud = cloud or FakeCloud()
    cfg.cloud.log_key = cloud.key.public_b64 if log_key else ""
    cfg.witness.mode = mode
    for k, v in witness.items():
        setattr(cfg.witness, k, v)
    return GuardRoom(tmp_path / "state", cfg, transport=cloud), cloud


def _decide(room, command):
    reply = room.handle({"op": "decide", "payload": {"tool_name": "Bash",
                                                     "tool_input": {"command": command}}},
                        caller_uid=501, admin=False)
    out = reply["response"]["hookSpecificOutput"]
    return out["permissionDecision"], out["permissionDecisionReason"]


# -- required: no receipt, no action -------------------------------------------


def test_an_allow_waits_for_its_own_receipt(tmp_path):
    room, cloud = _room(tmp_path)
    assert _decide(room, "npm test")[0] == "allow"
    seq = max(room.ledger.seq_of.values())
    assert room.syncer.witnessed_seq >= seq
    receipts = sync.receipts_path(room.ledger).read_text().splitlines()
    assert seq in [json.loads(x)["seq"] for x in receipts]
    assert room.syncer.status()["backlog"] == 0


def test_cloud_down_means_deny_and_the_log_says_so(tmp_path):
    room, cloud = _room(tmp_path)
    cloud.down = True
    permission, reason = _decide(room, "npm test")
    assert permission == "deny" and "no receipt, no action" in reason
    last = AuditLedger(room.ledger.path).read_all()[-1]
    assert last["kind"] == "resolution" and last["outcome"] == "denied"
    assert last["approver"]["id"] == "trustgate-witness"


def test_receipts_nobody_can_check_are_not_receipts(tmp_path):
    room, _ = _room(tmp_path, log_key=False)
    permission, reason = _decide(room, "npm test")
    assert permission == "deny" and "log_key" in reason


def test_a_forked_cloud_stops_all_allows(tmp_path):
    room, cloud = _room(tmp_path)
    assert _decide(room, "npm test")[0] == "allow"
    cloud.fork()
    permission, reason = _decide(room, "ls")
    assert permission == "deny" and "rewritten or forked" in reason


def test_one_round_trip_when_the_cloud_sends_the_proof_with_the_receipts(tmp_path):
    room, cloud = _room(tmp_path)
    cloud.inline = True
    for command in ("npm test", "ls", "git status"):
        assert _decide(room, command)[0] == "allow"
    assert cloud.gets == 0
    assert sync.consistency_path(room.ledger).read_text().count("\n") >= 2


def test_a_wrong_proof_in_the_reply_is_caught_like_a_fetched_one(tmp_path):
    room, cloud = _room(tmp_path)
    cloud.inline = True
    assert _decide(room, "npm test")[0] == "allow"
    cloud.lie = True
    permission, reason = _decide(room, "ls")
    assert permission == "deny" and "receipt" in reason


def test_a_forked_cloud_is_caught_with_the_proof_in_the_reply(tmp_path):
    room, cloud = _room(tmp_path)
    cloud.inline = True
    assert _decide(room, "npm test")[0] == "allow"
    cloud.fork()
    permission, reason = _decide(room, "ls")
    assert permission == "deny" and "rewritten or forked" in reason
    assert cloud.gets == 0


def test_blocks_do_not_need_the_cloud(tmp_path):
    room, cloud = _room(tmp_path)
    cloud.down = True
    permission, reason = _decide(room, "cat .env")
    assert permission == "deny" and "receipt" not in reason
    assert AuditLedger(room.ledger.path).read_all()[-1]["kind"] == "decision"


def test_exp3_4_a_witnessed_action_cannot_vanish_from_the_tail(tmp_path):
    """The review's tail rewrite: drop an action from the local log, then sync."""
    room, cloud = _room(tmp_path)
    assert _decide(room, "npm test")[0] == "allow"
    assert _decide(room, "git push origin main")[0] == "allow"  # receipted before it ran
    lines = room.ledger.path.read_text().splitlines()
    room.ledger.path.write_text("\n".join(lines[:-1]) + "\n")  # it "never happened"
    # The next action is the first line the Cloud sees after the rewrite. It
    # no longer links to what the Cloud holds, so the rewrite is caught, and
    # in required mode that action itself is refused.
    permission, reason = _decide(room, "ls")
    assert permission == "deny"
    assert room.syncer.last.rejected and "rewritten" in room.syncer.last.error


# -- budget ----------------------------------------------------------------------


def test_budget_allows_a_small_backlog_then_asks(tmp_path):
    room, cloud = _room(tmp_path, mode="budget", budget_entries=2)
    cloud.down = True
    room.syncer.push_now()  # the start-up line counts against the budget too
    answers = [_decide(room, f"echo {i}")[0] for i in range(4)]
    assert answers[0] == "allow" and "ask" in answers
    cloud.down = False
    room.syncer.push_now()
    assert room.syncer.backlog() == 0
    assert _decide(room, "echo after")[0] == "allow"


def test_budget_also_has_a_time_limit(tmp_path):
    room, cloud = _room(tmp_path, mode="budget", budget_entries=100, budget_seconds=0.1)
    cloud.down = True
    _decide(room, "echo 1")
    room.syncer.started_at = room.syncer.last_ok_at = time.time() - 5
    assert _decide(room, "echo 2")[0] == "ask"


# -- plumbing ---------------------------------------------------------------------


def test_off_mode_never_waits(tmp_path):
    room, cloud = _room(tmp_path, mode="off")
    cloud.down = True
    assert _decide(room, "npm test")[0] == "allow"


def test_the_background_syncer_ships_without_any_decision(tmp_path):
    from trustgate.guardroom import daemon

    room, cloud = _room(tmp_path, mode="off", sync_interval=0.5)
    import threading

    threading.Thread(target=room.syncer.run, daemon=True).start()
    room.handle({"op": "decide", "payload": {"tool_name": "Bash",
                                             "tool_input": {"command": "ls"}}}, 501, False)
    for _ in range(40):
        if room.syncer.witnessed_seq >= 1:
            break
        time.sleep(0.1)
    room.syncer.stop()
    assert room.syncer.witnessed_seq >= 1
    assert daemon  # imported for its side effect of loading the module


def test_the_cloud_key_comes_from_the_private_state_folder(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "cloud.key").write_text("tgk_from_file\n")
    cfg = Config()
    cfg.cloud.url = "http://cloud.test"
    room = GuardRoom(state, cfg)
    assert room.cfg.cloud.api_key == "tgk_from_file"


@pytest.mark.parametrize("written,expected", [("off", "off"), ("budget", "budget"),
                                              ("required", "required"), ("reqired", "required")])
def test_witness_mode_from_config_fails_closed_on_typos(tmp_path, written, expected):
    path = tmp_path / "config.toml"
    path.write_text(f'[witness]\nmode = "{written}"\n')
    assert Config.load(path).witness.mode == expected


def test_status_reports_the_witness(tmp_path):
    room, _ = _room(tmp_path)
    _decide(room, "npm test")
    status = room.handle({"op": "status"}, 501, False)["witness"]
    assert status["mode"] == "required" and status["cloud"] and status["checks_receipts"]
    assert status["backlog"] == 0 and status["last_error"] == ""


def test_a_receipt_for_a_different_entry_at_the_same_seq_does_not_count(tmp_path, monkeypatch):
    """The hash check on its own, with the sync-side check out of the way."""
    room, cloud = _room(tmp_path)
    cloud.down = True
    monkeypatch.setattr(room.syncer, "push_now", lambda: sync.SyncResult())
    next_seq = room.ledger._tail()[1]
    sync.receipts_path(room.ledger).write_text(json.dumps(
        {"seq": next_seq, "entry_hash": "0" * 64, "index": 0, "proof": []}) + "\n")
    room.syncer.witnessed_seq = next_seq + 100
    permission, reason = _decide(room, "npm test")
    assert permission == "deny" and "did not return a receipt" in reason


def test_the_pack_shows_an_action_refused_for_lack_of_a_receipt_as_stopped(tmp_path):
    from trustgate.core import evidence

    room, cloud = _room(tmp_path)
    assert _decide(room, "npm test")[0] == "allow"
    cloud.down = True
    assert _decide(room, "git push origin main")[0] == "deny"
    pack = evidence.build(AuditLedger(room.ledger.path))
    assert pack.effects.get("allow") == 1 and pack.effects.get("block") == 1
    assert pack.blocked[0]["reasons"][0]["rule_id"] == "receipt-rule"
    assert "receipt-rule" in evidence.to_markdown(pack)


def _approve_while_held(room, command, *, cloud_down_after_hold=None, withhold_after_hold=None):
    import threading

    out = {}

    def run():
        out["answer"] = _decide(room, command)
    t = threading.Thread(target=run)
    t.start()
    for _ in range(250):
        pending = room.handle({"op": "pending"}, caller_uid=0, admin=True)["pending"]
        if pending:
            break
        time.sleep(0.02)
    else:
        raise AssertionError("never held")
    if cloud_down_after_hold is not None:
        cloud_down_after_hold.down = True
    if withhold_after_hold is not None:
        room.syncer.push_now()  # the question itself is witnessed
        withhold_after_hold.withhold = True
    reply = room.handle({"op": "resolve", "request_id": pending[-1]["request_id"],
                         "outcome": "approved", "approver": "Priya"}, caller_uid=0, admin=True)
    assert reply["ok"], reply
    t.join(10)
    return out["answer"], reply["entry"]


def _held_room(tmp_path):
    room, cloud = _room(tmp_path)
    room.cfg.approval.mode, room.cfg.approval.timeout = "remote", 5
    room.cfg.approval.poll_interval = 0.05
    # Fleet mode: the Cloud has no answer, so the admin socket's must count.
    return room, cloud


def test_an_approved_action_still_needs_the_receipt_for_its_approval(tmp_path):
    room, cloud = _held_room(tmp_path)
    (permission, reason), entry = _approve_while_held(room, "terraform destroy",
                                                      cloud_down_after_hold=cloud)
    assert permission == "deny" and "approved, but no receipt, no action" in reason
    last = AuditLedger(room.ledger.path).read_all()[-1]
    assert last["approver"]["id"] == "trustgate-witness" and last["outcome"] == "denied"


def test_an_approved_action_runs_once_its_approval_is_witnessed(tmp_path):
    room, cloud = _held_room(tmp_path)
    (permission, _), entry = _approve_while_held(room, "terraform destroy")
    assert permission == "allow"
    assert room.syncer.receipted_hash(entry["seq"]) == entry["entry_hash"]


def test_the_pack_shows_the_witness_stopped_an_approved_action(tmp_path):
    from trustgate.core import evidence

    room, cloud = _held_room(tmp_path)
    _approve_while_held(room, "terraform destroy", cloud_down_after_hold=cloud)
    pack = evidence.build(AuditLedger(room.ledger.path))
    row = next(e for e in pack.escalations if "terraform" in e["action_redacted"])
    assert row["resolution"]["outcome"] == "denied"
    assert row["resolution"]["approver"]["id"] == "trustgate-witness"


def test_a_receipt_for_the_question_is_not_a_receipt_for_its_approval(tmp_path):
    room, cloud = _held_room(tmp_path)
    (permission, reason), entry = _approve_while_held(room, "terraform destroy",
                                                      withhold_after_hold=cloud)
    assert permission == "deny" and "did not return a receipt" in reason
