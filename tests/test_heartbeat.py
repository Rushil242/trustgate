"""Phase 2E: heartbeats, so a gate that went quiet shows up as a gap.

The guard room writes a signed `alive` entry every minute. A reader lists
every gap longer than two heartbeats. The attack these tests stand for: stop
the gate (or freeze it, or cut its disk), let the agent work ungated, then
start it again and hope nobody notices the hole in the record.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from trustgate.core import audit as audit_mod
from trustgate.core import evidence
from trustgate.core.audit import AuditLedger
from trustgate.core.config import Config
from trustgate.core.heartbeat import silent_periods, threshold
from trustgate.core.models import Action, ActionRequest, ActionType, Decision, Effect
from trustgate.guardroom import daemon

signing = pytest.importorskip("trustgate.core.signing")


class Clock:
    """A clock the test moves by hand, patched into the ledger."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(audit_mod.time, "time", c)
    return c


def decide(ledger, clock, raw="ls"):
    req = ActionRequest(surface="coding", timestamp=clock.now,
                        action=Action(type=ActionType.shell, tool="Bash", raw=raw))
    return ledger.write(req, Decision(request_id=req.request_id, effect=Effect.allow))


def test_no_heartbeats_means_no_promise_and_no_gaps(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    decide(ledger, clock)
    clock.now += 86_400
    decide(ledger, clock)
    assert silent_periods(ledger.read_all(), until=clock.now + 999) == []


def test_regular_heartbeats_have_no_gaps(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    ledger.write_alive(60, note="start")
    for _ in range(10):
        clock.now += 60
        ledger.write_alive(60)
        decide(ledger, clock)
    assert silent_periods(ledger.read_all(), until=clock.now + 30) == []


def test_a_stopped_gate_shows_as_a_gap_and_a_restart(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    ledger.write_alive(60, note="start")
    clock.now += 60
    ledger.write_alive(60)
    last = ledger.read_all()[-1]["seq"]
    clock.now += 45 * 60  # stopped for 45 minutes; the agent ran ungated
    ledger.write_alive(60, note="start")
    gaps = silent_periods(ledger.read_all())
    assert len(gaps) == 1
    gap = gaps[0]
    assert gap["after_seq"] == last and gap["before_seq"] == last + 1
    assert gap["seconds"] == 45 * 60 and gap["restarted"]


def test_a_gate_that_is_still_silent_is_listed_as_open(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    ledger.write_alive(60, note="start")
    gaps = silent_periods(ledger.read_all(), until=clock.now + 600)
    assert len(gaps) == 1 and gaps[0]["to_ts"] is None and not gaps[0]["restarted"]


def test_threshold_allows_one_missed_beat(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    ledger.write_alive(60, note="start")
    clock.now += threshold(60) - 1
    ledger.write_alive(60)
    assert silent_periods(ledger.read_all()) == []
    clock.now += threshold(60) + 1
    ledger.write_alive(60)
    assert len(silent_periods(ledger.read_all())) == 1


def test_alive_entries_are_signed_and_verify(tmp_path, clock):
    signer = signing.Signer.load_or_create(tmp_path / "m.key")
    ledger = AuditLedger(tmp_path / "a.jsonl", signer=signer)
    ledger.write_alive(60, policy_digest="sha256:ab", note="start")
    entry = ledger.read_all()[0]
    assert entry["v"] == 2 and entry["sig"] and entry["every_s"] == 60
    assert ledger.verify({signer.key_id: signer.public_b64}).ok


def test_the_pack_lists_silent_periods_and_warns(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    ledger.write_alive(60, note="start")
    decide(ledger, clock)
    clock.now += 3 * 3600
    ledger.write_alive(60, note="start")
    decide(ledger, clock, "rm -rf build")
    pack = evidence.build(ledger, end=clock.now)
    assert pack.heartbeats == 2 and len(pack.silent) == 1
    assert any("went quiet" in w for w in pack.warnings)
    md = evidence.to_markdown(pack)
    assert "## Silent periods" in md and "3 h 0 min" in md and "after a restart" in md
    assert "Silent periods" in evidence.to_html(pack)
    assert json.loads(evidence.to_json(pack))["silent_periods"][0]["seconds"] == 3 * 3600


def test_a_pack_without_heartbeats_says_it_cannot_show_gaps(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    decide(ledger, clock)
    md = evidence.to_markdown(evidence.build(ledger))
    assert "none recorded (silent periods cannot be shown)" in md
    assert "## Silent periods" not in md


def test_period_filter_keeps_only_overlapping_gaps(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    ledger.write_alive(60, note="start")
    t0 = clock.now
    clock.now += 3600
    ledger.write_alive(60, note="start")  # gap 1: t0 .. t0+3600
    for _ in range(5):
        clock.now += 60
        ledger.write_alive(60)
    t1 = clock.now
    pack = evidence.build(ledger, start=t1 - 120, end=t1)
    assert pack.silent == []
    pack = evidence.build(ledger, start=t0 + 10, end=t1)
    assert len(pack.silent) == 1


# -- the daemon ---------------------------------------------------------------


def test_the_daemon_beats_at_start_and_on_its_interval(tmp_path):
    run = Path(tempfile.mkdtemp(prefix="tg-", dir="/tmp"))
    cfg = Config()
    cfg.witness.heartbeat_seconds = 1
    servers = daemon.serve(tmp_path / "state", run, cfg)
    try:
        ledger = AuditLedger(tmp_path / "state" / "audit.jsonl")
        deadline = time.time() + 10
        while time.time() < deadline:
            beats = [e for e in ledger.read_all() if e.get("kind") == "alive"]
            if len(beats) >= 2:
                break
            time.sleep(0.1)
        assert beats[0]["note"] == "start" and len(beats) >= 2
        assert beats[0]["policy_digest"].startswith("sha256:")
        assert ledger.verify().ok
    finally:
        for server in servers:
            server.room.stop()
            server.shutdown()
            server.server_close()
        shutil.rmtree(run, ignore_errors=True)


def test_heartbeat_zero_turns_it_off(tmp_path):
    cfg = Config()
    cfg.witness.heartbeat_seconds = 0
    room = daemon.GuardRoom(tmp_path / "state", cfg)
    room.beat("start")
    assert not any(e.get("kind") == "alive" for e in room.ledger.read_all())


def test_config_reads_heartbeat_seconds(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[witness]\nheartbeat_seconds = 15\n")
    assert Config.load(path).witness.heartbeat_seconds == 15


def test_a_pack_made_now_lists_a_gate_that_is_silent_now(tmp_path, clock):
    ledger = AuditLedger(tmp_path / "a.jsonl")
    ledger.write_alive(60, note="start")
    pack = evidence.build(ledger)  # generated_at is the real now, long after the fake clock
    assert len(pack.silent) == 1 and pack.silent[0]["to_ts"] is None
    assert "still silent" in evidence.to_markdown(pack)
