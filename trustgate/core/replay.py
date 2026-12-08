"""Replay: re-make a recorded decision and check the answer is the same.

A decision is meant to be a pure function of three things: the policy bytes,
the action, and the context the gate saw. The guard room keeps the policy
files by hash and, in its private state folder, the full request each
decision was made on. Each entry carries `request_digest`, the hash of that
record, so the record in a bundle cannot be swapped for a friendlier one.

A stranger re-runs the deterministic guards on the record, under the policy
whose hash is in the entry, and compares the answer. A different answer means
the gate that ran was not the gate the policy describes: changed code, a
swapped policy, or an edited verdict.

Two guards read things that are not in the record: the supply-chain guard
reads files on disk, and the judge asks a model. A decision that one of them
shaped is reported as "not replayable", never as a match.
"""

from __future__ import annotations

import functools
import hashlib
import json
from dataclasses import dataclass

NOT_REPLAYABLE_GUARDS = frozenset({"supply_chain", "constitution"})


def canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str).encode()


def request_digest(record: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical(record)).hexdigest()


def record_for(req, policy_source: str = "") -> dict:
    """What a replay needs: the whole request, and the facts the gate read.

    `facts.self_markers` is the one thing a deterministic guard reads from
    the machine rather than from the request (see `self_markers`).
    """
    from trustgate.core.guards.action import self_markers

    return {"request": req.model_dump(mode="json"),
            "facts": {"self_markers": self_markers(policy_source)}}


@dataclass
class Replay:
    status: str
    """match, mismatch, not_replayable, or bad_record."""
    detail: str = ""


def _rules(reasons) -> list[str]:
    return sorted(str(r.get("rule_id", "")) for r in reasons or [])


@functools.lru_cache(maxsize=64)
def _policy(policy_text: str):
    """A bundle holds one policy for thousands of decisions: parse it once.

    The Constitution is not changed by a decision, so sharing it is safe."""
    from trustgate.core.constitution import Constitution

    return Constitution.from_yaml(policy_text, source="bundle")


def replay(entry: dict, record: dict, policy_text: str) -> Replay:
    from trustgate.core.audit import action_digest
    from trustgate.core.engine import Engine
    from trustgate.core.guards.action import ActionGuard
    from trustgate.core.guards.context import ContextGuard
    from trustgate.core.guards.secret import SecretGuard
    from trustgate.core.models import ActionRequest

    if request_digest(record) != entry.get("request_digest"):
        return Replay("bad_record", "the kept request does not match the entry's request_digest")
    try:
        req = ActionRequest.model_validate(record["request"])
        markers = [str(m) for m in record["facts"]["self_markers"]]
    except Exception as exc:  # noqa: BLE001 - any parse failure is a bad record
        return Replay("bad_record", f"the kept request does not parse: {exc}")
    if action_digest(req) != entry.get("action_digest"):
        return Replay("bad_record", "the kept action does not match the entry's action_digest")
    shaped_by = {str(r.get("guard", "")) for r in entry.get("reasons") or []}
    if shaped_by & NOT_REPLAYABLE_GUARDS:
        return Replay("not_replayable", "shaped by a guard that reads the disk or a model")
    c = _policy(policy_text)
    if c.digest != entry.get("policy_digest"):
        return Replay("bad_record", "the policy file does not match the entry's policy_digest")
    action_guard = ActionGuard(c)
    action_guard.self_markers = markers
    engine = Engine(constitution=c, audit=None, judge=None,
                    guards=[ContextGuard(c), action_guard, SecretGuard(c)])
    again = engine.decide(req)
    got = [r.model_dump() for r in again.reasons]
    if again.effect.value != entry.get("effect") or _rules(got) != _rules(entry.get("reasons")):
        return Replay("mismatch", f"recorded {entry.get('effect')} {_rules(entry.get('reasons'))}"
                                  f", replay gives {again.effect.value} {_rules(got)}")
    return Replay("match")
