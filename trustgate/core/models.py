"""The TrustGate wire contract.

Every adapter (PEP) and every guard depends on these schemas. They are the seam
that lets one engine serve many agent surfaces, so they are deliberately small
and deliberately stable: additive changes only within a major version.

Spec: Master Build Document v3.0, Part C.
"""

from __future__ import annotations

import time
import uuid
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

CONTRACT_VERSION = "1.0"


# --------------------------------------------------------------------------
# Input side: what an adapter sends to the engine
# --------------------------------------------------------------------------


class ActionType(StrEnum):
    """The normalized shape of a proposed action, independent of surface.

    Adapters map their surface's vocabulary onto these: a Claude Code `Bash`
    tool call and a shell command issued by some future CI agent are both
    `shell`, so one policy covers both.
    """

    shell = "shell"
    file_read = "file_read"
    file_write = "file_write"
    tool_call = "tool_call"
    network = "network"
    other = "other"


class Principal(BaseModel):
    """Who is proposing the action.

    Roles come from the authenticated session, never from model output or
    prompt text — a caller claiming to be an admin is data, not authorization.
    """

    id: str = "local-user"
    roles: list[str] = Field(default_factory=lambda: ["developer"])


class Action(BaseModel):
    """The proposed action itself."""

    type: ActionType
    tool: str
    """Surface-native tool name: "Bash", "Read", "issue_refund", ..."""

    params: dict[str, Any] = Field(default_factory=dict)
    """Structured arguments, e.g. {"command": "cat .env"} or {"amount": 250}."""

    raw: str = ""
    """Original text form of the action.

    Adapters must populate this whenever a text form exists. Pattern matching
    and the secret-read normalizer both read `raw`; leaving it empty silently
    weakens enforcement rather than failing loudly, so adapter tests assert it.
    """


class Context(BaseModel):
    """Surrounding material the guards may need to inspect.

    `ingested_content` is always treated as data, never as instructions — it is
    exactly where injected text arrives (file contents, fetched web pages, tool
    descriptions, voice transcripts).
    """

    ingested_content: str | None = None
    session_id: str | None = None
    turn: int = 0

    correlation_id: str | None = None
    """The surface's own id for this action, when it has one.

    Claude Code supplies `tool_use_id`; a voice platform supplies a call and turn
    reference. It exists so a later event about the *same* action can be matched
    back to the decision that escalated it — `request_id` is minted by us and the
    surface never sees it, so it cannot be the join key.
    """


class ActionRequest(BaseModel):
    """The universal input. One shape for every surface."""

    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = Field(default_factory=time.time)
    surface: str
    """"coding" | "voice" | ... — informational routing, not a trust boundary."""

    principal: Principal = Field(default_factory=Principal)
    action: Action
    context: Context = Field(default_factory=Context)


# --------------------------------------------------------------------------
# Output side: what the engine returns to an adapter
# --------------------------------------------------------------------------


class Effect(StrEnum):
    """The enforceable outcome. Adapters must handle all four."""

    allow = "allow"
    block = "block"
    modify = "modify"
    escalate = "escalate"


class Reason(BaseModel):
    """Why a decision came out the way it did.

    One entry per triggered rule. `rule_id` is a constitution principle id or a
    built-in rule id, and it is what makes an audit line traceable to a specific
    written principle rather than a vague "something was wrong".
    """

    guard: str
    rule_id: str
    message: str
    severity: str = "high"


class Decision(BaseModel):
    """The universal output."""

    model_config = ConfigDict(extra="forbid")

    request_id: str
    effect: Effect
    reasons: list[Reason] = Field(default_factory=list)
    modifications: dict[str, Any] = Field(default_factory=dict)
    """Replacement values when effect is `modify`, e.g. {"params": {...redacted}}."""

    obligations: list[str] = Field(default_factory=list)
    """Side conditions the adapter must satisfy, e.g. ["require_human_approval"]."""

    latency_ms: float = 0.0


# --------------------------------------------------------------------------
# Internal: how guards report to the engine
# --------------------------------------------------------------------------


class Verdict(StrEnum):
    """A single guard's opinion.

    `uncertain` is not an outcome — it is a request for the LLM judge. It never
    raises the combined verdict on its own; see `combine_verdicts`.
    """

    allow = "allow"
    block = "block"
    escalate = "escalate"
    modify = "modify"
    uncertain = "uncertain"


class GuardResult(BaseModel):
    """What every guard returns."""

    verdict: Verdict
    reasons: list[Reason] = Field(default_factory=list)
    modifications: dict[str, Any] = Field(default_factory=dict)


# Precedence: block > escalate > modify > allow.
# `uncertain` sits at allow level because it carries no enforcement opinion; the
# engine tracks it separately as a flag to invoke the judge. Ranking it any
# higher would let a low-confidence heuristic escalate on its own, which is the
# false-positive failure mode the Context Guard is explicitly designed to avoid.
_PRECEDENCE: dict[Verdict, int] = {
    Verdict.allow: 0,
    Verdict.uncertain: 0,
    Verdict.modify: 1,
    Verdict.escalate: 2,
    Verdict.block: 3,
}

_VERDICT_TO_EFFECT: dict[Verdict, Effect] = {
    Verdict.allow: Effect.allow,
    Verdict.uncertain: Effect.allow,
    Verdict.modify: Effect.modify,
    Verdict.escalate: Effect.escalate,
    Verdict.block: Effect.block,
}


def combine_verdicts(current: Verdict, incoming: Verdict) -> Verdict:
    """Fold a guard's verdict into the running verdict, most severe wins.

    `uncertain` is normalized to `allow` on both sides so it can never survive
    the fold and become the engine's final verdict. The engine records the need
    for a judgment in a separate flag; letting `uncertain` linger here would
    make the running verdict mean two different things at once.
    """
    current = Verdict.allow if current is Verdict.uncertain else current
    incoming = Verdict.allow if incoming is Verdict.uncertain else incoming
    return incoming if _PRECEDENCE[incoming] > _PRECEDENCE[current] else current


def verdict_to_effect(verdict: Verdict) -> Effect:
    """Project an internal verdict onto the enforceable output enum."""
    return _VERDICT_TO_EFFECT[verdict]


_EFFECT_TO_VERDICT: dict[Effect, Verdict] = {
    Effect.allow: Verdict.allow,
    Effect.block: Verdict.block,
    Effect.modify: Verdict.modify,
    Effect.escalate: Verdict.escalate,
}


def effect_to_verdict(effect: Effect) -> Verdict:
    """Lift a principle's declared effect into a guard verdict."""
    return _EFFECT_TO_VERDICT[effect]


# --------------------------------------------------------------------------
# Audit
# --------------------------------------------------------------------------


class AuditEntry(BaseModel):
    """One line of the hash-chained ledger.

    `action_redacted` is the only place action text is persisted, and it is
    always passed through the secret redactor first — the ledger is a compliance
    artifact, so a leaked key in it is worse than no ledger at all.

    Spec: Master Build Document v3.0, Part F.1.
    """

    seq: int
    request_id: str
    ts: float = 0.0
    """Seconds since the epoch. Version 2 entries store `ts_ms` instead."""

    ts_ms: int | None = None
    v: int = 1
    """1: original format. 2: integers only, signed (`key_id`, `sig`)."""
    key_id: str = ""
    sig: str = ""

    @model_validator(mode="before")
    @classmethod
    def _time_from_ms(cls, data):
        if isinstance(data, dict) and data.get("ts") is None and data.get("ts_ms") is not None:
            data = {**data, "ts": int(data["ts_ms"]) / 1000}
        return data
    surface: str
    principal: dict[str, Any]
    action_redacted: str
    effect: Effect
    reasons: list[Reason] = Field(default_factory=list)
    prev_hash: str
    entry_hash: str = ""

    kind: str = "decision"
    """Discriminator. A ledger now carries two shapes; see `ResolutionEntry`."""

    correlation_id: str = ""
    """Copied from the request's context, so a resolution can find this entry."""

    action_digest: str = ""
    """Hash of the full tool input. Empty on entries written before 0.3.0."""

    policy_digest: str = ""
    """Hash of the policy bytes this decision was made under."""

    engine_version: str = ""

    protection_level: int | None = None
    """0: the gate ran as the same OS user as the caller. 1: a separate user."""

    request_digest: str = ""
    """Hash of the full request kept for replay (guard room). See core/replay.py."""
    card: dict[str, Any] | None = None
    """Signed yes: the effect card a person signs to approve this escalation."""
    card_digest: str = ""


class Outcome(StrEnum):
    """How an escalation ended.

    `unknown` is a real, reportable state, not a placeholder. We observe the
    human's answer through the surface's own events rather than owning the
    prompt, and an observation we cannot classify must not be recorded as
    approval. Guessing in the permissive direction is how a gate ends up
    certifying something nobody agreed to.
    """

    approved = "approved"
    denied = "denied"
    expired = "expired"
    unknown = "unknown"
    ran = "ran"
    """The tool ran after an escalation, and nobody is named as having said yes.

    What a host's "the tool ran" event proves. In an unattended run with a
    permissive mode no person saw anything, so this is never an approval."""


class Approver(BaseModel):
    """Who answered, and how we came to know it.

    `method` matters as much as `id`. "a person clicked approve in the TrustGate
    console" and "the tool subsequently executed, so permission must have been
    granted locally" are both evidence, and they are not equally strong. An
    auditor is entitled to see which one they are looking at.
    """

    id: str = "local-user"
    method: str = "unspecified"


class ResolutionEntry(BaseModel):
    """One ledger line recording how an earlier escalation was answered.

    Appended into the same hash chain as decisions, so an answer cannot be
    removed or back-dated without breaking verification the same way a decision
    would. It is a separate line rather than an edit to the original entry
    because the ledger is append-only by construction: rewriting the escalation
    in place would defeat the chain it sits in.
    """

    seq: int
    kind: str = "resolution"
    request_id: str
    """The escalated decision this answers."""

    correlation_id: str = ""
    ts: float = 0.0
    """Seconds since the epoch. Version 2 entries store `ts_ms` instead."""

    ts_ms: int | None = None
    v: int = 1
    """1: original format. 2: integers only, signed (`key_id`, `sig`)."""
    key_id: str = ""
    sig: str = ""

    @model_validator(mode="before")
    @classmethod
    def _time_from_ms(cls, data):
        if isinstance(data, dict) and data.get("ts") is None and data.get("ts_ms") is not None:
            data = {**data, "ts": int(data["ts_ms"]) / 1000}
        return data

    outcome: Outcome
    approver: dict[str, Any]
    detail: str = ""
    """Verbatim text from the surface, e.g. a denial reason. Redacted on write."""

    engine_version: str = ""

    gated: bool = False
    """Whether this answer actually held the action, or only judged it after.

    Two very different facts, and collapsing them would make the ledger lie in
    the most damaging way available to it. `true` means the action could not
    proceed until someone answered. `false` means the action already resolved
    on its own and a reviewer recorded a judgment afterwards, which is a real
    and useful compliance record but is not authorization.

    Defaults to `false` because that is the weaker claim.
    """

    approval: dict[str, Any] | None = None
    """Signed yes: the card hash and the signatures that approved it."""

    prev_hash: str
    entry_hash: str = ""


class PolicyChangeEntry(BaseModel):
    """One ledger line recording that the policy in force changed.

    Written by the guard room daemon when a policy is installed through its
    admin socket, and at start-up when the policy file differs from the last
    recorded change (edited while the daemon was down). `os_uid` comes from
    the kernel, not from the request; `by` is the name the person gave.
    """

    seq: int
    kind: str = "policy_change"
    request_id: str = ""
    old_digest: str
    new_digest: str
    by: str = ""
    os_uid: int | None = None
    note: str = ""
    engine_version: str = ""
    ts: float = 0.0
    ts_ms: int | None = None
    v: int = 1
    key_id: str = ""
    sig: str = ""
    prev_hash: str
    entry_hash: str = ""

    @model_validator(mode="before")
    @classmethod
    def _time_from_ms(cls, data):
        if isinstance(data, dict) and data.get("ts") is None and data.get("ts_ms") is not None:
            data = {**data, "ts": int(data["ts_ms"]) / 1000}
        return data


class EffectEntry(BaseModel):
    """What happened when the key desk forwarded an allowed request.

    Written after the forward, so it is the effect, not the intent. `status` is
    the upstream's HTTP status, or 0 when the forward failed (`error` says why).
    `response_sha256` lets an auditor match a response someone kept. `witnessed`
    is the decision line's receipt the desk held before it forwarded: the leaf
    index and the checkpoint size. The token the desk added is never recorded.
    """

    seq: int
    kind: str = "effect"
    request_id: str
    desk: str
    method: str
    url: str
    status: int = 0
    response_sha256: str = ""
    response_bytes: int = 0
    error: str = ""
    witnessed: dict[str, int] = Field(default_factory=dict)
    engine_version: str = ""
    ts: float = 0.0
    ts_ms: int | None = None
    v: int = 1
    key_id: str = ""
    sig: str = ""
    prev_hash: str
    entry_hash: str = ""

    @model_validator(mode="before")
    @classmethod
    def _time_from_ms(cls, data):
        if isinstance(data, dict) and data.get("ts") is None and data.get("ts_ms") is not None:
            data = {**data, "ts": int(data["ts_ms"]) / 1000}
        return data


class AliveEntry(BaseModel):
    """A heartbeat: "the gate was running at this time, under this policy".

    The guard room writes one every `every_s` seconds. A reader that sees the
    gaps between entries grow past that knows the gate was stopped, frozen or
    cut off, even if nobody wrote anything to say so. `note` is "start" on the
    first heartbeat after the daemon starts, so restarts are visible too.
    """

    seq: int
    kind: str = "alive"
    request_id: str = ""
    every_s: int
    note: str = ""
    policy_digest: str = ""
    engine_version: str = ""
    ts: float = 0.0
    ts_ms: int | None = None
    v: int = 1
    key_id: str = ""
    sig: str = ""
    prev_hash: str
    entry_hash: str = ""

    @model_validator(mode="before")
    @classmethod
    def _time_from_ms(cls, data):
        if isinstance(data, dict) and data.get("ts") is None and data.get("ts_ms") is not None:
            data = {**data, "ts": int(data["ts_ms"]) / 1000}
        return data
