"""The constitution: TrustGate's policy language.

A constitution is a YAML file of plain-English principles, each optionally bound
to a deterministic matcher. One format governs every surface. The plain-English
`statement` is what a human reads, what the LLM judge is shown, and what appears
in the audit line — so the same sentence explains a block to a developer, a
regulator, and the model.

Spec: Master Build Document v3.0, Part D.
"""

from __future__ import annotations

import hashlib
import math
import re
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, model_validator

from trustgate.core.models import ActionRequest, ActionType, Effect
from trustgate.core.normalize import extract_paths, is_read_only_shell, matches_globs


class ConstitutionError(Exception):
    """Raised when a constitution file is malformed. Message is user-facing."""


class Enforcement(StrEnum):
    deterministic = "deterministic"
    """Matched by a compiled rule. Fast, reproducible, no model call."""

    reasoning = "reasoning"
    """Evaluated by the LLM judge. Catches phrasings no pattern anticipated."""

    both = "both"
    """Deterministic match, with the judge consulted as well."""


class Severity(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Match(BaseModel):
    """The deterministic trigger for a principle.

    All populated fields must hold for the principle to fire (AND across fields,
    OR within a list). Every field is optional; an empty Match matches nothing,
    which is caught during validation rather than silently disabling a rule.
    """

    model_config = ConfigDict(extra="forbid")

    surface: list[str] | None = None
    action_type: list[ActionType] | None = None
    tool: list[str] | None = None
    any_pattern: list[str] | None = None
    """Regexes tested against `action.raw` and stringified params."""

    touches_paths: list[str] | None = None
    """Globs tested against any filesystem path mentioned by the action."""

    param_gt: dict[str, float] | None = None
    """Numeric thresholds, e.g. {"amount": 100} fires when params["amount"] > 100."""

    writes_only: bool = False
    """Ignore actions that only read: file reads, and shell commands made only of
    read-only programs with no write redirection. For rules about *changing*
    files (hook settings), not for secrets, where reading is the harm."""

    def is_empty(self) -> bool:
        return all(
            getattr(self, f) is None
            for f in ("surface", "action_type", "tool", "any_pattern", "touches_paths", "param_gt")
        )


# The constitution schema spells this field `redact` (Part D.1) while the wire
# contract calls the outcome `modify` (Part C.2). `redact` is the author-facing
# word and stays; it compiles to Effect.modify. See DEVIATIONS.md #5.
_EFFECT_ALIASES: dict[str, Effect] = {
    "allow": Effect.allow,
    "block": Effect.block,
    "escalate": Effect.escalate,
    "modify": Effect.modify,
    "redact": Effect.modify,
}


class Principle(BaseModel):
    """One rule. Stable `id`, human `statement`, optional machine `match`."""

    model_config = ConfigDict(extra="forbid")

    id: str
    statement: str
    enforcement: Enforcement
    severity: Severity = Severity.high
    match: Match | None = None
    effect: Effect = Effect.block
    approvers: list[str] | None = None
    """Signed yes: only these approvers (names from the policy's `approvers`)
    may approve this rule's escalations. None means any listed approver."""
    need: int = Field(default=1, ge=1, le=10)
    """Signed yes: how many different approvers must sign."""

    @model_validator(mode="before")
    @classmethod
    def _normalize_effect(cls, data: Any) -> Any:
        if isinstance(data, dict) and isinstance(data.get("effect"), str):
            raw = data["effect"].strip().lower()
            if raw not in _EFFECT_ALIASES:
                allowed = ", ".join(sorted(_EFFECT_ALIASES))
                raise ValueError(f"effect must be one of: {allowed} (got {data['effect']!r})")
            data = {**data, "effect": _EFFECT_ALIASES[raw].value}
        return data

    @model_validator(mode="after")
    def _check_match_present(self) -> Principle:
        needs_match = self.enforcement in (Enforcement.deterministic, Enforcement.both)
        if needs_match and (self.match is None or self.match.is_empty()):
            raise ValueError(
                f"principle {self.id!r} is {self.enforcement.value} but has no usable "
                "`match` block, so it could never fire"
            )
        # Compile eagerly so a malformed regex is a load-time error naming the
        # principle, not a surprise on the first action that reaches it.
        if self.match is not None and self.match.any_pattern:
            self.compiled_patterns()
        return self

    @property
    def is_deterministic(self) -> bool:
        return self.enforcement in (Enforcement.deterministic, Enforcement.both)

    @property
    def is_reasoning(self) -> bool:
        return self.enforcement in (Enforcement.reasoning, Enforcement.both)

    def matches(self, req: ActionRequest) -> bool:
        """Whether this principle's deterministic trigger fires on `req`.

        Populated fields are ANDed; values within a field are ORed. An empty
        `match` never fires, and validation rejects it at load time so a rule
        cannot silently enforce nothing.
        """
        m = self.match
        if m is None or m.is_empty():
            return False

        if m.surface is not None and req.surface not in m.surface:
            return False
        if m.action_type is not None and req.action.type not in m.action_type:
            return False
        if m.writes_only and self._only_reads(req):
            return False
        if m.tool is not None and req.action.tool not in m.tool:
            return False
        if m.param_gt is not None and not self._param_gt_fires(req):
            return False
        if m.any_pattern is not None and not self._pattern_fires(req):
            return False
        if m.touches_paths is not None and not self._path_fires(req):
            return False

        return True

    @staticmethod
    def _only_reads(req: ActionRequest) -> bool:
        if req.action.type is ActionType.file_read:
            return True
        if req.action.type is ActionType.shell:
            return is_read_only_shell(req.action.raw or str(req.action.params.get("command", "")))
        return False

    def _pattern_fires(self, req: ActionRequest) -> bool:
        haystack = searchable_text(req)
        return any(rx.search(haystack) for rx in self.compiled_patterns())

    def _path_fires(self, req: ActionRequest) -> bool:
        paths = extract_paths(
            req.action.type.value, req.action.tool, req.action.params, req.action.raw
        )
        globs = self.match.touches_paths or []
        return any(matches_globs(p, globs) for p in paths)

    def _param_gt_fires(self, req: ActionRequest) -> bool:
        """Strictly greater-than: "refunds over $100" leaves exactly $100 allowed.

        Fails closed. A value that is not a plain number (`"250 USD"`, `"$250"`,
        `"250,00"`, `"nan"`, `[250]`, `{"value": 250}`) fires, because the rule
        cannot tell it is small. A missing value fires too when the rule names
        its tools: `issue_refund(amount_cents=25000)` is still a refund. A
        threshold rule with no tool list ignores missing values, or it would
        fire on every action that has no such field.
        """
        for key, threshold in (self.match.param_gt or {}).items():
            if key not in req.action.params:
                if self.match.tool:
                    return True
                continue
            number = plain_number(req.action.params[key])
            if number is None or number > threshold:
                return True
        return False

    def compiled_patterns(self) -> list[re.Pattern[str]]:
        """Compile once, cache on the instance.

        Every deterministic principle is tested against every action, so
        recompiling per request would dominate the sub-50ms budget.
        """
        cached = self.__dict__.get("_pattern_cache")
        if cached is None:
            cached = compile_patterns(self.match.any_pattern or [], self.id)
            self.__dict__["_pattern_cache"] = cached
        return cached

    def triggers_judge(self, req: ActionRequest) -> bool:
        """Whether the LLM judge should evaluate this principle for `req`.

        A reasoning principle with no `match` block is always-on (evaluated on
        every request). One *with* a `match` block uses it as a cheap prefilter:
        the block does not enforce anything, it just decides whether this
        principle is worth a model call. This is what keeps the hot path free
        when a constitution contains reasoning principles. See DEVIATIONS.md #2.
        """
        if not self.is_reasoning:
            return False
        if self.match is None or self.match.is_empty():
            return True
        return self.matches(req)


class Metadata(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = "unnamed constitution"
    surface: str | None = None
    """Informational. A constitution may deliberately be surface-agnostic."""


class ApproverKey(BaseModel):
    """One person who may give a signed yes, and the key they sign with.

    `webauthn`: `public_key` is the passkey's public key (SubjectPublicKeyInfo,
    base64, as the enrol page prints it), `rp_id` the site name the passkey
    belongs to, and `origins` the pages allowed to ask for it.
    `ed25519`: `public_key` is the raw 32-byte key, base64.
    """

    model_config = ConfigDict(extra="forbid")

    type: Literal["webauthn", "ed25519"]
    public_key: str
    rp_id: str = ""
    origins: list[str] = Field(default_factory=list)
    credential_id: str = ""

    @model_validator(mode="after")
    def _check(self) -> ApproverKey:
        import base64
        import binascii

        try:
            raw = base64.b64decode(self.public_key, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("public_key must be base64") from exc
        if self.type == "ed25519" and len(raw) != 32:
            raise ValueError("an ed25519 public_key is 32 bytes")
        if self.type == "webauthn" and not self.rp_id:
            raise ValueError("a webauthn approver needs rp_id")
        return self


class Constitution(BaseModel):
    """A parsed, validated policy file."""

    model_config = ConfigDict(extra="forbid")

    version: int = 1
    metadata: Metadata = Field(default_factory=Metadata)
    principles: list[Principle] = Field(default_factory=list)

    unknown_tools: Literal["allow", "escalate", "block"] = "allow"
    """What happens to a `tool_call` whose tool no principle names and that is
    not in `known_tools`. `allow` keeps the old behaviour. A voice or support
    policy should say `escalate`: an agent that calls `wire_money` when the
    policy only knows `transfer_funds` must not get through on a spelling."""

    known_tools: list[str] = Field(default_factory=list)
    """Tools that are fine to call with no rule about them (status lookups)."""

    approvers: dict[str, ApproverKey] = Field(default_factory=dict)
    """Signed yes: who may approve escalations, with their public keys. With
    any listed, every escalation needs a signature over its effect card, and a
    typed name is no longer enough. The list sits in the policy, so who may
    approve is pinned by the policy hash like everything else."""

    _digest: str = PrivateAttr(default="")
    _source: str = PrivateAttr(default="")

    @property
    def source(self) -> str:
        """The file this was loaded from, if any. Protected from agent writes."""
        return self._source

    @property
    def digest(self) -> str:
        """SHA-256 of the exact policy bytes this was loaded from.

        Stamped on every ledger entry, so a report can show which policy was in
        force for each decision rather than whatever file exists on report day.
        Empty for a constitution built in code rather than loaded from text.
        """
        return self._digest

    @model_validator(mode="after")
    def _check_approvers(self) -> Constitution:
        for p in self.principles:
            unknown = set(p.approvers or []) - set(self.approvers)
            if unknown:
                raise ValueError(f"rule {p.id} names approvers not listed: "
                                 f"{', '.join(sorted(unknown))}")
            pool = len(p.approvers) if p.approvers else len(self.approvers)
            if self.approvers and p.need > pool:
                raise ValueError(f"rule {p.id} needs {p.need} approvers but only {pool} may sign")
        return self

    @model_validator(mode="after")
    def _check_unique_ids(self) -> Constitution:
        seen: set[str] = set()
        for p in self.principles:
            if p.id in seen:
                raise ValueError(
                    f"duplicate principle id {p.id!r}; ids appear in audit lines "
                    "and must be unique"
                )
            seen.add(p.id)
        return self

    # -- accessors (Part D.4) ---------------------------------------------

    def knows_tool(self, tool: str) -> bool:
        """Whether this policy names `tool` anywhere: a rule or `known_tools`."""
        name = tool.lower()
        if name in {t.lower() for t in self.known_tools}:
            return True
        return any(
            p.match is not None and p.match.tool and name in {t.lower() for t in p.match.tool}
            for p in self.principles
        )

    @property
    def deterministic_principles(self) -> list[Principle]:
        return [p for p in self.principles if p.is_deterministic]

    @property
    def reasoning_principles(self) -> list[Principle]:
        return [p for p in self.principles if p.is_reasoning]

    def by_id(self, principle_id: str) -> Principle | None:
        return next((p for p in self.principles if p.id == principle_id), None)

    def principles_needing_judge(self, req: ActionRequest) -> list[Principle]:
        """Reasoning principles whose prefilter fires for this request."""
        return [p for p in self.principles if p.triggers_judge(req)]

    def render_for_judge(self, principles: list[Principle] | None = None) -> str:
        """The numbered plain-English list shown to the LLM judge."""
        subset = self.reasoning_principles if principles is None else principles
        return "\n".join(f"{i}. [{p.id}] {p.statement}" for i, p in enumerate(subset, start=1))

    # -- loading ----------------------------------------------------------

    @classmethod
    def from_file(cls, path: str | Path) -> Constitution:
        path = Path(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConstitutionError(f"cannot read constitution at {path}: {exc}") from exc
        constitution = cls.from_yaml(text, source=str(path))
        constitution._source = str(path.resolve())
        return constitution

    @classmethod
    def from_yaml(cls, text: str, source: str = "<string>") -> Constitution:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ConstitutionError(f"{source}: invalid YAML: {exc}") from exc

        if not isinstance(data, dict):
            raise ConstitutionError(
                f"{source}: top level must be a mapping, got {type(data).__name__}"
            )

        try:
            constitution = cls.model_validate(data)
        except ValidationError as exc:
            raise ConstitutionError(_format_errors(source, data, exc)) from exc
        constitution._digest = policy_digest(text)
        return constitution


def policy_digest(text: str | bytes) -> str:
    """`sha256:<hex>` of policy text. One function so every caller agrees."""
    data = text.encode("utf-8") if isinstance(text, str) else text
    return "sha256:" + hashlib.sha256(data).hexdigest()


_PLAIN_NUMBER = re.compile(r"\s*-?\d+(\.\d+)?\s*")


def plain_number(value: Any) -> float | None:
    """The value as a finite number, or None if it is anything else."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        number = float(value)
    elif isinstance(value, str) and _PLAIN_NUMBER.fullmatch(value):
        number = float(value)
    else:
        return None
    return number if math.isfinite(number) else None


def compile_patterns(patterns: list[str], principle_id: str) -> list[re.Pattern[str]]:
    """Compile a principle's regexes, naming the principle on failure."""
    compiled: list[re.Pattern[str]] = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern))
        except re.error as exc:
            raise ValueError(
                f"principle {principle_id!r} has an invalid regex {pattern!r}: {exc}"
            ) from exc
    return compiled


def searchable_text(req: ActionRequest) -> str:
    """The text a principle's `any_pattern` is tested against.

    Deliberately excludes `context.ingested_content`. Ingested content is
    untrusted data that the agent happens to have read — a README that documents
    `rm -rf /` must not block a deploy, and a web page containing "terraform
    destroy" must not escalate an unrelated action. Scanning that content is the
    Context Guard's job, and it reports `uncertain` rather than enforcing.
    """
    parts = [req.action.raw, req.action.tool]
    for key, value in (req.action.params or {}).items():
        parts.append(f"{key}={value}")
    return "\n".join(p for p in parts if p)


def _format_errors(source: str, data: dict[str, Any], exc: ValidationError) -> str:
    """Turn a Pydantic error dump into something a policy author can act on."""
    lines = [f"{source}: constitution is invalid:"]
    raw_principles = data.get("principles") or []
    for err in exc.errors():
        loc = list(err["loc"])
        label = ".".join(str(p) for p in loc) or "<root>"
        # Name the offending principle by id rather than by list index.
        if len(loc) >= 2 and loc[0] == "principles" and isinstance(loc[1], int):
            idx = loc[1]
            pid = None
            if idx < len(raw_principles) and isinstance(raw_principles[idx], dict):
                pid = raw_principles[idx].get("id")
            where = f"principle {pid!r}" if pid else f"principles[{idx}]"
            field = ".".join(str(p) for p in loc[2:])
            label = f"{where}{'.' + field if field else ''}"
        lines.append(f"  - {label}: {err['msg']}")
    return "\n".join(lines)
