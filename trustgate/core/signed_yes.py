"""Signed yes: an approval that cannot be faked, swapped or replayed.

When a rule sends an action to a person, the gate builds an **effect card**
from facts only: which machine, which request, the tool, the hash of the
exact tool input, a short redacted summary of it, the rules that matched, the
policy hash, when the card expires, and who may approve. The model's own
words (its reasons, its explanations) are never on the card.

An approval is a signature over the card's hash by a key listed for that
person in the policy:

* `webauthn`: a passkey (Touch ID, a phone, a security key). The card hash is
  the WebAuthn challenge, so the browser and the authenticator sign over it.
* `ed25519`: a plain key file, for a reviewer without a passkey. Keep it on
  another device: a key the agent's user can read is no key at all.

The gate accepts an approval only if every signature checks, each signer is
listed for this rule, enough different people signed (`need`), the card is
this action's card, and it has not expired. A card names one request id and
an escalation is answered once, so a signature cannot be used twice.

The verifier runs the same checks offline (check 5).
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field

CARD_TYPE = "trustgate.effect-card"
ED25519_CONTEXT = b"trustgate signed yes v1\n"
"""Prefixed to the card hash before an ed25519 signature, so the key never
signs bytes that could mean something else."""
MAX_SUMMARY = 4000
"""Longest action a card shows whole. A longer one shows its start and its end
and says how much is hidden, so a harmless start cannot hide the real action
at the end (exp5-7)."""


# -- the card ------------------------------------------------------------------------


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def card_digest(card: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical(card)).hexdigest()


def requirement(constitution, reasons) -> tuple[list[str], int] | None:
    """Who may approve, and how many must, for an escalation with these reasons.

    None when the policy lists no approvers: then the old, named-only path
    applies and the pack says the approval was not signed. With approvers,
    every escalation needs a signed yes. A rule may narrow the list and raise
    `need`; with several rules, the strictest wins.
    """
    listed = sorted((getattr(constitution, "approvers", None) or {}).keys())
    if not listed:
        return None
    by_id = {p.id: p for p in constitution.principles}
    allowed, need = set(listed), 1
    for reason in reasons:
        rule = by_id.get(getattr(reason, "rule_id", None) or reason.get("rule_id", ""))
        if rule is None:
            continue
        if rule.approvers:
            allowed &= set(rule.approvers)
        need = max(need, rule.need)
    return sorted(allowed), need


def build_card(*, machine: str, request_id: str, tool: str, summary: str, action_digest: str,
               rules: list[str], policy_digest: str, created_ms: int, ttl_ms: int,
               approvers: list[str], need: int) -> dict:
    return {
        "type": CARD_TYPE,
        "v": 1,
        "machine": machine,
        "request_id": request_id,
        "tool": tool,
        **_shown(summary),
        "action_digest": action_digest,
        "rules": sorted(rules),
        "policy_digest": policy_digest,
        "created_ms": int(created_ms),
        "expires_ms": int(created_ms) + int(ttl_ms),
        "approvers": sorted(approvers),
        "need": int(need),
    }


def _shown(summary: str) -> dict:
    if len(summary) <= MAX_SUMMARY:
        return {"action": summary}
    half = MAX_SUMMARY // 2
    hidden = len(summary) - 2 * half
    return {"action": f"{summary[:half]}\n[... {hidden} characters not shown ...]\n"
                      f"{summary[-half:]}",
            "action_chars": len(summary), "hidden_chars": hidden}


def card_matches(card: dict, ask: dict, needed: tuple[list[str], int]) -> list[str]:
    """Why this card is not the one the gate would have made for `ask`, if it is not.

    The verifier's own rebuild of everything on the card except the clock and
    the text: someone holding the machine key could otherwise rewrite the
    question with a weaker card (need 1 instead of 2, a wider list of people,
    another action) and get a real person to sign that (exp5-10).
    """
    allowed, need = needed
    want = {"request_id": ask.get("request_id"), "action_digest": ask.get("action_digest"),
            "policy_digest": ask.get("policy_digest"), "approvers": sorted(allowed),
            "need": need, "rules": sorted(str(r.get("rule_id", ""))
                                          for r in ask.get("reasons") or [])}
    return [f"the card's {k} is {card.get(k)!r}, the policy asks for {v!r}"
            for k, v in want.items() if card.get(k) != v]


# -- one signature ---------------------------------------------------------------------


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    text = str(text)
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def key_id(public_b64: str) -> str:
    """A short, stable name for an approver's key, printed next to each approval."""
    return hashlib.sha256(base64.b64decode(public_b64)).hexdigest()[:16]


def sign_ed25519(digest: str, name: str, private_key) -> dict:
    """Make an ed25519 signed yes. `private_key` is a cryptography Ed25519PrivateKey."""
    sig = private_key.sign(ED25519_CONTEXT + digest.encode())
    return {"type": "ed25519", "approver": name, "card_digest": digest,
            "sig": base64.b64encode(sig).decode()}


def _check_ed25519(yes: dict, key: dict) -> str:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(key["public_key"]))
        public.verify(base64.b64decode(yes["sig"]),
                      ED25519_CONTEXT + str(yes["card_digest"]).encode())
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return "signature does not check"
    return ""


def challenge_for(digest: str) -> bytes:
    """The WebAuthn challenge for a card: the 32 raw bytes of its hash."""
    return bytes.fromhex(digest.removeprefix("sha256:"))


def _check_webauthn(yes: dict, key: dict) -> str:
    """Check a WebAuthn assertion over the card, the way a relying party does."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    try:
        auth = unb64url(yes["authenticator_data"])
        client_raw = unb64url(yes["client_data_json"])
        client = json.loads(client_raw)
        sig = unb64url(yes["signature"])
    except (KeyError, ValueError, TypeError):
        return "malformed passkey answer"
    if client.get("type") != "webauthn.get":
        return "not a passkey sign-in answer"
    if client.get("challenge") != b64url(challenge_for(str(yes.get("card_digest", "")))):
        return "the passkey signed a different card"
    origins = key.get("origins") or []
    if origins and client.get("origin") not in origins:
        return f"signed on an origin the policy does not list ({client.get('origin')})"
    if len(auth) < 37:
        return "authenticator data too short"
    rp_id = key.get("rp_id") or ""
    if not rp_id or auth[:32] != hashlib.sha256(rp_id.encode()).digest():
        return "signed for another site (rp id)"
    flags = auth[32]
    if not flags & 0x01:
        return "no user presence"
    if not flags & 0x04:
        return "the person was not verified (no PIN or biometric)"
    signed = auth + hashlib.sha256(client_raw).digest()
    try:
        public = serialization.load_der_public_key(base64.b64decode(key["public_key"]))
        if isinstance(public, ec.EllipticCurvePublicKey):
            public.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
        elif isinstance(public, ed25519.Ed25519PublicKey):
            public.verify(sig, signed)
        else:
            return "unsupported passkey type"
    except (InvalidSignature, ValueError, TypeError):
        return "signature does not check"
    return ""


def check_one(yes: dict, digest: str, approvers: dict) -> str:
    """Why this signed yes is not good for `digest`, or "" if it is."""
    name = str(yes.get("approver", ""))
    key = approvers.get(name)
    if key is None:
        return f"{name or 'someone'} is not an approver in this policy"
    key = key if isinstance(key, dict) else key.model_dump()
    if yes.get("card_digest") != digest:
        return f"{name} signed a different card"
    if yes.get("type") != key.get("type"):
        return f"{name}'s key in the policy is {key.get('type')}, not {yes.get('type')}"
    problem = (_check_ed25519 if key["type"] == "ed25519" else _check_webauthn)(yes, key)
    return f"{name}: {problem}" if problem else ""


# -- an approval -------------------------------------------------------------------------


@dataclass
class Verdict:
    ok: bool
    signers: list[dict] = field(default_factory=list)
    """name, type, key id of each good signature."""
    problems: list[str] = field(default_factory=list)


def check_approval(card: dict, digest: str, yeses: list[dict], approvers: dict,
                   at_ms: int) -> Verdict:
    """All the gate's checks for one approval. Pure; used by the gate and the verifier."""
    v = Verdict(ok=False)
    if card_digest(card) != digest:
        v.problems.append("the card does not match its hash")
        return v
    if at_ms > int(card.get("expires_ms", 0)):
        v.problems.append("the card had expired")
    allowed = set(card.get("approvers") or [])
    names: set[str] = set()
    for yes in yeses or []:
        name = str(yes.get("approver", ""))
        problem = check_one(yes, digest, approvers)
        if not problem and name not in allowed:
            problem = f"{name} may not approve this rule"
        if problem:
            v.problems.append(problem)
            continue
        if name in names:
            continue  # the same person twice counts once
        names.add(name)
        key = approvers[name]
        key = key if isinstance(key, dict) else key.model_dump()
        v.signers.append({"name": name, "type": key["type"], "key_id": key_id(key["public_key"])})
    need = int(card.get("need", 1))
    if len(names) < need:
        v.problems.append(f"{len(names)} of {need} needed approvers signed")
    v.ok = not v.problems
    return v


# -- verifier check 5 ------------------------------------------------------------------


def check_approvals(entries, files, report, Check):
    """Check 5: every approval of a held action is a signed yes over its card."""
    from trustgate.core.audit import entry_time
    from trustgate.core.constitution import Constitution

    c = Check(5, "Approvals are signed yeses")
    asked = {e.get("request_id"): e for e in entries
             if e.get("kind", "decision") == "decision" and e.get("effect") == "escalate"}
    approved = [e for e in entries
                if e.get("kind") == "resolution" and e.get("outcome") == "approved"]
    signed = unsigned = 0
    for r in approved:
        rid = r.get("request_id")
        ask = asked.get(rid)
        if ask is None:
            c.unproven(f"approval of {rid}, whose question is not in this bundle")
            continue
        card = ask.get("card")
        # The policy the question was decided under, not the one the card names:
        # a rewritten question must not get to pick its own rules.
        policy = files.get("policies/" + str(ask.get("policy_digest", ""))
                           .removeprefix("sha256:") + ".yaml")
        if policy is None:
            if card:
                c.unproven(f"approval of {rid}: its policy is not in the bundle, so the "
                           "approvers' keys are unknown")
            else:
                unsigned += 1
            continue
        constitution = Constitution.from_yaml(policy.decode("utf-8"))
        needed = requirement(constitution, ask.get("reasons") or [])
        if not card:
            if needed is not None:
                c.fail(f"approval of {rid}: the policy asks for a signed yes, but the "
                       "question carries no card (removed?) and the approval no signature")
            else:
                unsigned += 1
            continue
        if needed is None:
            c.fail(f"approval of {rid}: the question carries a card, but its policy lists "
                   "no approvers")
            continue
        mismatch = card_matches(card, ask, needed)
        if mismatch:
            c.fail(f"approval of {rid}: " + "; ".join(mismatch))
            continue
        approval = r.get("approval") or {}
        approvers = constitution.approvers
        at_ms = r.get("ts_ms") or int(entry_time(r) * 1000)
        verdict = check_approval(card, str(ask.get("card_digest", "")),
                                 list(approval.get("yes") or []), approvers, int(at_ms))
        if approval.get("card_digest") != ask.get("card_digest"):
            verdict.ok = False
            verdict.problems.insert(0, "the approval names another card")
        if not verdict.ok:
            c.fail(f"approval of {rid}: " + "; ".join(verdict.problems))
            continue
        signed += 1
        for s in verdict.signers:
            report.approvals.append({"request_id": rid, "approver": s["name"],
                                     "key_id": s["key_id"], "when": at_ms})
    c.summary = f"{signed} signed approvals verified"
    if unsigned:
        c.unproven(f"{unsigned} approvals carry no signed yes, only a name (their policy "
                   "listed no approvers, or is not in the bundle)")
    return c
