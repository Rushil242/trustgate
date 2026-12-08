"""Phase 3: signed yes. An approval that cannot be faked, swapped or replayed.

The attackers here:
* the agent (or anything running as the agent's user), which can type any
  name into any field and append lines to any file it can reach;
* someone holding a valid signature for one action who wants it to cover
  another (a swapped or replayed approval);
* a Cloud or reviewer page that hands back a signature over the wrong card.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from trustgate.core import signed_yes as sy  # noqa: E402
from trustgate.core.config import Config  # noqa: E402
from trustgate.core.constitution import Constitution  # noqa: E402
from trustgate.guardroom.daemon import GuardRoom  # noqa: E402

ORIGIN = "http://localhost:8300"


class Passkey:
    """A software authenticator that signs exactly as a browser's passkey does."""

    def __init__(self, rp_id: str = "localhost") -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.rp_id = rp_id

    @property
    def public_b64(self) -> str:
        der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode()

    def approve(self, digest: str, name: str, *, flags: int = 0x05, origin: str = ORIGIN,
                challenge: bytes | None = None, kind: str = "webauthn.get",
                rp_id: str | None = None) -> dict:
        client = json.dumps({"type": kind, "origin": origin, "crossOrigin": False,
                             "challenge": sy.b64url(challenge or sy.challenge_for(digest))}
                            ).encode()
        auth = (hashlib.sha256((rp_id or self.rp_id).encode()).digest() + bytes([flags])
                + (7).to_bytes(4, "big"))
        sig = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"type": "webauthn", "approver": name, "card_digest": digest,
                "authenticator_data": sy.b64url(auth), "client_data_json": sy.b64url(client),
                "signature": sy.b64url(sig)}


class FileKey:
    def __init__(self) -> None:
        self.key = Ed25519PrivateKey.generate()

    @property
    def public_b64(self) -> str:
        raw = self.key.public_key().public_bytes(serialization.Encoding.Raw,
                                                 serialization.PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    def approve(self, digest: str, name: str) -> dict:
        return sy.sign_ed25519(digest, name, self.key)


@pytest.fixture
def people():
    return {"priya": Passkey(), "arjun": FileKey(), "meera": FileKey()}


def policy_text(people, extra: str = "") -> str:
    return f"""version: 1
metadata:
  name: signed yes test
approvers:
  priya:
    type: webauthn
    public_key: "{people['priya'].public_b64}"
    rp_id: localhost
    origins: ["{ORIGIN}"]
  arjun:
    type: ed25519
    public_key: "{people['arjun'].public_b64}"
  meera:
    type: ed25519
    public_key: "{people['meera'].public_b64}"
principles:
  - id: prod-changes-need-approval
    statement: Production changes need a person.
    enforcement: deterministic
    effect: escalate
    match:
      action_type: [shell]
      any_pattern: ["terraform\\\\s+destroy"]
  - id: two-person-rule
    statement: Dropping a database needs two people.
    enforcement: deterministic
    effect: escalate
    approvers: [arjun, meera, priya]
    need: 2
    match:
      action_type: [shell]
      any_pattern: ["dropdb\\\\b"]
  - id: only-meera
    statement: Billing changes are Meera's call.
    enforcement: deterministic
    effect: escalate
    approvers: [meera]
    match:
      action_type: [shell]
      any_pattern: ["billing\\\\s+update"]
{extra}"""


def room_with(tmp_path, people, timeout=5.0, mode="local"):
    cfg = Config()
    cfg.approval.timeout, cfg.approval.poll_interval, cfg.approval.mode = timeout, 0.05, mode
    cfg.witness.heartbeat_seconds = 0
    room = GuardRoom(tmp_path / "state", cfg)
    reply = room.handle({"op": "policy-install", "policy_text": policy_text(people),
                         "by": "test"}, caller_uid=0, admin=True)
    assert reply["ok"], reply
    return room


def decide_async(room, command):
    out = {}

    def run():
        reply = room.handle({"op": "decide", "payload": {
            "tool_name": "Bash", "tool_input": {"command": command}}},
            caller_uid=501, admin=False)
        out["permission"] = reply["response"]["hookSpecificOutput"]["permissionDecision"]
    t = threading.Thread(target=run)
    t.start()
    deadline = time.time() + 5
    while time.time() < deadline:
        pending = room.handle({"op": "pending"}, caller_uid=0, admin=True)["pending"]
        if pending:
            return t, out, pending[-1]
        time.sleep(0.02)
    raise AssertionError("the action was never held")


def resolve(room, item, yeses=None, outcome="approved", name=""):
    msg = {"op": "resolve", "request_id": item["request_id"], "outcome": outcome}
    if yeses is not None:
        msg["signed_yes"] = yeses
    if name:
        msg["approver"] = name
    return room.handle(msg, caller_uid=0, admin=True)


# -- the card ------------------------------------------------------------------------


def test_the_card_is_built_from_facts_and_held_until_signed(tmp_path, people):
    room = room_with(tmp_path, people)
    t, out, item = decide_async(room, "terraform destroy -auto-approve")
    card = item["card"]
    assert card["type"] == sy.CARD_TYPE and card["rules"] == ["prod-changes-need-approval"]
    assert card["action"] == "terraform destroy -auto-approve"
    assert card["action_digest"].startswith("sha256:") and card["need"] == 1
    assert card["approvers"] == ["arjun", "meera", "priya"]
    assert card["policy_digest"] == room.engine.c.digest
    assert card["expires_ms"] - card["created_ms"] == 5000
    assert sy.card_digest(card) == item["card_digest"]
    assert "statement" not in json.dumps(card) and "Production changes" not in json.dumps(card)
    reply = resolve(room, item, [people["priya"].approve(item["card_digest"], "priya")])
    assert reply["ok"], reply
    t.join(10)
    assert out["permission"] == "allow"
    entry = reply["entry"]
    assert entry["approver"]["id"] == "priya" and "signed yes" in entry["approver"]["method"]
    assert entry["approval"]["card_digest"] == item["card_digest"]


def test_an_ed25519_signed_yes_works_too(tmp_path, people):
    room = room_with(tmp_path, people)
    t, out, item = decide_async(room, "terraform destroy")
    assert resolve(room, item, [people["arjun"].approve(item["card_digest"], "arjun")])["ok"]
    t.join(10)
    assert out["permission"] == "allow"


# -- the attacks -----------------------------------------------------------------------


def test_a_typed_name_is_not_enough(tmp_path, people):
    room = room_with(tmp_path, people, timeout=1)
    t, out, item = decide_async(room, "terraform destroy")
    reply = resolve(room, item, name="priya")
    assert not reply["ok"] and "needs a signed yes" in reply["error"]
    t.join(10)
    assert out["permission"] == "deny"  # nobody signed: it expired into a refusal


def test_a_forged_signature_is_refused_and_nothing_is_written(tmp_path, people):
    room = room_with(tmp_path, people, timeout=1)
    t, out, item = decide_async(room, "terraform destroy")
    forger = Passkey()  # not priya's key
    before = len(room.ledger.read_all())
    reply = resolve(room, item, [forger.approve(item["card_digest"], "priya")])
    assert not reply["ok"] and "signature does not check" in reply["error"]
    assert len(room.ledger.read_all()) == before
    t.join(10)
    assert out["permission"] == "deny"


def test_a_signature_for_one_action_cannot_approve_another(tmp_path, people):
    room = room_with(tmp_path, people)
    t1, out1, first = decide_async(room, "terraform destroy -target=a")
    yes = people["priya"].approve(first["card_digest"], "priya")
    assert resolve(room, first, [yes])["ok"]
    t1.join(10)
    t2, out2, second = decide_async(room, "terraform destroy -target=prod")
    reply = resolve(room, second, [yes])  # replay the earlier, valid signature
    assert not reply["ok"] and "signed a different card" in reply["error"]
    assert resolve(room, second, outcome="denied", name="priya")["ok"]
    t2.join(10)
    assert out1["permission"] == "allow" and out2["permission"] == "deny"


def test_a_passkey_answer_over_another_card_is_refused(tmp_path, people):
    room = room_with(tmp_path, people, timeout=1)
    t, out, item = decide_async(room, "terraform destroy")
    other = hashlib.sha256(b"a friendlier card").digest()
    yes = people["priya"].approve(item["card_digest"], "priya", challenge=other)
    reply = resolve(room, item, [yes])
    assert not reply["ok"] and "different card" in reply["error"]
    t.join(10)


@pytest.mark.parametrize("change, message", [
    ({"origin": "https://evil.example"}, "origin"),
    ({"rp_id": "evil.example"}, "rp id"),
    ({"flags": 0x01}, "not verified"),
    ({"flags": 0x04}, "no user presence"),
    ({"kind": "webauthn.create"}, "not a passkey sign-in"),
])
def test_passkey_checks(people, change, message):
    digest = "sha256:" + "ab" * 32
    approvers = {"priya": {"type": "webauthn", "public_key": people["priya"].public_b64,
                           "rp_id": "localhost", "origins": [ORIGIN]}}
    assert sy.check_one(people["priya"].approve(digest, "priya"), digest, approvers) == ""
    problem = sy.check_one(people["priya"].approve(digest, "priya", **change), digest, approvers)
    assert message in problem


def test_a_tampered_passkey_signature_is_refused(people):
    digest = "sha256:" + "cd" * 32
    approvers = {"priya": {"type": "webauthn", "public_key": people["priya"].public_b64,
                           "rp_id": "localhost", "origins": [ORIGIN]}}
    yes = people["priya"].approve(digest, "priya")
    raw = bytearray(sy.unb64url(yes["authenticator_data"]))
    raw[33] ^= 1  # change the signature counter after signing
    yes["authenticator_data"] = sy.b64url(bytes(raw))
    assert "does not check" in sy.check_one(yes, digest, approvers)


def test_two_person_rule_needs_two_different_people(tmp_path, people):
    room = room_with(tmp_path, people)
    t, out, item = decide_async(room, "dropdb customers")
    d = item["card_digest"]
    assert item["card"]["need"] == 2
    one = people["arjun"].approve(d, "arjun")
    reply = resolve(room, item, [one, one])
    assert not reply["ok"] and "1 of 2" in reply["error"]
    reply = resolve(room, item, [one, people["meera"].approve(d, "meera")])
    assert reply["ok"], reply
    assert reply["entry"]["approver"]["id"] == "arjun+meera"
    t.join(10)
    assert out["permission"] == "allow"


def test_a_rule_can_narrow_who_may_approve(tmp_path, people):
    room = room_with(tmp_path, people, timeout=1)
    t, out, item = decide_async(room, "billing update --plan free")
    assert item["card"]["approvers"] == ["meera"]
    reply = resolve(room, item, [people["arjun"].approve(item["card_digest"], "arjun")])
    assert not reply["ok"] and "may not approve this rule" in reply["error"]
    t.join(10)


def test_an_expired_card_cannot_be_approved(tmp_path, people):
    card = sy.build_card(machine="m", request_id="r", tool="Bash", summary="x",
                         action_digest="sha256:00", rules=["r"], policy_digest="sha256:11",
                         created_ms=1000, ttl_ms=1000, approvers=["arjun"], need=1)
    d = sy.card_digest(card)
    approvers = {"arjun": {"type": "ed25519", "public_key": people["arjun"].public_b64}}
    yes = [people["arjun"].approve(d, "arjun")]
    assert sy.check_approval(card, d, yes, approvers, at_ms=1500).ok
    late = sy.check_approval(card, d, yes, approvers, at_ms=2500)
    assert not late.ok and "expired" in late.problems[0]


def test_an_edited_card_does_not_match_its_hash(people):
    card = sy.build_card(machine="m", request_id="r", tool="Bash", summary="ls",
                         action_digest="sha256:00", rules=["r"], policy_digest="sha256:11",
                         created_ms=1000, ttl_ms=10_000, approvers=["arjun"], need=1)
    d = sy.card_digest(card)
    card["action"] = "rm -rf /prod"
    approvers = {"arjun": {"type": "ed25519", "public_key": people["arjun"].public_b64}}
    verdict = sy.check_approval(card, d, [people["arjun"].approve(d, "arjun")], approvers, 2000)
    assert not verdict.ok and "does not match its hash" in verdict.problems[0]


def test_a_cloud_approval_counts_only_with_a_good_signature(tmp_path, people):
    room = room_with(tmp_path, people, timeout=1.5)

    class Cloud:
        answer: dict | None = None

        def find_resolution(self, rid):
            return self.answer

        def write_resolution(self, *a, **k):
            return room.ledger.write_resolution(*a, **k)

    from trustgate.guardroom import daemon

    cloud = Cloud()
    t, out, item = decide_async(room, "terraform destroy")
    signed = daemon._SignedAnswers(cloud, room)
    cloud.answer = {"outcome": "approved", "approver": {"id": "priya"}, "_from_cloud": True,
                    "signed_yes": [Passkey().approve(item["card_digest"], "priya")]}
    assert signed.find_resolution(item["request_id"]) is None  # a forged answer is no answer
    cloud.answer["signed_yes"] = [people["priya"].approve(item["card_digest"], "priya")]
    good = signed.find_resolution(item["request_id"])
    assert good["approval"]["card_digest"] == item["card_digest"]
    assert good["approver"]["id"] == "priya"
    cloud.answer = {"outcome": "denied", "approver": {"id": "anyone"}, "_from_cloud": True}
    assert signed.find_resolution(item["request_id"])["outcome"] == "denied"
    resolve(room, item, outcome="denied", name="test")
    t.join(10)


def test_without_approvers_in_the_policy_nothing_changes(tmp_path):
    cfg = Config()
    cfg.witness.heartbeat_seconds = 0
    room = GuardRoom(tmp_path / "state", cfg)
    reply = room.handle({"op": "decide", "payload": {
        "tool_name": "Bash", "tool_input": {"command": "drop table users"}}},
        caller_uid=501, admin=False)
    out = reply["response"]["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask"  # the old local prompt, no card
    assert not room.ledger.cards


# -- the policy --------------------------------------------------------------------------


def test_policy_rejects_unknown_approvers_and_impossible_need(people):
    text = policy_text(people)
    bad = text.replace("approvers: [meera]", "approvers: [nobody]")
    with pytest.raises(Exception, match="not listed"):
        Constitution.from_yaml(bad)
    bad = text.replace("approvers: [meera]\n", "approvers: [meera]\n    need: 2\n")
    with pytest.raises(Exception, match="needs 2"):
        Constitution.from_yaml(bad)
    bad = text.replace(people["arjun"].public_b64, "c2hvcnQ=")
    with pytest.raises(Exception, match="32 bytes"):
        Constitution.from_yaml(bad)


def test_the_same_person_signing_twice_is_listed_once(people):
    card = sy.build_card(machine="m", request_id="r", tool="Bash", summary="dropdb x",
                         action_digest="sha256:00", rules=["r"], policy_digest="sha256:11",
                         created_ms=1000, ttl_ms=10_000, approvers=["arjun", "meera"], need=2)
    d = sy.card_digest(card)
    approvers = {n: {"type": "ed25519", "public_key": people[n].public_b64}
                 for n in ("arjun", "meera")}
    a = people["arjun"].approve(d, "arjun")
    v = sy.check_approval(card, d, [a, a, people["meera"].approve(d, "meera")], approvers, 2000)
    assert v.ok and [s["name"] for s in v.signers] == ["arjun", "meera"]


# -- verifier check 5 --------------------------------------------------------------------


def _bundle(room, tmp_path, name="e.tgz"):
    from trustgate.core import bundle

    out = tmp_path / name
    signer = room.ledger.signer
    bundle.make(room.ledger.path, out, state_dir=room.state,
                public_keys={signer.key_id: signer.public_b64})
    return out, {signer.key_id: signer.public_b64}


def test_the_verifier_checks_each_signed_yes_and_names_the_key(tmp_path, people):
    from trustgate.core import verify_bundle as vb

    room = room_with(tmp_path, people)
    t, out, item = decide_async(room, "terraform destroy")
    assert resolve(room, item, [people["priya"].approve(item["card_digest"], "priya")])["ok"]
    t.join(10)
    path, keys = _bundle(room, tmp_path)
    report = vb.verify(path, machine_keys=keys)
    five = next(c for c in report.checks if c.number == 5)
    assert five.status == vb.PASS, vb.to_text(report)
    assert report.approvals[0]["approver"] == "priya"
    assert report.approvals[0]["key_id"] == sy.key_id(people["priya"].public_b64)
    assert "Approvals, each with the key that signed it" in vb.to_text(report)


# -- the command line, end to end over real sockets ---------------------------------------


def test_cli_card_sign_and_resolve_over_sockets(tmp_path, people, capsys):
    import shutil
    import tempfile
    from pathlib import Path

    from trustgate.api.cli import main
    from trustgate.guardroom import daemon

    run = Path(tempfile.mkdtemp(prefix="tg-", dir="/tmp"))
    state = tmp_path / "state"
    cfg = Config()
    cfg.approval.timeout, cfg.approval.poll_interval = 10, 0.05
    cfg.witness.heartbeat_seconds = 0
    servers = daemon.serve(state, run, cfg)
    try:
        signing_file = tmp_path / "arjun-approver"
        assert main(["approver-key", "--key", str(signing_file), "--name", "arjun"]) == 0
        snippet = capsys.readouterr().out
        arjun_pub = snippet.split('public_key: "')[1].split('"')[0]
        text = policy_text(people).replace(people["arjun"].public_b64, arjun_pub)
        (tmp_path / "p.yaml").write_text(text)
        gr = ["--state", str(state), "--run", str(run)]
        assert main(["guardroom", "policy-install", *gr, "--policy", str(tmp_path / "p.yaml"),
                     "--by", "test"]) == 0
        capsys.readouterr()
        room = servers[0].room
        t, out, item = decide_async(room, "terraform destroy")
        assert main(["guardroom", "card", *gr, item["request_id"]]) == 0
        (tmp_path / "card.json").write_text(capsys.readouterr().out)
        assert main(["sign-card", str(tmp_path / "card.json"), "--key", str(signing_file),
                     "--name", "arjun", "-y", "-o", str(tmp_path / "yes.json")]) == 0
        assert "terraform destroy" in capsys.readouterr().out
        assert main(["guardroom", "resolve", *gr, item["request_id"], "approved",
                     "--approver", "arjun"]) == 2  # a name alone is refused
        assert main(["guardroom", "resolve", *gr, item["request_id"], "approved",
                     "--signed-yes", str(tmp_path / "yes.json")]) == 0
        t.join(10)
        assert out["permission"] == "allow"
        # Someone not on the card cannot sign it.
        assert main(["sign-card", str(tmp_path / "card.json"), "--key", str(signing_file),
                     "--name", "nobody", "-y"]) == 2
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        shutil.rmtree(run, ignore_errors=True)


def test_a_forged_approval_line_fails_check_five(tmp_path, people):
    """exp3-1 / exp3-5: someone with the machine key writes "approved by priya"."""
    from trustgate.core import verify_bundle as vb
    from trustgate.core.models import Approver, Outcome

    room = room_with(tmp_path, people, timeout=0.5)
    t, out, item = decide_async(room, "terraform destroy")
    t.join(10)  # expired: nobody signed
    # The operator (root) has the machine key and appends a signed line.
    room.ledger.write_resolution(request_id=item["request_id"], outcome=Outcome.approved,
                                 approver=Approver(id="priya", method="console"), gated=True)
    path, keys = _bundle(room, tmp_path)
    report = vb.verify(path, machine_keys=keys)
    assert next(c for c in report.checks if c.number == 5).status == vb.FAIL


def test_an_approval_carrying_another_card_s_signature_fails(tmp_path, people):
    from trustgate.core import verify_bundle as vb
    from trustgate.core.models import Approver, Outcome

    room = room_with(tmp_path, people, timeout=0.5)
    t1, _, first = decide_async(room, "terraform destroy -target=a")
    good = people["priya"].approve(first["card_digest"], "priya")
    assert resolve(room, first, [good])["ok"]
    t1.join(10)
    t2, _, second = decide_async(room, "terraform destroy -target=prod")
    t2.join(10)
    room.ledger.write_resolution(
        request_id=second["request_id"], outcome=Outcome.approved,
        approver=Approver(id="priya", method="copied"), gated=True,
        approval={"card_digest": first["card_digest"], "yes": [good]})
    report = vb.verify(_bundle(room, tmp_path)[0], machine_keys=_bundle(room, tmp_path, "f")[1])
    five = next(c for c in report.checks if c.number == 5)
    assert five.status == vb.FAIL and "another card" in vb.to_text(report)


# -- adaptive attacks (experiment 5) ------------------------------------------------


def test_a_long_action_cannot_hide_its_end_on_the_card(tmp_path, people):
    room = room_with(tmp_path, people, timeout=1)
    command = "echo " + "build-step-ok " * 400 + "; terraform destroy -auto-approve"
    t, out, item = decide_async(room, command)
    card = item["card"]
    assert "terraform destroy -auto-approve" in card["action"]
    assert card["action_chars"] == len(command) and card["hidden_chars"] > 0
    assert "characters not shown" in card["action"]
    assert sy.card_digest(card) == item["card_digest"]
    resolve(room, item, outcome="denied", name="t")
    t.join(10)


def _rewrite_question(room, rid, change):
    """What root can do with the machine key: rewrite the question and re-sign."""
    from trustgate.core.audit import compute_hash, hashed_body

    lines = [json.loads(x) for x in room.ledger.path.read_text().splitlines()]
    prev = ""
    for e in lines:
        if e.get("request_id") == rid and e.get("effect") == "escalate":
            change(e)
        e["prev_hash"] = prev
        e.pop("sig", None)
        e["entry_hash"] = compute_hash(hashed_body(e), prev)
        if e.get("key_id"):
            e["sig"] = room.ledger.signer.sign(e["entry_hash"])
        prev = e["entry_hash"]
    room.ledger.path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in lines))


def _check(room, tmp_path, number):
    from trustgate.core import verify_bundle as vb

    path, keys = _bundle(room, tmp_path)
    report = vb.verify(path, machine_keys=keys)
    by = {c.number: c for c in report.checks}
    return by[1].status, by[number].status, vb.to_text(report)


def test_stripping_the_card_from_the_question_fails_check_five(tmp_path, people):
    from trustgate.core import verify_bundle as vb
    from trustgate.core.models import Approver, Outcome

    room = room_with(tmp_path, people, timeout=0.3)
    t, out, item = decide_async(room, "terraform destroy")
    t.join(10)
    room.ledger.write_resolution(request_id=item["request_id"], outcome=Outcome.approved,
                                 approver=Approver(id="priya", method="console"), gated=True)

    def strip(e):
        e.pop("card")
        e.pop("card_digest")
    _rewrite_question(room, item["request_id"], strip)
    one, five, text = _check(room, tmp_path, 5)
    assert one == vb.PASS  # root re-signed every line: signatures alone cannot tell
    assert five == vb.FAIL and "carries no card" in text


def test_a_weakened_card_fails_check_five_even_with_a_real_signature(tmp_path, people):
    from trustgate.core import verify_bundle as vb
    from trustgate.core.models import Approver, Outcome

    room = room_with(tmp_path, people, timeout=5)
    t, out, item = decide_async(room, "dropdb customers")
    weak = {**item["card"], "need": 1}
    one = people["arjun"].approve(sy.card_digest(weak), "arjun")  # he signs what he is shown

    def weaken(e):
        e["card"], e["card_digest"] = weak, sy.card_digest(weak)
    # Root writes the approval inside the card's time, then rewrites the question.
    room.ledger.write_resolution(request_id=item["request_id"], outcome=Outcome.approved,
                                 approver=Approver(id="arjun", method="console"), gated=True,
                                 approval={"card_digest": sy.card_digest(weak), "yes": [one]})
    t.join(10)
    _rewrite_question(room, item["request_id"], weaken)
    _, five, text = _check(room, tmp_path, 5)
    assert five == vb.FAIL and "the card's need is 1, the policy asks for 2" in text
