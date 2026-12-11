"""The stranger test: check an evidence bundle offline, trusting no one.

    trustgate verify-bundle evidence.tgz --machine-key KEY --log-key KEY \\
        --witness acme-witness=KEY

No network. No trust in TrustGate, the Cloud or the operator: only in the
public keys the reader passes in. Seven checks:

1. Every entry is signed by the machine key. Catches forged entries.
2. The chain links up. Catches edits, removed or reordered lines.
3. Every entry has a witness receipt, the witness's tree only grew, and a
   second witness co-signed it. Catches deleted or rewritten history, forks.
4. Re-running each decision under its pinned policy gives the same answer.
   Catches a changed gate, a swapped policy, an edited verdict.
5. Every approval is a signed yes by a listed approver, over that action's
   card. Catches faked approvals.
6. Every key desk effect follows an allowed decision whose receipt the desk
   held before the effect reached the witness. Catches calls made with the
   real token that the gate never allowed, or before the receipt existed.
7. Heartbeats are present; gaps are listed. Catches a machine that went quiet.

Each check says PASS, FAIL, or NOT PROVEN (the bundle cannot show it either
way, with the reason). Only FAIL makes the exit code non-zero, and a reader
must read the NOT PROVEN list: it is what this bundle does not establish.
"""

from __future__ import annotations

import base64
import hashlib
import json
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from trustgate.core import checkpoint as cp
from trustgate.core import merkle
from trustgate.core.audit import GENESIS_HASH, check_canonical, compute_hash, hashed_body
from trustgate.core.guards.secret import redact
from trustgate.core.receipts import DEFAULT_LOG_NAME, leaf_for

MAX_BUNDLE_BYTES = 512 * 1024 * 1024
PASS, FAIL, NOT_PROVEN = "PASS", "FAIL", "NOT PROVEN"


@dataclass
class Check:
    number: int
    name: str
    status: str = PASS
    summary: str = ""
    problems: list[str] = field(default_factory=list)

    def fail(self, problem: str) -> None:
        self.status = FAIL
        if len(self.problems) < 50:
            self.problems.append(problem)

    def unproven(self, why: str) -> None:
        if self.status != FAIL:
            self.status = NOT_PROVEN
        self.problems.append(why)


@dataclass
class Report:
    checks: list[Check]
    keys_from_bundle: list[str] = field(default_factory=list)
    """Which keys came from the bundle itself, not from the reader."""
    approvals: list[dict] = field(default_factory=list)
    """Each verified approval: request, approver name, key id, time."""

    @property
    def ok(self) -> bool:
        return all(c.status != FAIL for c in self.checks)


class BundleError(Exception):
    """The file is not a bundle we can read at all."""


# -- reading the file ------------------------------------------------------------


def read_bundle(path: str | Path) -> dict[str, bytes]:
    """Every regular file in the bundle, in memory. Nothing is written to disk."""
    files: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(path, "r:gz") as tar:
            for member in tar:
                name = member.name
                if not member.isfile() or name.startswith("/") or ".." in name.split("/"):
                    raise BundleError(f"unexpected member {name!r}")
                total += member.size
                if total > MAX_BUNDLE_BYTES:
                    raise BundleError("bundle is larger than this verifier accepts")
                fh = tar.extractfile(member)
                files[name] = fh.read() if fh else b""
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise BundleError(f"not a readable bundle: {exc}") from exc
    if "manifest.json" not in files:
        raise BundleError("no manifest.json")
    return files


def _lines(data: bytes) -> list[dict]:
    out = []
    for line in data.decode("utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def _b64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


# -- the checks --------------------------------------------------------------------


def verify(path: str | Path, machine_keys: dict[str, str] | None = None,
           log_keys: dict[str, str] | None = None,
           witnesses: dict[str, str] | None = None,
           heads: list[str] | None = None) -> Report:
    """Run all seven checks. Keys not given are taken from the bundle, and said so.

    `heads` are head notes the auditor fetched from the witness themselves
    (`trustgate fetch-head`); see core/head.py for what they settle.
    """
    files = read_bundle(path)
    manifest = json.loads(files["manifest.json"])
    report = Report(checks=[])

    bundle_keys = json.loads(files.get("keys.json", b"{}"))
    if not machine_keys:
        machine_keys = {k: v for k, v in (bundle_keys.get("machine") or {}).items()}
        if machine_keys:
            report.keys_from_bundle.append("machine")
    if not log_keys:
        log_keys = dict(bundle_keys.get("log") or {})
        if log_keys:
            report.keys_from_bundle.append("log")

    integrity = _manifest_problems(files, manifest)
    entries = _lines(files.get("entries.jsonl", b""))

    c1 = _check_signatures(entries, machine_keys)
    c2 = _check_chain(entries, manifest, integrity)
    c3 = _check_witness(entries, files, manifest, log_keys, witnesses or {}, heads or [])
    c4 = _check_replay(entries, files, manifest)
    c5 = _check_approvals(entries, files, report)
    c6 = _check_key_desk(entries, files)
    until = manifest.get("until") or (manifest.get("created_ms") or 0) / 1000 or None
    c7 = _check_heartbeats(entries, until)
    report.checks = [c1, c2, c3, c4, c5, c6, c7]
    return report


def _manifest_problems(files: dict[str, bytes], manifest: dict) -> list[str]:
    problems = []
    listed = manifest.get("files") or {}
    for name, want in listed.items():
        data = files.get(name)
        if data is None:
            problems.append(f"{name} is listed in the manifest but missing")
        elif hashlib.sha256(data).hexdigest() != want:
            problems.append(f"{name} does not match its hash in the manifest")
    for name in files:
        if name != "manifest.json" and name not in listed:
            problems.append(f"{name} is in the bundle but not in the manifest")
    return problems


def _check_signatures(entries: list[dict], keys: dict[str, str]) -> Check:
    from trustgate.core.signing import check_signature

    c = Check(1, "Signed by the machine key")
    signed = unsigned_before = 0
    seen_signed = False
    for e in entries:
        seq = e.get("seq")
        if e.get("v") != 2:
            if seen_signed:
                c.fail(f"seq {seq}: unsigned line after signed lines")
            else:
                unsigned_before += 1
            continue
        seen_signed = True
        try:
            check_canonical(hashed_body(e))
        except ValueError as exc:
            c.fail(f"seq {seq}: not canonical: {exc}")
            continue
        public = keys.get(str(e.get("key_id", "")))
        if public is None:
            c.fail(f"seq {seq}: signed by unknown key {e.get('key_id')}")
        elif not check_signature(public, str(e.get("entry_hash", "")), str(e.get("sig", ""))):
            c.fail(f"seq {seq}: signature does not match")
        else:
            signed += 1
    if not keys and seen_signed:
        c.status, c.problems = FAIL, ["no machine key to check signatures with"]
    c.summary = f"{signed} signatures verified"
    if unsigned_before:
        c.unproven(f"{unsigned_before} older entries were written before signing began")
    if not entries:
        c.unproven("the bundle holds no entries")
    return c


def _check_chain(entries: list[dict], manifest: dict, integrity: list[str]) -> Check:
    c = Check(2, "Chain links up")
    for problem in integrity:
        c.fail(problem)
    prev = None
    expected = manifest.get("first_seq")
    for e in entries:
        seq = e.get("seq")
        if seq != expected:
            c.fail(f"expected seq {expected}, found {seq} (a line was removed or reordered)")
            break
        if prev is None:
            prev = e.get("prev_hash", "")
            if seq == 0 and prev != GENESIS_HASH:
                c.fail("seq 0 does not start the chain")
        elif e.get("prev_hash") != prev:
            c.fail(f"seq {seq}: prev_hash does not match the line before")
            break
        if compute_hash(hashed_body(e), prev) != e.get("entry_hash"):
            c.fail(f"seq {seq}: contents do not match entry_hash (edited)")
            break
        prev = e.get("entry_hash")
        expected = seq + 1
    if entries and manifest.get("last_seq") != entries[-1].get("seq"):
        c.fail("the last entry is not the one the manifest names (lines cut off the end)")
    first = manifest.get("first_seq")
    c.summary = f"{len(entries)} entries, seq {first} to {manifest.get('last_seq')}"
    if first:
        c.summary += " (starts mid-chain: the period was cut from a longer log)"
    return c


class _Checkpoints:
    """Checkpoints by (size, root), and which ones proofs have linked together."""

    def __init__(self, log_name: str, log_public: bytes | None) -> None:
        self.log_name, self.public = log_name, log_public
        self.parent: dict[tuple[int, bytes], tuple[int, bytes]] = {}
        self.by_size: dict[int, bytes] = {}
        self.forks: list[str] = []

    def open(self, note: str) -> cp.Checkpoint:
        if self.public is None:
            raise ValueError("no log key")
        got = cp.open_checkpoint(note, {self.log_name: self.public}, need={self.log_name})
        key = (got.size, got.root)
        if got.size in self.by_size and self.by_size[got.size] != got.root:
            self.forks.append(f"two different trees of size {got.size}, both signed by the log")
        self.by_size.setdefault(got.size, got.root)
        self.parent.setdefault(key, key)
        return got

    def find(self, k):
        while self.parent[k] != k:
            self.parent[k] = self.parent[self.parent[k]]
            k = self.parent[k]
        return k

    def link(self, a: cp.Checkpoint, b: cp.Checkpoint, proof: list[str]) -> bool:
        lo, hi = (a, b) if a.size <= b.size else (b, a)
        if lo.size == hi.size:
            ok = lo.root == hi.root
        else:
            ok = merkle.verify_consistency(lo.size, hi.size, lo.root, hi.root,
                                           [_b64(p) for p in proof])
        if ok:
            self.parent[self.find((a.size, a.root))] = self.find((b.size, b.root))
        return ok


def _check_witness(entries, files, manifest, log_keys, witnesses, heads=()) -> Check:
    c = Check(3, "Witnessed, and the witness log only grew")
    log_name = manifest.get("log_name") or DEFAULT_LOG_NAME
    machine = manifest.get("machine") or ""
    raw = log_keys.get(log_name)
    if raw is None:
        c.unproven("no log key for the witness, so receipts cannot be checked")
        return c
    tree = _Checkpoints(log_name, _b64(raw))
    receipts = {int(r["seq"]): r for r in _lines(files.get("receipts.jsonl", b""))}
    by_seq = {int(e["seq"]): e for e in entries}
    first, last = manifest.get("first_seq"), manifest.get("last_seq")

    used: set[tuple[int, bytes]] = set()
    witnessed = 0
    for seq, r in sorted(receipts.items()):
        entry = by_seq.get(seq)
        if entry is None:
            if first is not None and first <= seq <= last:
                c.fail(f"the witness holds seq {seq}, but the bundle has no such line (deleted)")
            continue
        if r.get("entry_hash") != entry.get("entry_hash"):
            c.fail(f"seq {seq}: the witness holds a different line (rewritten after witnessing)")
            continue
        try:
            point = tree.open(str(r["checkpoint"]))
            proof = [_b64(p) for p in r["proof"]]
        except (ValueError, KeyError, TypeError) as exc:
            c.fail(f"seq {seq}: receipt does not check out: {exc}")
            continue
        if not merkle.verify_inclusion(leaf_for(machine, entry), int(r["index"]), point.size,
                                       proof, point.root):
            c.fail(f"seq {seq}: receipt does not prove the line is in the log")
            continue
        used.add((point.size, point.root))
        witnessed += 1

    for link in _lines(files.get("consistency.jsonl", b"")):
        try:
            a, b = tree.open(link["old"]), tree.open(link["new"])
        except (ValueError, KeyError) as exc:
            c.fail(f"a consistency record does not check out: {exc}")
            continue
        if not tree.link(a, b, list(link.get("proof", []))):
            c.fail(f"the log at size {b.size} does not extend size {a.size} (forked)")

    groups = {tree.find(k) for k in used}
    if len(groups) > 1:
        c.fail(f"receipts point at {len(groups)} trees that no proof links together")

    proven_to = _check_heads(c, heads, log_name, raw, machine, by_seq, manifest)
    missing = sorted(s for s in by_seq if s not in receipts and s > proven_to)
    tail_from = max(receipts) + 1 if receipts else first
    middle = [s for s in missing if tail_from is not None and s < tail_from]
    tail = [s for s in missing if tail_from is None or s >= tail_from]
    if middle:
        c.fail(f"{len(middle)} entries between witnessed ones have no receipt "
               f"(first: seq {middle[0]})")
    if tail:
        c.unproven(f"the last {len(tail)} entries were not yet witnessed when the bundle "
                   "was made, or their receipts were left out. Fetch this machine's head "
                   "from the witness yourself (trustgate fetch-head) and pass --head")
    elif by_seq and proven_to < max(by_seq) and manifest.get("until") is None:
        # A bundle that simply ends early looks complete. Only the witness can
        # say this is really the last line.
        c.unproven(f"nothing in the bundle shows that no lines after seq {max(by_seq)} were "
                   "cut. Fetch this machine's head from the witness yourself "
                   "(trustgate fetch-head) and pass --head")
    c.summary = f"{witnessed} of {len(entries)} entries witnessed"

    _check_cosigned(c, tree, files, witnesses, groups)
    # Last, so a fork seen in a co-signed checkpoint is reported too.
    for fork in tree.forks:
        c.fail(fork)
    return c


def _check_heads(c: Check, heads, log_name: str, raw: str, machine: str, by_seq: dict,
                 manifest: dict) -> int:
    """Compare the witness's own word on this machine's last line with the bundle.

    Returns the seq up to which the bundle is proven to be what the witness
    holds (-1 if no head settles anything).
    """
    from trustgate.core.head import open_head

    proven_to = -1
    last = max(by_seq) if by_seq else -1
    for note in heads:
        try:
            head = open_head(note, log_name, _b64(raw))
        except ValueError as exc:
            c.fail(f"a head does not check out: {exc}")
            continue
        if head.machine != machine:
            c.unproven(f"a head for machine {head.machine!r}, not {machine!r}, was ignored")
            continue
        if head.seq > last:
            if manifest.get("until") is None:
                c.fail(f"the witness holds this machine's lines up to seq {head.seq}, but the "
                       f"bundle stops at seq {last}: lines were cut")
            else:
                c.unproven(f"the witness holds lines up to seq {head.seq}; this bundle stops "
                           f"at its end date (seq {last}), so a cut there cannot be ruled out")
            continue
        entry = by_seq.get(head.seq)
        if entry is None:
            c.unproven(f"the head is at seq {head.seq}, before this bundle starts")
            continue
        if entry.get("entry_hash") != head.entry_hash:
            c.fail(f"seq {head.seq}: the witness's head is a different line (history rewritten)")
            continue
        proven_to = max(proven_to, head.seq)
    return proven_to


def _check_cosigned(c: Check, tree: _Checkpoints, files, witnesses, groups) -> None:
    if not witnesses:
        c.unproven("no second witness key given, so a forked view by the log keeper is "
                   "not ruled out")
        return
    items = json.loads(files.get("cosigned.json", b"[]"))
    trusted = {name: _b64(key) for name, key in witnesses.items()}
    covered: set[str] = set()
    for item in items:
        name = item.get("name", "")
        if name not in trusted:
            continue
        try:
            if name not in cp.verified_signers(item["note"], trusted):
                c.fail(f"the checkpoint said to be co-signed by {name} is not")
                continue
            note, anchor = tree.open(item["note"]), tree.open(item["anchor"])
        except (ValueError, KeyError) as exc:
            c.fail(f"co-signed checkpoint from {name} does not check out: {exc}")
            continue
        if not tree.link(note, anchor, list(item.get("proof", []))):
            c.fail(f"{name} co-signed a tree that the receipts' tree does not extend (fork)")
            continue
        if groups and tree.find((note.size, note.root)) not in {tree.find(g) for g in groups}:
            c.fail(f"{name}'s co-signed tree is not linked to the receipts")
            continue
        covered.add(name)
    for name in sorted(set(trusted) - covered):
        c.unproven(f"no checkpoint co-signed by {name} in the bundle")
    if covered:
        c.summary += f"; co-signed by {', '.join(sorted(covered))}"


def _check_replay(entries, files, manifest) -> Check:
    from trustgate.core.replay import replay

    c = Check(4, "Decisions replay the same")
    counts = {"match": 0, "not_replayable": 0, "no_record": 0, "no_policy": 0}
    for e in entries:
        if e.get("kind", "decision") != "decision":
            continue
        seq = e.get("seq")
        if not e.get("request_digest"):
            counts["no_record"] += 1
            continue
        record = files.get(f"requests/{e.get('request_id')}.json")
        policy = files.get(f"policies/{str(e.get('policy_digest', '')).removeprefix('sha256:')}"
                           ".yaml")
        if record is None:
            counts["no_record"] += 1
            continue
        if policy is None:
            counts["no_policy"] += 1
            continue
        try:
            got = replay(e, json.loads(record), policy.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001 - a replay crash is a finding, not a pass
            c.fail(f"seq {seq}: replay failed: {exc}")
            continue
        if got.status == "match":
            counts["match"] += 1
        elif got.status == "not_replayable":
            counts["not_replayable"] += 1
        else:
            c.fail(f"seq {seq}: {got.detail}")
    c.summary = f"{counts['match']} decisions replayed and matched"
    if counts["no_record"]:
        withheld = manifest.get("requests_withheld") or 0
        extra = f" ({withheld} held a secret and were left out)" if withheld else ""
        c.unproven(f"{counts['no_record']} decisions have no kept request{extra}")
    if counts["no_policy"]:
        c.unproven(f"{counts['no_policy']} decisions' policy files are not in the bundle")
    if counts["not_replayable"]:
        c.unproven(f"{counts['not_replayable']} decisions were shaped by the disk or a model")
    return c


def _check_approvals(entries, files, report: Report) -> Check:
    from trustgate.core.signed_yes import check_approvals

    return check_approvals(entries, files, report, Check)


DESK_PRINCIPAL = "keydesk:"
WITNESS_APPROVER = "trustgate-witness"


def _check_key_desk(entries: list[dict], files: dict[str, bytes]) -> Check:
    c = Check(6, "Key desk effects follow witnessed allows")
    receipts = {int(r["seq"]): r for r in _lines(files.get("receipts.jsonl", b""))}
    decisions = {e["request_id"]: e for e in entries
                 if e.get("kind", "decision") == "decision"
                 and str((e.get("principal") or {}).get("id", "")).startswith(DESK_PRINCIPAL)}
    answers: dict[str, list[dict]] = {}
    for e in entries:
        if e.get("kind") == "resolution":
            answers.setdefault(e.get("request_id", ""), []).append(e)
    effects = [e for e in entries if e.get("kind") == "effect"]
    if not decisions and not effects:
        c.summary = "no key desk requests in this bundle"
        return c

    done: set[str] = set()
    good = 0
    for eff in effects:
        rid, seq = eff.get("request_id", ""), int(eff["seq"])
        d = decisions.get(rid)
        if d is None or int(d["seq"]) >= seq:
            c.fail(f"seq {seq}: an effect with no key desk decision before it")
            continue
        if rid in done:
            c.fail(f"seq {seq}: a second effect for one allowed request")
            continue
        done.add(rid)
        record = files.get(f"requests/{rid}.json")
        if record is None:
            c.unproven(f"seq {seq}: the decided request is not in the bundle, so the effect "
                       "cannot be compared with it")
        else:
            params = (json.loads(record).get("request", {}).get("action") or {}).get("params", {})
            sent = (params.get("method"), redact(str(params.get("url", ""))), params.get("desk"))
            if sent != (eff.get("method"), eff.get("url"), eff.get("desk")):
                c.fail(f"seq {seq}: the effect is not for the request that was decided")
                continue
        earlier = [a for a in answers.get(rid, []) if int(a["seq"]) < seq]
        if any((a.get("approver") or {}).get("id") == WITNESS_APPROVER for a in earlier):
            c.fail(f"seq {seq}: forwarded although the receipt rule refused it")
            continue
        approved = [a for a in earlier if a.get("outcome") == "approved"
                    and (a.get("approver") or {}).get("id") != WITNESS_APPROVER]
        if d.get("effect") != "allow" and not (d.get("effect") == "escalate" and approved):
            c.fail(f"seq {seq}: forwarded but the decision at seq {d['seq']} was "
                   f"{d.get('effect')}, not allowed")
            continue
        held = eff.get("witnessed") or {}
        allowed_at = {int(d["seq"])} | {int(a["seq"]) for a in approved}
        if int(held.get("seq", -1)) not in allowed_at:
            c.fail(f"seq {seq}: the receipt it names is not for the allow of this request")
            continue
        r = receipts.get(int(held["seq"]))
        if r is None:
            c.unproven(f"seq {seq}: the receipt the desk held is not in the bundle")
            continue
        if int(r.get("index", -1)) != int(held.get("index", -2)):
            c.fail(f"seq {seq}: the receipt it names does not match the witness log")
            continue
        own = receipts.get(seq)
        if own is None:
            c.unproven(f"seq {seq}: the effect itself has no receipt, so its timing is not shown")
            continue
        if int(own["index"]) < int(held.get("tree_size", 1 << 62)):
            c.fail(f"seq {seq}: the effect reached the witness before the receipt it names existed")
            continue
        good += 1
    for rid, d in decisions.items():
        refused = any((a.get("approver") or {}).get("id") == WITNESS_APPROVER
                      for a in answers.get(rid, []))
        if rid not in done and d.get("effect") == "allow" and not refused:
            c.unproven(f"seq {d['seq']}: allowed, but no effect was recorded (the forward may "
                       "have failed before it was written, or is still running)")
    c.summary = f"{good} of {len(effects)} effects followed a witnessed allow"
    return c


def _check_heartbeats(entries, until: float | None = None) -> Check:
    from trustgate.core.heartbeat import heartbeat_started, silent_periods

    c = Check(7, "Heartbeats, gaps listed")
    if not heartbeat_started(entries):
        c.unproven("no heartbeats in the bundle, so silent periods cannot be shown")
        return c
    # Up to when the bundle was made: lines cut off the end show as a silence.
    gaps = silent_periods(entries, until=until)
    beats = sum(1 for e in entries if e.get("kind") == "alive")
    c.summary = f"{beats} heartbeats, {len(gaps)} silent period(s)"
    for g in gaps:
        # Not proof of wrongdoing (a restart for an upgrade looks the same),
        # but nothing in this bundle covers what happened in that window.
        c.unproven(f"silent for {int(g['seconds'])} s after seq {g['after_seq']}"
                   + (" (came back after a restart)" if g["restarted"] else "")
                   + (" up to the end of the bundle" if g["to_ts"] is None else ""))
    return c


# -- printing ------------------------------------------------------------------------


def to_text(report: Report) -> str:
    out = ["TrustGate bundle check", ""]
    width = max(len(c.name) for c in report.checks)
    for c in report.checks:
        out.append(f"  {c.number}  {c.name.ljust(width)}  {c.status:<10}  {c.summary}")
    if report.approvals:
        out += ["", "Approvals, each with the key that signed it:"]
        for a in report.approvals:
            out.append(f"  {a['request_id']}  {a['approver']}  key {a['key_id']}  {a['when']}")
    for c in report.checks:
        if c.problems:
            out += ["", f"{c.number}. {c.name}: {c.status}"]
            out += [f"   - {p}" for p in c.problems]
    if report.keys_from_bundle:
        out += ["", "WARNING: the " + " and ".join(report.keys_from_bundle) +
                " key(s) came from the bundle itself. Anyone who made the bundle could have "
                "made those keys too. Pass keys you got another way."]
    out += ["", "RESULT: " + ("PASS" if report.ok else "FAIL") +
            ("" if not report.ok or all(c.status == PASS for c in report.checks)
             else " (read the NOT PROVEN items: this bundle does not show them)")]
    return "\n".join(out) + "\n"


def to_json(report: Report) -> str:
    return json.dumps({
        "ok": report.ok,
        "keys_from_bundle": report.keys_from_bundle,
        "approvals": report.approvals,
        "checks": [{"number": c.number, "name": c.name, "status": c.status,
                    "summary": c.summary, "problems": c.problems} for c in report.checks],
    }, indent=2)
