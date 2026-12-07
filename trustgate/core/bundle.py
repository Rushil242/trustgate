"""The evidence bundle: everything a stranger needs to check the record offline.

    trustgate bundle --state DIR -o evidence.tgz

One `.tgz` with plain files inside:

    manifest.json       what is in here, and a hash of every other file
    entries.jsonl       the ledger lines, a contiguous run of seq numbers
    receipts.jsonl      the witness receipt for each entry
    consistency.jsonl   proofs that each checkpoint extends the one before
    cosigned.json       second witnesses' co-signed checkpoints, linked in
    policies/<hash>.yaml  every policy a decision in here was made under
    requests/<id>.json  the full request behind a decision, for replay
    keys.json           the public keys, as the bundle's maker saw them

The verifier (`core/verify_bundle.py`) never trusts keys.json on its own:
a reader should pass the keys they got another way. Requests that hold a
secret are left out, and the manifest says how many; those decisions are
reported as not replayed rather than silently skipped.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from trustgate.core import checkpoint as cp
from trustgate.core.audit import AuditLedger, entry_time
from trustgate.core.receipts import DEFAULT_LOG_NAME

FORMAT = "trustgate-bundle/1"


@dataclass
class BundleResult:
    path: Path
    entries: int = 0
    receipts: int = 0
    policies: int = 0
    requests: int = 0
    requests_withheld: int = 0
    cosigned: int = 0
    notes: list[str] = field(default_factory=list)


def _jsonl(items) -> bytes:
    return "".join(json.dumps(i, sort_keys=True) + "\n" for i in items).encode()


def _read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def select_entries(entries: list[dict], since: float | None, until: float | None) -> list[dict]:
    """A contiguous run covering the period, so the chain can still be checked."""
    inside = [i for i, e in enumerate(entries)
              if (since is None or entry_time(e) >= since)
              and (until is None or entry_time(e) <= until)]
    if not inside:
        return []
    return entries[inside[0]: inside[-1] + 1]


def make(
    ledger_path: str | Path,
    out: str | Path,
    *,
    state_dir: str | Path | None = None,
    since: float | None = None,
    until: float | None = None,
    public_keys: dict[str, str] | None = None,
    log_name: str = DEFAULT_LOG_NAME,
    log_key: str = "",
    cosigned: list[dict] | None = None,
) -> BundleResult:
    """Write the bundle. `cosigned` comes from `fetch_cosigned` (needs the Cloud)."""
    from trustgate.core import sync
    from trustgate.core.guards.secret import redact

    ledger = AuditLedger(ledger_path)
    entries = select_entries(ledger.read_all(), since, until)
    result = BundleResult(path=Path(out), entries=len(entries))
    seqs = {int(e["seq"]): e["entry_hash"] for e in entries}

    receipts: dict[int, dict] = {}
    for r in _read_jsonl(sync.receipts_path(ledger)):
        seq = int(r.get("seq", -1))
        if seqs.get(seq) and r.get("entry_hash") == seqs[seq]:
            receipts[seq] = r
    result.receipts = len(receipts)
    machine = next((r.get("machine") for r in receipts.values() if r.get("machine")), "")

    files: dict[str, bytes] = {
        "entries.jsonl": _jsonl(entries),
        "receipts.jsonl": _jsonl(receipts[s] for s in sorted(receipts)),
        "consistency.jsonl": _jsonl(_read_jsonl(sync.consistency_path(ledger))),
    }
    if cosigned:
        files["cosigned.json"] = json.dumps(cosigned, indent=2).encode()
        result.cosigned = len(cosigned)

    state = Path(state_dir) if state_dir else None
    digests = {e.get("policy_digest") for e in entries if e.get("policy_digest")}
    digests |= {e.get("new_digest") for e in entries if e.get("kind") == "policy_change"}
    for digest in sorted(d for d in digests if d):
        hexd = digest.removeprefix("sha256:")
        src = state / "policies" / f"{hexd}.yaml" if state else None
        if src is not None and src.is_file():
            files[f"policies/{hexd}.yaml"] = src.read_bytes()
            result.policies += 1
        else:
            result.notes.append(f"policy {digest[:19]} is not kept, so its decisions "
                                "cannot be replayed")

    for e in entries:
        rid = str(e.get("request_id", ""))
        if e.get("kind", "decision") != "decision" or not e.get("request_digest") or not state:
            continue
        src = state / "requests" / f"{rid}.json"
        if "/" in rid or not src.is_file():
            continue
        data = src.read_bytes()
        text = data.decode("utf-8", errors="replace")
        if redact(text) != text:
            # The bundle goes to other people. A request with a secret in it
            # stays on the machine; its decision is reported as not replayed.
            result.requests_withheld += 1
            continue
        files[f"requests/{rid}.json"] = data
        result.requests += 1

    keys = {
        "machine": dict(public_keys or {}),
        "log": {log_name: log_key} if log_key else {},
        "witnesses": {c["name"]: c["public_key"] for c in cosigned or []},
    }
    files["keys.json"] = json.dumps(keys, indent=2, sort_keys=True).encode()

    manifest = {
        "format": FORMAT,
        "created_ms": int(time.time() * 1000),
        "machine": machine,
        "log_name": log_name,
        "first_seq": int(entries[0]["seq"]) if entries else None,
        "last_seq": int(entries[-1]["seq"]) if entries else None,
        "since": since,
        "until": until,
        "requests_withheld": result.requests_withheld,
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())},
    }
    files["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True).encode()

    result.path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(result.path, "w:gz") as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = manifest["created_ms"] // 1000
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return result


def fetch_cosigned(url: str, api_key: str, ledger_path: str | Path, transport,
                   timeout: float = 10.0) -> tuple[list[dict], str]:
    """Second witnesses' checkpoints, each linked to this machine's last receipt.

    Returns (items, problem). Each item: witness name and public key, the
    co-signed note, the anchor (the newest checkpoint this machine holds a
    receipt under) and a consistency proof between the two.
    """
    from trustgate.core import sync

    ledger = AuditLedger(ledger_path)
    anchor = sync.last_checkpoint(ledger)
    if not anchor:
        return [], "this machine holds no witness checkpoint yet"
    base = url.rstrip("/")
    headers = {"Authorization": f"Bearer {api_key}"}
    status, body = transport("GET", f"{base}/v1/log/checkpoint", None, headers, timeout)
    if status != 200:
        return [], f"the Cloud gave no checkpoint (HTTP {status})"
    a = cp.Checkpoint.parse(cp.split_note(anchor)[0])
    items = []
    for name, c in (body.get("cosigned") or {}).items():
        try:
            note = str(c["note"])
            size = cp.Checkpoint.parse(cp.split_note(note)[0]).size
        except (KeyError, ValueError, TypeError):
            continue
        lo, hi = sorted((a.size, size))
        proof: list[str] = []
        if lo != hi:
            s, reply = transport("GET", f"{base}/v1/log/consistency?old={lo}&new={hi}",
                                 None, headers, timeout)
            if s != 200:
                continue
            proof = list(reply.get("proof", []))
        items.append({"name": name, "public_key": c.get("public_key", ""), "note": note,
                      "anchor": anchor, "proof": proof})
    return items, "" if items else "no second witness has co-signed yet"
