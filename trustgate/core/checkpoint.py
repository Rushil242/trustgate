"""Signed checkpoints: "this log has N entries and its Merkle root is X".

A checkpoint is what a witness signs, and what a receipt points to. TrustGate
uses the open formats from the transparency-log community rather than its own,
so a reader can check them with tools they already have:

* C2SP tlog-checkpoint: three lines, `origin`, tree size, base64 root hash.
* C2SP signed-note: the body, a blank line, then one signature line per key,
  `— <key name> <base64(key id || signature)>`. The dash is U+2014 by spec.
  The key id is the first 4 bytes of SHA-256(key name, "\\n", 0x01, public key)
  for Ed25519.

A note can carry several signatures: the log's own and any witnesses'. A
reader accepts a checkpoint only if the keys they trust have signed it.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

SIG_PREFIX = "— "
ED25519_TYPE = b"\x01"


@dataclass(frozen=True)
class Checkpoint:
    origin: str
    size: int
    root: bytes

    def body(self) -> str:
        if "\n" in self.origin or not self.origin:
            raise ValueError("origin must be one non-empty line")
        return f"{self.origin}\n{self.size}\n{base64.b64encode(self.root).decode()}\n"

    @classmethod
    def parse(cls, body: str) -> Checkpoint:
        lines = body.split("\n")
        if len(lines) < 4 or lines[3] != "" or not lines[0]:
            raise ValueError("a checkpoint body is origin, size and root, each on one line")
        if not lines[1].isdigit() or (lines[1] != "0" and lines[1].startswith("0")):
            raise ValueError("tree size must be a decimal number without leading zeros")
        root = base64.b64decode(lines[2], validate=True)
        if len(root) != 32:
            raise ValueError("root hash must be 32 bytes")
        return cls(origin=lines[0], size=int(lines[1]), root=root)


def key_id(name: str, public_raw: bytes) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + ED25519_TYPE + public_raw).digest()[:4]


def _check_name(name: str) -> None:
    if not name or any(c.isspace() for c in name) or "+" in name:
        raise ValueError("a key name has no spaces and no '+'")


def sign_note(body: str, name: str, signer) -> str:
    """Add a signature line for `signer` (a core.signing.Signer) to a note body."""
    _check_name(name)
    if not body.endswith("\n"):
        raise ValueError("a note body ends with a newline")
    sig = signer.sign_bytes(body.encode())
    blob = base64.b64encode(key_id(name, signer.public_raw) + sig).decode()
    return f"{body}\n{SIG_PREFIX}{name} {blob}\n"


def add_signature(note: str, name: str, signer) -> str:
    """Co-sign an existing signed note (a witness adds its line)."""
    body, _ = split_note(note)
    return note + sign_note(body, name, signer).split("\n\n", 1)[1]


def split_note(note: str) -> tuple[str, list[str]]:
    """The body and the signature lines of a signed note."""
    if "\n\n" not in note:
        raise ValueError("a signed note has a body, a blank line, then signatures")
    body, _, sigs = note.rpartition("\n\n")
    body += "\n"
    lines = [line for line in sigs.split("\n") if line]
    if not lines or not all(line.startswith(SIG_PREFIX) for line in lines):
        raise ValueError("every line after the blank line must be a signature")
    return body, lines


def verified_signers(note: str, trusted: dict[str, bytes]) -> set[str]:
    """Names in `trusted` (name -> raw Ed25519 public key) that validly signed `note`."""
    from trustgate.core.signing import check_signature_bytes

    body, lines = split_note(note)
    good: set[str] = set()
    for line in lines:
        try:
            name, blob = line[len(SIG_PREFIX):].split(" ", 1)
            raw = base64.b64decode(blob, validate=True)
        except ValueError:
            continue
        public = trusted.get(name)
        if public is None or len(raw) != 68 or raw[:4] != key_id(name, public):
            continue
        if check_signature_bytes(public, body.encode(), raw[4:]):
            good.add(name)
    return good


def open_checkpoint(note: str, trusted: dict[str, bytes], need: set[str]) -> Checkpoint:
    """Parse a signed checkpoint, requiring signatures from every name in `need`."""
    missing = need - verified_signers(note, trusted)
    if missing:
        raise ValueError(f"checkpoint not signed by: {', '.join(sorted(missing))}")
    return Checkpoint.parse(split_note(note)[0])
