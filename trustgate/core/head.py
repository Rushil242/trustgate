"""A machine's head: the last line the witness holds for one machine, signed.

Why it exists. A bundle is made by the machine's operator, who chooses which
receipts go in. Leaving out the newest receipts makes a cut or rewritten tail
look like lines that were simply not synced yet, so offline the verifier can
only say NOT PROVEN (study E2, E3, E4, E7). The auditor closes that by asking
the witness directly, not the operator, for the machine's head and passing it
to `verify-bundle --head`. Then:

* the head's seq is past the bundle's last line   -> lines were cut (FAIL)
* the line at the head's seq has another hash     -> history rewritten (FAIL)
* it matches                                      -> every line up to it is the
  one the witness holds (the hash chain links them), receipt or not

The note is signed by the log key, like a checkpoint, but its first line is
a fixed tag, so a head can never be read as a checkpoint or the other way
round.

    trustgate-head/v1
    <log origin>
    <machine>
    <seq>
    <entry hash, hex>
    <time, ms since the epoch>
"""

from __future__ import annotations

from dataclasses import dataclass

from trustgate.core import checkpoint as cp

TAG = "trustgate-head/v1"


@dataclass(frozen=True)
class Head:
    origin: str
    machine: str
    seq: int
    entry_hash: str
    at_ms: int

    def body(self) -> str:
        return (f"{TAG}\n{self.origin}\n{self.machine}\n{self.seq}\n{self.entry_hash}\n"
                f"{self.at_ms}\n")


def sign(head: Head, log_name: str, signer) -> str:
    return cp.sign_note(head.body(), log_name, signer)


def open_head(note: str, log_name: str, public_raw: bytes) -> Head:
    """Parse a head note signed by the log key. Raises ValueError otherwise."""
    if log_name not in cp.verified_signers(note, {log_name: public_raw}):
        raise ValueError("the head is not signed by the witness's log key")
    body, _ = cp.split_note(note)
    lines = body.rstrip("\n").split("\n")
    if len(lines) != 6 or lines[0] != TAG:
        raise ValueError("not a TrustGate head note")
    _, origin, machine, seq, entry_hash, at_ms = lines
    if not origin.startswith(log_name + "/"):
        raise ValueError(f"the head is for another log: {origin}")
    try:
        head = Head(origin, machine, int(seq), entry_hash, int(at_ms))
    except ValueError:
        raise ValueError("the head's seq or time is not a number") from None
    if head.seq < 0 or len(entry_hash) != 64:
        raise ValueError("the head's seq or hash is malformed")
    return head
