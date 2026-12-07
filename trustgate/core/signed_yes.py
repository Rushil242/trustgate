"""Signed yes: an approval that cannot be faked, swapped or replayed. (Phase 3.)"""

from __future__ import annotations


def check_approvals(entries, files, report, Check):
    """Check 5 of the verifier."""
    c = Check(5, "Approvals are signed yeses")
    approved = [e for e in entries
                if e.get("kind") == "resolution" and e.get("outcome") == "approved"]
    c.summary = f"{len(approved)} approvals"
    if approved:
        c.unproven(f"{len(approved)} approvals carry no signed yes (name only)")
    return c
