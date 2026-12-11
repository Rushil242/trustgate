"""Silent periods: when the gate said nothing for longer than it promised.

The guard room writes a signed `alive` entry every `every_s` seconds (see
`AliveEntry`). Any entry is a sign of life, so a reader looks at the time
between consecutive entries. Once heartbeats have started, a gap longer than
`slack` heartbeats means the gate was stopped, frozen or cut off: actions in
that window were not gated, or were gated and not recorded.

Before the first heartbeat nothing was promised, so early gaps are not listed.
The times are the machine's own clock. The witness's arrival times are a
second, independent clock; the Cloud reports those as well.
"""

from __future__ import annotations

from trustgate.core.audit import entry_time

SLACK = 2.0
"""How many missed heartbeats make a silent period."""

GRACE_S = 5.0
"""Plus a few seconds, so a busy machine does not flap."""


def threshold(every_s: float, slack: float = SLACK) -> float:
    return every_s * slack + GRACE_S


def silent_periods(entries: list[dict], until: float | None = None,
                   slack: float = SLACK) -> list[dict]:
    """Every gap longer than the promised heartbeat allows.

    Each item: `from_ts`, `to_ts` (None if still silent at `until`), `seconds`,
    `after_seq`, `before_seq`, and `restarted` (the next entry is a heartbeat
    marked "start", so the gate came back after a restart).
    """
    gaps: list[dict] = []
    every: float | None = None
    last_ts: float | None = None
    last_seq: int | None = None
    for entry in entries:
        t = entry_time(entry)
        if every is not None and last_ts is not None and t - last_ts > threshold(every, slack):
            gaps.append({
                "from_ts": last_ts, "to_ts": t, "seconds": round(t - last_ts, 1),
                "after_seq": last_seq, "before_seq": entry.get("seq"),
                "restarted": entry.get("kind") == "alive" and entry.get("note") == "start",
            })
        if entry.get("kind") == "alive":
            try:
                every = max(float(entry.get("every_s", 0)), 1.0)
            except (TypeError, ValueError):
                every = None
        last_ts, last_seq = t, entry.get("seq")
    if until is not None and every is not None and last_ts is not None \
            and until - last_ts > threshold(every, slack):
        gaps.append({
            "from_ts": last_ts, "to_ts": None, "seconds": round(until - last_ts, 1),
            "after_seq": last_seq, "before_seq": None, "restarted": False,
        })
    return gaps


def heartbeat_started(entries: list[dict]) -> bool:
    return any(e.get("kind") == "alive" for e in entries)
