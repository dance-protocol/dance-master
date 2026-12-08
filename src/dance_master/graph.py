"""The graph is a pure fold of the log.

Log entry bodies the fold understands:
  {"kind": "claim", "claim": <claim/v1 record>}        add or replace a claim
  {"kind": "thread", "thread": <thread/v1 record>}     open or replace a thread
  {"kind": "receipt", "receipt": {...}, "sig": {...}}  kept for audit, not folded
Anything else is ignored, so new entry kinds never break an old fold.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from dance_spec.jcs import sha256_hex

from .log import Entry

LIVE = ("verified", "supported", "asserted", "unverified")
PRECEDENCE = {"verified": 4, "asserted": 3, "supported": 2, "unverified": 1, "retired": 0}


@dataclass
class Graph:
    claims: dict[str, dict[str, Any]] = field(default_factory=dict)
    threads: dict[str, dict[str, Any]] = field(default_factory=dict)

    def live_about(self, about: str) -> list[dict[str, Any]]:
        return [c for c in self.claims.values() if c["about"] == about and c["status"] in LIVE]

    def digest(self) -> str:
        return sha256_hex({"claims": self.claims, "threads": self.threads})


def fold(entries: Iterable[Entry]) -> Graph:
    g = Graph()
    for e in entries:
        kind = e.body.get("kind")
        if kind == "claim":
            c = e.body["claim"]
            g.claims[c["id"]] = c
        elif kind == "thread":
            t = e.body["thread"]
            g.threads[t["id"]] = t
    return g
