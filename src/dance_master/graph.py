"""The graph is a pure fold of the log.

Log entry bodies the fold understands:
  {"kind": "claim", "claim": <claim/v1 record>}        add or replace a claim
  {"kind": "thread", "thread": <thread/v1 record>}     open or replace a thread
  {"kind": "receipt", "receipt": {...}, "sig": {...}}  indexed by thread, not state
Anything else is ignored, so new entry kinds never break an old fold.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from dance_spec.jcs import sha256_hex

from .log import Entry

LIVE = ("verified", "supported", "asserted", "unverified")
PRECEDENCE = {"verified": 4, "asserted": 3, "supported": 2, "unverified": 1, "retired": 0}


def superseded_ids(claim: dict[str, Any]) -> list[str]:
    """The claims this one replaced. Logs written before 2026-12-08 hold one id
    as a string."""
    got = claim.get("supersedes")
    return [got] if isinstance(got, str) else list(got or [])


@dataclass
class Graph:
    claims: dict[str, dict[str, Any]] = field(default_factory=dict)
    threads: dict[str, dict[str, Any]] = field(default_factory=dict)
    # The log seq at which each claim id was first recorded: its place in time
    # for ranking (a claim's own record carries no seq). Not part of digest().
    claim_seq: dict[str, int] = field(default_factory=dict)
    # Each thread's signed receipts, oldest first. Not part of digest().
    receipts: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def put_receipt(self, body: dict[str, Any], seq: int) -> None:
        self.receipts.setdefault(body["receipt"]["thread"], []).append(
            {"seq": seq, "receipt": body["receipt"], "sig": body["sig"]})

    def put_claim(self, claim: dict[str, Any], seq: int) -> None:
        self.claims[claim["id"]] = claim
        self.claim_seq.setdefault(claim["id"], seq)

    def live_about(self, about: str) -> list[dict[str, Any]]:
        return [c for c in self.claims.values() if c["about"] == about and c["status"] in LIVE]

    def digest(self) -> str:
        return sha256_hex({"claims": self.claims, "threads": self.threads})


def fold(entries: Iterable[Entry]) -> Graph:
    g = Graph()
    for e in entries:
        kind = e.body.get("kind")
        if kind == "claim":
            g.put_claim(e.body["claim"], e.seq)
        elif kind == "thread":
            t = e.body["thread"]
            g.threads[t["id"]] = t
        elif kind == "receipt":
            g.put_receipt(e.body, e.seq)
    return g
