"""The floor log: append-only, hash-chained, the source of truth.

Each entry is {seq, prev, body}. Its hash is SHA-256 of the RFC 8785 canonical
form of that object, so any edit to a past entry breaks every later link.
Storage is SQLite; one connection per LogStore.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from dance_spec.jcs import loads_strict, sha256_hex

GENESIS = "GENESIS"


@dataclass(frozen=True)
class Entry:
    seq: int
    prev: str
    body: dict[str, Any]
    hash: str


def entry_hash(seq: int, prev: str, body: dict[str, Any]) -> str:
    return sha256_hex({"seq": seq, "prev": prev, "body": body})


class ChainError(Exception):
    """The log does not verify."""


class LogStore:
    def __init__(self, path: str | Path = ":memory:") -> None:
        # check_same_thread=False: the daemon serves one request at a time
        # (the server takes one lock per write), but it may open the log
        # in one thread and serve from another. BEGIN IMMEDIATE still
        # serialises writers across processes.
        self.db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL") if str(path) != ":memory:" else None
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS log ("
            " seq INTEGER PRIMARY KEY, prev TEXT NOT NULL, body TEXT NOT NULL, hash TEXT NOT NULL)"
        )

    def head(self) -> tuple[int, str]:
        row = self.db.execute("SELECT seq, hash FROM log ORDER BY seq DESC LIMIT 1").fetchone()
        return (-1, GENESIS) if row is None else (row[0], row[1])

    def append(self, body: dict[str, Any]) -> Entry:
        # BEGIN IMMEDIATE serialises writers so two appends cannot share a seq.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            last_seq, last_hash = self.head()
            seq = last_seq + 1
            h = entry_hash(seq, last_hash, body)
            self.db.execute(
                "INSERT INTO log (seq, prev, body, hash) VALUES (?, ?, ?, ?)",
                (seq, last_hash, json.dumps(body, ensure_ascii=False), h),
            )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return Entry(seq, last_hash, body, h)

    def entries(self) -> Iterator[Entry]:
        for seq, prev, body, h in self.db.execute("SELECT seq, prev, body, hash FROM log ORDER BY seq"):
            yield Entry(seq, prev, loads_strict(body), h)

    def entries_after(self, seq: int) -> Iterator[Entry]:
        for s, prev, body, h in self.db.execute(
            "SELECT seq, prev, body, hash FROM log WHERE seq > ? ORDER BY seq", (seq,)
        ):
            yield Entry(s, prev, loads_strict(body), h)

    def verify(self) -> int:
        """Recompute every link. Returns the entry count or raises ChainError."""
        expected_prev = GENESIS
        count = 0
        for i, e in enumerate(self.entries()):
            if e.seq != i:
                raise ChainError(f"gap at seq {i}")
            if e.prev != expected_prev:
                raise ChainError(f"broken link at seq {e.seq}")
            if entry_hash(e.seq, e.prev, e.body) != e.hash:
                raise ChainError(f"entry {e.seq} was altered")
            expected_prev = e.hash
            count += 1
        return count
