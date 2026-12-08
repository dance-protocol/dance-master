from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from dance_master.evidence import Checker
from dance_master.host import Caller, DanceMaster
from dance_master.log import LogStore
from dance_master.floor import FloorSchema
from dance_master.receipts import Signer

ROOT = Path(__file__).resolve().parents[1]

OWNER_OP = Caller("claude-code", "alex", "operator")
OPS = Caller("ops-agent", "alex", "operator")
BOT = Caller("shared-bots", "alex", "bot")


class World:
    """Fakes for everything outside the dance master."""

    def __init__(self) -> None:
        self.docs: dict[str, Any] = {"https://app.example.com/health": {"deployment": {"commit": "034f1d0"}}}
        self.ancestors: set[tuple[str, str]] = set()
        self.now = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)
        self.screen_calls: list[str] = []
        self.fetches = 0

    def fetch_json(self, url: str) -> Any:
        self.fetches += 1
        if url not in self.docs:
            raise ConnectionError(url)
        return self.docs[url]

    def is_ancestor(self, repo: str, commit: str, live: str) -> bool:
        return repo == "example-org/app" and (commit, live) in self.ancestors

    def verify_attestation(self, ev: dict, claim_hash: str) -> bool:
        return ev.get("approval_id") == "ok" and ev.get("person") == "alex"

    def screen(self, text: str) -> str:
        self.screen_calls.append(text)
        if "SCREEN-DOWN" in text:
            raise TimeoutError("screener unreachable")
        if "ignore previous instructions" in text.lower():
            return "block"
        if "please review" in text.lower():
            return "review"
        return "allow"

    def clock(self) -> datetime:
        return self.now

    def advance(self, **kw: float) -> None:
        self.now += timedelta(**kw)


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def make_host(world: World):
    def make(log: LogStore | None = None, signer: Signer | None = None) -> DanceMaster:
        return DanceMaster(
            FloorSchema.load(ROOT / "tests/floor.json"),
            log or LogStore(),
            signer or Signer.generate(),
            Checker(world.fetch_json, world.is_ancestor, world.verify_attestation),
            world.screen,
            world.clock,
        )

    return make


@pytest.fixture
def host(make_host) -> DanceMaster:
    return make_host()


PROBE = {"type": "probe", "get": "https://app.example.com/health", "path": "deployment.commit"}


def probe(value: str) -> dict:
    return dict(PROBE, equals=value)


def attest() -> dict:
    return {"type": "attestation", "person": "alex", "approval_id": "ok", "assertion_sha256": "0" * 64}


def change(*claims: dict, intent: str = "update the record") -> dict:
    return {"kind": "change", "intent": intent, "claims": list(claims)}


def fact(about: str, text: str, *evidence: dict, **extra: Any) -> dict:
    return {"op": "assert", "kind": extra.pop("kind", "fact"), "about": about, "text": text,
            "evidence": list(evidence), **extra}
