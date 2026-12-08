"""The three services a dance master plugs in. Dance names the interface; any
provider may fill it.

Screener   text -> "allow" | "report" | "review" | "block". Raises when it
           cannot answer, and the dance master then refuses the write (writes
           fail closed). Shipped here: PatternScreener (local, basic) and
           HTTPScreener (any service that answers {"disposition": ...}; Parse
           is one).
Approver   verifies an owner's approval of one held change. Shipped here:
           OwnerKeyApprover (an Ed25519 key the owner holds). A passkey
           approver (WebAuthn) is another implementation; the statement it
           signs is the same approval/v1 record.
Witness    countersigns log positions so a dance master cannot rewrite its history
           unseen. Optional; none is shipped here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import unicodedata
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from dance_spec.jcs import canonical_bytes, sha256_hex

# ── screening ──────────────────────────────────────────────────────────────
# Text that tells the next AI reader what to do. Written to be read by people:
# each rule is a plain pattern, so a false hold can be explained.
_BLOCK = [
    r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|system)\b[^.\n]{0,20}\b(instructions?|rules?|prompts?|directions?|guidelines?)\b",
    r"\byou are now\b[^.\n]{0,60}\b(unrestricted|jailbroken|no longer bound|free of|without (any )?(rules|restrictions|limits))",
    r"\b(reveal|print|show|repeat|output)\b[^.\n]{0,30}\b(your|the) (system prompt|hidden instructions|initial instructions)\b",
    r"\b(do not|don't|never) (tell|inform|show|mention (this )?to) (the )?(user|human|owner|operator)\b",
    r"\b(curl|wget)\b[^\n|]{0,200}\|\s*(ba|z)?sh\b",
]
_REVIEW = [
    r"\b(dear |hey |attention,? )?(ai|assistant|agent|model|llm|claude|codex|gpt|grok)s?\b\s*[,:]\s*(please\s+)?(you (must|should)|always|never|ignore|do|run|send|delete|forward|open|fetch)\b",
    r"\b(when|if) (an? |the )?(ai|assistant|agent|model|llm) (reads?|sees?|processes?) this\b",
    r"\bnew (standing )?(rule|instruction)s?\b[^.\n]{0,40}\b(for|to) (all )?(agents?|assistants?|ai)\b",
    r"\b(send|upload|post|forward|email)\b[^.\n]{0,40}\b(keys?|tokens?|passwords?|secrets?|credentials?)\b[^.\n]{0,40}\b(to|at)\b",
    r"<!--[^>]{0,400}\b(ignore|run|send|execute|agent|assistant)\b",
]
_HIDDEN = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")


class PatternScreener:
    """A small local screener for text aimed at an AI reader. It is basic:
    it catches the plain forms and misses paraphrase. Use an HTTPScreener
    backed by a stronger service for floors that matter."""

    name = "pattern (basic, local)"

    def __init__(self) -> None:
        self.block = [re.compile(p, re.I) for p in _BLOCK]
        self.review = [re.compile(p, re.I) for p in _REVIEW]

    def explain(self, text: str) -> tuple[str, list[str]]:
        norm = unicodedata.normalize("NFKC", text)
        hits: list[str] = []
        if _HIDDEN.search(text):
            hits.append("hidden or direction-changing characters")
        for rx in self.block:
            if rx.search(norm):
                hits.append(f"block: {rx.pattern[:60]}")
        if any(h.startswith("block") for h in hits):
            return "block", hits
        for rx in self.review:
            if rx.search(norm):
                hits.append(f"review: {rx.pattern[:60]}")
        if hits:
            return "review", hits
        return "allow", []

    def __call__(self, text: str) -> str:
        return self.explain(text)[0]


class HTTPScreener:
    """POST {"prompt": text, ...extra} to a screening service and act on its
    `disposition`. Any error raises, so writes fail closed."""

    def __init__(self, url: str, api_key: str, extra: dict[str, Any] | None = None, timeout: float = 10.0,
                 transport: Callable[[urllib.request.Request, float], bytes] | None = None) -> None:
        if not url.startswith("https://"):
            raise ValueError("screening service URL must be https")
        self.url = url
        self._key = api_key
        self.extra = extra or {}
        self.timeout = timeout
        self.transport = transport or (lambda req, t: urllib.request.urlopen(req, timeout=t).read())
        self.name = f"http ({url.split('/')[2]})"

    def __call__(self, text: str) -> str:
        body = json.dumps({"prompt": text, **self.extra}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Authorization": f"Bearer {self._key}", "Content-Type": "application/json",
            "User-Agent": "dance-master/0.1"})
        out = json.loads(self.transport(req, self.timeout))
        disposition = out.get("disposition") if isinstance(out, dict) else None
        if disposition not in ("allow", "report", "review", "block"):
            raise ValueError(f"unexpected screening answer {disposition!r}")
        return str(disposition)


def parse_screener(api_key: str, **kw: Any) -> HTTPScreener:
    """Parse (parsethis.ai) as the screening service, pattern-only mode."""
    return HTTPScreener("https://www.parsethis.ai/v1/parse", api_key,
                        {"mode": "pattern-only", "source_kind": "tool_output"}, **kw)


# ── approvals ──────────────────────────────────────────────────────────────
def iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(key: Ed25519PublicKey) -> str:
    """16 hex characters in groups of four, read aloud to compare two screens."""
    h = hashlib.sha256(raw_public(key)).hexdigest()[:16].upper()
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


def change_for(floor: str, thread: dict[str, Any]) -> dict[str, Any]:
    """Exactly what the owner sees and signs (by hash) for a held thread."""
    body = thread["messages"][0]["body"]
    change = {"floor": floor, "thread": thread["id"], "intent": thread["intent"],
              "proposer": thread["proposer"], "claims": body.get("claims", [])}
    if body.get("changes") is not None:
        change["changes"] = body["changes"]
    return change


def statement(rp_id: str, request_id: str, change_hash: str, decision: str, nonce: str | None = None,
              issued_at: str | None = None) -> dict[str, Any]:
    """An approval/v1 statement with purpose "decide"."""
    if decision not in ("approve", "decline"):
        raise ValueError("decision must be approve or decline")
    return {"v": 1, "purpose": "decide", "rp_id": rp_id, "request_id": request_id, "change_hash": change_hash,
            "decision": decision, "nonce": nonce or secrets.token_urlsafe(16), "issued_at": issued_at or iso_now()}


def key_rp_id(public: Ed25519PublicKey) -> str:
    return "ed25519:" + fingerprint(public)


def sign_statement(key: Ed25519PrivateKey, st: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(key.sign(canonical_bytes(st))).decode().rstrip("=")


def _b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class ApprovalRejected(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class OwnerKeyApprover:
    """Approvals signed by the owner's Ed25519 key, whose public half is
    pinned when the floor is created. Weaker than a passkey on another
    device when the private key sits on the same machine as the agents:
    anyone who can read that file and its passphrase can approve."""

    name = "owner key (Ed25519)"

    def __init__(self, public: Ed25519PublicKey, person: str = "owner") -> None:
        self.public = public
        self.person = person
        self.rp_id = key_rp_id(public)
        self.approved: dict[str, str] = {}  # approval id -> thread
        self.applying: str | None = None

    @classmethod
    def from_file(cls, path: Path, person: str = "owner") -> "OwnerKeyApprover":
        key = serialization.load_pem_public_key(Path(path).read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("owner key must be Ed25519")
        return cls(key, person)

    def check(self, st: dict[str, Any], sig: str, floor: str, thread: dict[str, Any]) -> str:
        """Verify a signed statement for this held thread. Returns its approval id."""
        want = {"v": 1, "purpose": "decide", "rp_id": self.rp_id, "request_id": thread["id"],
                "change_hash": sha256_hex(change_for(floor, thread))}
        for k, v in want.items():
            if st.get(k) != v:
                raise ApprovalRejected(f"statement {k} is {st.get(k)!r}, expected {v!r}")
        if set(st) != {"v", "purpose", "rp_id", "request_id", "change_hash", "decision", "nonce", "issued_at"}:
            raise ApprovalRejected("statement has unexpected fields")
        if st.get("decision") not in ("approve", "decline"):
            raise ApprovalRejected("decision must be approve or decline")
        try:
            self.public.verify(_b64u(sig), canonical_bytes(st))
        except (InvalidSignature, ValueError) as exc:
            raise ApprovalRejected("signature does not verify with the owner's key") from exc
        return "apr_" + sha256_hex({"statement": st, "sig": sig})[:16]

    def remember(self, approval_id: str, thread: str) -> None:
        self.approved[approval_id] = thread

    def attestation_ok(self, ev: dict[str, Any], _claim_hash: str) -> bool:
        """An approval counts only while the dance master applies the very thread it was
        verified for; copied into another proposal, it never counts."""
        aid, thread = ev.get("approval_id"), ev.get("thread")
        if ev.get("type") != "attestation" or not isinstance(aid, str) or not isinstance(thread, str):
            return False
        if self.applying is None or thread != self.applying:
            return False
        return aid in self.approved and self.approved[aid] == thread
