"""Verify an owner's WebAuthn (passkey) assertion.

A decision service may serve the decision page and store the decision, but its
record is advisory. A decision counts only if this module accepts it:

  1. the statement names this floor's request, the change hash this floor
     computed itself, the verdict, purpose "decide", rp_id and version 1;
  2. clientDataJSON is a webauthn.get at the pinned origin, and its challenge
     is SHA-256 of the RFC 8785 statement (base64url);
  3. authenticatorData carries SHA-256(rp_id), user present and user verified;
  4. the signature over authenticatorData || SHA-256(clientDataJSON) verifies
     with the public key pinned for that credential id;
  5. the signature counter, when the authenticator keeps one, moved forward.

ES256 (COSE -7) and EdDSA (COSE -8) are accepted; anything else is refused.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dance_spec.jcs import canonical_bytes


class AssertionRejected(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def b64u_decode(s: str) -> bytes:
    if not isinstance(s, str):
        raise AssertionRejected("expected base64url text")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def statement_challenge(statement: dict[str, Any]) -> str:
    return b64u(hashlib.sha256(canonical_bytes(statement)).digest())


# ── minimal CBOR, enough for a COSE public key ─────────────────────────────
def _cbor(buf: bytes, i: int) -> tuple[Any, int]:
    ib = buf[i]
    major, info = ib >> 5, ib & 0x1F
    i += 1
    if info < 24:
        n = info
    elif info == 24:
        n, i = buf[i], i + 1
    elif info == 25:
        n, i = int.from_bytes(buf[i : i + 2], "big"), i + 2
    elif info == 26:
        n, i = int.from_bytes(buf[i : i + 4], "big"), i + 4
    elif info == 27:
        n, i = int.from_bytes(buf[i : i + 8], "big"), i + 8
    else:
        raise AssertionRejected("unsupported CBOR length")
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        raw = buf[i : i + n]
        if len(raw) != n:
            raise AssertionRejected("truncated CBOR")
        return (raw if major == 2 else raw.decode("utf-8")), i + n
    if major == 4:
        out = []
        for _ in range(n):
            v, i = _cbor(buf, i)
            out.append(v)
        return out, i
    if major == 5:
        m = {}
        for _ in range(n):
            k, i = _cbor(buf, i)
            v, i = _cbor(buf, i)
            m[k] = v
        return m, i
    raise AssertionRejected("unsupported CBOR type")


def cose_public_key(cose: bytes):
    key, end = _cbor(cose, 0)
    if end != len(cose) or not isinstance(key, dict):
        raise AssertionRejected("COSE key is not one CBOR map")
    kty, alg = key.get(1), key.get(3)
    if kty == 2 and alg == -7 and key.get(-1) == 1:
        x, y = key.get(-2), key.get(-3)
        if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == 32 and len(y) == 32):
            raise AssertionRejected("bad P-256 coordinates")
        return "ES256", ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    if kty == 1 and alg == -8 and key.get(-1) == 6:
        x = key.get(-2)
        if not (isinstance(x, bytes) and len(x) == 32):
            raise AssertionRejected("bad Ed25519 key")
        return "EdDSA", Ed25519PublicKey.from_public_bytes(x)
    raise AssertionRejected(f"unsupported key type kty={kty} alg={alg}")


@dataclass
class Expected:
    request_id: str
    change_hash: str
    decision: str  # approve | decline
    rp_id: str
    origin: str


@dataclass
class Verified:
    decision: str
    credential_id: str
    counter: int
    statement: dict[str, Any]


def verify_decision(
    statement: dict[str, Any],
    assertion: dict[str, Any],
    expected: Expected,
    pins: dict[str, dict[str, Any]],
    last_counter: int = 0,
) -> Verified:
    """Raise AssertionRejected unless the assertion proves the expected decision."""
    if not isinstance(statement, dict) or not isinstance(assertion, dict):
        raise AssertionRejected("statement and assertion must be objects")
    want = {
        "v": 1,
        "purpose": "decide",
        "rp_id": expected.rp_id,
        "request_id": expected.request_id,
        "change_hash": expected.change_hash,
        "decision": expected.decision,
    }
    for k, v in want.items():
        if statement.get(k) != v:
            raise AssertionRejected(f"statement {k} is {statement.get(k)!r}, expected {v!r}")
    if set(statement) != {"v", "purpose", "rp_id", "request_id", "change_hash", "decision", "nonce", "issued_at"}:
        raise AssertionRejected("statement has unexpected fields")

    cred_id = assertion.get("id")
    pin = pins.get(cred_id) if isinstance(cred_id, str) else None
    if pin is None:
        raise AssertionRejected("credential is not pinned at this dance master")
    resp = assertion.get("response") or {}
    client_data_raw = b64u_decode(resp.get("clientDataJSON", ""))
    auth_data = b64u_decode(resp.get("authenticatorData", ""))
    signature = b64u_decode(resp.get("signature", ""))

    try:
        client = json.loads(client_data_raw)
    except ValueError as exc:
        raise AssertionRejected("clientDataJSON is not JSON") from exc
    if client.get("type") != "webauthn.get":
        raise AssertionRejected("not an assertion")
    if not hmac.compare_digest(str(client.get("challenge", "")), statement_challenge(statement)):
        raise AssertionRejected("challenge is not this statement")
    if client.get("origin") != expected.origin:
        raise AssertionRejected(f"origin {client.get('origin')!r} is not {expected.origin!r}")
    if client.get("crossOrigin") is True:
        raise AssertionRejected("cross-origin assertion")

    if len(auth_data) < 37:
        raise AssertionRejected("authenticatorData too short")
    if not hmac.compare_digest(auth_data[:32], hashlib.sha256(expected.rp_id.encode()).digest()):
        raise AssertionRejected("RP id hash mismatch")
    flags = auth_data[32]
    if not flags & 0x01:
        raise AssertionRejected("user not present")
    if not flags & 0x04:
        raise AssertionRejected("user not verified")
    counter = int.from_bytes(auth_data[33:37], "big")
    if counter != 0 and counter <= last_counter:
        raise AssertionRejected("signature counter did not advance (cloned authenticator?)")

    alg, public = cose_public_key(b64u_decode(pin["public_key"]))
    signed = auth_data + hashlib.sha256(client_data_raw).digest()
    try:
        if alg == "ES256":
            public.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        else:
            public.verify(signature, signed)
    except InvalidSignature as exc:
        raise AssertionRejected("signature does not verify with the pinned key") from exc
    return Verified(expected.decision, cred_id, counter, statement)
