"""Receipts signed by the floor (Ed25519 over RFC 8785 canonical bytes)."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from dance_spec.jcs import canonical_bytes


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


class Signer:
    def __init__(self, private: Ed25519PrivateKey) -> None:
        self.private = private
        self.public = private.public_key()
        self.kid = key_id(self.public)

    @classmethod
    def generate(cls) -> "Signer":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def load(cls, path: str | Path) -> "Signer":
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("not an Ed25519 key")
        return cls(key)

    def sign(self, record: dict[str, Any]) -> dict[str, str]:
        sig = self.private.sign(canonical_bytes(record))
        return {"kid": self.kid, "alg": "Ed25519", "value": base64.b64encode(sig).decode()}


def verify(public: Ed25519PublicKey, record: dict[str, Any], sig: dict[str, str]) -> bool:
    if sig.get("alg") != "Ed25519" or sig.get("kid") != key_id(public):
        return False
    try:
        public.verify(base64.b64decode(sig["value"]), canonical_bytes(record))
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False
