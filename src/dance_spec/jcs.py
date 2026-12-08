"""RFC 8785 JSON Canonicalization Scheme (JCS).

Every hash in the Dance protocol is SHA-256 over the canonical form produced
here. Every other implementation (TypeScript, Go, ...) must agree with this
one on every vector in spec/vectors/jcs/vectors.json.

Rules:
- Object keys sort by UTF-16 code units (not by Unicode code points).
- Numbers serialise exactly as ECMAScript's Number.prototype.toString does.
- Strings serialise as ECMAScript's JSON.stringify does; non-ASCII stays as is.
- Lone surrogates, non-finite numbers and duplicate keys are refused.
"""

from __future__ import annotations

import hashlib
import json
import math
from decimal import Decimal
from typing import Any


class JCSError(ValueError):
    """Input that has no canonical form."""


_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise JCSError("lone surrogate in string")
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _number(x: float | int) -> str:
    if isinstance(x, bool):  # bool is an int subclass; never reaches here as a number
        raise JCSError("bool is not a number")
    if isinstance(x, int):
        x = float(x) if abs(x) > 2**53 else x
        if isinstance(x, int):
            return str(x)
    if not math.isfinite(x):
        raise JCSError("non-finite number")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    # repr() gives the shortest round-trip digits, closest to the true value,
    # the same digit string ECMAScript chooses.
    digits_tuple, exponent = Decimal(repr(abs(x))).as_tuple()[1:]
    digits = "".join(map(str, digits_tuple)).rstrip("0")
    exponent += len("".join(map(str, digits_tuple))) - len(digits)
    k = len(digits)
    n = k + exponent  # value = 0.digits * 10**n
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        esign = "+" if e >= 0 else "-"
        mant = digits if k == 1 else digits[0] + "." + digits[1:]
        body = f"{mant}e{esign}{abs(e)}"
    return sign + body


def _utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be", errors="surrogatepass")


def _canon(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, (int, float)):
        out.append(_number(value))
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _canon(item, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise JCSError("object keys must be strings")
        out.append("{")
        for i, key in enumerate(sorted(value, key=_utf16_key)):
            if i:
                out.append(",")
            out.append(_string(key))
            out.append(":")
            _canon(value[key], out)
        out.append("}")
    else:
        raise JCSError(f"type {type(value).__name__} has no JSON form")


def canonicalize(value: Any) -> str:
    """Canonical JSON text for a Python value."""
    out: list[str] = []
    _canon(value, out)
    return "".join(out)


def canonical_bytes(value: Any) -> bytes:
    return canonicalize(value).encode("utf-8")


def sha256_hex(value: Any) -> str:
    """The protocol's record hash: SHA-256 of the canonical UTF-8 bytes."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise JCSError(f"duplicate key {key!r}")
        out[key] = val
    return out


def loads_strict(text: str) -> Any:
    """Parse JSON text, refusing duplicate keys and non-finite numbers."""

    def bad_constant(name: str) -> Any:
        raise JCSError(f"{name} is not valid JSON")

    return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=bad_constant)


def canonicalize_text(text: str) -> str:
    """Canonical form of JSON text."""
    return canonicalize(loads_strict(text))
