from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from dance_spec.jcs import JCSError, canonicalize, canonicalize_text, loads_strict, sha256_hex

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "spec/vectors/jcs/vectors.json").read_text("utf-8")
)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_vector(case: dict) -> None:
    got = canonicalize_text(case["input"])
    assert got == case["expected"]
    assert hashlib.sha256(got.encode("utf-8")).hexdigest() == case["sha256"]


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda c: c["name"])
def test_invalid(case: dict) -> None:
    with pytest.raises(JCSError):
        canonicalize_text(case["input"])


def test_vectors_cover_the_rfc_cases() -> None:
    names = {c["name"] for c in VECTORS["cases"]}
    assert {"rfc example", "rfc sorting"} <= names
    assert sum(1 for n in names if n.startswith("number ")) == 24


def test_non_finite_refused() -> None:
    for x in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(JCSError):
            canonicalize(x)
    with pytest.raises(JCSError):
        loads_strict("[NaN]")


def test_large_ints_follow_float_rules() -> None:
    assert canonicalize(2**53) == "9007199254740992"
    assert canonicalize(10**21) == "1e+21"
    assert canonicalize(-(2**53 - 1)) == "-9007199254740991"


def test_bool_is_not_number_and_keys_must_be_strings() -> None:
    assert canonicalize([True, False, None]) == "[true,false,null]"
    with pytest.raises(JCSError):
        canonicalize({1: "x"})


def test_hash_is_stable_across_key_order() -> None:
    assert sha256_hex({"b": 1, "a": [2, 3]}) == sha256_hex({"a": [2, 3], "b": 1})
