from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry, Resource

from dance_spec.jcs import canonicalize, sha256_hex

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {p.name.removesuffix(".schema.json"): json.loads(p.read_text())
           for p in (ROOT / "spec/schemas/v1").glob("*.schema.json")}
REGISTRY = Registry().with_resources(
    (s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values()
)


def validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(SCHEMAS[name], registry=REGISTRY)


def example(name: str) -> dict:
    return json.loads((ROOT / f"spec/examples/v1/{name}.json").read_text())


def test_all_record_types_exist() -> None:
    assert set(SCHEMAS) == {"approval", "brief", "claim", "evidence", "floor", "handoff", "receipt", "thread"}


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_schema_is_valid(name: str) -> None:
    Draft202012Validator.check_schema(SCHEMAS[name])


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_example_validates(name: str) -> None:
    validator(name).validate(example(name))


RECORD_VECTORS = json.loads((ROOT / "spec/vectors/records/vectors.json").read_text())["cases"]


@pytest.mark.parametrize("case", RECORD_VECTORS, ids=lambda c: c["file"])
def test_record_hash_matches_javascript(case: dict) -> None:
    value = json.loads((ROOT / "spec" / case["file"].removeprefix("spec/")).read_text())
    assert canonicalize(value) == case["expected"]
    assert sha256_hex(value) == case["sha256"]


@pytest.mark.parametrize(
    ("name", "mutate"),
    [
        ("claim", lambda r: r.update(status="trusted")),          # unknown status
        ("claim", lambda r: r.update(extra="x")),                 # unknown field
        ("evidence", lambda r: r.update(get="http://insecure")),  # probes are https only
        ("approval", lambda r: r.update(nonce="short")),          # nonce too short
        ("brief", lambda r: r["dead_ends"][0].pop("code_state")), # guard needs the code state
        ("receipt", lambda r: r.update(log_seq=-1)),
        ("thread", lambda r: r.update(kind="chat")),
    ],
)
def test_bad_records_are_refused(name: str, mutate) -> None:
    record = example(name)
    mutate(record)
    with pytest.raises(ValidationError):
        validator(name).validate(record)
