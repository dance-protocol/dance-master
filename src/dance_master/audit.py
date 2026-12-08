"""Check a floor's log with public keys only: the chain, each receipt's
signature and every approval. It reads, and writes nothing but an export.

An export is a folder holding log.jsonl (one entry a line), receipt.pub, and
owner.pub or owner-passkeys.json. Keys found inside the folder being checked
are the host's own word; give --owner-pub and --receipt-pub, got some other
way, to check without trusting it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dance_spec.jcs import loads_strict, sha256_hex

from .log import ChainError, Entry, LogStore, verify_chain
from .receipts import Signer, key_id, verify as verify_signature
from .services import key_fingerprint, keys_at, passkey_pins, verify_receipt_approval

COMPLETENESS = (
    "This shows that the entries here are unaltered and in order from the first one, not that they are all of them: "
    "a log with its end cut off, or rebuilt by whoever holds the dance master's signing key, can still verify. "
    "To check that it is complete you need the full log from another place, or a witness that countersigned it; "
    "at least compare the head hash with one you saved earlier."
)
INSIDE = "found in the folder being audited"
GIVEN = "given"
ACCEPTED = ("accepted", "accepted_modified")


def _database(d: Path) -> Path | None:
    return next((p for p in (d / "data" / "floor.db", d / "floor.db") if p.is_file()), None)


def read_entries(d: Path) -> list[Entry]:
    """From an export, a floor folder or a copy of its data folder."""
    exported = d / "log.jsonl"
    if exported.is_file():
        rows = [loads_strict(line) for line in exported.read_text(encoding="utf-8").split("\n") if line]
        return [Entry(r["seq"], r["prev"], r["body"], r["hash"]) for r in rows]
    database = _database(d)
    if database is None:
        raise FileNotFoundError(f"no log.jsonl or floor.db in {d}")
    return list(LogStore.read_only(database).entries())


def _public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path}: not an Ed25519 public key")
    return key


def _owner_key_file(path: Path) -> list[Any]:
    """An Ed25519 public key (PEM), or pinned passkeys (JSON)."""
    if path.read_bytes().lstrip().startswith(b"-----BEGIN"):
        return [_public_key(path)]
    got = json.loads(path.read_text(encoding="utf-8"))
    pins = got if isinstance(got, list) else [got]
    needs = ("credential_id", "public_key", "rp_id", "origin")
    if not all(isinstance(p, dict) and all(isinstance(p.get(k), str) for k in needs) for p in pins):
        raise ValueError(f"{path}: a passkey needs {', '.join(needs)}")
    return pins


def owner_keys(d: Path, given: list[Path]) -> tuple[list[Any], str]:
    paths = given or [p for p in (d / "owner.pub", d / "owner-passkeys.json") if p.is_file()]
    return [k for p in paths for k in _owner_key_file(p)], GIVEN if given else INSIDE


def _signer_path(d: Path) -> Path | None:
    return next((p for p in (d / "data" / "receipt-signing.pem", d / "receipt-signing.pem") if p.is_file()), None)


def receipt_keys(d: Path, given: list[Path]) -> tuple[list[Ed25519PublicKey], str]:
    if given:
        return [_public_key(p) for p in given], GIVEN
    if (d / "receipt.pub").is_file():
        return [_public_key(d / "receipt.pub")], INSIDE
    private = _signer_path(d)  # the host's own folder: read its key, never make one
    return ([Signer.load(private).public] if private else []), INSIDE


def audit(entries: list[Entry], owners: list[Any], signers: list[Ed25519PublicKey]) -> dict[str, Any]:
    try:
        verify_chain(entries)
        chain = "ok"
    except ChainError as exc:
        chain = str(exc)
    claims: dict[str, dict[str, Any]] = {}
    threads: dict[str, dict[str, Any]] = {}
    waiting: set[str] = set()  # held, and not yet released
    used: set[str] = set()     # approval statements already spent
    good, bad, approvals, unapproved = 0, [], [], []
    for e in entries:
        kind = e.body.get("kind")
        if kind == "claim":
            claims[e.body["claim"]["id"]] = e.body["claim"]
        elif kind == "thread":
            threads[e.body["thread"]["id"]] = e.body["thread"]
        if kind != "receipt":
            continue
        record, sig = e.body.get("receipt") or {}, e.body.get("sig") or {}
        thread_id = record.get("thread")
        if not any(verify_signature(k, record, sig) for k in signers):
            bad.append({"receipt_seq": e.seq, "thread": thread_id, "reason": "signature does not verify"})
        elif record.get("log_seq") != e.seq or record.get("prev_hash") != e.prev:
            bad.append({"receipt_seq": e.seq, "thread": thread_id, "reason": "not at the place in the log it was signed for"})
        else:
            good += 1
        thread = threads.get(thread_id) or {}
        if "approval" in record:
            check = verify_receipt_approval(keys_at(owners, e.seq), record, thread, claims)
            if check["verified"]:
                spent = sha256_hex(record["approval"]["statement"])
                if spent in used:
                    check = dict(check, verified=False, reason="this approval was already used by an earlier receipt")
                used.add(spent)
            approval = record["approval"] if isinstance(record["approval"], dict) else {}
            approvals.append({"receipt_seq": e.seq, "thread": thread_id, "intent": thread.get("intent"),
                              "proposer": (thread.get("proposer") or {}).get("runtime"),
                              "person": approval.get("person"), **check})
            waiting.discard(thread_id)
        elif record.get("outcome") == "held":
            waiting.add(thread_id)
        elif record.get("outcome") in ACCEPTED and thread_id in waiting:
            unapproved.append({"receipt_seq": e.seq, "thread": thread_id,
                               "reason": "a held change was accepted with no approval"})
            waiting.discard(thread_id)
    unapproved += [{"thread": t, "reason": "a held change is marked accepted with no receipt of an approval"}
                   for t in sorted(waiting) if (threads.get(t) or {}).get("state") in ACCEPTED]
    failed = [a for a in approvals if not a["verified"]]
    return {
        "ok": chain == "ok" and not bad and not failed and not unapproved,
        "entries": len(entries),
        "head": entries[-1].hash if entries else "GENESIS",
        "chain": chain,
        "receipts_ok": good,
        "receipts_bad": bad,
        "approvals_ok": len(approvals) - len(failed),
        "approvals_bad": len(failed),
        "approvals": approvals,
        "unapproved": unapproved,
        "completeness": COMPLETENESS,
    }


def audit_folder(d: Path, owner_pubs: list[Path] | None = None, receipt_pubs: list[Path] | None = None) -> dict[str, Any]:
    entries = read_entries(d)
    owners, owners_from = owner_keys(d, owner_pubs or [])
    signers, signers_from = receipt_keys(d, receipt_pubs or [])
    out = audit(entries, owners, signers)
    out["keys"] = {"owner": {"from": owners_from, "fingerprints": [key_fingerprint(k) for k in owners]},
                   "receipt": {"from": signers_from, "kids": [key_id(k) for k in signers]}}
    return out


def report(d: Path, out: dict[str, Any]) -> str:
    """For people. Agents wrote the intents and runtime names: they are quoted,
    so none can pose as a line of this report."""
    owner, receipt = out["keys"]["owner"], out["keys"]["receipt"]
    lines = [f"audit of {d}",
             f"owner keys ({owner['from']}): {', '.join(owner['fingerprints']) or 'none'}",
             f"receipt keys ({receipt['from']}): {', '.join(receipt['kids']) or 'none'}",
             f"chain: {out['chain']}; {out['entries']} entries; head {out['head']}",
             f"receipt signatures: {out['receipts_ok']} ok, {len(out['receipts_bad'])} bad"]
    lines += [f"  BAD receipt at {r['receipt_seq']} ({json.dumps(r['thread'])}): {r['reason']}"
              for r in out["receipts_bad"]]
    lines.append(f"approvals: {out['approvals_ok']} verified, {out['approvals_bad']} not")
    for a in out["approvals"]:
        mark = "ok " if a["verified"] else "BAD"
        lines.append(f"  {mark} {a['receipt_seq']} {json.dumps(a['thread'])} proposed by {json.dumps(a['proposer'])}: "
                     f"{json.dumps(a['intent'])}")
        if not a["verified"]:
            lines.append(f"      {json.dumps(a['reason'])}")
    lines += [f"  BAD {json.dumps(u['thread'])}: {u['reason']}" for u in out["unapproved"]]
    lines.append("PASS" if out["ok"] else "FAIL")
    lines.append(out["completeness"])
    return "\n".join(lines)


def export(d: Path, out: Path) -> dict[str, Any]:
    """Write what an auditor needs from a floor folder: the log and the public
    keys. The log is whole, so the export holds private claims too."""
    database, private = _database(d), _signer_path(d)
    if database is None or private is None:
        raise FileNotFoundError(f"{d} holds no floor.db and receipt-signing.pem")
    entries = list(LogStore.read_only(database).entries())
    files = {"receipt.pub": Signer.load(private).public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}
    if (d / "owner.pub").is_file():
        files["owner.pub"] = (d / "owner.pub").read_bytes()
    pins = passkey_pins(entries)
    if pins:
        files["owner-passkeys.json"] = (json.dumps(pins, indent=1) + "\n").encode()
    files["log.jsonl"] = "".join(
        json.dumps({"seq": e.seq, "prev": e.prev, "body": e.body, "hash": e.hash}) + "\n" for e in entries).encode()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any((out / name).exists() for name in files):
        raise FileExistsError(f"{out} already holds an export")
    for name, data in files.items():
        fd = os.open(out / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    return {"export": str(out), "entries": len(entries), "files": sorted(files),
            "note": "holds the whole log, private claims included: share it only with someone who may read them"}
