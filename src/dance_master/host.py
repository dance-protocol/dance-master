"""The dance master: gate, verbs and scheduler over one floor's log.

Gate order: who → screen in → check → decide → apply → receipt.
Authority is checked before any effect: nothing is appended until every claim
in a proposal has a decision. A proposal is all-or-nothing.
"""

from __future__ import annotations

import base64
import binascii
import json
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, ContextManager

from dance_spec.jcs import sha256_hex

from . import search
from .evidence import Checker
from .graph import LIVE, PRECEDENCE, Graph, fold, superseded_ids
from .log import LogStore
from .floor import FloorSchema
from .receipts import Signer
from .services import assertion_proof, signed_supersedes, verify_receipt_approval

Screener = Callable[[str], str]  # returns allow | report | review | block; may raise
# What a decision needs from outside the floor: (memo key, "check" or "recheck", evidence).
Need = tuple[str, str, dict[str, Any]]
Clock = Callable[[], datetime]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class Caller:
    runtime: str
    person: str
    cls: str  # "operator", "bot" or "auditor" (reads, never writes)
    frozen: bool = False

    def actor(self) -> dict[str, str]:
        return {"runtime": self.runtime, "person": self.person}


# Error codes for refused calls (normative list: the spec's JUDGE.md).
_REFUSAL_CODES = [
    ("frozen", "runtime.frozen"), ("budget", "budget"), ("screening unavailable", "screening.unavailable"),
    ("unknown screening", "screening.unavailable"), ("screening blocked", "screening.block"),
    ("queue full", "queue.full"), ("too many watchers", "busy"), ("unknown runtime token", "auth.unknown_token"),
    ("unknown runtime", "request.unknown_runtime"), ("dance master is off", "host.off"),
    ("no retired claim", "claim.not_found"), ("no such thread", "thread.not_found"), ("no held thread", "thread.not_held"), ("thread is", "thread.closed"),
    ("only ", "not_allowed"), ("a reply is at most", "request.too_large"), ("nothing live", "claim.not_found"),
    ("protected", "protected"), ("approval refused", "approval.refused"),
    ("this dance master takes", "approval.unsupported"), ("unknown method", "request.unknown_method"),
]


class Refused(Exception):
    """The call was refused before anything was written."""

    def __init__(self, reason: str, retry_after_s: int | None = None, code: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retry_after_s = retry_after_s
        self.code = code or next((c for prefix, c in _REFUSAL_CODES if reason.startswith(prefix)), "request.invalid")


@dataclass
class ClaimDecision:
    record: dict[str, Any]
    outcome: str  # accepted | held | declined
    reason: str
    supersedes: list[str]  # retired when this claim is written, and named on it and on the receipt
    rule: str = ""  # the judge's rule code (JUDGE.md); empty when accepted
    link: bool = True  # False for a restore: the claim comes back as it was


@dataclass
class Prepared:
    """A proposal checked outside the floor lock: shape, budget, screening and
    the network evidence checks. `apply` then decides it against the graph as
    it stands at its turn."""

    caller: Caller
    kind: str
    intent: str
    claims: list[dict[str, Any]]
    participants: list[str]
    disposition: str
    escalate: bool
    read_seq: int | None
    memo: dict[str, Any]
    changes: list[dict[str, Any]] | None = None
    request_owner: bool = False


# The most claims `ask` returns, beyond every claim on a subject the query hits.
ASK_LIMIT = 25
MAX_PARTICIPANTS = 8
MAX_REPLY_BYTES = 8_000
MAX_REPLACES = 20
# Claims of other runtimes one runtime may supersede in a UTC day without the owner.
MAX_REPLACED_PER_DAY = 20
# Threads one runtime may have waiting because it asked for the owner (request_owner).
MAX_OWNER_REQUESTS = 3
# Subjects a reply names when an assert starts a new one, and how much of each.
MAX_SIMILAR = 5
SIMILAR_SAMPLE = 200
# The most receipts `ask` returns with history.
HISTORY_LIMIT = 20
NOT_CHECKED = (False, "the floor changed before this source could be checked; propose again")
# Evidence the dance master checks in its own log, so it needs no network.
LOCAL_EVIDENCE = ("attestation", "record")
REVIEW_REASON = (
    "screening flagged text that reads as instructions to an AI reader; don't try to get it through in other words: "
    "drop it, or propose again with escalate: true to hold it for the owner"
)
# Who writes the dance master's own messages on a thread (pull request events).
HOST_RUNTIME = "dance-master"


def change_text(ch: dict[str, Any]) -> str:
    """The text of one file change as screening should see it: base64 content
    is decoded when it is UTF-8, so encoding text cannot hide it."""
    content = str(ch.get("content", ""))
    if ch.get("encoding") == "base64":
        try:
            return base64.b64decode(content, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return ""
    return content


def pull_request_of(t: dict[str, Any]) -> dict[str, Any] | None:
    """The pull request the dance master opened for a thread, from its messages."""
    for m in reversed(t.get("messages", [])):
        pr = (m.get("body") or {}).get("pull_request")
        if m.get("from", {}).get("runtime") == HOST_RUNTIME and isinstance(pr, dict):
            return pr
    return None


def bad_fields(c: dict[str, Any]) -> str:
    """Why `value` or `holds_until` could not go into a claim record, or ""."""
    if "value" in c and not isinstance(c["value"], (str, int, float, bool, type(None))):
        return "value must be a string, number, boolean or null"
    cond = c.get("holds_until")
    if cond is not None and not (
            isinstance(cond, dict) and cond.get("type") == "deployed_includes"
            and set(cond) <= {"type", "repo", "live", "path", "commit"}
            and all(isinstance(v, str) for v in cond.values())
            and {"repo", "live", "commit"} <= set(cond) and cond["live"].startswith("https://")):
        return "holds_until must be {type: deployed_includes, repo, live (https), commit, path?}"
    return ""


def message_items(message: dict[str, Any], key: str = "claims") -> list[dict[str, Any]]:
    """The claim (or file change) objects of one message. A reply body is the
    caller's own words, so anything that is not a list of objects is skipped."""
    got = (message.get("body") or {}).get(key)
    return [x for x in got if isinstance(x, dict)] if isinstance(got, list) else []


def named_claims(item: dict[str, Any]) -> list[str]:
    """The ids of the claims one proposal item acts on."""
    ids = [item.get("claim")]
    for key in ("replaces", "retires"):
        ids += item[key] if isinstance(item.get(key), list) else []
    return [x for x in ids if isinstance(x, str)]


def evidence_key(ev: dict[str, Any]) -> str:
    return sha256_hex(ev)


class DanceMaster:
    def __init__(
        self,
        schema: FloorSchema,
        log: LogStore,
        signer: Signer,
        checker: Checker,
        screener: Screener,
        clock: Clock = utcnow,
        owner: str = "owner",
    ) -> None:
        self.schema = schema
        self.log = log
        self.signer = signer
        self.checker = checker
        self.screener = screener
        self.clock = clock
        self.owner = owner
        # The owner keys that stood at a log position, for `host_check`. Whoever
        # takes the owner's decisions sets this; with none, nothing checks out.
        self.owner_keys: Callable[[int], list[Any]] = lambda _seq: []
        self.graph: Graph = fold(log.entries())
        self._budget: dict[tuple[str, str], int] = {}

    # ── helpers ────────────────────────────────────────────────────────────
    def rebuild_matches(self) -> bool:
        """PH-4: a fresh fold of the log equals the live graph."""
        return fold(self.log.entries()).digest() == self.graph.digest()

    def _append(self, body: dict[str, Any]) -> int:
        entry = self.log.append(body)
        kind = body.get("kind")
        if kind == "claim":
            self.graph.put_claim(body["claim"], entry.seq)
        elif kind == "thread":
            self.graph.threads[body["thread"]["id"]] = body["thread"]
        elif kind == "receipt":
            self.graph.put_receipt(body, entry.seq)
        return entry.seq

    @staticmethod
    def _may_write(caller: Caller) -> None:
        if caller.cls == "auditor":
            raise Refused("auditor tokens only read: ask, status and watch", code="auth.read_only")

    def _who(self, caller: Caller) -> None:
        self._may_write(caller)
        if caller.frozen:
            raise Refused("frozen")
        day = self.clock().strftime("%Y-%m-%d")
        used = self._budget.get((caller.runtime, day), 0)
        if used >= self.schema.budget_per_runtime_per_day:
            now = self.clock()
            tomorrow = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            raise Refused("budget", retry_after_s=int((tomorrow - now).total_seconds()))
        self._budget[(caller.runtime, day)] = used + 1

    def _screen(self, text: str) -> str:
        try:
            disposition = self.screener(text)
        except Exception as exc:  # PH-17: writes fail closed
            raise Refused(f"screening unavailable: {type(exc).__name__}") from exc
        if disposition not in ("allow", "report", "review", "block"):
            raise Refused(f"unknown screening disposition {disposition!r}")
        return disposition

    def _receipt(self, thread_id: str, outcome: str, decisions: list[ClaimDecision], disposition: str,
                 approval: dict[str, Any] | None = None, rule: str = "", applied_rev: str = "") -> int:
        _, head = self.log.head()
        seq_next = self.log.head()[0] + 1
        record = {
            "type": "receipt/v1",
            "floor": self.schema.floor,
            "log_seq": seq_next,
            "prev_hash": head,
            "thread": thread_id,
            "outcome": outcome,
            "claims": [
                {"id": d.record["id"], "status": d.record["status"], "reason": d.reason,
                 **({"rule": d.rule} if d.rule else {}),
                 **({"supersedes": d.supersedes} if d.supersedes and outcome == "accepted" else {})}
                for d in decisions
            ],
            "screening": {"disposition": disposition,
                          **({"engine": str(self.screener.name)} if getattr(self.screener, "name", None) else {})},
            "decided_at": iso(self.clock()),
            "kid": self.signer.kid,
        }
        if approval:
            record["approval"] = approval
        if rule:
            record["rule"] = rule
        if applied_rev:
            record["applied_rev"] = applied_rev
        return self._append({"kind": "receipt", "receipt": record, "sig": self.signer.sign(record)})

    # ── deciding one claim ─────────────────────────────────────────────────
    def _protected(self, kind: str, scope: str | None) -> bool:
        return kind in self.schema.protected_kinds or (scope or "") in self.schema.protected_scopes

    def _check_record(self, ev: dict[str, Any]) -> tuple[bool, str]:
        """`record` evidence: the quote appears word for word in a message of a
        thread on this floor that the floor accepted. The dance master checks its
        own log, so this needs no network. It shows the words were recorded
        and accepted here, not that they are true: at most `supported`."""
        t = self.graph.threads.get(str(ev.get("thread", "")))
        if t is None:
            return False, "record: no such thread on this floor"
        if t.get("state") not in ("accepted", "accepted_modified", "done"):
            return False, f"record: thread {t['id']} is {t.get('state')}, not accepted"
        quote = str(ev.get("quote", ""))
        seq = ev.get("seq")
        msgs = [m for m in t.get("messages", []) if seq is None or m.get("seq") == seq]
        for m in msgs:
            body = m.get("body") or {}
            texts = [str(v) for v in body.values() if isinstance(v, str)]
            texts += [str(c.get("text", "")) for c in body.get("claims", []) or [] if isinstance(c, dict)]
            texts.append(t.get("intent", ""))
            if quote and any(quote in x for x in texts):
                return True, f"record: quote found in {t['id']}"
        return False, "record: quote not found in that thread"

    def _check_evidence(self, about: str, evidence: list[dict[str, Any]], claim_hash: str,
                        memo: dict[str, Any] | None = None) -> tuple[bool, bool, list[str], bool]:
        """Returns (named_sources_all_pass_and_present, person_proven, notes, record_ok).
        With a `memo` (what `precheck` fetched) no source is asked here; a source
        it does not hold has not passed."""
        notes: list[str] = []
        named_ok: list[bool] = []
        records: list[bool] = []
        person = False
        for ev in evidence:
            if ev.get("type") == "attestation":
                ok, why = self.checker.check(ev, claim_hash)
                person = person or ok
                notes.append(why)
                continue
            if ev.get("type") == "record":
                ok, why = self._check_record(ev)
                records.append(ok)
                notes.append(why)
                continue
            if not self.schema.evidence_allowed(about, ev):
                notes.append(f"{ev.get('type')} evidence is not a source named for {about}")
                continue
            ok, why = (self.checker.check(ev, claim_hash) if memo is None
                       else memo.get(evidence_key(ev), NOT_CHECKED))
            named_ok.append(ok)
            notes.append(why)
        return (bool(named_ok) and all(named_ok)), person, notes, (bool(records) and all(records))

    def _condition(self, claim: dict[str, Any]) -> dict[str, Any] | None:
        """The claim's holds_until, if the dance master may check it: the claim
        is verified or asserted, and the floor names that source for its
        subject. A condition fetches a URL its author chose, so anyone else's
        would let a runtime make the dance master fetch what it likes."""
        cond = claim.get("holds_until")
        if cond and PRECEDENCE[claim["status"]] >= PRECEDENCE["asserted"] \
                and self.schema.evidence_allowed(claim["about"], cond):
            return cond
        return None

    def _supporting(self, claim: dict[str, Any]) -> list[dict[str, Any]]:
        """The evidence of a claim that a named source can be asked about again."""
        return [ev for ev in claim.get("evidence", [])
                if ev.get("type") not in LOCAL_EVIDENCE and self.schema.evidence_allowed(claim["about"], ev)]

    def _support(self, claim: dict[str, Any], memo: dict[str, Any] | None = None) -> str:
        """Does a verified claim's evidence still stand? `holds`, `lost` (a named
        source now answers otherwise) or `unknown` (it could not be asked)."""
        found = [self.checker.recheck(ev) if memo is None
                 else memo.get(f"again:{claim['id']}:{evidence_key(ev)}", "unknown")
                 for ev in self._supporting(claim)]
        if "refuted" in found:
            return "lost"
        return "holds" if found and all(f == "holds" for f in found) else "unknown"

    # ── network checks ───────────────────────────────────────────────────
    def network_needs(self, claims: list[dict[str, Any]]) -> list[Need]:
        """What deciding these claims will ask of sources outside the floor.
        Reads the floor, so call it under the floor lock; `fetch` the answers
        outside it."""
        needs: dict[str, Need] = {}

        def want(prefix: str, how: str, ev: dict[str, Any]) -> None:
            key = prefix + evidence_key(ev)
            needs.setdefault(key, (key, how, ev))

        for c in claims:
            if not isinstance(c, dict):
                continue
            about = str(c.get("about", ""))
            if c.get("op") == "retire":  # judged against the subject of the claim it retires
                target = self.graph.claims.get(str(c.get("claim", "")))
                if target is not None:
                    about = target["about"]
                    cond = self._condition(target) if target["status"] in LIVE else None
                    if cond:
                        want("condition:", "check", cond)
            for ev in c.get("evidence", []) or []:
                if isinstance(ev, dict) and ev.get("type") not in LOCAL_EVIDENCE \
                        and self.schema.evidence_allowed(about, ev):
                    want("", "check", ev)
            spec = self.schema.spec_for(about)
            if c.get("op") == "assert" and spec is not None and spec.single:
                named = c.get("replaces") if isinstance(c.get("replaces"), list) else []
                for r in self.graph.live_about(about):
                    if r["status"] == "verified" and r.get("value") != c.get("value") and r["id"] not in named:
                        for ev in self._supporting(r):
                            # per claim: one that lands later is not judged by this answer
                            want(f"again:{r['id']}:", "recheck", ev)
        return list(needs.values())

    def fetch(self, needs: list[Need]) -> dict[str, Any]:
        """Ask the sources. Touches no floor state: run it outside the floor lock."""
        return {key: self.checker.check(ev, "") if how == "check" else self.checker.recheck(ev)
                for key, how, ev in needs}

    def precheck(self, claims: list[dict[str, Any]], reading: ContextManager[Any] | None = None) -> dict[str, Any]:
        """Run the network checks of a proposal before its turn, so the floor
        lock is never held across a fetch. `reading` is that lock. Results are
        used once, by the same proposal's `apply`."""
        with reading or nullcontext():
            needs = self.network_needs(claims)
        return self.fetch(needs)

    # ── replacing ────────────────────────────────────────────────────────
    def _readable(self, caller: Caller, claim: dict[str, Any]) -> bool:
        """Bots never read private or finance claims."""
        return caller.cls == "operator" or (claim.get("scope") or "") not in self.schema.protected_scopes

    def _guarded(self, claim: dict[str, Any]) -> bool:
        """A claim only the owner may replace: proven, approved, protected or checked."""
        return (claim["status"] in ("verified", "asserted") or bool(claim.get("checked_by"))
                or self._protected(claim.get("kind", "fact"), claim.get("scope")))

    def _what_replaced(self, caller: Caller, old: dict[str, Any]) -> str:
        after = [c["id"] for c in self.graph.claims.values()
                 if old["id"] in superseded_ids(c) and self._readable(caller, c)]
        if after:
            return f"{old['id']} was superseded by {max(after, key=lambda i: self.graph.claim_seq[i])}"
        return f"{old['id']} was retired at {old.get('valid_to', 'an earlier time')}"

    def _named_dead(self, caller: Caller, claims: list[dict[str, Any]]) -> list[str]:
        """For the stale answer: what happened to claims a proposal wants to replace."""
        out = []
        for c in claims:
            named = c.get("replaces")
            for cid in named if isinstance(named, list) else []:
                old = self.graph.claims.get(str(cid))
                if old and old["status"] not in LIVE and self._readable(caller, old):
                    out.append(self._what_replaced(caller, old))
        return out

    def _author(self, claim_id: str) -> str | None:
        return ((self.graph.claims.get(claim_id) or {}).get("proposed_by") or {}).get("runtime")

    def _overrode(self, claim: dict[str, Any], runtime: str) -> bool:
        """Did `claim` supersede one of `runtime`'s claims? Its author's later
        rewrites of its own words count too, or one more edit would hide it."""
        author = claim["proposed_by"].get("runtime")
        todo, seen = superseded_ids(claim), set()
        while todo:
            old = todo.pop()
            if old in seen:
                continue
            seen.add(old)
            if self._author(old) == runtime:
                return True
            if self._author(old) == author:
                todo += superseded_ids(self.graph.claims[old])
        return False

    def _replaced_today(self, runtime: str, now: datetime) -> set[str]:
        """Other runtimes' claims that `runtime` has superseded today, from the floor itself."""
        day = iso(now)[:10]
        return {old for c in self.graph.claims.values()
                if c["proposed_by"].get("runtime") == runtime and c.get("recorded_at", "")[:10] == day
                for old in superseded_ids(c) if self._author(old) != runtime}

    def _invite(self, thread: dict[str, Any], decisions: list[ClaimDecision]) -> list[str]:
        """The authors of the claims a change supersedes join its thread."""
        have = list(thread.get("participants") or [])
        for d in decisions:
            for old in d.supersedes:
                author = self._author(old)
                if author and author != thread["proposer"].get("runtime") and author not in have \
                        and len(have) < MAX_PARTICIPANTS:
                    have.append(author)
        return sorted(have)

    def _retired(self, claim: dict[str, Any], now: datetime) -> dict[str, Any]:
        rec = dict(claim, status="retired", valid_to=iso(now))
        if "supersedes" in rec:
            rec["supersedes"] = superseded_ids(rec)
        return rec

    def _write(self, decisions: list[ClaimDecision], now: datetime) -> None:
        """Append the claims of an accepted change, retiring what each supersedes."""
        for d in sorted(decisions, key=lambda d: d.record["status"] == "retired"):
            if d.record["status"] == "retired" and self.graph.claims[d.record["id"]]["status"] == "retired":
                continue  # a paired retire: the assert already retired it
            for old in d.supersedes:
                if self.graph.claims[old]["status"] in LIVE:
                    self._append({"kind": "claim", "claim": self._retired(self.graph.claims[old], now)})
            rec = dict(d.record)
            if d.supersedes and d.link:
                rec["supersedes"] = list(d.supersedes)
            self._append({"kind": "claim", "claim": rec})

    # ── what the owner can undo ──────────────────────────────────────────
    def _before_retirement(self, claim_id: str) -> dict[str, Any] | None:
        """The last live record of a claim, from the log."""
        last = None
        for e in self.log.entries():
            c = e.body.get("claim") if e.body.get("kind") == "claim" else None
            if c and c["id"] == claim_id and c["status"] in LIVE:
                last = c
        return last

    def restore_plan(self, claim_id: str) -> dict[str, Any]:
        """What restoring a retired claim would do, in the words the owner signs:
        the claim comes back, and what took its place is retired. That is every
        live claim that superseded it, directly or later, and on a one-value
        subject every other value."""
        claim = self.graph.claims.get(claim_id)
        if claim is None or claim["status"] != "retired" or self._before_retirement(claim_id) is None:
            raise Refused(f"no retired claim {claim_id}")
        later, todo = set(), [claim_id]
        while todo:
            old = todo.pop()
            for c in self.graph.claims.values():
                if old in superseded_ids(c) and c["id"] not in later and c["id"] != claim_id:
                    later.add(c["id"])
                    todo.append(c["id"])
        retires = {i for i in later if self.graph.claims[i]["status"] in LIVE}
        spec = self.schema.spec_for(claim["about"])
        if spec is not None and spec.single:
            retires |= {c["id"] for c in self.graph.live_about(claim["about"]) if c.get("value") != claim.get("value")}
        plan = {k: claim[k] for k in ("about", "kind", "text", "value", "scope") if k in claim}
        return dict(plan, claim=claim_id, retires=sorted(retires))

    def _decide_restore(self, caller: Caller, c: dict[str, Any], now: datetime,
                        memo: dict[str, Any] | None = None) -> ClaimDecision:
        def no(why: str) -> ClaimDecision:
            return ClaimDecision(dict(c, id=str(c.get("claim", "missing")), status="unverified"), "declined", why, [],
                                 "restore.invalid")

        if caller.cls != "operator":
            return no("only the owner restores a claim; ask them to run `dance-master owner restore`")
        try:
            plan = self.restore_plan(str(c.get("claim", "")))
        except Refused as exc:
            return no(exc.reason)
        if any(c.get(k) != plan.get(k) for k in ("about", "kind", "text", "value", "scope", "retires")):
            return no("this does not describe the claim and what it would retire as the floor stands now")
        rec = dict(self._before_retirement(plan["claim"]))
        if "supersedes" in rec:
            rec["supersedes"] = superseded_ids(rec)
        if rec.get("expires_at") and parse_iso(rec["expires_at"]) <= now:
            del rec["expires_at"]
        _, person, _, _ = self._check_evidence(rec["about"], list(c.get("evidence", [])), sha256_hex(rec), memo)
        if not person:
            return ClaimDecision(rec, "held", "restoring a claim needs the owner's approval", plan["retires"],
                                 "owner.restore", link=False)
        return ClaimDecision(rec, "accepted", "restored by the owner", plan["retires"], link=False)

    def replaced_since(self, since: datetime) -> list[dict[str, Any]]:
        """For the owner's digest: claims one runtime superseded of another's
        without the owner, newest last."""
        def brief(claim_id: str) -> dict[str, Any]:
            c = self.graph.claims[claim_id]
            return {"id": claim_id, "runtime": self._author(claim_id), "text": c["text"], "status": c["status"]}

        out = []
        for e in self.log.entries():
            r = e.body.get("receipt") if e.body.get("kind") == "receipt" else None
            if not r or "approval" in r or r["decided_at"] < iso(since):
                continue
            for c in r["claims"]:
                out += [{"thread": r["thread"], "at": r["decided_at"], "about": self.graph.claims[c["id"]]["about"],
                         "old": brief(old), "new": brief(c["id"])}
                        for old in c.get("supersedes", []) if self._author(old) != self._author(c["id"])]
        return out

    def stale_abouts(self, claims: list[dict[str, Any]], read_seq: int) -> list[tuple[str, int]]:
        """Subjects this proposal touches that changed after the agent read the
        floor at `read_seq`."""
        abouts = {str(c.get("about", "")) for c in claims if isinstance(c, dict)}
        for c in claims:
            if isinstance(c, dict) and c.get("op") == "retire":
                target = self.graph.claims.get(str(c.get("claim", "")))
                if target:
                    abouts.add(target["about"])
        changed: dict[str, int] = {}
        for e in self.log.entries_after(read_seq):
            if e.body.get("kind") == "claim" and e.body["claim"].get("about") in abouts:
                changed.setdefault(e.body["claim"]["about"], e.seq)
        return sorted(changed.items(), key=lambda kv: kv[1])

    def _decide(self, caller: Caller, c: dict[str, Any], now: datetime,
                memo: dict[str, Any] | None = None, has_read_seq: bool = False,
                retired: dict[str, str] | None = None) -> ClaimDecision:
        """`retired`: claims this same proposal retires on its own authority, by id, with their subject."""
        op = c.get("op")
        kind = c.get("kind", "fact")
        about = str(c.get("about", ""))
        text = str(c.get("text", ""))
        evidence = list(c.get("evidence", []))
        scope = c.get("scope")
        if op not in ("assert", "retire", "restore") or not about:
            return ClaimDecision(dict(c, id="invalid", status="unverified"), "declined", "malformed claim", [], "claim.malformed")
        if len(text) > self.schema.limit_for(kind):
            return ClaimDecision(dict(c, id="invalid", status="unverified"), "declined",
                                 f"text over the {self.schema.limit_for(kind)} character limit", [], "claim.too_long")
        replaces = c.get("replaces") or []
        if replaces and (op != "assert" or not isinstance(replaces, list) or len(replaces) > MAX_REPLACES
                         or not all(isinstance(x, str) and x for x in replaces) or len(set(replaces)) != len(replaces)):
            return ClaimDecision(dict(c, id="invalid", status="unverified"), "declined",
                                 f"replaces goes on an assert: up to {MAX_REPLACES} different claim ids", [],
                                 "replace.invalid")

        if op == "restore":
            return self._decide_restore(caller, c, now, memo)

        if op == "retire":
            target = self.graph.claims.get(str(c.get("claim", "")))
            if target is None or target["status"] not in LIVE:
                return ClaimDecision(dict(c, id=str(c.get("claim", "missing")), status="unverified"),
                                     "declined", "nothing live to retire", [], "retire.nothing_live")
            th = sha256_hex({"retire": target["id"], "evidence": evidence})
            named_ok, person, notes, _ = self._check_evidence(target["about"], evidence, th, memo)
            cond_ok = False
            cond = self._condition(target)
            if cond:
                # A conditional fact's own condition, checked by the judge, may retire it.
                cond_ok, why = (self.checker.check(cond, th) if memo is None
                                else memo.get("condition:" + evidence_key(cond), NOT_CHECKED))
                notes.append(why)
            retired = self._retired(target, now)
            strong = target["status"] in ("verified", "asserted")
            protected = self._protected(target.get("kind", "fact"), target.get("scope"))
            if person or cond_ok or (named_ok and not protected):
                return ClaimDecision(retired, "accepted", "; ".join(notes) or "retired", [])
            if strong or protected:
                return ClaimDecision(retired, "held", "held for the owner: the claim is protected or verified", [],
                                     "retire.protected")
            if caller.cls == "operator" or target["proposed_by"].get("runtime") == caller.runtime:
                return ClaimDecision(retired, "accepted", f"rejected by {caller.runtime}", [])
            return ClaimDecision(retired, "held", "a bot may retire only its own unverified claims", [],
                                 "retire.not_own")

        # op == "assert"
        if bad_fields(c):
            return ClaimDecision(dict(c, id="invalid", status="unverified"), "declined", bad_fields(c), [],
                                 "claim.malformed")
        base = {
            "type": "claim/v1",
            "floor": self.schema.floor,
            "about": about,
            "op": "assert",
            "kind": kind,
            "text": text,
            "evidence": evidence,
            "proposed_by": caller.actor(),
            "recorded_at": iso(now),
            "valid_from": iso(now),
        }
        if "value" in c:
            base["value"] = c["value"]
        if scope:
            base["scope"] = scope
        if c.get("holds_until"):
            base["holds_until"] = c["holds_until"]
        elif c.get("temporary"):
            base["expires_at"] = iso(now + timedelta(days=self.schema.conditional_expiry_days))
        base["id"] = "clm_" + sha256_hex({k: base[k] for k in ("floor", "about", "text", "proposed_by", "recorded_at")})[:16]
        n = 0
        while base["id"] in self.graph.claims:  # same words from the same runtime in the same second
            n += 1
            base["id"] = "clm_" + sha256_hex([base["id"], n])[:16]
        claim_hash = sha256_hex(base)
        named_ok, person, notes, record_ok = self._check_evidence(about, evidence, claim_hash, memo)
        named_present = any(
            ev.get("type") not in LOCAL_EVIDENCE and self.schema.evidence_allowed(about, ev) for ev in evidence
        )
        if any(ev.get("type") == "record" for ev in evidence) and not record_ok:
            return ClaimDecision(dict(base, status="unverified"), "declined", "; ".join(notes), [], "evidence.record_failed")
        if named_present and not named_ok:
            # Evidence from a named source that does not hold contradicts the claim.
            return ClaimDecision(dict(base, status="unverified"), "declined", "; ".join(notes), [], "evidence.failed")
        status = "verified" if named_ok else "asserted" if person else "supported" if record_ok else "unverified"
        rec = dict(base, status=status)

        # Replacing (R1 to R4). The owner's approval (`person`) re-checks R1 only.
        if replaces and not person and not has_read_seq:
            return ClaimDecision(rec, "declined", "replaces needs read_seq: pass the log_seq from the ask where you "
                                 "read the claims", [], "replace.invalid")
        named: list[dict[str, Any]] = []
        for cid in replaces:
            old = self.graph.claims.get(cid)
            if old is None or old["about"] != about or not self._readable(caller, old):
                return ClaimDecision(rec, "declined", f"replaces: {cid} is not a claim you can read on {about}", [],
                                     "replace.invalid")
            named.append(old)
        dead = [self._what_replaced(caller, o) for o in named if o["status"] not in LIVE]
        if dead:
            return ClaimDecision(rec, "declined", "; ".join(dead) + "; ask again and name the live claim", [], "stale")

        for live in self.graph.live_about(about):
            if live["text"] == text and live.get("value") == c.get("value"):
                return ClaimDecision(rec, "declined", f"duplicate of {live['id']}", [], "claim.duplicate")

        supersedes = [o["id"] for o in named]
        paired = [i for i, a in (retired or {}).items() if a == about and i not in supersedes]
        guarded = [] if person else [o["id"] for o in named if self._guarded(o)]  # held, before claim.weaker
        if not person and not guarded:
            for o in named:
                if PRECEDENCE[o["status"]] > PRECEDENCE[status]:
                    return ClaimDecision(rec, "declined", f"weaker than {o['id']} ({o['status']})", [], "claim.weaker")

        contested = [] if person else [o["id"] for o in named if o["proposed_by"].get("runtime") != caller.runtime
                                       and self._overrode(o, caller.runtime)]

        spec = self.schema.spec_for(about)
        if spec is not None and spec.single:
            rivals = [x for x in self.graph.live_about(about)
                      if x.get("value") != c.get("value") and x["id"] not in supersedes + paired]
            for r in rivals:
                if r["status"] == "verified" and r.get("evidence"):
                    support = self._support(r, memo)
                    if support == "unknown":
                        return ClaimDecision(rec, "declined", f"{r['id']} is verified and its source could not be "
                                             "re-checked just now, so it is kept; try again later", [],
                                             "claim.unchecked")
                    if support == "lost":  # the rival lost its support (PH-6): it is replaced, not contested
                        if not person and (r.get("checked_by")
                                           or self._protected(r.get("kind", "fact"), r.get("scope"))):
                            guarded.append(r["id"])
                        supersedes.append(r["id"])
                        continue
                if PRECEDENCE[r["status"]] > PRECEDENCE[status]:
                    return ClaimDecision(rec, "declined", f"weaker than {r['id']} ({r['status']})", [], "claim.weaker")
                if PRECEDENCE[r["status"]] == PRECEDENCE[status] and status in ("verified", "asserted"):
                    return ClaimDecision(rec, "held", f"conflicts with {r['id']}; held for the owner", [], "claim.conflict")
                if not person and r["proposed_by"].get("runtime") != caller.runtime:
                    held = r["id"] if self._readable(caller, r) else "a claim you cannot read"
                    return ClaimDecision(rec, "declined", f"{about} holds one value and another runtime wrote the "
                                         f"current one ({held}); to supersede it, name it in replaces and pass "
                                         "read_seq", [], "replace.required")
                if not person and self._guarded(r):
                    guarded.append(r["id"])
                supersedes.append(r["id"])
        supersedes += paired

        if guarded:
            return ClaimDecision(rec, "held", f"replaces {', '.join(guarded)}: verified, asserted, protected or "
                                 "checked, so held for the owner", supersedes, "retire.protected")
        if contested:
            return ClaimDecision(rec, "held", f"{', '.join(contested)} had itself superseded a claim of yours; held "
                                 "for the owner so two agents do not overwrite each other in turns", supersedes,
                                 "replace.contested")
        if self._protected(kind, scope) and not person:
            code = "protected.kind" if kind in self.schema.protected_kinds else "protected.scope"
            return ClaimDecision(rec, "held", "protected class: held for the owner's approval", supersedes, code)
        return ClaimDecision(rec, "accepted", "; ".join(notes) or status, supersedes)

    def _decide_all(self, caller: Caller, claims: list[dict[str, Any]], now: datetime,
                    memo: dict[str, Any] | None = None,
                    has_read_seq: bool = False, approved: bool = False) -> list[ClaimDecision]:
        """Decide every claim of a proposal against the floor as it stands.

        A retire of X with an assert on X's subject is an update of X. Where the
        caller may retire X anyway, the assert records that it supersedes X.
        Where the retire alone would be held, the pair is judged as the assert
        with replaces: [X], and the retire shares its answer."""
        done: dict[int, ClaimDecision] = {}
        retired: dict[str, str] = {}      # id -> subject, for retires that stand on their own
        adopted: dict[int, int] = {}      # index of a held retire -> index of the assert that takes it
        asserts: dict[str, int] = {}
        for i, c in enumerate(claims):
            if c.get("op") == "assert":
                asserts.setdefault(str(c.get("about", "")), i)
        claims = list(claims)
        for i, c in enumerate(claims):
            if c.get("op") != "retire":
                continue
            done[i] = d = self._decide(caller, c, now, memo)
            target = self.graph.claims.get(str(c.get("claim", "")))
            if target is None or d.outcome == "declined":
                continue
            j = asserts.get(target["about"])
            if d.outcome == "accepted":
                retired[target["id"]] = target["about"]
            elif j is not None and self._readable(caller, target):
                named = claims[j].get("replaces") or []
                if isinstance(named, list):
                    claims[j] = dict(claims[j], replaces=named + [x for x in [target["id"]] if x not in named])
                    adopted[i] = j
        replaced = self._replaced_today(caller.runtime, now)
        for i, c in enumerate(claims):
            if i not in done:
                done[i] = d = self._decide(caller, c, now, memo, has_read_seq, retired)
                more = {x for x in d.supersedes if x not in retired and self._author(x) != caller.runtime} - replaced
                if approved or not more or d.outcome == "declined" or not d.link:
                    continue
                if len(replaced) + len(more) > MAX_REPLACED_PER_DAY:
                    done[i] = ClaimDecision(d.record, "declined", f"{caller.runtime} may supersede "
                                            f"{MAX_REPLACED_PER_DAY} claims of other runtimes a day; add your claim "
                                            "without replaces, or flag the owner", [], "replace.cap")
                else:
                    replaced |= more
        for i, j in adopted.items():
            by = done[j]
            done[i] = ClaimDecision(done[i].record, by.outcome, f"judged as replaces on the new claim: {by.reason}",
                                    [], by.rule)
        return [done[i] for i in range(len(claims))]

    # ── verbs ──────────────────────────────────────────────────────────────
    def prepare(self, caller: Caller, proposal: dict[str, Any], budget: bool = True,
                reading: ContextManager[Any] | None = None) -> Prepared:
        """Shape, budget, screening and the network checks. Run it outside the
        floor lock; `reading` is that lock, taken only to see what to check."""
        self._may_write(caller)
        if budget:
            self._who(caller)
        if not isinstance(proposal, dict):
            raise Refused("proposal must be an object")
        kind = proposal.get("kind")
        intent = str(proposal.get("intent", "")).strip()
        if kind not in ("change", "flag", "task") or not intent:
            raise Refused("a proposal needs kind change|flag|task and an intent")
        claims = list(proposal.get("claims", []) or [])
        if not all(isinstance(c, dict) for c in claims):
            raise Refused("claims must be objects")
        changes = proposal.get("changes")
        if changes is not None and not isinstance(changes, list):
            raise Refused("changes must be a list")
        if changes is not None and self.repository_floor:
            from .repository import check_changes

            check_changes(changes)
        read_seq = proposal.get("read_seq")
        if read_seq is not None and (isinstance(read_seq, bool) or not isinstance(read_seq, int)):
            raise Refused("read_seq must be an integer")
        request_owner = proposal.get("request_owner", False)
        if not isinstance(request_owner, bool):
            raise Refused("request_owner must be true or false")
        if request_owner and (kind != "change" or not claims or self.repository_floor):
            raise Refused("request_owner goes on a change with claims, on a memory floor")
        participants = sorted({str(p) for p in proposal.get("participants", []) or []} - {caller.runtime})
        if len(participants) > MAX_PARTICIPANTS:
            raise Refused(f"at most {MAX_PARTICIPANTS} participants")
        text = "\n".join([intent] + [str(c.get("text", "")) for c in claims]
                         + [c["value"] for c in claims if isinstance(c.get("value"), str)]
                         + [change_text(ch) for ch in changes or [] if isinstance(ch, dict)])
        disposition = self._screen(text)
        escalate = bool(proposal.get("escalate"))
        # Only text screening passes may be put before the owner this way. `block`,
        # and `review` without escalate, are declined as for any proposal.
        if request_owner and (disposition == "report" or (disposition == "review" and escalate)):
            raise Refused(f"request_owner needs text that screening allows; it answered {disposition}",
                          code="not_allowed")
        memo = self.precheck(claims, reading) if kind == "change" and disposition != "block" else {}
        return Prepared(caller, kind, intent, claims, participants, disposition, escalate,
                        read_seq, memo, changes, request_owner)

    def _owner_request_room(self, prep: Prepared) -> None:
        """Refuse a request_owner proposal from a runtime that already has the
        most waiting. Called under the floor lock before its thread is written."""
        if not prep.request_owner:
            return
        waiting = sum(1 for t in self.graph.threads.values()
                      if t["state"] in ("queued", "held") and t["proposer"].get("runtime") == prep.caller.runtime
                      and t["messages"][0]["body"].get("request_owner"))
        if waiting >= MAX_OWNER_REQUESTS:
            raise Refused(f"{prep.caller.runtime} already has {MAX_OWNER_REQUESTS} requests waiting for the owner; "
                          "withdraw one or wait for a decision", code="queue.full")

    @property
    def repository_floor(self) -> bool:
        return self.schema.type == "repository"

    def new_thread_id(self, caller: Caller, intent: str) -> str:
        return "thr_" + sha256_hex({"intent": intent, "by": caller.actor(), "at": iso(self.clock()),
                                    "n": self.log.head()[0]})[:16]

    def open_queued(self, prep: Prepared) -> str:
        """Record that a proposal is waiting for its turn (state `queued`), so
        status and watch work at once and a restart can pick it up again."""
        self._owner_request_room(prep)
        now = self.clock()
        thread_id = self.new_thread_id(prep.caller, prep.intent)
        self._append({"kind": "thread", "thread": self._thread(thread_id, prep, "queued", now)})
        return thread_id

    def _thread(self, thread_id: str, prep: Prepared, state: str, now: datetime) -> dict[str, Any]:
        body: dict[str, Any] = {"claims": prep.claims}
        if prep.changes is not None:
            body["changes"] = prep.changes
        if prep.read_seq is not None:
            body["read_seq"] = prep.read_seq
        if prep.escalate:
            body["escalate"] = True
        if prep.request_owner:
            body["request_owner"] = True
        return {
            "type": "thread/v1",
            "id": thread_id,
            "floor": self.schema.floor,
            "kind": prep.kind,
            "state": state,
            "intent": prep.intent,
            "proposer": prep.caller.actor(),
            "participants": prep.participants,
            "messages": [{"seq": 0, "kind": "proposal", "from": prep.caller.actor(), "at": iso(now), "body": body}],
            "opened_at": iso(now),
        }

    def apply(self, prep: Prepared, thread_id: str | None = None) -> dict[str, Any]:
        """Decide a prepared proposal against the floor as it is now, and write
        the outcome. Called under the floor lock, one proposal at a time."""
        now = self.clock()
        if thread_id is not None:
            queued = self.graph.threads.get(thread_id)
            if queued is None or queued["state"] != "queued":
                state = queued["state"] if queued else "missing"
                return {"thread": thread_id, "outcome": state, "claims": [], "reason": f"thread is {state}"}
            opened = queued["opened_at"]
            messages = queued["messages"]
        else:
            self._owner_request_room(prep)
            thread_id = self.new_thread_id(prep.caller, prep.intent)
            opened = iso(now)
            messages = None

        decisions: list[ClaimDecision] = []
        reason = rule = ""
        stale = self.stale_abouts(prep.claims, prep.read_seq) if prep.read_seq is not None else []
        if prep.disposition == "block":
            outcome, state, reason, rule = "declined", "declined", "screening blocked the text", "screening.block"
        elif prep.disposition == "review" and not prep.escalate:
            outcome, state, reason, rule = "declined", "declined", REVIEW_REASON, "screening.review"
        elif prep.kind == "change" and self.repository_floor:
            outcome, state, reason, rule = self._judge_files(prep)
        elif prep.kind == "change" and prep.changes:
            outcome, state, rule = "declined", "declined", "floor.no_files"
            reason = "this is a memory floor: propose claims, not file changes"
        elif prep.kind == "change" and not prep.claims:
            outcome, state, reason, rule = "declined", "declined", "a change needs at least one claim", "change.empty"
        elif stale:
            outcome, state, rule = "declined", "declined", "stale"
            reason = "out of date: " + ", ".join(f"{a} changed at log seq {q}" for a, q in stale) + \
                     f" (after read_seq {prep.read_seq}); ask again and propose from the new state"
            reason += "".join(f"; {why}" for why in self._named_dead(prep.caller, prep.claims))
        elif prep.kind != "change":
            outcome, state = ("held", "held") if prep.disposition == "review" else ("accepted", "open")
            if prep.disposition == "review":
                rule = "screening.escalated"
        else:
            decisions = self._decide_all(prep.caller, prep.claims, now, prep.memo, prep.read_seq is not None)
            if prep.disposition == "review" or prep.request_owner or any(d.outcome == "held" for d in decisions):
                outcome, state = "held", "held"
            else:
                outcome, state = "accepted", "accepted"
            if any(d.outcome == "declined" for d in decisions):
                outcome, state = "declined", "declined"
            if prep.disposition == "review":
                reason = "screening flagged the text; held for the owner as asked (escalate)"
                rule = "screening.escalated"
            elif outcome == "held" and not any(d.outcome == "held" for d in decisions):
                reason = "the proposer asked for the owner's review (request_owner)"
                rule = "owner.review_requested"

        if outcome in ("declined", "held") and decisions:
            mine = [d for d in decisions if d.outcome == outcome]
            if not reason:
                reason = "; ".join(f"{d.record.get('about', d.record['id'])}: {d.reason}" for d in mine)
            rule = rule or (mine[0].rule if mine else "")
        thread = self._thread(thread_id, prep, state, now)
        thread["opened_at"] = opened
        if messages is not None:
            thread["messages"] = messages
        if outcome == "held" and decisions:
            first = thread["messages"][0]
            shown = self._show_supersedes(first["body"]["claims"], decisions)
            thread["messages"] = [dict(first, body=dict(first["body"], claims=shown)), *thread["messages"][1:]]
        if reason:
            thread["reason"] = reason
        if rule:
            thread["rule"] = rule
        if outcome in ("accepted", "held"):
            thread["participants"] = self._invite(thread, decisions)
        self._append({"kind": "thread", "thread": thread})
        # The subjects this proposal starts, judged before anything is written.
        created = set() if outcome == "declined" else self._new_subjects(prep.caller, prep.claims)
        if outcome == "accepted":
            self._write(decisions, now)
        receipt_seq = self._receipt(thread_id, outcome, decisions, prep.disposition, rule=rule)
        # In a held proposal nothing is written, so a claim that would pass is `waiting`.
        rows = [{"id": d.record["id"], "status": d.record["status"],
                 "outcome": "waiting" if outcome == "held" and d.outcome == "accepted" else d.outcome,
                 "reason": d.reason, **({"rule": d.rule} if d.rule else {}),
                 **({"supersedes": d.supersedes} if d.supersedes and outcome == "accepted" else {})}
                for d in decisions]
        for row, c, d in zip(rows, prep.claims, decisions):
            others = self._also_live(prep.caller, c, d)
            if others:
                row["also_live"] = others
            about = str(c.get("about", ""))
            if c.get("op") == "assert" and about in created:
                similar = self._similar_subjects(prep.caller, about, created)
                if similar:
                    row["similar_subjects"] = similar
        out = {
            "thread": thread_id,
            "outcome": outcome,
            "claims": rows,
            "receipt_seq": receipt_seq,
            "log_seq": self.log.head()[0],
        }
        if reason:
            out["reason"] = reason
        if rule:
            out["rule"] = rule
        if self.repository_floor and prep.kind == "change":
            out["state"] = state
        waiting = [i for i, row in enumerate(rows) if row["outcome"] == "waiting"]
        held = [{"index": i, "about": d.record.get("about"), "rule": d.rule, "reason": d.reason}
                for i, d in enumerate(decisions) if d.outcome == "held"]
        if outcome == "held" and held and waiting:
            out["held_because"] = {
                "claims": held,
                "split": f"a proposal is all or nothing, so claim(s) {', '.join(map(str, waiting))} wait too; to "
                         "record them now, withdraw this thread and propose them without the held one(s)"}
        return out

    def _also_live(self, caller: Caller, c: dict[str, Any], d: ClaimDecision) -> list[dict[str, Any]]:
        """The other live claims on an assert's subject that it did not name."""
        if c.get("op") != "assert":
            return []
        named = c.get("replaces")
        skip = {d.record["id"], *d.supersedes, *(str(x) for x in (named if isinstance(named, list) else []))}
        others = [x for x in self.graph.live_about(str(c.get("about", "")))
                  if x["id"] not in skip and self._readable(caller, x)]
        others.sort(key=lambda x: (-PRECEDENCE[x["status"]], -self.graph.claim_seq[x["id"]]))
        settled = {x["about"] for x in others[:1] if self._settled(caller, x["about"])}
        rows = []
        for x in others[:ASK_LIMIT]:
            hidden = ("about", "evidence", "text", "value") if self._collapsed(caller, x, settled) \
                else ("about", "evidence")
            rows.append({k: v for k, v in self._claim_row(x).items() if k not in hidden})
        return rows

    def _new_subjects(self, caller: Caller, claims: list[dict[str, Any]]) -> set[str]:
        """Subjects asserted here on which the caller can read no live claim, so
        the answer never shows whether a claim it cannot read is there."""
        asserted = {str(c.get("about", "")) for c in claims if c.get("op") == "assert"}
        return asserted - {c["about"] for c in self.graph.claims.values()
                           if c["status"] in LIVE and self._readable(caller, c)}

    def _similar_subjects(self, caller: Caller, about: str, skip: set[str]) -> list[dict[str, Any]]:
        """Live subjects that share a word with a new one: most words shared
        first, then newest. Advice only; the outcome does not depend on it.
        Counts and samples come from claims the caller may read."""
        words = search.terms(about)
        seq = self.graph.claim_seq
        subjects: dict[str, list[dict[str, Any]]] = {}
        for c in self.graph.claims.values():
            if c["status"] in LIVE and c["about"] not in skip and self._readable(caller, c):
                subjects.setdefault(c["about"], []).append(c)
        shared = {other: len(words & search.terms(other)) for other in subjects}
        near = sorted((other for other in subjects if shared[other]),
                      key=lambda a: (-shared[a], -max(seq[c["id"]] for c in subjects[a])))
        rows = []
        for other in near[:MAX_SIMILAR]:
            settled = {other} if self._settled(caller, other) else set()
            sample = max((c for c in subjects[other] if not self._collapsed(caller, c, settled)),
                         key=lambda c: (PRECEDENCE[c["status"]], seq[c["id"]]))
            rows.append({"about": other, "claims": len(subjects[other]), "status": sample["status"],
                         "sample": sample["text"][:SIMILAR_SAMPLE]})
        return rows

    def _judge_files(self, prep: Prepared) -> tuple[str, str, str, str]:
        """JUDGE.md section 3 and 5 for a change on a repository floor."""
        if prep.claims:
            return ("declined", "declined", "this is a repository floor: propose file changes, not claims",
                    "floor.no_claims")
        if not prep.changes:
            return "declined", "declined", "a change needs at least one file change", "change.empty"
        hits = self.schema.protected_path_hits([str(ch.get("path", "")) for ch in prep.changes])
        if hits:
            shown = ", ".join(f"{path} (matches {pattern})" for path, pattern in hits[:10])
            return "held", "held", f"touches protected paths: {shown}; held for the owner's approval", "protected.path"
        if prep.disposition == "review":
            return ("held", "held", "screening flagged the text; held for the owner as asked (escalate)",
                    "screening.escalated")
        return ("accepted", "open",
                "accepted for review: the dance master opens a pull request; the repository's checks and reviewers "
                "decide the merge", "")

    def propose(self, caller: Caller, proposal: dict[str, Any]) -> dict[str, Any]:
        """prepare + apply in one step, for callers that serialise themselves."""
        return self.apply(self.prepare(caller, proposal))

    def review(self, caller: Caller, claim_id: str, verdict: str) -> dict[str, Any]:
        """Operator runtimes may confirm or reject ordinary unverified facts; never protected ones."""
        if caller.cls != "operator":
            raise Refused("only operator runtimes review")
        c = self.graph.claims.get(claim_id)
        if c is None or c["status"] not in LIVE:
            raise Refused("nothing live to review")
        if c["status"] in ("verified", "asserted") or self._protected(c.get("kind", "fact"), c.get("scope")):
            raise Refused("protected: this needs the owner's passkey")
        if verdict == "confirm":
            checked = sorted(set(c.get("checked_by", [])) | {caller.runtime})
            self._append({"kind": "claim", "claim": dict(c, checked_by=checked)})  # stays unverified
        elif verdict == "reject":
            self._append({"kind": "claim", "claim": dict(c, status="retired", valid_to=iso(self.clock()))})
        else:
            raise Refused("verdict must be confirm or reject")
        return {"id": claim_id, "status": self.graph.claims[claim_id]["status"]}

    def _protected_scope(self, scope: Any) -> bool:
        """A scope that is not text counts as protected: we cannot tell."""
        return bool(scope) and (not isinstance(scope, str) or scope in self.schema.protected_scopes)

    def _thread_private(self, t: dict[str, Any]) -> bool:
        return any(self._protected_scope(c.get("scope")) for m in t.get("messages", []) for c in message_items(m))

    def _touches_private(self, t: dict[str, Any]) -> bool:
        """Does a thread act on a claim in a protected scope, whether or not
        its own words name the scope (a retire or a replaces gives only ids)?"""
        ids = [i for m in t.get("messages", []) for c in message_items(m) for i in named_claims(c)]
        for r in self.graph.receipts.get(t["id"], []):
            for c in r["receipt"]["claims"]:
                ids += [c["id"], *c.get("supersedes", [])]
        return any(self._protected_scope((self.graph.claims.get(i) or {}).get("scope")) for i in ids)

    def may_read_thread(self, caller: Caller, t: dict[str, Any]) -> bool:
        """Operators read every thread. An auditor reads every thread outside
        the protected scopes. A bot reads only its own, and never a private one."""
        if caller.cls == "operator":
            return True
        if self._thread_private(t):
            return False
        if caller.cls == "auditor":
            return not self._touches_private(t)
        return self.is_participant(caller, t)

    @staticmethod
    def is_participant(caller: Caller, t: dict[str, Any]) -> bool:
        """The proposer and the runtimes it named (or later invited)."""
        return t.get("proposer", {}).get("runtime") == caller.runtime or caller.runtime in (t.get("participants") or [])

    # ── reading ────────────────────────────────────────────────────────────
    def _settled(self, caller: Caller, about: str) -> bool:
        """Does a subject hold a claim a stranger's note should not sit beside:
        a protected one, or one at `supported` or above? Only claims the caller
        may read count, so a collapsed note never reveals a private claim."""
        return any(PRECEDENCE[c["status"]] > PRECEDENCE["unverified"]
                   or self._protected(c.get("kind", "fact"), c.get("scope"))
                   for c in self.graph.live_about(about) if self._readable(caller, c))

    def _collapsed(self, caller: Caller, c: dict[str, Any], settled: set[str]) -> bool:
        """Is this another runtime's note on a settled subject? Such a note is
        counted and named, not shown, so a change the owner has not approved
        cannot be filed again as a note beside the claim it would replace."""
        return (c["status"] == "unverified" and c["about"] in settled
                and (c.get("proposed_by") or {}).get("runtime") != caller.runtime
                and not self._protected(c.get("kind", "fact"), c.get("scope")))

    def _ranked_claims(self, caller: Caller, query: set[str],
                       include_notes: bool) -> tuple[list[dict[str, Any]], int, list[str]]:
        """The readable live claims `query` matches, best first; how many more
        matched than were returned; and the ids of matching notes that were
        collapsed. See search.py for matching.

        Subjects rank by their best claim's score (a query term matched in the
        subject counts double), then by their best status, then newest first.
        Within a subject, claims go by status and then newest first, so a note
        stuffed with keywords never ranks above a verified fact on its subject.
        An empty query lists the newest claims. A subject the query hits is
        returned whole, whatever ASK_LIMIT says; other matches fill what is
        left of ASK_LIMIT, claims before notes, so notes never crowd one out."""
        seq = self.graph.claim_seq
        readable = [c for c in self.graph.claims.values()
                    if c["status"] in LIVE and (include_notes or c["status"] != "unverified")
                    and self._readable(caller, c)]
        settled = {a for a in {c["about"] for c in readable if c["status"] == "unverified"} if self._settled(caller, a)}
        whole: set[str] = set()  # ids on a subject the query hits
        collapsed: list[str] = []
        groups: dict[str, list[tuple[int, dict[str, Any]]]] = {}
        for c in readable:
            in_subject = search.hits(query, search.subject_terms(c["about"]))
            in_text = search.hits(query, search.terms(c["text"])) - in_subject
            if query and not (in_subject or in_text):
                continue
            if self._collapsed(caller, c, settled):
                collapsed.append(c["id"])
                continue
            if in_subject:
                whole.add(c["id"])
            groups.setdefault(c["about"], []).append((2 * len(in_subject) + len(in_text), c))
        if query:
            ordered_groups = sorted(groups.values(), key=lambda g: (
                -max(score for score, _ in g),
                -max(PRECEDENCE[c["status"]] for _, c in g),
                -max(seq.get(c["id"], -1) for _, c in g)))
            ordered = [c for g in ordered_groups
                       for _, c in sorted(g, key=lambda sc: (-PRECEDENCE[sc[1]["status"]], -seq.get(sc[1]["id"], -1)))]
        else:
            ordered = sorted((c for g in groups.values() for _, c in g), key=lambda c: -seq.get(c["id"], -1))
        rest = sorted((c for c in ordered if c["id"] not in whole), key=lambda c: c["status"] == "unverified")
        fill = {c["id"] for c in rest[:max(0, ASK_LIMIT - len(whole))]}
        shown = [c for c in ordered if c["id"] in whole or c["id"] in fill]
        collapsed.sort(key=lambda i: -seq.get(i, -1))
        return shown, len(ordered) - len(shown), collapsed

    @staticmethod
    def _thread_terms(t: dict[str, Any]) -> set[str]:
        out = search.terms(t["intent"])
        for m in t["messages"]:
            for cl in message_items(m):
                out |= search.subject_terms(str(cl.get("about", ""))) | search.terms(str(cl.get("text", "")))
            for ch in message_items(m, "changes"):
                out |= search.subject_terms(str(ch.get("path", "")))
        return out

    # ── receipts ─────────────────────────────────────────────────────────
    def host_check(self, entry: dict[str, Any], thread: dict[str, Any]) -> dict[str, Any]:
        """This dance master's own check of the approval on a receipt. It is the
        host's word: `dance-master audit` is the check that does not need it."""
        return verify_receipt_approval(self.owner_keys(entry["seq"]), entry["receipt"], thread, self.graph.claims)

    def thread_receipts(self, thread: dict[str, Any]) -> list[dict[str, Any]]:
        """A thread's signed receipts, oldest first. The caller has already been
        allowed to read the thread."""
        return [{"receipt": r["receipt"], "sig": r["sig"],
                 **({"host_check": self.host_check(r, thread)} if "approval" in r["receipt"] else {})}
                for r in self.graph.receipts.get(thread["id"], [])]

    def _history(self, caller: Caller, query: set[str], matched: set[str]) -> tuple[list[dict[str, Any]], int]:
        """Recent receipts on the subjects asked about, newest first, from
        threads the caller may read; and how many more there are."""
        found = []
        for thread_id, receipts in self.graph.receipts.items():
            t = self.graph.threads.get(thread_id)
            if t is None or not self.may_read_thread(caller, t):
                continue
            proposal = t["messages"][0]
            asked = {str(c.get("about", "")) for c in message_items(proposal)}
            asked |= {str(c.get("path", "")) for c in message_items(proposal, "changes")}
            for r in receipts:
                written = (self.graph.claims.get(c["id"]) for c in r["receipt"]["claims"])
                subjects = (asked | {c["about"] for c in written if c and self._readable(caller, c)}) - {""}
                if not query or any(a in matched or search.hits(query, search.subject_terms(a)) for a in subjects):
                    found.append((r["seq"], t, r, subjects))
        found.sort(key=lambda f: -f[0])
        rows = []
        for seq, t, r, subjects in found[:HISTORY_LIMIT]:
            receipt = r["receipt"]
            row = {"thread": t["id"], "receipt_seq": seq, "decided_at": receipt["decided_at"],
                   "outcome": receipt["outcome"], **({"rule": receipt["rule"]} if receipt.get("rule") else {}),
                   "proposer": t["proposer"].get("runtime"), "subjects": sorted(subjects)}
            approval = receipt.get("approval")
            if approval:
                row["approval"] = {**{k: approval[k] for k in ("person", "approval_id") if k in approval},
                                   "host_check": self.host_check(r, t)}
            rows.append(row)
        return rows, len(found) - len(rows)

    def ask(self, caller: Caller, query: str, include_notes: bool | None = None,
            history: bool = False) -> dict[str, Any]:
        """`include_notes` None takes the floor's `notes_default`."""
        q = search.query_terms(query)
        if include_notes is None:
            include_notes = self.schema.notes_default
        hits, more, collapsed = self._ranked_claims(caller, q, include_notes)
        open_threads = []
        for t in self.graph.threads.values():
            if q and t["state"] in ("queued", "open", "held", "needs_info") \
                    and search.hits(q, self._thread_terms(t)) and self.may_read_thread(caller, t):
                row = {"id": t["id"], "state": t["state"], "intent": t["intent"]}
                pr = pull_request_of(t)
                if pr:
                    row["pull_request"] = pr.get("url")
                open_threads.append(row)
        rules: dict[str, Any] = {"protected_kinds": sorted(self.schema.protected_kinds),
                                 "protected_scopes": sorted(self.schema.protected_scopes)}
        if self.repository_floor:
            repo = self.schema.repository or {}
            rules.update(type="repository", protected_paths=list(self.schema.protected_paths),
                         repository={"repo": repo.get("repo"), "base": repo.get("base")},
                         note="read a file with ask path; propose kind change with `changes` (whole files), not "
                              "claims; the dance master opens the pull request and the repository's checks and "
                              "reviewers decide the merge")
        past: dict[str, Any] = {}
        if history:
            matched = {c["about"] for c in hits} | {self.graph.claims[i]["about"] for i in collapsed}
            rows, older = self._history(caller, q, matched)
            past = {"history": rows, "history_more": older}
        return {
            **past,
            "log_seq": self.log.head()[0],
            "claims": [self._claim_row(c) for c in hits if c["status"] != "unverified"],
            "notes": [self._claim_row(c) for c in hits if c["status"] == "unverified"],
            **({"also_noted": {"n": len(collapsed), "ids": collapsed[:ASK_LIMIT]}} if collapsed else {}),
            "more": more,
            "open_threads": open_threads,
            "rules": rules,
        }

    @staticmethod
    def _claim_row(c: dict[str, Any]) -> dict[str, Any]:
        """What a reader needs to judge a claim: who wrote it, when, and on what evidence."""
        row = {k: c[k] for k in ("id", "about", "kind", "text", "value", "status", "evidence", "recorded_at") if k in c}
        row["proposed_by"] = {"runtime": (c.get("proposed_by") or {}).get("runtime")}
        return row

    def messages_after(self, caller: Caller, thread_id: str, after: int) -> dict[str, Any]:
        t = self.status(thread_id, caller)
        newer = [m for m in t["messages"] if m["seq"] > after]
        return {"thread": thread_id, "state": t["state"], "participants": t.get("participants") or [],
                "messages": newer, "last_seq": t["messages"][-1]["seq"] if t["messages"] else -1}

    def status(self, thread_id: str, caller: Caller | None = None) -> dict[str, Any]:
        t = self.graph.threads.get(thread_id)
        if t is None or (caller is not None and not self.may_read_thread(caller, t)):
            raise Refused("no such thread")
        return t

    def check_reply(self, caller: Caller, thread_id: str, kind: str,
                    body: dict[str, Any]) -> tuple[dict[str, Any], list[str], str]:
        """May this reply be written? Returns the thread, its participants after
        the reply, and the text to screen."""
        self._may_write(caller)
        t = self.status(thread_id, caller)
        if not self.is_participant(caller, t) and caller.cls != "operator":
            raise Refused("only the thread's participants or an operator may reply")
        if t["state"] in ("accepted", "declined", "expired", "withdrawn") and kind != "info":
            raise Refused(f"thread is {t['state']}")
        if (body.get("withdraw") or kind == "withdraw") and caller.cls != "operator" \
                and t.get("proposer", {}).get("runtime") != caller.runtime:
            raise Refused("only the proposer or an operator may withdraw")
        if len(json.dumps(body)) > MAX_REPLY_BYTES:
            raise Refused(f"a reply is at most {MAX_REPLY_BYTES} bytes")
        text = " ".join(str(v) for v in body.values() if isinstance(v, str))
        new_participants = list(t.get("participants") or [])
        invite = body.get("invite")
        if invite is not None:
            is_owner = t.get("proposer", {}).get("runtime") == caller.runtime or caller.cls == "operator"
            if not is_owner:
                raise Refused("only the proposer or an operator may invite")
            new_participants = sorted(set(new_participants) | {str(x) for x in invite} - {t["proposer"].get("runtime")})
            if len(new_participants) > MAX_PARTICIPANTS:
                raise Refused(f"at most {MAX_PARTICIPANTS} participants")
        return t, new_participants, text

    def reply(self, caller: Caller, thread_id: str, kind: str, body: dict[str, Any],
              screened: str | None = None) -> dict[str, Any]:
        """`screened`: screening's answer for this reply's text, when the caller
        already asked it outside the floor lock."""
        t, new_participants, text = self.check_reply(caller, thread_id, kind, body)
        if text and (screened or self._screen(text)) == "block":
            raise Refused("screening blocked this reply")
        msg = {"seq": len(t["messages"]), "kind": kind, "from": caller.actor(), "at": iso(self.clock()), "body": body}
        new = dict(t, messages=t["messages"] + [msg], participants=new_participants)
        if (body.get("withdraw") or kind == "withdraw") and t["state"] in ("queued", "open", "held", "needs_info"):
            new["state"] = "withdrawn"
        self._append({"kind": "thread", "thread": new})
        return new

    # ── owner decisions ──────────────────────────────────────────────────
    @staticmethod
    def _show_supersedes(claims: list[dict[str, Any]], decisions: list[ClaimDecision]) -> list[dict[str, Any]]:
        """For a held change: write into each assert's replaces every claim it
        would supersede without naming it (a one-value subject), so the owner
        sees and signs all that the approval takes out of use."""
        signed = signed_supersedes(claims)
        out = []
        for c, d in zip(claims, decisions):
            extra = [x for x in d.supersedes if x not in signed]
            if c.get("op") == "assert" and extra:
                c = dict(c, replaces=list(c.get("replaces") or []) + extra)
            out.append(c)
        return out

    @staticmethod
    def _approval(attestation: dict[str, Any]) -> dict[str, Any]:
        """The approval as the receipt records it, with the proof in it."""
        approval = {k: attestation[k] for k in
                    ("person", "approval_id", "credential_id", "assertion_sha256", "statement", "proof")
                    if k in attestation}
        assertion = attestation.get("assertion")
        if "proof" not in approval and isinstance(assertion, dict):
            approval["proof"] = assertion_proof(assertion)
            approval.setdefault("assertion_sha256", sha256_hex(assertion))
        return approval

    def apply_approved(self, thread_id: str, attestation: dict[str, Any],
                       memo: dict[str, Any] | None = None) -> dict[str, Any]:
        """Re-decide a held change with the steward's verified attestation and
        apply it. The checker must accept `attestation` (the approver
        registers it only after the approval verified here)."""
        t = self.status(thread_id)
        if t["state"] != "held":
            raise Refused(f"thread is {t['state']}, not held")
        if self.repository_floor and t.get("kind") == "change":
            return self._approve_files(t, attestation)
        now = self.clock()
        proposer = t["proposer"]
        caller = Caller(proposer.get("runtime", "unknown"), proposer.get("person", self.owner), "operator")
        ev = {k: v for k, v in attestation.items() if k not in ("statement", "proof")}  # the proof goes in the receipt
        filed = t["messages"][0]["body"].get("claims", [])
        claims = [dict(c, evidence=list(c.get("evidence", [])) + [ev]) for c in filed]
        decisions = self._decide_all(caller, claims, now, memo, approved=True)
        unsigned = sorted({x for d in decisions for x in d.supersedes} - signed_supersedes(filed))
        if not decisions or any(d.outcome != "accepted" for d in decisions) or unsigned:
            why = "; ".join(f"{d.outcome}: {d.reason}" for d in decisions) or "no claims"
            if unsigned and all(d.outcome == "accepted" for d in decisions):
                why = (f"it would also supersede {', '.join(unsigned)}, which the change you signed does not name; "
                       "decline it and have it proposed again")
            note = {"seq": len(t["messages"]), "kind": "decision", "from": {"runtime": "owner", "person": self.owner},
                    "at": iso(now), "body": {"approved": True, "applied": False, "why": why}}
            self._append({"kind": "thread", "thread": dict(t, messages=t["messages"] + [note])})
            return {"thread": thread_id, "applied": False, "why": why}
        self._write(decisions, now)
        note = {"seq": len(t["messages"]), "kind": "decision", "from": {"runtime": "owner", "person": self.owner},
                "at": iso(now), "body": {"approved": True, "applied": True, "approval_id": attestation.get("approval_id")}}
        self._append({"kind": "thread", "thread": dict(t, state="accepted", messages=t["messages"] + [note],
                                                       participants=self._invite(t, decisions))})
        self._receipt(thread_id, "accepted", decisions, self._screened(thread_id), self._approval(attestation))
        return {"thread": thread_id, "applied": True, "claims": [d.record["id"] for d in decisions]}

    def _screened(self, thread_id: str) -> str:
        screened = "allow"
        for r in self.graph.receipts.get(thread_id, []):
            screened = (r["receipt"].get("screening") or {}).get("disposition", screened)
        return screened

    def _approve_files(self, t: dict[str, Any], attestation: dict[str, Any]) -> dict[str, Any]:
        """The owner approved a held file change: it is now accepted for review
        and the dance master opens its pull request (the caller does the network part)."""
        now = self.clock()
        note = {"seq": len(t["messages"]), "kind": "decision", "from": {"runtime": "owner", "person": self.owner},
                "at": iso(now), "body": {"approved": True, "applied": True, "approval_id": attestation.get("approval_id"),
                                         "text": "Approved by the owner; the dance master opens the pull request."}}
        new = dict(t, state="open", messages=t["messages"] + [note],
                   reason="approved by the owner; the dance master opens a pull request")
        new.pop("rule", None)
        self._append({"kind": "thread", "thread": new})
        self._receipt(t["id"], "accepted", [], self._screened(t["id"]), self._approval(attestation))
        return {"thread": t["id"], "applied": True, "state": "open", "open_pr": True}

    # ── repository floors: what happened to the pull request ─────────────
    def _host_note(self, t: dict[str, Any], kind: str, body: dict[str, Any]) -> dict[str, Any]:
        return {"seq": len(t["messages"]), "kind": kind, "from": {"runtime": HOST_RUNTIME, "person": self.owner},
                "at": iso(self.clock()), "body": body}

    def record_pull_request(self, thread_id: str, pr: dict[str, Any]) -> None:
        """The dance master opened (or found) the pull request for this thread."""
        t = self.status(thread_id)
        if pull_request_of(t) is not None:
            return
        info = {k: pr.get(k) for k in ("number", "url", "branch", "base", "base_sha", "head_commit") if pr.get(k)}
        text = f"Opened pull request #{info.get('number')} on branch {info.get('branch')}."
        self._append({"kind": "thread", "thread": dict(t, messages=t["messages"] + [
            self._host_note(t, "result", {"text": text, "pull_request": info})])})

    def record_pull_request_closed(self, thread_id: str, why: str) -> None:
        t = self.status(thread_id)
        pr = pull_request_of(t) or {}
        self._append({"kind": "thread", "thread": dict(t, messages=t["messages"] + [
            self._host_note(t, "info", {"text": f"Closed pull request #{pr.get('number')}: {why}",
                                        "pull_request_closed": True})])})

    def record_pull_request_state(self, thread_id: str, state: str, reason: str, *, needs: list[str] | None = None,
                                  merge: dict[str, Any] | None = None, rule: str = "") -> bool:
        """Move a repository thread to what its pull request now says. Returns
        True when the state changed (one log entry, and a signed receipt for
        the outcomes a receipt can name)."""
        t = self.status(thread_id)
        if t["state"] not in ("open", "needs_info"):
            return False
        if t["state"] == state and (state != "needs_info" or t.get("reason") == reason):
            return False  # nothing new (a new reason for needs_info is news to the agent)
        pr = pull_request_of(t) or {}
        if state in ("accepted", "accepted_modified"):
            note = self._host_note(t, "decision", {"text": f"Merged as {(merge or {}).get('merge_commit')}.",
                                                   "pull_request": pr.get("url"), **(merge or {})})
        elif state == "declined":
            note = self._host_note(t, "decision", {"text": reason, "pull_request": pr.get("url")})
        elif state == "needs_info":
            note = self._host_note(t, "question", {"text": reason, "needs": list(needs or []),
                                                   "pull_request": pr.get("url")})
        else:
            note = self._host_note(t, "info", {"text": reason, "pull_request": pr.get("url")})
        new = dict(t, state=state, reason=reason, messages=t["messages"] + [note])
        new.pop("rule", None)
        if rule:
            new["rule"] = rule
        self._append({"kind": "thread", "thread": new})
        if state in ("accepted", "accepted_modified", "declined"):
            self._receipt(thread_id, state, [], self._screened(thread_id), rule=rule,
                          applied_rev=(merge or {}).get("merge_commit") or "")
        return True

    def close_thread(self, thread_id: str, state: str, why: str, rule: str = "") -> None:
        t = self.status(thread_id)
        if t["state"] not in ("queued", "held", "open", "needs_info"):
            return
        note = {"seq": len(t["messages"]), "kind": "decision", "from": {"runtime": "owner", "person": self.owner},
                "at": iso(self.clock()), "body": {"state": state, "why": why}}
        self._append({"kind": "thread", "thread": dict(t, state=state, reason=why, rule=rule or f"owner.{state}",
                                                       messages=t["messages"] + [note])})

    # ── scheduler ────────────────────────────────────────────────────────
    def conditions_due(self) -> list[tuple[str, str, dict[str, Any]]]:
        """(claim id, claim hash, condition) for every condition to check now."""
        return [(c["id"], sha256_hex(c), cond) for c in self.graph.claims.values()
                if c["status"] in LIVE and (cond := self._condition(c))]

    def check_conditions(self, due: list[tuple[str, str, dict[str, Any]]]) -> dict[str, tuple[str, str]]:
        """The conditions now met: claim id -> (claim hash, why). Asks the
        sources and touches no floor state: run it outside the floor lock."""
        met: dict[str, tuple[str, str]] = {}
        for claim_id, claim_hash, cond in due:
            ok, why = self.checker.check(cond, claim_hash)
            if ok:
                met[claim_id] = (claim_hash, why)
        return met

    def tick(self, met: dict[str, tuple[str, str]] | None = None) -> list[str]:
        """Retire claims whose condition is met or whose time is up, and expire
        held threads. `met` is `check_conditions`' answer; without it the
        conditions are checked here."""
        if met is None:
            met = self.check_conditions(self.conditions_due())
        now = self.clock()
        actions: list[str] = []
        for c in list(self.graph.claims.values()):
            if c["status"] not in LIVE:
                continue
            if c["id"] in met and met[c["id"]][0] == sha256_hex(c):  # still the claim that was checked
                self._append({"kind": "claim", "claim": dict(c, status="retired", valid_to=iso(now))})
                actions.append(f"retired {c['id']}: condition met ({met[c['id']][1]})")
            elif c.get("expires_at") and parse_iso(c["expires_at"]) <= now:
                self._append({"kind": "claim", "claim": dict(c, status="retired", valid_to=iso(now))})
                actions.append(f"expired {c['id']}")
        limit = timedelta(hours=self.schema.held_expiry_hours)
        for t in list(self.graph.threads.values()):
            if t["state"] == "held" and now - parse_iso(t["opened_at"]) >= limit:
                self._append({"kind": "thread", "thread": dict(t, state="expired", rule="held.expired",
                                                               reason=f"no owner decision within {self.schema.held_expiry_hours} hours")})
                actions.append(f"expired thread {t['id']}")
        return actions
