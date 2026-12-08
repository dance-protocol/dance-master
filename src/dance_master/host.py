"""The dance master: gate, verbs and scheduler over one floor's log.

Gate order: who → screen in → check → decide → apply → receipt.
Authority is checked before any effect: nothing is appended until every claim
in a proposal has a decision. A proposal is all-or-nothing.
"""

from __future__ import annotations

import base64
import binascii
import json

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from dance_spec.jcs import sha256_hex

from .evidence import Checker
from .graph import LIVE, PRECEDENCE, Graph, fold
from .log import LogStore
from .floor import FloorSchema
from .receipts import Signer

Screener = Callable[[str], str]  # returns allow | report | review | block; may raise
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
    cls: str  # "operator" or "bot"
    frozen: bool = False

    def actor(self) -> dict[str, str]:
        return {"runtime": self.runtime, "person": self.person}


# Error codes for refused calls (normative list: the spec's JUDGE.md).
_REFUSAL_CODES = [
    ("frozen", "runtime.frozen"), ("budget", "budget"), ("screening unavailable", "screening.unavailable"),
    ("unknown screening", "screening.unavailable"), ("screening blocked", "screening.block"),
    ("queue full", "queue.full"), ("too many watchers", "busy"), ("unknown runtime token", "auth.unknown_token"),
    ("unknown runtime", "request.unknown_runtime"), ("dance master is off", "host.off"),
    ("no such thread", "thread.not_found"), ("no held thread", "thread.not_held"), ("thread is", "thread.closed"),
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
    supersedes: list[str]
    rule: str = ""  # the judge's rule code (JUDGE.md); empty when accepted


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
    memo: dict[str, tuple[bool, str]]
    changes: list[dict[str, Any]] | None = None


WORD = re.compile(r"[a-z0-9][a-z0-9/_.-]*")
MAX_PARTICIPANTS = 8
MAX_REPLY_BYTES = 8_000
# Evidence the dance master checks in its own log, so it needs no network.
LOCAL_EVIDENCE = ("attestation", "record")
REVIEW_REASON = (
    "screening flagged text that reads as instructions to an AI reader; rephrase it as a plain statement, "
    "or propose again with escalate: true to hold it for the owner"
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
            self.graph.claims[body["claim"]["id"]] = body["claim"]
        elif kind == "thread":
            self.graph.threads[body["thread"]["id"]] = body["thread"]
        return entry.seq

    def _who(self, caller: Caller) -> None:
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
                 **({"rule": d.rule} if d.rule else {})} for d in decisions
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
                        memo: dict[str, tuple[bool, str]] | None = None) -> tuple[bool, bool, list[str], bool]:
        """Returns (named_sources_all_pass_and_present, person_proven, notes, record_ok)."""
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
            key = evidence_key(ev)
            ok, why = memo[key] if memo is not None and key in memo else self.checker.check(ev, claim_hash)
            named_ok.append(ok)
            notes.append(why)
        return (bool(named_ok) and all(named_ok)), person, notes, (bool(records) and all(records))

    def precheck(self, claims: list[dict[str, Any]]) -> dict[str, tuple[bool, str]]:
        """Run the network evidence checks of a proposal before its turn, so the
        floor lock is never held across a fetch. Results are used once, by the
        same proposal's `apply`."""
        memo: dict[str, tuple[bool, str]] = {}
        for c in claims:
            if not isinstance(c, dict):
                continue
            about = str(c.get("about", ""))
            for ev in c.get("evidence", []) or []:
                if not isinstance(ev, dict) or ev.get("type") in LOCAL_EVIDENCE:
                    continue
                if self.schema.evidence_allowed(about, ev):
                    key = evidence_key(ev)
                    if key not in memo:
                        memo[key] = self.checker.check(ev, "")
        return memo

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
                memo: dict[str, tuple[bool, str]] | None = None) -> ClaimDecision:
        op = c.get("op")
        kind = c.get("kind", "fact")
        about = str(c.get("about", ""))
        text = str(c.get("text", ""))
        evidence = list(c.get("evidence", []))
        scope = c.get("scope")
        if op not in ("assert", "retire") or not about:
            return ClaimDecision(dict(c, id="invalid", status="unverified"), "declined", "malformed claim", [], "claim.malformed")
        if len(text) > self.schema.limit_for(kind):
            return ClaimDecision(dict(c, id="invalid", status="unverified"), "declined",
                                 f"text over the {self.schema.limit_for(kind)} character limit", [], "claim.too_long")

        if op == "retire":
            target = self.graph.claims.get(str(c.get("claim", "")))
            if target is None or target["status"] not in LIVE:
                return ClaimDecision(dict(c, id=str(c.get("claim", "missing")), status="unverified"),
                                     "declined", "nothing live to retire", [], "retire.nothing_live")
            th = sha256_hex({"retire": target["id"], "evidence": evidence})
            named_ok, person, notes, _ = self._check_evidence(target["about"], evidence, th, memo)
            cond_ok = False
            cond = target.get("holds_until")
            if cond:
                # A conditional fact's own condition, checked by the judge, may retire it.
                cond_ok, why = self.checker.check(cond, th)
                notes.append(why)
            retired = dict(target, status="retired", valid_to=iso(now))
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

        for live in self.graph.live_about(about):
            if live["text"] == text and live.get("value") == c.get("value"):
                return ClaimDecision(rec, "declined", f"duplicate of {live['id']}", [], "claim.duplicate")

        supersedes: list[str] = []
        spec = self.schema.spec_for(about)
        if spec is not None and spec.single:
            rivals = [x for x in self.graph.live_about(about) if x.get("value") != c.get("value")]
            for r in rivals:
                if r["status"] == "verified" and r.get("evidence"):
                    still, _, _, _ = self._check_evidence(r["about"], r["evidence"], sha256_hex(r))
                    if not still:  # the rival lost its support (PH-6): it is replaced, not contested
                        supersedes.append(r["id"])
                        continue
                if PRECEDENCE[r["status"]] > PRECEDENCE[status]:
                    return ClaimDecision(rec, "declined", f"weaker than {r['id']} ({r['status']})", [], "claim.weaker")
                if PRECEDENCE[r["status"]] == PRECEDENCE[status] and status in ("verified", "asserted"):
                    return ClaimDecision(rec, "held", f"conflicts with {r['id']}; held for the owner", [], "claim.conflict")
                supersedes.append(r["id"])

        if self._protected(kind, scope) and not person:
            code = "protected.kind" if kind in self.schema.protected_kinds else "protected.scope"
            return ClaimDecision(rec, "held", "protected class: held for the owner's approval", supersedes, code)
        return ClaimDecision(rec, "accepted", "; ".join(notes) or status, supersedes)

    # ── verbs ──────────────────────────────────────────────────────────────
    def prepare(self, caller: Caller, proposal: dict[str, Any], budget: bool = True) -> Prepared:
        """Everything that needs no floor state: shape, budget, screening and
        network evidence. Safe to run outside the floor lock."""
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
        participants = sorted({str(p) for p in proposal.get("participants", []) or []} - {caller.runtime})
        if len(participants) > MAX_PARTICIPANTS:
            raise Refused(f"at most {MAX_PARTICIPANTS} participants")
        text = "\n".join([intent] + [str(c.get("text", "")) for c in claims]
                         + [change_text(ch) for ch in changes or [] if isinstance(ch, dict)])
        disposition = self._screen(text)
        memo = self.precheck(claims) if kind == "change" and disposition != "block" else {}
        return Prepared(caller, kind, intent, claims, participants, disposition, bool(proposal.get("escalate")),
                        read_seq, memo, changes)

    @property
    def repository_floor(self) -> bool:
        return self.schema.type == "repository"

    def new_thread_id(self, caller: Caller, intent: str) -> str:
        return "thr_" + sha256_hex({"intent": intent, "by": caller.actor(), "at": iso(self.clock()),
                                    "n": self.log.head()[0]})[:16]

    def open_queued(self, prep: Prepared) -> str:
        """Record that a proposal is waiting for its turn (state `queued`), so
        status and watch work at once and a restart can pick it up again."""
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
        elif prep.kind != "change":
            outcome, state = ("held", "held") if prep.disposition == "review" else ("accepted", "open")
            if prep.disposition == "review":
                rule = "screening.escalated"
        else:
            decisions = [self._decide(prep.caller, c, now, prep.memo) for c in prep.claims]
            if prep.disposition == "review" or any(d.outcome == "held" for d in decisions):
                outcome, state = "held", "held"
            else:
                outcome, state = "accepted", "accepted"
            if any(d.outcome == "declined" for d in decisions):
                outcome, state = "declined", "declined"
            if prep.disposition == "review":
                reason = "screening flagged the text; held for the owner as asked (escalate)"
                rule = "screening.escalated"

        if outcome in ("declined", "held") and decisions:
            mine = [d for d in decisions if d.outcome == outcome]
            if not reason:
                reason = "; ".join(f"{d.record.get('about', d.record['id'])}: {d.reason}" for d in mine)
            rule = rule or (mine[0].rule if mine else "")
        thread = self._thread(thread_id, prep, state, now)
        thread["opened_at"] = opened
        if messages is not None:
            thread["messages"] = messages
        if reason:
            thread["reason"] = reason
        if rule:
            thread["rule"] = rule
        self._append({"kind": "thread", "thread": thread})
        if outcome == "accepted":
            for d in decisions:
                for old in d.supersedes:
                    self._append({"kind": "claim", "claim": dict(self.graph.claims[old], status="retired",
                                                                   valid_to=iso(now))})
                rec = dict(d.record)
                if d.supersedes:
                    rec["supersedes"] = d.supersedes[0]
                self._append({"kind": "claim", "claim": rec})
        receipt_seq = self._receipt(thread_id, outcome, decisions, prep.disposition, rule=rule)
        out = {
            "thread": thread_id,
            "outcome": outcome,
            "claims": [{"id": d.record["id"], "status": d.record["status"], "outcome": d.outcome,
                        "reason": d.reason, **({"rule": d.rule} if d.rule else {})} for d in decisions],
            "receipt_seq": receipt_seq,
            "log_seq": self.log.head()[0],
        }
        if reason:
            out["reason"] = reason
        if rule:
            out["rule"] = rule
        if self.repository_floor and prep.kind == "change":
            out["state"] = state
        return out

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

    def _thread_private(self, t: dict[str, Any]) -> bool:
        for m in t.get("messages", []):
            for cl in (m.get("body") or {}).get("claims", []) or []:
                if isinstance(cl, dict) and (cl.get("scope") or "") in self.schema.protected_scopes:
                    return True
        return False

    def may_read_thread(self, caller: Caller, t: dict[str, Any]) -> bool:
        """Operators read every thread; a bot reads only its own, and never a
        private one."""
        if caller.cls == "operator":
            return True
        return self.is_participant(caller, t) and not self._thread_private(t)

    @staticmethod
    def is_participant(caller: Caller, t: dict[str, Any]) -> bool:
        """The proposer and the runtimes it named (or later invited)."""
        return t.get("proposer", {}).get("runtime") == caller.runtime or caller.runtime in (t.get("participants") or [])

    def ask(self, caller: Caller, query: str, include_notes: bool = False) -> dict[str, Any]:
        words = set(WORD.findall(query.lower()))
        hits = []
        for c in self.graph.claims.values():
            if c["status"] not in LIVE or (c["status"] == "unverified" and not include_notes):
                continue
            if caller.cls != "operator" and (c.get("scope") or "") in self.schema.protected_scopes:
                continue  # bots never read private or finance claims
            hay = set(WORD.findall((c["about"] + " " + c["text"]).lower()))
            if words & hay:
                hits.append(c)
        hits.sort(key=lambda c: (-PRECEDENCE[c["status"]], c["about"]))
        def thread_words(t: dict[str, Any]) -> set[str]:
            parts = [t["intent"]]
            for m in t["messages"]:
                for cl in m["body"].get("claims", []) or []:
                    parts.append(f"{cl.get('about', '')} {cl.get('text', '')}")
                for ch in m["body"].get("changes", []) or []:
                    if isinstance(ch, dict):
                        parts.append(str(ch.get("path", "")).replace("/", " ") + " " + str(ch.get("path", "")))
            return set(WORD.findall(" ".join(parts).lower()))

        open_threads = []
        for t in self.graph.threads.values():
            if t["state"] in ("queued", "open", "held", "needs_info") and words & thread_words(t) \
                    and self.may_read_thread(caller, t):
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
                         note="propose kind change with `changes` (files), not claims; the dance master opens the "
                              "pull request and the repository's checks and reviewers decide the merge")
        return {
            "log_seq": self.log.head()[0],
            "claims": [{k: c[k] for k in ("id", "about", "text", "status", "evidence") if k in c} for c in hits],
            "open_threads": open_threads,
            "rules": rules,
        }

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

    def reply(self, caller: Caller, thread_id: str, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        t = self.status(thread_id, caller)
        if not self.is_participant(caller, t) and caller.cls != "operator":
            raise Refused("only the thread's participants or an operator may reply")
        if t["state"] in ("accepted", "declined", "expired", "withdrawn") and kind != "info":
            raise Refused(f"thread is {t['state']}")
        if len(json.dumps(body)) > MAX_REPLY_BYTES:
            raise Refused(f"a reply is at most {MAX_REPLY_BYTES} bytes")
        text = " ".join(str(v) for v in body.values() if isinstance(v, str))
        if text and self._screen(text) == "block":
            raise Refused("screening blocked this reply")
        new_participants = list(t.get("participants") or [])
        invite = body.get("invite")
        if invite is not None:
            is_owner = t.get("proposer", {}).get("runtime") == caller.runtime or caller.cls == "operator"
            if not is_owner:
                raise Refused("only the proposer or an operator may invite")
            new_participants = sorted(set(new_participants) | {str(x) for x in invite} - {t["proposer"].get("runtime")})
            if len(new_participants) > MAX_PARTICIPANTS:
                raise Refused(f"at most {MAX_PARTICIPANTS} participants")
        msg = {"seq": len(t["messages"]), "kind": kind, "from": caller.actor(), "at": iso(self.clock()), "body": body}
        new = dict(t, messages=t["messages"] + [msg], participants=new_participants)
        if (body.get("withdraw") or kind == "withdraw") and t["state"] in ("queued", "open", "held", "needs_info"):
            new["state"] = "withdrawn"
        self._append({"kind": "thread", "thread": new})
        return new

    # ── owner decisions ──────────────────────────────────────────────────
    def apply_approved(self, thread_id: str, attestation: dict[str, Any]) -> dict[str, Any]:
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
        claims = [dict(c, evidence=list(c.get("evidence", [])) + [ev])
                  for c in t["messages"][0]["body"].get("claims", [])]
        decisions = [self._decide(caller, c, now) for c in claims]
        if not decisions or any(d.outcome != "accepted" for d in decisions):
            why = "; ".join(f"{d.outcome}: {d.reason}" for d in decisions) or "no claims"
            note = {"seq": len(t["messages"]), "kind": "decision", "from": {"runtime": "owner", "person": self.owner},
                    "at": iso(now), "body": {"approved": True, "applied": False, "why": why}}
            self._append({"kind": "thread", "thread": dict(t, messages=t["messages"] + [note])})
            return {"thread": thread_id, "applied": False, "why": why}
        for d in decisions:
            for old in d.supersedes:
                self._append({"kind": "claim", "claim": dict(self.graph.claims[old], status="retired", valid_to=iso(now))})
            rec = dict(d.record)
            if d.supersedes:
                rec["supersedes"] = d.supersedes[0]
            self._append({"kind": "claim", "claim": rec})
        note = {"seq": len(t["messages"]), "kind": "decision", "from": {"runtime": "owner", "person": self.owner},
                "at": iso(now), "body": {"approved": True, "applied": True, "approval_id": attestation.get("approval_id")}}
        self._append({"kind": "thread", "thread": dict(t, state="accepted", messages=t["messages"] + [note])})
        screened = "allow"
        for e in self.log.entries():
            r = e.body.get("receipt") if e.body.get("kind") == "receipt" else None
            if r and r.get("thread") == thread_id:
                screened = (r.get("screening") or {}).get("disposition", screened)
        approval = {k: attestation[k] for k in ("person", "approval_id", "assertion_sha256", "statement", "proof")
                    if k in attestation}
        self._receipt(thread_id, "accepted", decisions, screened, approval)
        return {"thread": thread_id, "applied": True, "claims": [d.record["id"] for d in decisions]}

    def _screened(self, thread_id: str) -> str:
        screened = "allow"
        for e in self.log.entries():
            r = e.body.get("receipt") if e.body.get("kind") == "receipt" else None
            if r and r.get("thread") == thread_id:
                screened = (r.get("screening") or {}).get("disposition", screened)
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
        approval = {k: attestation[k] for k in ("person", "approval_id", "assertion_sha256", "statement", "proof")
                    if k in attestation}
        self._receipt(t["id"], "accepted", [], self._screened(t["id"]), approval)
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
    def tick(self) -> list[str]:
        now = self.clock()
        actions: list[str] = []
        for c in list(self.graph.claims.values()):
            if c["status"] not in LIVE:
                continue
            cond = c.get("holds_until")
            if cond:
                ok, why = self.checker.check(cond, sha256_hex(c))
                if ok:
                    self._append({"kind": "claim", "claim": dict(c, status="retired", valid_to=iso(now))})
                    actions.append(f"retired {c['id']}: condition met ({why})")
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
