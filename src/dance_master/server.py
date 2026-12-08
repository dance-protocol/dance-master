"""The dance master server: one Unix socket, newline-delimited JSON, and the
queue that gives every proposal a place in line.

Request:  {"id": 1, "method": "propose", "token": "<runtime token>", "params": {...}}
Reply:    {"id": 1, "ok": true, "result": {...}}
          {"id": 1, "ok": false, "error": {"reason": "...", "retry_after_s": null}}

Methods: health (no token), whoami, ask, propose, reply, status, watch, threads.

Who is calling is decided per request from a runtime token, looked up by its
SHA-256 in a registry file. A caller-typed name is never identity. The socket
may also check the peer's uid, but that is transport, not identity.

How proposals move (the queue):
  1. A proposal's shape, budget, screening and network evidence checks run in
     the caller's own connection thread, outside the floor lock, so slow
     screening never blocks anyone else.
  2. It is then written to the log as a `queued` thread and gets a place in
     line. `status` and `watch` work on it at once.
  3. One applier thread decides proposals one at a time against the floor as
     it is at that moment. Turns are fair: first come first served within a
     runtime, round robin between runtimes, so one busy agent cannot starve
     the others. A runtime may have at most MAX_QUEUED_PER_RUNTIME waiting.
  4. `propose` waits up to `wait_s` (default 10 s) for its own decision and
     returns it; if its turn has not come by then it returns the thread id,
     state `queued` and its place, and the agent watches the thread.
A proposal that names `read_seq` (the `log_seq` its `ask` returned) is
declined as out of date if any subject it touches changed after that point.
Held items leave the line at once: waiting for the owner blocks no one.

Repository floors: an accepted file change is opened as a pull request by the
host with its own GitHub token, right after the decision and outside the floor
lock; a follower thread then checks each open pull request about every minute
(see repository.py). `ask` on such a floor reads file paths and `path` from
GitHub before it takes the lock.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
from collections import OrderedDict, deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Collection, Iterator

from cryptography.hazmat.primitives import serialization

from .host import Caller, DanceMaster, Prepared, Refused, message_items
from .receipts import Signer

MAX_LINE = 1 << 20
TICK_S = 300.0
SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001

THREADS_DEFAULT = 50
THREADS_MAX = 200
PRIVATE_SCOPES = frozenset({"private", "finance"})
CLASSES = ("operator", "bot", "auditor")
WATCH_MAX_S = 60.0
MAX_WATCHERS = 32
MUTATING = {"reply"}
WAIT_DEFAULT_S = 10.0
WAIT_MAX_S = 25.0
MAX_QUEUED_PER_RUNTIME = 20
WAITING_STATES = ("queued", "open", "held", "needs_info")


def peer_uid(sock: socket.socket) -> int:
    """The connecting process's uid (macOS LOCAL_PEERCRED; Linux SO_PEERCRED)."""
    if sys.platform == "darwin":
        raw = sock.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, 128)
        _ver, uid = struct.unpack_from("Ii", raw, 0)
        return uid
    raw = sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERCRED", 17), struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Registry:
    """Runtime tokens by digest. Each entry: {runtime, class:
    operator|bot|auditor, person?, frozen?}. `operator` runtimes act for the
    floor's owner; `bot` is any other runtime; `auditor` only reads, and reads
    every thread outside the protected scopes."""

    def __init__(self, runtimes: dict[str, dict[str, Any]], default_person: str = "owner") -> None:
        self.runtimes = runtimes
        self.default_person = default_person

    @classmethod
    def load(cls, path: Path, default_person: str = "owner") -> "Registry":
        if not path.exists():
            return cls({}, default_person)
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(dict(data.get("runtimes", {})), default_person)

    def resolve(self, token: Any) -> Caller | None:
        if not isinstance(token, str) or len(token) < 32:
            return None
        digest = token_digest(token)
        for known, entry in self.runtimes.items():
            if hmac.compare_digest(known, digest):
                if entry.get("class") not in CLASSES:
                    return None
                return Caller(entry["runtime"], entry.get("person", self.default_person), entry["class"],
                              bool(entry.get("frozen")))
        return None

    def by_runtime(self, runtime: str) -> Caller | None:
        for entry in self.runtimes.values():
            if entry.get("runtime") == runtime and entry.get("class") in CLASSES:
                return Caller(entry["runtime"], entry.get("person", self.default_person), entry["class"],
                              bool(entry.get("frozen")))
        return None


def thread_is_private(t: dict[str, Any], scopes: Collection[str] = PRIVATE_SCOPES) -> bool:
    """True when any claim in any message carries one of `scopes`."""
    return any(isinstance(c.get("scope"), str) and c["scope"] in scopes
               for m in t.get("messages", []) for c in message_items(m))


def recent_threads(threads: Any, limit: Any = THREADS_DEFAULT,
                   scopes: Collection[str] = PRIVATE_SCOPES) -> dict[str, Any]:
    """Read-only: the most recently active threads, newest first. Ids, states,
    intents and times only; the messages stay behind `status`."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer")
    limit = max(1, min(THREADS_MAX, limit))
    rows = []
    for i, t in enumerate(threads):
        last = max([t.get("opened_at", "")] + [str(m.get("at", "")) for m in t.get("messages", [])])
        rows.append((last, i, t))
    rows.sort(key=lambda r: (r[0], r[1]), reverse=True)
    return {
        "total": len(rows),
        "threads": [
            {"id": t["id"], "state": t["state"], "kind": t.get("kind"), "intent": t["intent"],
             "proposer": (t.get("proposer") or {}).get("runtime"), "opened_at": t.get("opened_at"),
             "updated_at": last, "private": thread_is_private(t, scopes)}
            for last, _, t in rows[:limit]
        ],
    }


@dataclass
class Ticket:
    thread: str
    runtime: str
    prep: Prepared
    done: threading.Event = field(default_factory=threading.Event)
    result: dict[str, Any] | None = None


class Turns:
    """First come first served within a runtime; round robin between runtimes."""

    def __init__(self) -> None:
        self.lines: OrderedDict[str, deque[Ticket]] = OrderedDict()

    def __len__(self) -> int:
        return sum(len(q) for q in self.lines.values())

    def waiting(self, runtime: str) -> int:
        return len(self.lines.get(runtime, ()))

    def push(self, t: Ticket) -> None:
        self.lines.setdefault(t.runtime, deque()).append(t)

    def pop(self) -> Ticket | None:
        for runtime in list(self.lines):
            q = self.lines.pop(runtime)
            t = q.popleft()
            if q:
                self.lines[runtime] = q  # to the back of the rotation
            return t
        return None

    def order(self) -> list[Ticket]:
        """The order tickets will be decided in, if nothing else arrives."""
        lines = OrderedDict((k, deque(v)) for k, v in self.lines.items())
        out: list[Ticket] = []
        while lines:
            runtime = next(iter(lines))
            q = lines.pop(runtime)
            out.append(q.popleft())
            if q:
                lines[runtime] = q
        return out

    def place(self, thread: str) -> int | None:
        for i, t in enumerate(self.order()):
            if t.thread == thread:
                return i + 1
        return None


class Dispatcher:
    """Connections are served on their own threads (a `watch` may wait up to a
    minute). Reads and writes of the floor happen under one lock; proposals
    are decided one at a time by the applier thread, in fair turns. Evidence,
    screening and GitHub are asked outside that lock."""

    def __init__(
        self,
        host: DanceMaster,
        registry: Registry,
        mode: str,
        steward: Any = None,
        health_extra: Callable[[], dict[str, Any]] | None = None,
        start_applier: bool = True,
        approver: Any = None,
        repository: Any = None,
        start_follower: bool | None = None,
    ) -> None:
        self.host = host
        self.approver = approver
        self.registry = registry
        self.mode = mode
        self.steward = steward
        self.health_extra = health_extra
        self.last_tick = 0.0
        self.last_steward = 0.0
        self.ticking: threading.Thread | None = None
        self.stewarding: threading.Thread | None = None
        self.lock = threading.Lock()
        self.changed = threading.Condition(self.lock)
        self.watchers = 0
        self.turns = Turns()
        self.pending: dict[str, Ticket] = {}
        self.queue_cv = threading.Condition(threading.Lock())
        self.follower = None
        self.follower_thread = None
        if repository is not None and host.repository_floor:
            from .repository import Follower, FollowerThread

            self.follower = Follower(host, repository, self.changed, notify=self.changed.notify_all)
            if start_applier if start_follower is None else start_follower:
                self.follower_thread = FollowerThread(self.follower).start()
        self._recover_queued()
        if start_applier:
            threading.Thread(target=self._applier, name="dance-applier", daemon=True).start()

    # ── the queue ─────────────────────────────────────────────────────────
    def _recover_queued(self) -> None:
        """After a restart, proposals still `queued` in the log get their turn
        again (screened afresh); one from a runtime no longer registered expires."""
        for t in sorted(self.host.graph.threads.values(), key=lambda t: t.get("opened_at", "")):
            if t.get("state") != "queued":
                continue
            caller = self.registry.by_runtime((t.get("proposer") or {}).get("runtime", ""))
            body = (t.get("messages") or [{}])[0].get("body") or {}
            proposal = {"kind": t.get("kind"), "intent": t.get("intent"), "claims": body.get("claims", []),
                        "participants": t.get("participants", []), "changes": body.get("changes"),
                        "read_seq": body.get("read_seq"), "escalate": body.get("escalate", False),
                        "request_owner": body.get("request_owner", False)}
            try:
                if caller is None:
                    raise Refused("the proposing runtime is no longer registered")
                prep = self.host.prepare(caller, proposal, budget=False)
            except Refused as exc:
                self.host.close_thread(t["id"], "expired", f"could not resume after a restart: {exc.reason}")
                continue
            ticket = Ticket(t["id"], caller.runtime, prep)
            self.pending[t["id"]] = ticket
            self.turns.push(ticket)

    def _applier(self) -> None:
        while True:
            with self.queue_cv:
                while not len(self.turns):
                    self.queue_cv.wait()
                ticket = self.turns.pop()
            assert ticket is not None
            try:
                with self.changed:
                    ticket.result = self.host.apply(ticket.prep, ticket.thread)
                    self.changed.notify_all()
                if self.follower is not None and ticket.prep.kind == "change" and ticket.result.get("state") == "open":
                    ticket.result = self._with_pull_request(ticket.result)  # network: outside the lock
            except Exception as exc:  # never kills the applier; the thread says why
                ticket.result = {"thread": ticket.thread, "outcome": "failed",
                                 "reason": f"could not decide: {type(exc).__name__}"}
                try:
                    with self.changed:
                        self.host.close_thread(ticket.thread, "expired", ticket.result["reason"])
                        self.changed.notify_all()
                except Exception:
                    pass
            finally:
                with self.queue_cv:
                    self.pending.pop(ticket.thread, None)
                ticket.done.set()

    def _propose(self, caller: Caller, params: dict[str, Any]) -> dict[str, Any]:
        proposal = params["proposal"]
        if isinstance(proposal, dict):
            self._check_runtimes(proposal.get("participants"))
        wait = params.get("wait_s", WAIT_DEFAULT_S)
        if isinstance(wait, bool) or not isinstance(wait, (int, float)):
            raise Refused("wait_s must be a number")
        with self.queue_cv:
            if self.turns.waiting(caller.runtime) >= MAX_QUEUED_PER_RUNTIME:
                raise Refused(f"queue full: {MAX_QUEUED_PER_RUNTIME} proposals from {caller.runtime} are waiting",
                              retry_after_s=5)
        with self.changed:
            self.host._who(caller)  # budget, counted once, under the lock
        prep = self.host.prepare(caller, proposal, budget=False, reading=self.changed)  # network: outside the lock
        with self.changed:
            thread_id = self.host.open_queued(prep)
            self.changed.notify_all()
        ticket = Ticket(thread_id, caller.runtime, prep)
        with self.queue_cv:
            self.pending[thread_id] = ticket
            self.turns.push(ticket)
            place = self.turns.place(thread_id)
            self.queue_cv.notify_all()
        if ticket.done.wait(max(0.0, min(WAIT_MAX_S, float(wait)))):
            return dict(ticket.result or {}, place=None)
        with self.queue_cv:
            place = self.turns.place(thread_id) or place
        return {"thread": thread_id, "outcome": "queued", "state": "queued", "place": place,
                "reason": "waiting for its turn; watch the thread for the decision"}

    def _with_pull_request(self, result: dict[str, Any]) -> dict[str, Any]:
        """Open the pull request for an accepted (or approved) file change and
        say what happened in the answer."""
        assert self.follower is not None
        try:
            got = self.follower.open_threads([result["thread"]]).get(result["thread"], {})
        except Exception as exc:  # the follower retries; the decision stands
            got = {"opened": False, "reason": f"the pull request is not open yet ({type(exc).__name__}); "
                                              "the dance master retries every minute"}
        out = dict(result)
        if got.get("opened"):
            out["pull_request"] = got.get("pull_request")
        elif got.get("state") == "declined":
            out.update(outcome="declined", state="declined", rule=got.get("rule"), reason=got.get("reason"))
        else:
            out["note"] = got.get("reason")
        return out

    def follow_repository(self) -> list[str]:
        """One follower pass now (tests, `dance-master` tools). [] on memory floors."""
        return self.follower.step() if self.follower is not None else []

    def place(self, thread: str) -> int | None:
        with self.queue_cv:
            return self.turns.place(thread)

    def drain(self, timeout: float = 10.0) -> bool:
        """Wait until every queued proposal is decided (tests, shutdown)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.queue_cv:
                if not self.pending:
                    return True
            time.sleep(0.01)
        return False

    # ── requests ──────────────────────────────────────────────────────────
    def handle(self, req: Any) -> dict[str, Any]:
        rid = req.get("id") if isinstance(req, dict) else None
        try:
            if isinstance(req, dict) and req.get("method") == "propose":
                result = self._dispatch_propose(req)
            else:
                ahead = self._ahead(req)
                with self.changed:
                    result = self._dispatch(req, ahead)
                    if isinstance(req, dict) and req.get("method") in MUTATING:
                        self.changed.notify_all()
                if self.follower is not None and isinstance(result, dict):
                    if result.get("open_pr"):  # the owner approved a held file change
                        result = self._with_pull_request({k: v for k, v in result.items() if k != "open_pr"})
                    elif result.get("state") == "withdrawn" and self.follower_thread is not None:
                        self.follower_thread.wake.set()  # close its pull request now
            return {"id": rid, "ok": True, "result": result}
        except Refused as exc:
            return {"id": rid, "ok": False, "error": {"code": exc.code, "reason": exc.reason,
                                                      "retry_after_s": exc.retry_after_s}}
        except (KeyError, TypeError, ValueError) as exc:
            return {"id": rid, "ok": False, "error": {"code": "request.invalid",
                                                      "reason": f"bad request: {type(exc).__name__}", "retry_after_s": None}}

    def _caller(self, req: dict[str, Any]) -> Caller:
        if self.mode == "off":
            raise Refused("dance master is off")
        caller = self.registry.resolve(req.get("token"))
        if caller is None:
            raise Refused("unknown runtime token")
        return caller

    def _dispatch_propose(self, req: dict[str, Any]) -> Any:
        params = req.get("params") or {}
        if not isinstance(params, dict):
            raise ValueError("params must be an object")
        return self._propose(self._caller(req), params)

    def _ahead(self, req: Any) -> dict[str, Any]:
        """The network work of a call, done before `_dispatch` takes the floor
        lock. The lock is taken here only to see what to ask."""
        if not isinstance(req, dict) or not isinstance(req.get("params") or {}, dict):
            return {}  # `_dispatch` says what is wrong
        method, params = req.get("method"), req.get("params") or {}
        if method == "ask":
            self._caller(req)  # an unknown token reads nothing from GitHub
            return {"files": self._read_files(params)}
        if method == "reply":
            caller = self._caller(req)
            body = dict(params.get("body") or {})
            self._check_runtimes(body.get("invite"))
            with self.changed:
                _, _, text = self.host.check_reply(caller, str(params["thread"]), str(params["kind"]), body)
            return {"screened": self.host._screen(text) if text else None}
        if method == "decide":
            return {"memo": self._decision_evidence(params)}
        return {}

    def _read_files(self, params: dict[str, Any]) -> dict[str, Any]:
        """The repository files an `ask` is about (see repository.read_for_ask)."""
        path = params.get("path")
        if path is not None and not isinstance(path, str):
            raise TypeError("path must be a string")
        if path and not self.host.repository_floor:
            raise Refused("path reads files on repository floors only; this is a memory floor")
        if path and self.follower is None:
            raise Refused("path: this dance master has no GitHub access to read files with")
        if self.follower is None:
            return {}
        from .repository import check_path, read_for_ask

        if path:
            check_path(path)
        return read_for_ask(self.follower.gateway, str(params.get("query") or ""), path)

    def _decision_evidence(self, params: dict[str, Any]) -> dict[str, Any]:
        """The evidence of a held change the owner is approving, checked again.
        Only a decision whose signature verifies asks any source; `_decide`
        refuses the others."""
        from .services import ApprovalRejected

        st, sig = params.get("statement"), params.get("sig")
        if self.approver is None or not isinstance(st, dict) or not isinstance(sig, str) \
                or st.get("decision") != "approve":
            return {}
        with self.changed:
            t = self.host.graph.threads.get(str(st.get("request_id", "")))
            if t is None or t.get("state") != "held":
                return {}
            try:
                self.approver.check(st, sig, t.get("floor") or self.host.schema.floor, t)
            except ApprovalRejected:
                return {}
            needs = self.host.network_needs((t["messages"][0].get("body") or {}).get("claims") or [])
        return self.host.fetch(needs)

    def _dispatch(self, req: Any, ahead: dict[str, Any]) -> Any:
        if not isinstance(req, dict):
            raise ValueError("request must be an object")
        method = req.get("method")
        params = req.get("params") or {}
        if not isinstance(params, dict):
            raise ValueError("params must be an object")
        if method == "health":
            seq, head = self.host.log.head()
            with self.queue_cv:
                queued = len(self.turns)
            repo = ({"type": "repository", "repository": (self.host.schema.repository or {}).get("repo"),
                     "follower": self.follower is not None} if self.host.repository_floor else {})
            return {"mode": self.mode, "floor": self.host.schema.floor, "log_head": seq, "head_hash": head[:16],
                    "runtimes": len(self.registry.runtimes), "queued": queued, **repo,
                    **(self.health_extra() if self.health_extra else {})}
        if method == "decide":
            return self._decide(params, ahead.get("memo", {}))
        caller = self._caller(req)
        if method == "whoami":
            return {"runtime": caller.runtime, "person": caller.person, "class": caller.cls}
        if method == "ask":
            notes = params.get("include_notes")
            if notes is not None and not isinstance(notes, bool):
                raise TypeError("include_notes must be true or false")
            history = params.get("history", False)
            if not isinstance(history, bool):
                raise TypeError("history must be true or false")
            # A call for one file needs no query.
            query = "" if params.get("path") and params.get("query") is None else str(params["query"])
            # Absent means the host's default, so the default lives in one place.
            out = self.host.ask(caller, query, history=history,
                                **({} if notes is None else {"include_notes": notes}))
            return {**out, **ahead.get("files", {})}
        if method == "reply":
            body = dict(params.get("body") or {})
            self._check_runtimes(body.get("invite"))
            return self.host.reply(caller, str(params["thread"]), str(params["kind"]), body, ahead.get("screened"))
        if method == "watch":
            return self._watch(caller, str(params["thread"]), int(params.get("after", -1)),
                               float(params.get("timeout_s", 25)))
        if method == "status":
            t = self.host.status(str(params["thread"]), caller)
            out = dict(t, receipts=self.host.thread_receipts(t))
            if t.get("state") == "queued":
                out["place"] = self.place(t["id"])
            return out
        if method in ("restore_plan", "replaced"):  # the owner's undo and digest
            if caller.cls != "operator":
                raise Refused("only operator runtimes see this")
            if method == "restore_plan":
                return self.host.restore_plan(str(params["claim"]))
            hours = max(0.0, min(float(params.get("hours", 24)), 24.0 * 366))
            return {"replaced": self.host.replaced_since(self.host.clock() - timedelta(hours=hours))}
        if method == "threads":
            # Private: the usual private scopes, and whatever else this floor protects.
            out = recent_threads(self.host.graph.threads.values(), params.get("limit", THREADS_DEFAULT),
                                 PRIVATE_SCOPES | self.host.schema.protected_scopes)
            if caller.cls != "operator":  # others see that a private thread exists, not what it says
                for row in out["threads"]:
                    if row.get("private") or (caller.cls == "auditor" and not self.host.may_read_thread(
                            caller, self.host.graph.threads[row["id"]])):
                        row["intent"] = "(private)"
            return out
        raise Refused(f"unknown method {method!r}")

    def _decide(self, params: dict[str, Any], memo: dict[str, Any]) -> dict[str, Any]:
        """The owner's signed decision on a held thread. No runtime token:
        the signature is the authority, checked against the pinned key."""
        from .services import ApprovalRejected

        if self.approver is None:
            raise Refused("this dance master takes owner decisions another way")
        st, sig = params.get("statement"), params.get("sig")
        if not isinstance(st, dict) or not isinstance(sig, str):
            raise Refused("decide needs statement and sig")
        t = self.host.graph.threads.get(str(st.get("request_id", "")))
        if t is None or t.get("state") != "held":
            raise Refused("no held thread with that id")
        try:
            # Bind to the floor ID the thread was filed under, so renaming a
            # floor does not void approvals already in flight.
            aid = self.approver.check(st, sig, t.get("floor") or self.host.schema.floor, t)
        except ApprovalRejected as exc:
            self.host.log.append({"kind": "owner_decision_refused", "thread": t["id"], "reason": exc.reason})
            raise Refused(f"approval refused: {exc.reason}") from None
        self.host.log.append({"kind": "owner_decision", "thread": t["id"], "approval_id": aid,
                              "statement": st, "sig": sig})
        if st["decision"] == "decline":
            self.host.close_thread(t["id"], "declined", "declined by the owner", "owner.declined")
            self.changed.notify_all()
            return {"thread": t["id"], "state": "declined", "approval_id": aid}
        self.approver.remember(aid, t["id"])
        self.approver.applying = t["id"]
        try:
            out = self.host.apply_approved(t["id"], {"type": "attestation", "person": self.approver.person,
                                                     "approval_id": aid, "thread": t["id"],
                                                     "assertion_sha256": hashlib.sha256(sig.encode()).hexdigest(),
                                                     "statement": st, "proof": {"type": "ed25519", "sig": sig}},
                                          memo)
        finally:
            self.approver.applying = None
        self.changed.notify_all()
        return dict(out, approval_id=aid)

    def _check_runtimes(self, names: Any) -> None:
        if names is None:
            return
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise Refused("participants must be a list of runtime names")
        known = {e.get("runtime") for e in self.registry.runtimes.values()}
        unknown = sorted(set(names) - known)
        if unknown:
            raise Refused(f"unknown runtime(s): {', '.join(unknown)}")

    def _watch(self, caller: Any, thread: str, after: int, timeout_s: float) -> Any:
        """Wait (lock released) until the thread has a message newer than
        `after`, leaves a waiting state, or the time runs out. Called with the
        lock held."""
        if self.watchers >= MAX_WATCHERS:
            raise Refused("too many watchers; try again shortly", retry_after_s=5)
        deadline = time.monotonic() + max(0.0, min(WATCH_MAX_S, timeout_s))
        self.watchers += 1
        try:
            while True:
                out = self.host.messages_after(caller, thread, after)
                left = deadline - time.monotonic()
                if out["messages"] or out["state"] not in WAITING_STATES or left <= 0:
                    out["timed_out"] = not out["messages"] and out["state"] in WAITING_STATES and left <= 0
                    if out["state"] == "queued":
                        out["place"] = self.place(thread)
                    return out
                self.changed.wait(left)
        finally:
            self.watchers -= 1

    def maybe_tick(self, now: float) -> None:
        """Run what is due. The steward asks its service and the scheduler asks
        sources, so each runs on a thread of its own: the caller is the socket's
        accept loop."""
        if self.mode == "off":
            return
        if self.steward is not None and now - self.last_steward >= 30.0 \
                and not (self.stewarding and self.stewarding.is_alive()):
            self.last_steward = now
            self.stewarding = threading.Thread(target=self._steward_step, name="dance-steward", daemon=True)
            self.stewarding.start()
        if now - self.last_tick >= TICK_S and not (self.ticking and self.ticking.is_alive()):
            self.last_tick = now
            self.ticking = threading.Thread(target=self._tick, name="dance-tick", daemon=True)
            self.ticking.start()

    @contextmanager
    def _writing(self) -> Iterator[None]:
        """The floor lock, waking watchers on the way out."""
        with self.changed:
            try:
                yield
            finally:
                self.changed.notify_all()

    def _steward_step(self) -> None:
        try:  # the steward takes the lock itself, and never across a call out
            for line in self.steward.step(self._writing):
                print(f"[dance] steward: {line}", flush=True)
        except Exception as exc:  # never takes the socket down
            print(f"[dance] steward step failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)

    def _tick(self) -> None:
        try:
            with self.changed:
                due = self.host.conditions_due()
            met = self.host.check_conditions(due)  # network: outside the lock
            with self.changed:
                self.host.tick(met)
                self.changed.notify_all()
        except Exception as exc:  # the scheduler never takes the socket down
            print(f"[dance] tick failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)


def make_handler(dispatcher: Dispatcher, allowed_uids: set[int] | None) -> type[socketserver.StreamRequestHandler]:
    class Handler(socketserver.StreamRequestHandler):
        timeout = WATCH_MAX_S + 30  # a watch may hold the connection up to a minute

        def handle(self) -> None:
            uid = None
            if allowed_uids is not None:
                try:
                    uid = peer_uid(self.connection)
                except OSError:
                    return
            line = self.rfile.readline(MAX_LINE + 1)  # read first, so the refusal reaches the client
            if allowed_uids is not None and uid not in allowed_uids:
                self._send({"id": None, "ok": False, "error": {"reason": "peer not allowed", "retry_after_s": None}})
                return
            if len(line) > MAX_LINE:
                self._send({"id": None, "ok": False, "error": {"reason": "request too large", "retry_after_s": None}})
                return
            try:
                req = json.loads(line.decode("utf-8"))
            except ValueError:
                self._send({"id": None, "ok": False, "error": {"reason": "bad json", "retry_after_s": None}})
                return
            self._send(dispatcher.handle(req))

        def _send(self, obj: dict[str, Any]) -> None:
            self.wfile.write(json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n")

    return Handler


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """One thread per connection so a watch can wait; the Dispatcher keeps
    every write of the floor serial. `allowed_uids` None skips the uid check
    (single-user installs, where every agent is the same user anyway)."""

    daemon_threads = True

    def __init__(self, path: str, dispatcher: Dispatcher, allowed_uids: set[int] | None, mode: int = 0o666) -> None:
        if os.path.exists(path):
            os.unlink(path)
        super().__init__(path, make_handler(dispatcher, allowed_uids))
        os.chmod(path, mode)  # transport only: identity is the runtime token
        self.dispatcher = dispatcher

    def service_actions(self) -> None:
        self.dispatcher.maybe_tick(time.monotonic())


def load_or_create_signer(path: Path) -> Signer:
    if path.exists():
        return Signer.load(path)
    signer = Signer.generate()
    pem = signer.private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return signer
