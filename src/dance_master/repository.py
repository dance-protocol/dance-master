"""Repository floors: the dance master, not the agent, opens the pull request.

The dance master holds the only write credential for the repository (a GitHub token
read from DIR/github-token, mode 0600, or GH_TOKEN at serve time). Agents hold
only Dance runtime tokens. A `change` with `changes` that the judge accepts
becomes a pull request on branch `dance/<thread id>`, opened with the dance master's
token; the dance master then follows it:

  merged                         -> accepted (accepted_modified if someone else
                                    pushed to the branch); receipt names the
                                    merge commit (applied_rev)
  closed without merging         -> declined, owner.declined
  changes requested, a required
  check failing, a conflict      -> needs_info, with the reason
  otherwise                      -> open

Agents have no GitHub access, so `ask` reads for them: the paths a query
matches, and with `path` one text file at the base branch.

GitHub calls need the optional dance-github package (`pip install
dance-github`). Network calls never run under the floor lock: the follower
reads what to do under the lock, talks to GitHub outside it, and writes the
result under it again.
"""

from __future__ import annotations

import os
import stat
import sys
import threading
from pathlib import Path
from typing import Any, Callable, ContextManager

from dance_spec.jcs import sha256_hex

from . import search
from .host import ASK_LIMIT, DanceMaster, Refused, pull_request_of
from .services import change_for

FOLLOW_S = 60.0
MAX_READ_BYTES = 200_000  # the largest file `ask` returns
TOKEN_FILE = "github-token"

# Default protected paths for a new repository floor (see floors/repository.json).
DEFAULT_PROTECTED_PATHS = [
    ".github/**",          # workflows, actions, dependabot: CI runs with the repository's secrets
    "**/CODEOWNERS",       # who must review what; in the root, docs/ or .github/
    ".gitmodules",         # a submodule URL can point anywhere
    "**/*.lock",           # lock files (uv, poetry, Cargo, yarn, Gemfile...): supply chain, unreadable in review
    "**/package-lock.json",
    "**/pnpm-lock.yaml",
]


def _need_dance_github() -> Any:
    try:
        from dance_github import adapter
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise Refused("repository floors need the dance-github package (pip install dance-github)") from exc
    return adapter


def check_changes(changes: Any) -> None:
    """The spec's rules for `changes` (paths, sizes, no duplicates). Raises
    Refused (request.invalid) before anything is written."""
    adapter = _need_dance_github()
    try:
        adapter.validate_changes(changes)
    except adapter.DanceError as exc:
        raise Refused(f"changes: {exc}") from None


# ── what the pull request says ───────────────────────────────────────────
def _fence(text: str) -> str:
    """A code block the text cannot break out of. Inside it nothing renders:
    no HTML, no comments, no @mentions."""
    run = longest = 0
    for ch in text:
        run = run + 1 if ch == "`" else 0
        longest = max(longest, run)
    f = "`" * max(3, longest + 1)
    return f"{f}text\n{text}\n{f}"


def _plain(text: str, limit: int = 200) -> str:
    line = " ".join(str(text).split()).replace("`", "'")
    return line if len(line) <= limit else line[: limit - 1] + "…"


def _size(ch: dict[str, Any]) -> int:
    content = str(ch.get("content", ""))
    if ch.get("encoding") == "base64":
        return len(content) * 3 // 4 - content[-2:].count("=")
    return len(content.encode("utf-8"))


def no_comments(text: str) -> str:
    """Agent text never opens or closes an HTML comment, which people would
    not see but other agents would read."""
    return text.replace("<!--", "&lt;!--").replace("-->", "--&gt;")


def change_hash(floor: str, thread: dict[str, Any]) -> str:
    """The same hash the owner signs for a held change (services.change_for)."""
    return sha256_hex(change_for(floor, thread))


def approval_of(thread: dict[str, Any]) -> str | None:
    for m in thread.get("messages", []):
        body = m.get("body") or {}
        if m.get("kind") == "decision" and body.get("approved") and body.get("approval_id"):
            return str(body["approval_id"])
    return None


def pr_title(thread: dict[str, Any]) -> str:
    return no_comments(_plain(thread["intent"], 200))


def pr_body(floor: str, thread: dict[str, Any]) -> str:
    """Host text plus the agent's intent and file list, each fenced. States the
    proposing runtime (from its token), the thread id and the change hash."""
    proposer = thread.get("proposer") or {}
    changes = (thread["messages"][0].get("body") or {}).get("changes") or []
    rows = [
        ("Proposing runtime", f"`{_plain(proposer.get('runtime', '?'), 60)}` (from its Dance runtime token, "
                              "which the dance master checks; not a name the agent typed)"),
        ("For person", f"`{_plain(proposer.get('person', '?'), 60)}`"),
        ("Dance floor", f"`{_plain(floor, 200)}`"),
        ("Dance thread", f"`{thread['id']}`"),
        ("Change hash", f"`{change_hash(floor, thread)}` (SHA-256 of the change as the dance master holds it; "
                        "the owner signs this hash)"),
    ]
    approval = approval_of(thread)
    if approval:
        rows.append(("Owner approval", f"`{_plain(approval, 80)}` (the change touched protected paths)"))
    files = []
    for ch in changes[:100]:
        if ch.get("op") == "put":
            files.append(f"put     {ch.get('path')} ({_size(ch)} bytes)")
        else:
            files.append(f"delete  {ch.get('path')}")
    lines = [
        "Opened by the Dance master, which holds the only write credential for this repository. "
        "The proposing agent never had GitHub access; it proposed through the floor, whose judge screened "
        "the text and checked the floor's rules before this pull request was opened.",
        "",
        "| | |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in rows],
        "",
        "What the agent says it wants (its own words, not checked):",
        "",
        _fence(no_comments(str(thread["intent"]))),
        "",
        "Files:",
        "",
        _fence(no_comments("\n".join(files))),
    ]
    return "\n".join(lines) + "\n"


def commit_message(floor: str, thread: dict[str, Any]) -> str:
    intent = str(thread["intent"]).strip()
    title = " ".join(intent.split())
    title = title if len(title) <= 72 else title[:71] + "…"
    msg = title if title == intent else f"{title}\n\n{intent}"
    proposer = thread.get("proposer") or {}
    return (f"{msg}\n\nDance-Floor: {floor}\nDance-Thread: {thread['id']}\n"
            f"Dance-Runtime: {_plain(proposer.get('runtime', '?'), 60)}\n"
            f"Dance-Change-Hash: {change_hash(floor, thread)}\n")


def branch_for(thread_id: str) -> str:
    return f"dance/{thread_id}"


# ── the write credential ────────────────────────────────────────────────
def load_token(d: Path, env: dict[str, str] | None = None) -> str:
    """DIR/github-token (must not be readable by group or others), else GH_TOKEN."""
    path = d / TOKEN_FILE
    if path.exists():
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise SystemExit(f"{path} is mode {mode:o}; it holds the repository's write token: chmod 600 it")
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    token = ((env if env is not None else os.environ).get("GH_TOKEN") or "").strip()
    if token:
        return token
    raise SystemExit(f"a repository floor needs the dance master's GitHub token in {path} (mode 600) or GH_TOKEN")


class GitHubGateway:
    """The dance master's only path to GitHub, with the dance master's token."""

    def __init__(self, client: Any, repo: str, base: str | None = None) -> None:
        adapter = _need_dance_github()
        self.adapter = adapter
        self.dance = adapter.DanceGitHub(client, repo, base=base)
        self.repo = repo

    @classmethod
    def from_token(cls, token: str, repo: str, base: str | None = None, api_url: str | None = None) -> "GitHubGateway":
        _need_dance_github()
        from dance_github.github import DEFAULT_API_URL, GitHubClient

        return cls(GitHubClient(token, api_url or DEFAULT_API_URL), repo, base)

    def open(self, floor: str, thread: dict[str, Any]) -> dict[str, Any]:
        changes = (thread["messages"][0].get("body") or {}).get("changes") or []
        return self.dance.open_pull_request(changes, branch=branch_for(thread["id"]), title=pr_title(thread),
                                            body=pr_body(floor, thread), message=commit_message(floor, thread))

    def status(self, number: int) -> dict[str, Any]:
        return self.dance.status(number)

    def close(self, number: int) -> None:
        self.dance.client.patch(f"/repos/{self.dance.full}/pulls/{number}", {"state": "closed"})

    def read_file(self, path: str) -> dict[str, Any]:
        return self.dance.read_file(path, max_bytes=MAX_READ_BYTES)

    def list_paths(self) -> dict[str, Any]:
        return self.dance.list_paths()


# ── reading files for `ask` ─────────────────────────────────────────────
def check_path(path: str) -> None:
    """Refuse a path no repository file can have, before asking GitHub."""
    adapter = _need_dance_github()
    try:
        adapter._validate_path(path)
    except adapter.DanceError as exc:
        raise Refused(f"path: {exc}") from None


def _why_not(exc: Exception) -> str:
    adapter = _need_dance_github()
    from dance_github.github import GitHubError

    if isinstance(exc, adapter.DanceError):
        return str(exc)
    if isinstance(exc, GitHubError):
        return f"GitHub {exc.status}: {exc.message}"
    return type(exc).__name__


def read_for_ask(gateway: Any, query: str, path: str | None) -> dict[str, Any]:
    """What `ask` adds on a repository floor: the files `query` matches, best
    first, and the file at `path`. Talks to GitHub, so never call it under the
    floor lock. A failure is reported in the answer: the rest of `ask` stands."""
    out: dict[str, Any] = {}
    terms = search.query_terms(query)
    if terms:
        try:
            listing = gateway.list_paths()
        except Exception as exc:
            out["files_note"] = f"the repository's files could not be listed: {_why_not(exc)}"
        else:
            scored = [(len(search.hits(terms, search.subject_terms(p))), p) for p in listing["paths"]]
            found = [p for n, p in sorted(scored, key=lambda s: (-s[0], s[1])) if n]
            out.update(files=found[:ASK_LIMIT], files_more=max(0, len(found) - ASK_LIMIT),
                       files_at={"ref": listing["ref"], "commit": listing["commit"]})
            if listing.get("truncated"):
                out["files_note"] = "GitHub cut the file listing short: other files may match"
    if path:
        try:
            out["file"] = gateway.read_file(path)
        except Exception as exc:
            out["file"] = {"path": path, "error": _why_not(exc)}
    return out


# ── following the pull requests ─────────────────────────────────────────
class Follower:
    """Opens the pull requests the judge accepted and follows them until they
    are merged or closed. `lock` is the floor lock (the Dispatcher's
    Condition); `notify` wakes watchers after a write."""

    def __init__(self, host: DanceMaster, gateway: Any, lock: ContextManager[Any],
                 notify: Callable[[], None] = lambda: None, log: Callable[[str], None] | None = None) -> None:
        self.host = host
        self.gateway = gateway
        self.lock = lock
        self.notify = notify
        self.log = log or (lambda line: print(f"[dance] repository: {line}", file=sys.stderr, flush=True))
        self.net = threading.Lock()  # one GitHub conversation at a time: no double pull requests
        self.last_error: dict[str, str] = {}

    # what needs doing, read under the floor lock
    def _work(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        to_open, to_follow, to_close = [], [], []
        with self.lock:
            for t in self.host.graph.threads.values():
                if t.get("kind") != "change":
                    continue
                pr = pull_request_of(t)
                if t["state"] in ("open", "needs_info"):
                    (to_follow if pr else to_open).append(t)
                elif t["state"] == "withdrawn" and pr and not any(
                        (m.get("body") or {}).get("pull_request_closed") for m in t["messages"]):
                    to_close.append(t)
        return to_open, to_follow, to_close

    def open_threads(self, thread_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Open the pull requests for these threads now (after the judge
        accepted them or the owner approved). Returns what each got."""
        with self.lock:
            threads = [self.host.graph.threads[t] for t in thread_ids if t in self.host.graph.threads]
        with self.net:
            return {t["id"]: self._open(t) for t in threads}

    def _open(self, t: dict[str, Any]) -> dict[str, Any]:
        adapter = self.gateway.adapter if hasattr(self.gateway, "adapter") else _need_dance_github()
        from dance_github.github import GitHubError

        with self.lock:  # the thread as it is now: opened already, or withdrawn meanwhile?
            t = self.host.graph.threads.get(t["id"], t)
            have = pull_request_of(t)
            if have or t["state"] not in ("open", "needs_info"):
                return {"opened": bool(have), "state": t["state"], **({"pull_request": have} if have else {})}
        floor = self.host.schema.floor
        try:
            pr = self.gateway.open(floor, t)
        except adapter.DanceError as exc:
            why = str(exc)
            if why.startswith("this token cannot push"):
                return self._transient(t["id"], why)
            rule = "change.empty" if "exactly as they are" in why else "repository.refused"
            self._decline(t["id"], f"the repository cannot take this change: {why}", rule)
            return {"opened": False, "state": "declined", "rule": rule, "reason": why}
        except GitHubError as exc:
            if exc.status == 422:
                why = f"GitHub refused the change: {exc.message}"
                self._decline(t["id"], why, "repository.refused")
                return {"opened": False, "state": "declined", "rule": "repository.refused", "reason": why}
            return self._transient(t["id"], f"GitHub {exc.status}: {exc.message}")
        with self.lock:
            self.host.record_pull_request(t["id"], pr)
            self.notify()
        self.last_error.pop(t["id"], None)
        self.log(f"{t['id']}: pull request #{pr.get('number')} {pr.get('url')}")
        return {"opened": True, "pull_request": {k: pr.get(k) for k in ("number", "url", "branch", "head_commit")}}

    def _transient(self, thread_id: str, why: str) -> dict[str, Any]:
        if self.last_error.get(thread_id) != why:
            self.log(f"{thread_id}: could not open the pull request yet ({why}); retrying")
        self.last_error[thread_id] = why
        return {"opened": False, "state": "open",
                "reason": f"the pull request is not open yet ({why}); the dance master retries every minute"}

    def _decline(self, thread_id: str, why: str, rule: str) -> None:
        with self.lock:
            self.host.record_pull_request_state(thread_id, "declined", why, rule=rule)
            self.notify()

    def step(self) -> list[str]:
        """One pass: open what is missing, follow what is open, close what was
        withdrawn. Never raises; failures are retried next pass."""
        actions: list[str] = []
        to_open, to_follow, to_close = self._work()
        with self.net:
            for t in to_open:
                out = self._open(t)
                actions.append(f"{t['id']}: {'opened' if out.get('opened') else out.get('state')}")
            for t in to_follow:
                try:
                    actions += self._follow(t)
                except Exception as exc:  # GitHub down or rate limited: next pass
                    self.log(f"{t['id']}: could not read the pull request: {type(exc).__name__}: {exc}")
            for t in to_close:
                pr = pull_request_of(t) or {}
                try:
                    self.gateway.close(int(pr["number"]))
                except Exception as exc:
                    self.log(f"{t['id']}: could not close pull request #{pr.get('number')}: {type(exc).__name__}")
                    continue
                with self.lock:
                    self.host.record_pull_request_closed(t["id"], "the proposer withdrew the proposal")
                    self.notify()
                actions.append(f"{t['id']}: closed after withdraw")
        return actions

    def _follow(self, t: dict[str, Any]) -> list[str]:
        pr = pull_request_of(t) or {}
        st = self.gateway.status(int(pr["number"]))
        gh_state = st.get("state")
        merge = None
        rule = ""
        needs: list[str] = []
        if gh_state in ("accepted", "accepted_modified"):
            receipt = st.get("receipt") or {}
            head = (st.get("github") or {}).get("head_sha")
            state = "accepted_modified" if pr.get("head_commit") and head and head != pr["head_commit"] else "accepted"
            merge = {"merge_commit": receipt.get("merge_commit"), "merged_by": receipt.get("merged_by"),
                     "merged_at": receipt.get("merged_at")}
            reason = f"pull request #{pr.get('number')} merged as {receipt.get('merge_commit')}"
            if state == "accepted_modified":
                reason += " after others pushed to the branch"
        elif gh_state in ("declined", "withdrawn"):
            state, rule = "declined", "owner.declined"
            reason = f"pull request #{pr.get('number')} was closed without merging"
            closer = next((m.get("from", {}).get("person") for m in reversed(st.get("messages") or [])
                           if m.get("kind") == "decision"), None)
            if closer:
                reason += f" by {_plain(closer, 40)}"
        elif gh_state == "needs_info":
            state, needs = "needs_info", [str(n) for n in st.get("needs") or []]
            reason = f"pull request #{pr.get('number')}: " + _plain(st.get("reason") or "; ".join(needs), 500)
        else:
            state = "open"
            reason = f"pull request #{pr.get('number')} is open: " + _plain(st.get("reason") or "", 300)
        with self.lock:
            changed = self.host.record_pull_request_state(t["id"], state, reason, needs=needs, merge=merge, rule=rule)
            if changed:
                self.notify()
        return [f"{t['id']}: {state}"] if changed else []


class FollowerThread:
    """Runs Follower.step every FOLLOW_S seconds, or at once when woken."""

    def __init__(self, follower: Follower, every_s: float = FOLLOW_S) -> None:
        self.follower = follower
        self.every_s = every_s
        self.wake = threading.Event()
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._run, name="dance-repository", daemon=True)

    def start(self) -> "FollowerThread":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.stopped.set()
        self.wake.set()

    def _run(self) -> None:
        while not self.stopped.is_set():
            try:
                for line in self.follower.step():
                    self.follower.log(line)
            except Exception as exc:  # never dies
                self.follower.log(f"step failed: {type(exc).__name__}: {exc}")
            self.wake.wait(self.every_s)
            self.wake.clear()
