"""Evidence the judge checks itself.

Fetching and git access are injected so tests never touch the network, and so
production goes through egress.fetch and the judge's own clone.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import egress

FetchJSON = Callable[[str], Any]
IsAncestor = Callable[[str, str, str], bool]  # (repo, commit, live_commit) -> bool
VerifyAttestation = Callable[[dict[str, Any], str], bool]  # (evidence, claim_hash) -> bool

COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")


def egress_fetch_json(url: str) -> Any:
    resp = egress.fetch(url)
    if resp.status != 200:
        raise ValueError(f"status {resp.status}")
    return json.loads(resp.body)


def read_path(doc: Any, path: str) -> Any:
    cur = doc
    for part in path.split(".") if path else []:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            raise KeyError(path)
    return cur


def git_clone_is_ancestor(clones: dict[str, Path]) -> IsAncestor:
    """Ancestor check in the judge's own clone of each allowed repo."""

    def check(repo: str, commit: str, live_commit: str) -> bool:
        clone = clones.get(repo)
        if clone is None or not clone.is_dir():
            raise LookupError(f"no local clone of {repo}")  # the checker then asks the evidence service
        if not COMMIT_RE.match(commit) or not COMMIT_RE.match(live_commit):
            raise ValueError("not a commit id")
        subprocess.run(["git", "-C", str(clone), "fetch", "--quiet", "origin"], check=False, timeout=60)
        r = subprocess.run(
            ["git", "-C", str(clone), "merge-base", "--is-ancestor", commit, live_commit],
            check=False, timeout=30, capture_output=True,
        )
        if r.returncode not in (0, 1):  # git could not answer (e.g. the commit is not fetched): not a "no"
            raise LookupError(f"git could not compare {commit} with {live_commit}")
        return r.returncode == 0

    return check


def no_clone(repo: str, _commit: str, _live: str) -> bool:
    raise LookupError(f"no local clone of {repo}")


def deny_attestation(_ev: dict[str, Any], _claim_hash: str) -> bool:
    return False


def no_parse_check(_ev: dict[str, Any]) -> tuple[bool, str]:
    return False, "no evidence service configured"


@dataclass
class Checker:
    fetch_json: FetchJSON = egress_fetch_json
    is_ancestor: IsAncestor = no_clone
    verify_attestation: VerifyAttestation = deny_attestation
    # An evidence service (for example Parse's POST /v1/evidence/check): url quotes and public-repo git
    # checks. Returns (ok, reason). Any failure is a failed check.
    parse_check: Callable[[dict[str, Any]], tuple[bool, str]] = no_parse_check

    def recheck(self, ev: dict[str, Any]) -> str:
        """Check evidence a claim already rests on: `holds`, `refuted` (the
        source answered, and answered otherwise) or `unknown`. A timeout, a rate
        limit or a redirect is `unknown`: anyone can provoke those, so they never
        take a verified claim's support away. The evidence service does not say
        why it failed, so url and git evidence is never `refuted`."""
        etype = ev.get("type")
        try:
            if etype == "probe":
                return "holds" if str(read_path(self.fetch_json(ev["get"]), ev["path"])) == str(ev["equals"]) \
                    else "refuted"
            if etype == "deployed_includes":
                live = str(read_path(self.fetch_json(ev["live"]), ev.get("path", "deployment.commit")))
                try:
                    return "holds" if self.is_ancestor(ev["repo"], ev["commit"], live) else "refuted"
                except Exception:  # no local answer: only a pass from the evidence service counts
                    pass
        except Exception:
            return "unknown"
        return "holds" if self.check(ev, "")[0] else "unknown"

    def check(self, ev: dict[str, Any], claim_hash: str) -> tuple[bool, str]:
        etype = ev.get("type")
        try:
            if etype == "probe":
                got = read_path(self.fetch_json(ev["get"]), ev["path"])
                ok = str(got) == str(ev["equals"])
                return ok, "probe matched" if ok else f"probe read {got!r}"
            if etype == "deployed_includes":
                live = str(read_path(self.fetch_json(ev["live"]), ev.get("path", "deployment.commit")))
                try:
                    ok = self.is_ancestor(ev["repo"], ev["commit"], live)
                except Exception:  # no local clone: ask the evidence service (public repos only)
                    ok, why = self.parse_check({"type": "deployed_includes", "repo": ev["repo"], "commit": ev["commit"],
                                                "live": ev["live"], "path": ev.get("path", "deployment.commit")})
                    return ok, f"via evidence service: {why}"
                return ok, f"{ev['commit']} {'is' if ok else 'is not'} in live {live}"
            if etype in ("url", "git"):
                item = {k: v for k, v in ev.items() if k in ("type", "url", "quote", "repo", "commit", "live", "path")}
                ok, why = self.parse_check(item)
                return ok, f"via evidence service: {why}"
            if etype == "attestation":
                ok = self.verify_attestation(ev, claim_hash)
                return ok, "attestation verified" if ok else "attestation did not verify"
        except Exception as exc:  # any failure is a failed check, never a pass
            return False, f"{etype} check failed: {type(exc).__name__}"
        return False, f"evidence type {etype!r} is not checked in this stage"
