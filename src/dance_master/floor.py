"""A floor's schema: properties, the evidence each accepts, protected classes."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

# Fields that must match exactly between an evidence item and the schema's
# allowed spec for that evidence type. Anything not listed here (the expected
# value, the commit being checked) is the proposer's to supply.
FIXED_FIELDS = {
    "probe": ("get", "path"),
    "deployed_includes": ("repo", "live", "path"),
    "git": ("repo",),
    "url": (),  # url evidence uses host patterns instead, see allowed_url_hosts
    "run": ("runner",),
}


TOP_KEYS = {"$comment", "floor", "type", "protected", "limits", "conditional_expiry_days", "held_expiry_hours",
            "budget_per_runtime_per_day", "properties", "repository", "notes_default"}
PROTECTED_KEYS = {"kinds", "scopes", "paths"}
PROPERTY_KEYS = {"single", "evidence", "url_hosts", "git_branches"}
REPOSITORY_KEYS = {"repo", "base", "provider"}
REPO_RE = re.compile(r"^[^/\s]+/[^/\s]+$")


def glob_regex(pattern: str) -> re.Pattern[str]:
    """A path glob: `**` crosses folders (`**/x` also matches `x` at the top),
    `*` and `?` stay within one folder, a trailing `/` means everything under
    that folder. Matched against the whole path, case-sensitive."""
    if pattern.endswith("/"):
        pattern += "**"
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r"\Z")


def check_floor_rules(raw: Any) -> None:
    """The floor rules must match schemas/v1/floor.schema.json in shape. A
    misspelt key would silently unprotect something, so unknown keys refuse."""
    if not isinstance(raw, dict):
        raise ValueError("floor rules must be an object")
    unknown = set(raw) - TOP_KEYS
    if unknown:
        raise ValueError(f"unknown floor rule key(s): {', '.join(sorted(unknown))}")
    if not isinstance(raw.get("floor"), str) or not raw["floor"]:
        raise ValueError("floor rules need a floor id")
    prot = raw.get("protected")
    if not isinstance(prot, dict) or set(prot) - PROTECTED_KEYS:
        raise ValueError("protected must be an object with kinds, scopes and paths")
    for name, spec in (raw.get("properties") or {}).items():
        if not isinstance(spec, dict) or set(spec) - PROPERTY_KEYS:
            raise ValueError(f"property {name!r}: unknown keys")
    if not isinstance(raw.get("notes_default", False), bool):
        raise ValueError("notes_default must be true or false")
    if raw.get("type", "memory") not in ("memory", "repository"):
        raise ValueError("type must be memory or repository")
    paths = prot.get("paths", [])
    if not isinstance(paths, list) or not all(isinstance(x, str) and x for x in paths):
        raise ValueError("protected.paths must be a list of glob patterns")
    repo = raw.get("repository")
    if raw.get("type") == "repository":
        if not isinstance(repo, dict) or not isinstance(repo.get("repo"), str) or not REPO_RE.match(repo["repo"]):
            raise ValueError("a repository floor needs repository.repo as owner/name")
    if repo is not None:
        if not isinstance(repo, dict) or set(repo) - REPOSITORY_KEYS:
            raise ValueError("repository must be an object with repo, base and provider")
        if repo.get("provider", "github") != "github":
            raise ValueError("repository.provider must be github")
        if "base" in repo and (not isinstance(repo["base"], str) or not repo["base"]):
            raise ValueError("repository.base must be a branch name")


@dataclass
class PropertySpec:
    single: bool = False
    evidence: list[dict[str, Any]] = field(default_factory=list)
    url_hosts: list[str] = field(default_factory=list)
    git_branches: list[str] = field(default_factory=lambda: ["main"])


@dataclass
class FloorSchema:
    floor: str
    properties: dict[str, PropertySpec]
    protected_kinds: set[str]
    protected_scopes: set[str]
    limits: dict[str, int]
    conditional_expiry_days: int = 14
    held_expiry_hours: int = 72
    budget_per_runtime_per_day: int = 200
    type: str = "memory"
    protected_paths: list[str] = field(default_factory=list)
    repository: dict[str, Any] | None = None
    notes_default: bool = False  # does `ask` show unverified claims when the caller does not say

    @classmethod
    def load(cls, path: str | Path) -> "FloorSchema":
        raw = json.loads(Path(path).read_text())
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FloorSchema":
        check_floor_rules(raw)
        props = {
            name: PropertySpec(
                single=bool(spec.get("single", False)),
                evidence=list(spec.get("evidence", [])),
                url_hosts=list(spec.get("url_hosts", [])),
                git_branches=list(spec.get("git_branches", ["main"])),
            )
            for name, spec in raw.get("properties", {}).items()
        }
        prot = raw.get("protected", {})
        return cls(
            floor=raw["floor"],
            properties=props,
            protected_kinds=set(prot.get("kinds", [])),
            protected_scopes=set(prot.get("scopes", [])),
            limits=dict(raw.get("limits", {"default": 2000})),
            conditional_expiry_days=int(raw.get("conditional_expiry_days", 14)),
            held_expiry_hours=int(raw.get("held_expiry_hours", 72)),
            budget_per_runtime_per_day=int(raw.get("budget_per_runtime_per_day", 200)),
            type=str(raw.get("type", "memory")),
            protected_paths=list(prot.get("paths", [])),
            repository=dict(raw["repository"]) if raw.get("repository") else None,
            notes_default=raw.get("notes_default", False),
        )

    def protected_path_hits(self, paths: list[str]) -> list[tuple[str, str]]:
        """(path, pattern) for every changed path that a protected pattern matches."""
        rx = [(p, glob_regex(p)) for p in self.protected_paths]
        hits = []
        for path in paths:
            for pattern, r in rx:
                if r.match(path):
                    hits.append((path, pattern))
                    break
        return hits

    def spec_for(self, about: str) -> PropertySpec | None:
        if about in self.properties:
            return self.properties[about]
        for pattern, spec in self.properties.items():
            if any(ch in pattern for ch in "*?[") and fnmatchcase(about, pattern):
                return spec
        return None

    def evidence_allowed(self, about: str, ev: dict[str, Any]) -> bool:
        """Is this evidence item from a source the property names?"""
        spec = self.spec_for(about)
        if spec is None:
            return False
        etype = ev.get("type")
        if etype == "url":
            from urllib.parse import urlsplit

            host = (urlsplit(str(ev.get("url", ""))).hostname or "").lower()
            return any(fnmatchcase(host, h) for h in spec.url_hosts)
        for allowed in spec.evidence:
            if allowed.get("type") != etype:
                continue
            if all(allowed.get(f) == ev.get(f) for f in FIXED_FIELDS.get(etype, ()) if f in allowed):
                return True
        return False

    def limit_for(self, kind: str) -> int:
        return int(self.limits.get(kind, self.limits.get("default", 2000)))
