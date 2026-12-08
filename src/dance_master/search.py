"""How `ask` matches a query against claims and threads.

Both sides go through the same steps, so they agree:

- ASCII letters are lower-cased; nothing else is folded.
- Text splits on anything that is not a letter or digit, so the subject
  `ops/deploy-day` gives `ops`, `deploy` and `day`. A subject (or file path)
  is also kept whole, so a query that names it matches it.
- A short list of stopwords is dropped.
- One plural ending goes: `ies` becomes `y`; otherwise a final `s` goes,
  unless it follows another `s`. Then `ing` or `ed` goes when at least three
  characters are left.

A query term matches a claim term when they are equal, when one is the `ie`
singular of the other's `ies` plural, or when the query term has at least
PREFIX_MIN characters and starts the claim term.
"""

from __future__ import annotations

import re

_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_RUN = re.compile(r"[^\W_]+")  # letters and digits
_EDGES = re.compile(r"^[\W_]+|[\W_]+$")
STOPWORDS = frozenset(
    "a an and are as at be by do does for from how in is it its of on or the this that to was "
    "what when where which who why with".split()
)
PREFIX_MIN = 4


def fold(text: str) -> str:
    """ASCII case folding only, so every implementation folds the same way."""
    return text.translate(_ASCII_LOWER)


def normalise(word: str) -> str:
    if len(word) > 4 and word.endswith("ies"):
        word = word[:-3] + "y"
    elif len(word) > 1 and word.endswith("s") and not word.endswith("ss"):
        word = word[:-1]
    for suffix in ("ing", "ed"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            return word[: -len(suffix)]
    return word


def terms(text: str) -> set[str]:
    """The normalised words of free text."""
    return {normalise(w) for w in _RUN.findall(fold(text)) if w not in STOPWORDS}


def subject_terms(subject: str) -> set[str]:
    """A subject's (or path's) words, plus the whole subject."""
    whole = fold(subject).strip()
    return terms(subject) | ({whole} if whole else set())


def query_terms(query: str) -> set[str]:
    """The query's words, plus each space-separated token that joins words
    with punctuation (such as `ops/deploy-day`), kept whole to match a subject."""
    out = terms(query)
    for token in fold(query).split():
        token = _EDGES.sub("", token)
        if token and not _RUN.fullmatch(token):
            out.add(token)
    return out


def _ie_plural(a: str, b: str) -> bool:
    """`movies` normalises to `movy` as `queries` does to `query`, but its
    singular is `movie`: a final `s` is always ignored, so these are one word."""
    return a.endswith("y") and b == a[:-1] + "ie"


def matches(q: str, t: str) -> bool:
    return q == t or (len(q) >= PREFIX_MIN and t.startswith(q)) or _ie_plural(q, t) or _ie_plural(t, q)


def hits(query: set[str], hay: set[str]) -> set[str]:
    """The query terms that match some term in `hay`."""
    return {q for q in query if any(matches(q, t) for t in hay)}
