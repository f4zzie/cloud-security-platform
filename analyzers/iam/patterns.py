"""Wildcard and ARN matching as IAM defines it."""

from __future__ import annotations

import re
from functools import cache, lru_cache

# Private-use characters stand in for literal wildcards that came out of a policy variable,
# so that a tag value of "*" cannot widen a pattern.
_ESCAPED = {"*": "\ue000", "?": "\ue001"}
_UNESCAPED = {v: k for k, v in _ESCAPED.items()}


def escape_wildcards(value: str) -> str:
    return "".join(_ESCAPED.get(c, c) for c in value)


def _literal(char: str) -> str:
    return re.escape(_UNESCAPED.get(char, char))


@lru_cache(maxsize=20_000)
def _glob_regex(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    parts = [".*" if c == "*" else "." if c == "?" else _literal(c) for c in pattern]
    return re.compile("".join(parts), re.DOTALL | (re.IGNORECASE if ignore_case else 0))


def glob_match(pattern: str, value: str, ignore_case: bool = False) -> bool:
    return _glob_regex(pattern, ignore_case).fullmatch(value) is not None


@lru_cache(maxsize=20_000)
def _resource_regex(pattern: str) -> re.Pattern[str]:
    """Compile a ``Resource`` pattern.

    AWS documents that wildcards work inside a colon-separated segment, and that a ``*``
    ending a segment may also expand across colon boundaries. Inside the sixth
    (resource) segment a wildcard matches any character, since object keys and log
    group names may contain colons.
    """
    if pattern == "*":
        return re.compile(".*", re.DOTALL)
    out: list[str] = []
    colons = 0
    for i, char in enumerate(pattern):
        if char == ":":
            colons += 1
            out.append(":")
        elif char == "*":
            ends_segment = i + 1 == len(pattern) or pattern[i + 1] == ":"
            out.append(".*" if ends_segment or colons >= 5 else "[^:]*")
        elif char == "?":
            out.append("." if colons >= 5 else "[^:]")
        else:
            out.append(_literal(char))
    return re.compile("".join(out), re.DOTALL)


def resource_match(pattern: str, arn: str) -> bool:
    return pattern == "*" or _resource_regex(pattern).fullmatch(arn) is not None


def action_match(pattern: str, action: str) -> bool:
    return glob_match(pattern, action, ignore_case=True)


def arn_like(pattern: str, arn: str) -> bool:
    """``ArnLike``/``ArnEquals``: each of the six components is matched separately."""
    left, right = pattern.split(":", 5), arn.split(":", 5)
    if len(left) != 6 or len(right) != 6:
        return False
    return all(glob_match(p, v) for p, v in zip(left, right, strict=True))


@lru_cache(maxsize=50_000)
def patterns_intersect(a: str, b: str) -> bool:
    """True when some string matches both glob patterns."""

    @cache
    def walk(i: int, j: int) -> bool:
        if i == len(a) and j == len(b):
            return True
        if i < len(a) and a[i] == "*":
            return walk(i + 1, j) or (j < len(b) and walk(i, j + 1))
        if j < len(b) and b[j] == "*":
            return walk(i, j + 1) or (i < len(a) and walk(i + 1, j))
        if i < len(a) and j < len(b) and (a[i] == b[j] or "?" in (a[i], b[j])):
            return walk(i + 1, j + 1)
        return False

    return walk(0, 0) if len(a) + len(b) < 800 else True
