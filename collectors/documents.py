"""Parsing of untrusted JSON with limits on size and nesting."""

from __future__ import annotations

import json
import re
from typing import Any

MAX_BYTES = 25 * 1024 * 1024
MAX_DEPTH = 60

# Possessive, and an unterminated string runs to the end: the scan stays linear for any input.
_TOKENS = re.compile(rb'"(?:[^"\\]|\\.)*+(?:"|\Z)|[\[{]|[\]}]', re.DOTALL)


class DocumentError(ValueError):
    """The input is not acceptable. The message is safe to show to the user."""


def _reject_constant(name: str) -> Any:
    raise DocumentError(f"{name} is not valid JSON")


def load_json(raw: bytes, *, max_bytes: int = MAX_BYTES, max_depth: int = MAX_DEPTH) -> Any:
    if len(raw) > max_bytes:
        raise DocumentError(f"the file is larger than {max_bytes // (1024 * 1024)} MiB")
    if b"\\u0000" in raw or b"\x00" in raw:
        raise DocumentError("the file contains null characters")  # PostgreSQL cannot store them
    depth = 0
    # Nesting is measured before parsing, so that a hostile file cannot exhaust the stack.
    for token in _TOKENS.finditer(raw):
        first = token.group()[:1]
        if first in b"[{":
            depth += 1
            if depth > max_depth:
                raise DocumentError(f"the file is nested deeper than {max_depth} levels")
        elif first in b"]}":
            depth -= 1
    try:
        document = json.loads(raw.decode("utf-8-sig"), parse_constant=_reject_constant)
        if b"\\ud" in raw.lower():  # half of a surrogate pair is no character and cannot be stored
            json.dumps(document, ensure_ascii=False).encode()
        return document
    except DocumentError:
        raise
    except (ValueError, RecursionError) as error:
        raise DocumentError(f"the file is not valid JSON: {error}") from error
