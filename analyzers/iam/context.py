"""Request context with an explicit difference between *absent* and *unknown* keys."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import Enum


class Missing(Enum):
    ABSENT = "absent"  # the key is known not to be in the request
    UNKNOWN = "unknown"  # configuration data cannot tell


class Context:
    """Condition keys are case-insensitive, as in IAM.

    ``absent_prefixes`` lists families (``aws:principaltag/``) of which every member
    that has no value is known to be absent.
    """

    def __init__(
        self,
        values: Mapping[str, str | Iterable[str]] | None = None,
        absent: Iterable[str] = (),
        absent_prefixes: Iterable[str] = (),
    ) -> None:
        self._values: dict[str, tuple[str, ...]] = {}
        for key, value in (values or {}).items():
            self._values[key.lower()] = (value,) if isinstance(value, str) else tuple(value)
        self._absent = frozenset(k.lower() for k in absent)
        self._prefixes = tuple(p.lower() for p in absent_prefixes)

    def get(self, key: str) -> tuple[str, ...] | Missing:
        key = key.lower()
        if key in self._values:
            return self._values[key]
        if key in self._absent or key.startswith(self._prefixes):
            return Missing.ABSENT
        return Missing.UNKNOWN

    def merged(self, other: Context) -> Context:
        """Return a new context where ``other`` wins on conflicts."""
        result = Context()
        result._values = {
            **{k: v for k, v in self._values.items() if k not in other._absent},
            **other._values,
        }
        result._absent = (self._absent - other._values.keys()) | other._absent
        result._prefixes = tuple(dict.fromkeys(self._prefixes + other._prefixes))
        return result
