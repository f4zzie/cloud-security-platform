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
        found = self._find(key)
        if found is not None:
            return found
        return Missing.ABSENT if key.startswith(self._prefixes) else Missing.UNKNOWN

    def merged(self, other: Context) -> Context:
        """Return a new context where ``other`` wins on conflicts."""
        return _Merged(self, other)

    def _find(self, key: str) -> tuple[str, ...] | Missing | None:
        """The value or explicit absence of a lower-case key, without the prefixes."""
        if key in self._values:
            return self._values[key]
        return Missing.ABSENT if key in self._absent else None


class _Merged(Context):
    """Two contexts, looked up when a condition asks: most requests never look at one."""

    def __init__(self, base: Context, other: Context) -> None:
        self._layers = (other, base)
        self._prefixes = tuple(dict.fromkeys(base._prefixes + other._prefixes))

    def _find(self, key: str) -> tuple[str, ...] | Missing | None:
        for layer in self._layers:
            if (found := layer._find(key)) is not None:
                return found
        return None
