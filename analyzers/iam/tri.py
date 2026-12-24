"""Three-valued (Kleene) logic.

UNKNOWN is never silently resolved: ``and``/``or`` only collapse it when the
other operand decides the result on its own.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import Enum


class Tri(Enum):
    FALSE = 0
    UNKNOWN = 1
    TRUE = 2

    def __invert__(self) -> Tri:
        return self if self is Tri.UNKNOWN else Tri.FALSE if self is Tri.TRUE else Tri.TRUE

    def __and__(self, other: Tri) -> Tri:
        return self if self._value_ <= other._value_ else other

    def __or__(self, other: Tri) -> Tri:
        return self if self._value_ >= other._value_ else other

    def __bool__(self) -> bool:
        raise TypeError("Tri has no truth value; compare with Tri.TRUE, Tri.FALSE or Tri.UNKNOWN")

    @staticmethod
    def of(value: bool) -> Tri:
        return Tri.TRUE if value else Tri.FALSE


def all3(values: Iterable[Tri]) -> Tri:
    result = Tri.TRUE
    for value in values:
        result = result & value
    return result


def any3(values: Iterable[Tri]) -> Tri:
    result = Tri.FALSE
    for value in values:
        result = result | value
    return result
