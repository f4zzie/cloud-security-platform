"""Three-valued evaluation of the IAM ``Condition`` element.

Semantics follow the IAM User Guide, "Condition operators" and "Single-valued vs.
multivalued context keys":

* operators and keys are ANDed; the values of one key are ORed (NORed when negated);
* a key absent from the request makes a condition false, or true when it is negated,
  has the ``IfExists`` suffix, or uses ``ForAllValues``;
* ``Null`` tests presence itself.

A key whose value the configuration cannot reveal yields ``Tri.UNKNOWN``.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from analyzers.iam.context import Context, Missing
from analyzers.iam.patterns import arn_like, escape_wildcards, glob_match
from analyzers.iam.tri import Tri

_VARIABLE = re.compile(r"\$\{([^}]*)\}")
_DEFAULT = re.compile(r"^\s*([^,]+?)\s*,\s*'([^']*)'\s*$")


@dataclass(frozen=True)
class ConditionResult:
    operator: str
    key: str
    values: tuple[str, ...]
    result: Tri
    actual: tuple[str, ...] | None = None
    note: str = ""

    def describe(self) -> str:
        return f"{self.operator} {self.key} [{', '.join(self.values)}]"


@dataclass(frozen=True)
class Substitution:
    """Result of expanding policy variables in a string."""

    text: str | None
    state: Tri  # TRUE: expanded, FALSE: a variable has no value, UNKNOWN: value not known
    missing: tuple[str, ...] = ()


def substitute(
    text: str, context: Context, enabled: bool, escape: Callable[[str], str] = str
) -> Substitution:
    """Expand ``${key}``, ``${key, 'default'}`` and the ``${*}``, ``${?}``, ``${$}`` escapes."""
    if not enabled or "${" not in text:
        return Substitution(text, Tri.TRUE)
    unknown: list[str] = []
    absent: list[str] = []

    def replace(match: re.Match[str]) -> str:
        body = match.group(1)
        if body in ("*", "?", "$"):
            return escape(body)
        default = None
        if parsed := _DEFAULT.match(body):
            body, default = parsed.group(1), parsed.group(2)
        value = context.get(body.strip())
        if value is Missing.UNKNOWN:
            unknown.append(body)
            return ""
        if value is Missing.ABSENT or len(value) != 1:
            if default is not None:
                return escape(default)
            absent.append(body)
            return ""
        return escape(value[0])

    expanded = _VARIABLE.sub(replace, text)
    if absent:
        return Substitution(None, Tri.FALSE, tuple(absent))
    if unknown:
        return Substitution(None, Tri.UNKNOWN, tuple(unknown))
    return Substitution(expanded, Tri.TRUE)


def _number(op: Callable[[Decimal, Decimal], bool]) -> Callable[[str, str], bool]:
    def compare(expected: str, actual: str) -> bool:
        try:
            return op(Decimal(actual), Decimal(expected))
        except InvalidOperation:
            return False

    return compare


def parse_date(text: str) -> datetime:
    if re.fullmatch(r"\d+(\.\d+)?", text) and len(text) != 4:
        return datetime.fromtimestamp(float(text), UTC)
    if re.fullmatch(r"\d{4}", text):
        text += "-01-01"
    elif re.fullmatch(r"\d{4}-\d{2}", text):
        text += "-01"
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _date(op: Callable[[datetime, datetime], bool]) -> Callable[[str, str], bool]:
    def compare(expected: str, actual: str) -> bool:
        try:
            return op(parse_date(actual), parse_date(expected))
        except (ValueError, OverflowError, OSError):
            return False

    return compare


def _ip(expected: str, actual: str) -> bool:
    try:
        network = ipaddress.ip_network(expected, strict=False)
        address = ipaddress.ip_network(actual, strict=False)
    except ValueError:
        return False
    if isinstance(network, ipaddress.IPv4Network) and isinstance(address, ipaddress.IPv4Network):
        return address.subnet_of(network)
    if isinstance(network, ipaddress.IPv6Network) and isinstance(address, ipaddress.IPv6Network):
        return address.subnet_of(network)
    return False


def _binary(expected: str, actual: str) -> bool:
    try:
        return base64.b64decode(expected, validate=True) == base64.b64decode(actual, validate=True)
    except (binascii.Error, ValueError):
        return False


def _bool(expected: str, actual: str) -> bool:
    return expected.lower() == actual.lower()


# name -> (match function, negated, supports policy variables, supports wildcards)
_OPERATORS: dict[str, tuple[Callable[[str, str], bool], bool, bool, bool]] = {
    "stringequals": (lambda e, a: e == a, False, True, False),
    "stringnotequals": (lambda e, a: e == a, True, True, False),
    "stringequalsignorecase": (lambda e, a: e.lower() == a.lower(), False, True, False),
    "stringnotequalsignorecase": (lambda e, a: e.lower() == a.lower(), True, True, False),
    "stringlike": (glob_match, False, True, True),
    "stringnotlike": (glob_match, True, True, True),
    "numericequals": (_number(lambda a, e: a == e), False, False, False),
    "numericnotequals": (_number(lambda a, e: a == e), True, False, False),
    "numericlessthan": (_number(lambda a, e: a < e), False, False, False),
    "numericlessthanequals": (_number(lambda a, e: a <= e), False, False, False),
    "numericgreaterthan": (_number(lambda a, e: a > e), False, False, False),
    "numericgreaterthanequals": (_number(lambda a, e: a >= e), False, False, False),
    "dateequals": (_date(lambda a, e: a == e), False, False, False),
    "datenotequals": (_date(lambda a, e: a == e), True, False, False),
    "datelessthan": (_date(lambda a, e: a < e), False, False, False),
    "datelessthanequals": (_date(lambda a, e: a <= e), False, False, False),
    "dategreaterthan": (_date(lambda a, e: a > e), False, False, False),
    "dategreaterthanequals": (_date(lambda a, e: a >= e), False, False, False),
    "bool": (_bool, False, True, False),
    "binaryequals": (_binary, False, False, False),
    "ipaddress": (_ip, False, False, False),
    "notipaddress": (_ip, True, False, False),
    "arnequals": (arn_like, False, True, True),
    "arnlike": (arn_like, False, True, True),
    "arnnotequals": (arn_like, True, True, True),
    "arnnotlike": (arn_like, True, True, True),
}


def _as_strings(value: Any) -> tuple[str, ...]:
    items = value if isinstance(value, list) else [value]
    return tuple(str(v).lower() if isinstance(v, bool) else str(v) for v in items)


def evaluate_condition(
    operator: str, key: str, raw_values: Any, context: Context, variables: bool = True
) -> ConditionResult:
    """Evaluate one operator/key pair."""
    values = _as_strings(raw_values)

    def outcome(result: Tri, actual: tuple[str, ...] | None = None, note: str = "") -> ConditionResult:
        return ConditionResult(operator, key, values, result, actual, note)

    name = operator.lower()
    qualifier = ""
    for prefix in ("forallvalues:", "foranyvalue:"):
        if name.startswith(prefix):
            qualifier, name = prefix[:-1], name[len(prefix) :]
    if_exists = name.endswith("ifexists")
    if if_exists:
        name = name[: -len("ifexists")]

    actual = context.get(key)

    if name == "null":
        if actual is Missing.UNKNOWN:
            return outcome(Tri.UNKNOWN, note=f"presence of {key} is not known")
        is_null = actual is Missing.ABSENT or len(actual) == 0
        return outcome(Tri.of(any((v.lower() == "true") == is_null for v in values)))

    if name not in _OPERATORS:
        return outcome(Tri.UNKNOWN, note=f"operator {operator} is not supported")
    match, negated, supports_variables, wildcards = _OPERATORS[name]

    if actual is Missing.UNKNOWN:
        return outcome(Tri.UNKNOWN, note=f"value of {key} is not known from configuration")
    if actual is Missing.ABSENT or len(actual) == 0:
        if if_exists or qualifier == "forallvalues":
            return outcome(Tri.TRUE, (), "key is absent")
        if qualifier == "foranyvalue":
            return outcome(Tri.FALSE, (), "key is absent")
        return outcome(Tri.of(negated), (), "key is absent")
    if len(actual) > 1 and not qualifier:
        # AWS requires a set operator here and documents no result without one.
        return outcome(Tri.UNKNOWN, actual, "multivalued key without a set operator")

    expected: list[str] = []
    unresolved: list[str] = []
    for value in values:
        sub = substitute(
            value, context, variables and supports_variables, escape_wildcards if wildcards else str
        )
        if sub.state is Tri.TRUE and sub.text is not None:
            expected.append(sub.text)
        elif sub.state is Tri.UNKNOWN:
            unresolved.extend(sub.missing)
        # A variable without a value is null: "there is no equal or like value".

    def matches(one: str) -> Tri:
        if any(match(e, one) for e in expected):
            return Tri.TRUE
        return Tri.UNKNOWN if unresolved else Tri.FALSE

    per_value = [~matches(a) if negated else matches(a) for a in actual]
    result = per_value[0]
    for item in per_value[1:]:
        result = (result | item) if qualifier == "foranyvalue" else (result & item)
    note = f"policy variable {', '.join(unresolved)} is not known" if result is Tri.UNKNOWN else ""
    return outcome(result, actual, note)


def evaluate_block(block: dict[str, Any], context: Context, variables: bool = True) -> list[ConditionResult]:
    """Evaluate a whole ``Condition`` element; the caller ANDs the results."""
    results: list[ConditionResult] = []
    for operator, keys in block.items():
        if not isinstance(keys, dict):
            results.append(ConditionResult(operator, "?", (), Tri.UNKNOWN, None, "malformed condition"))
            continue
        for key, values in keys.items():
            results.append(evaluate_condition(operator, key, values, context, variables))
    return results
