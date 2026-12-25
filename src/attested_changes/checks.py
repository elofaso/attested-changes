"""Judging a check's output (decision F): JMESPath selects, a typed predicate decides.

Pure code. A result's message never quotes the output, because messages are
written to the ticket.

``equals`` compares canonical JSON, so ``1``, ``1.0``, ``true`` and ``"1"`` all
differ. ``contains`` is a list with an equal element, or a string with that
substring. ``count`` is a list of exactly that length. ``absent`` is null or an
empty list.

Not caught: JMESPath yields null for a path that is not there, so ``absent`` and
``equals null`` also pass when the path is misspelled. A filter with
``count: 0`` does not: over a misspelled list it yields null, which fails.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import jmespath

from .canonical import canonical_json, normalize_json, sha256_hex
from .plan import Check, Predicate


class CheckStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"


class Verdict(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class CheckResult:
    """``digest`` is of the selected value; None if nothing could be selected."""

    status: CheckStatus
    digest: str | None
    message: str


def compile_select(select: str) -> Any:
    """Raise ``ValueError`` on an expression that does not parse.

    An unknown function or a wrong argument is found only on evaluation.
    """
    try:
        return jmespath.compile(select)
    except Exception as exc:
        raise ValueError(f"select does not compile: {type(exc).__name__}") from exc


def _holds(expect: Predicate, value: Any) -> bool:
    if expect.op == "equals":
        return canonical_json(value) == canonical_json(expect.value)
    if expect.op == "contains":
        if type(value) is list:
            wanted = canonical_json(expect.value)
            return any(canonical_json(item) == wanted for item in value)
        return type(value) is str and type(expect.value) is str and expect.value in value
    if expect.op == "count":
        return type(value) is list and len(value) == expect.value
    if expect.op == "absent":
        return value is None or (type(value) is list and not value)
    raise ValueError("unknown predicate")


def evaluate(check: Check, output: Any) -> CheckResult:
    """``pass`` or ``fail``; ``error`` for anything that cannot be evaluated."""
    try:
        selected = compile_select(check.select).search(normalize_json(output))
        digest = sha256_hex(canonical_json(selected))
        holds = _holds(check.expect, selected)
    except Exception as exc:  # fail closed. The text of the error may quote the output.
        return CheckResult(CheckStatus.ERROR, None, f"evaluation failed: {type(exc).__name__}")
    if holds:
        return CheckResult(CheckStatus.PASS, digest, f"{check.expect.op} holds")
    return CheckResult(CheckStatus.FAIL, digest, f"{check.expect.op} does not hold")
