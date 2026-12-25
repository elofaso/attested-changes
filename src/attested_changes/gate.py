"""Execution gate: admits only the next unexecuted step of an approved plan."""

import threading
from collections.abc import Callable
from dataclasses import dataclass, fields
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from .canonical import canonical_json, sha256_hex
from .hashing import call_digest, plan_hash, step_digest
from .lease import Lease
from .plan import Plan, Step


class RefusalCode(StrEnum):
    NO_LEASE = "NO_LEASE"
    LEASE_EXPIRED = "LEASE_EXPIRED"
    LEASE_NOT_YET_VALID = "LEASE_NOT_YET_VALID"
    LEASE_PLAN_MISMATCH = "LEASE_PLAN_MISMATCH"
    LEASE_SESSION_MISMATCH = "LEASE_SESSION_MISMATCH"
    STEP_MISMATCH = "STEP_MISMATCH"
    PLAN_COMPLETE = "PLAN_COMPLETE"
    GATE_SEALED = "GATE_SEALED"
    PLUGIN_MISCONFIGURED = "PLUGIN_MISCONFIGURED"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"


class GateError(ValueError):
    """The gate cannot be built; ``code`` says why."""

    def __init__(self, message: str, code: RefusalCode = RefusalCode.LEASE_PLAN_MISMATCH) -> None:
        super().__init__(message)
        self.code = code


class DecisionError(ValueError):
    """A serialized decision is malformed; the message names the offending field."""


@dataclass(frozen=True)
class Decision:
    """Outcome of one call.

    ``step_index``, ``step_id`` and ``expected_digest`` are set only when the call
    was compared with a step. ``observed_digest`` is empty if the call could not
    be serialized.
    """

    allowed: bool
    code: RefusalCode | None
    step_index: int | None
    step_id: str | None
    expected_digest: str | None
    observed_digest: str
    message: str

    def to_dict(self) -> dict:
        d = {f.name: getattr(self, f.name) for f in fields(self)}
        d["code"] = None if self.code is None else self.code.value
        return d

    @classmethod
    def from_dict(cls, d: Any) -> "Decision":
        """Refuse unknown or missing keys, wrong types and a contradiction.

        An allow carries no code and a refusal always carries one, so a damaged
        reply cannot be read as an allow.
        """
        if type(d) is not dict:
            raise DecisionError("decision: must be an object")
        names = tuple(f.name for f in fields(cls))
        if sorted(d) != sorted(names):
            raise DecisionError(f"decision: must hold exactly the keys {', '.join(names)}")
        if type(d["allowed"]) is not bool:
            raise DecisionError("allowed: must be a boolean")
        for name in ("observed_digest", "message"):
            if type(d[name]) is not str:
                raise DecisionError(f"{name}: must be a string")
        for name, kind in (("step_index", int), ("step_id", str), ("expected_digest", str)):
            if d[name] is not None and type(d[name]) is not kind:
                raise DecisionError(f"{name}: must be null or {kind.__name__}")
        code = d["code"]
        if code is not None:
            if type(code) is not str or code not in RefusalCode:
                raise DecisionError("code: unknown refusal code")
            code = RefusalCode(code)
        if d["allowed"] != (code is None):
            raise DecisionError("code: must be null exactly when allowed is true")
        return cls(**{**d, "code": code})


def utc_now() -> datetime:
    return datetime.now(UTC)


def _refusal(code: RefusalCode, observed: str, message: str) -> Decision:
    return Decision(False, code, None, None, None, observed, message)


def admit_without_lease(tool: str, args: dict) -> Decision:
    """Always refuses with ``NO_LEASE``.

    With no plan to bind to, ``observed_digest`` covers only the tool and args.
    """
    message = "no lease presented"
    try:
        observed = sha256_hex(canonical_json({"tool": tool, "args": args}))
    except Exception as exc:  # fail closed: still a refusal
        observed = ""
        message = f"{message}; call could not be serialized: {type(exc).__name__}: {exc}"
    return _refusal(RefusalCode.NO_LEASE, observed, message)


class ExecutionGate:
    """Holds the cursor over one plan under one lease and one session.

    A refusal neither advances the cursor nor seals the gate; the caller decides
    whether to stop, by calling ``seal``. An error from ``clock`` propagates, so
    the call is not admitted and no ledger entry is made.
    """

    def __init__(
        self,
        plan: Plan,
        lease: Lease,
        session_id: str,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        """Refuses (``GateError``) a lease issued for another plan hash or ticket."""
        # Private snapshot: later edits to the caller's arg dicts change nothing here.
        snapshot = Plan.from_dict(plan.to_dict())
        digest = plan_hash(snapshot)
        if lease.plan_hash != digest:
            raise GateError("lease.plan_hash does not match the plan")
        if lease.ticket != snapshot.ticket:
            raise GateError("lease.ticket does not match the plan")
        self.plan_hash = digest
        self._steps = snapshot.steps
        self._expected = tuple(step_digest(digest, i, s) for i, s in enumerate(snapshot.steps))
        self._lease = lease
        self._session_id = session_id
        self._clock = clock
        self._cursor = 0
        self._sealed = False
        self._ledger: list[tuple[datetime, Decision]] = []
        # Makes check-and-advance atomic, so concurrent calls cannot reuse a step.
        self._lock = threading.Lock()

    def admit(self, tool: str, args: dict, session_id: str) -> Decision:
        """Admit the call only if it is the next step; record the decision either way.

        Refusals, in order: wrong session (the caller, the gate and the lease
        must all agree), lease not yet valid or expired, gate sealed, plan
        complete, call differs from the next step (including args that cannot
        be serialized).
        """
        with self._lock:
            now = self._clock()
            decision = self._decide(tool, args, session_id, now)
            self._ledger.append((now, decision))
            if decision.allowed:
                self._cursor += 1
            return decision

    def _decide(self, tool: str, args: dict, session_id: str, now: datetime) -> Decision:
        index = self._cursor
        error = ""
        try:
            observed = call_digest(self.plan_hash, index, tool, args)
        except Exception as exc:  # fail closed: an undigestable call never matches
            observed = ""
            error = f"{type(exc).__name__}: {exc}"

        if not (session_id == self._session_id == self._lease.session_id):
            return _refusal(
                RefusalCode.LEASE_SESSION_MISMATCH, observed, "session does not match the lease"
            )
        if not self._lease.is_valid_at(now):
            if now < self._lease.issued_at:
                return _refusal(
                    RefusalCode.LEASE_NOT_YET_VALID, observed, "lease is not yet valid"
                )
            return _refusal(RefusalCode.LEASE_EXPIRED, observed, "lease has expired")
        if self._sealed:
            return _refusal(RefusalCode.GATE_SEALED, observed, "gate is sealed")
        if self.is_complete:
            return _refusal(RefusalCode.PLAN_COMPLETE, observed, "every step has been executed")

        step, expected = self._steps[index], self._expected[index]
        if error or observed != expected:
            message = f"call does not match step {step.id!r}"
            if error:
                message = f"{message}; call could not be serialized: {error}"
            return Decision(
                False, RefusalCode.STEP_MISMATCH, index, step.id, expected, observed, message
            )
        return Decision(True, None, index, step.id, expected, observed, f"admitted {step.id!r}")

    def seal(self) -> None:
        """Refuse every later call with ``GATE_SEALED``; cannot be undone."""
        with self._lock:
            self._sealed = True

    @property
    def is_complete(self) -> bool:
        return self._cursor == len(self._steps)

    @property
    def remaining(self) -> tuple[Step, ...]:
        """Copies of the steps not yet executed."""
        return tuple(Step(s.id, s.tool, s.args) for s in self._steps[self._cursor :])

    @property
    def ledger(self) -> tuple[tuple[datetime, Decision], ...]:
        return tuple(self._ledger)
