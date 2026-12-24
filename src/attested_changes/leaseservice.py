"""Lease service: issues a lease for a signed approval and holds its cursor (I1).

Enforced: a lease exists only for a valid, unexpired, unused approval of a
registered plan; one gate per lease, so a step is consumed once however many
callers ask; credentials are minted only while issuing a lease.

Not enforced, and accepted for M3:

* All state is in memory in one process. A restart forgets every lease, and also
  which approvals were used, so an unexpired approval can then be used again.
* Neither the methods nor ``leaseservice_http`` authenticate the caller. A lease
  id is all it takes to revoke; with the session id, to consume steps.
* Credentials go to whoever called ``issue``. Used directly against the target
  they are bounded by the session policy only, not by the steps or their order.
* Revoking seals the gate; it cannot recall credentials. STS grants at least 900
  seconds, so credentials outlive a shorter lease.
"""

import math
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from .approval import scope_ids, verify_approval
from .credentials.aws_sts import (
    MAX_DURATION,
    MIN_DURATION,
    Credentials,
    MintError,
    StsMinter,
)
from .credentials.scope import session_name, session_policy
from .enforcer import AdmitEvent, CompleteEvent, PlanRegistry
from .gate import Decision, ExecutionGate, RefusalCode, admit_without_lease, utc_now
from .hashing import plan_hash
from .lease import Lease
from .signing import Signer, Verifier

# Allowance for an approver's clock running ahead of the service's.
_CLOCK_SKEW = timedelta(seconds=60)
_OUTCOMES = ("returned", "error")


class IssueCode(StrEnum):
    BAD_APPROVAL = "BAD_APPROVAL"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    UNKNOWN_PLAN = "UNKNOWN_PLAN"
    TTL_TOO_LONG = "TTL_TOO_LONG"
    APPROVAL_REUSED = "APPROVAL_REUSED"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"
    NO_MINTER = "NO_MINTER"
    MINT_FAILED = "MINT_FAILED"
    BAD_REQUEST = "BAD_REQUEST"


class LeaseServiceError(Exception):
    """The service refused or could not be used; ``code`` says why, if known."""

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


class LeaseIssueError(LeaseServiceError):
    """No lease was issued; ``code`` is an ``IssueCode``."""

    def __init__(self, code: IssueCode, message: str) -> None:
        super().__init__(message, code)


@dataclass(frozen=True)
class IssuedLease:
    """Returned once, at issue. The service does not keep the credentials.

    ``token`` is the lease signed with the service's key. Nothing in M3 asks for
    it back: ``admit`` takes the lease id.
    """

    lease: Lease
    token: str
    credentials: dict[str, Credentials]


@dataclass
class _Entry:
    gate: ExecutionGate
    # Admitted calls still awaiting completion, by step index.
    pending: dict[int, tuple[Decision, str, str]] = field(default_factory=dict)


class LeaseService:
    """Single process by design. One lock guards the maps, gates and events."""

    def __init__(
        self,
        registry: PlanRegistry,
        verifier: Verifier,
        signer: Signer,
        minter: StsMinter | None,
        clock: Callable[[], datetime] = utc_now,
        *,
        max_ttl: timedelta = timedelta(hours=1),
        approval_max_age: timedelta = timedelta(hours=24),
    ) -> None:
        self._registry = registry
        self._verifier = verifier
        self._signer = signer
        self._minter = minter
        self._clock = clock
        self._max_ttl = max_ttl
        self._approval_max_age = approval_max_age
        self._entries: dict[str, _Entry] = {}
        self._used_approvals: set[str] = set()
        self._events: list[AdmitEvent | CompleteEvent] = []
        self._lock = threading.Lock()

    def issue(self, approval_token: str, session_id: str, ttl: timedelta) -> IssuedLease:
        """Issue one lease for one approval, or raise ``LeaseIssueError``.

        Refuses: a token that is not a valid approval, is dated in the future or
        names another ticket than its plan (``BAD_APPROVAL``); an old approval;
        an unregistered plan; a ttl that is not positive or an empty session id
        (``BAD_REQUEST``) or is over ``max_ttl``; a used approval; scope ids
        other than the plan's; scopes with no minter; a failed mint. A refusal
        stores no lease and leaves the approval unused.
        """
        try:
            approval = verify_approval(approval_token, self._verifier)
        except Exception as exc:  # fail closed
            raise LeaseIssueError(
                IssueCode.BAD_APPROVAL, f"approval: {type(exc).__name__}: {exc}"
            ) from exc
        now = self._clock()
        if approval.approved_at > now + _CLOCK_SKEW:
            raise LeaseIssueError(IssueCode.BAD_APPROVAL, "approved_at: is in the future")
        if now - approval.approved_at > self._approval_max_age:
            raise LeaseIssueError(IssueCode.APPROVAL_EXPIRED, "approval is too old")
        plan = self._registry.get(approval.plan_hash)
        if plan is None or plan_hash(plan) != approval.plan_hash:
            raise LeaseIssueError(IssueCode.UNKNOWN_PLAN, "plan_hash: no such plan registered")
        if approval.ticket != plan.ticket:
            raise LeaseIssueError(IssueCode.BAD_APPROVAL, "ticket: does not match the plan")
        if type(session_id) is not str or not session_id:
            raise LeaseIssueError(IssueCode.BAD_REQUEST, "session_id: must be a non-empty string")
        if type(ttl) is not timedelta or ttl <= timedelta(0):
            raise LeaseIssueError(IssueCode.BAD_REQUEST, "ttl: must be positive")
        if ttl > self._max_ttl:
            raise LeaseIssueError(IssueCode.TTL_TOO_LONG, f"ttl: over {self._max_ttl}")

        # Reserve the approval before minting, so two requests cannot both use it.
        # The signature has one spelling (see ``signing``), so it identifies it.
        signature = approval_token.partition(".")[2]
        with self._lock:
            if signature in self._used_approvals:
                raise LeaseIssueError(IssueCode.APPROVAL_REUSED, "approval already used")
            self._used_approvals.add(signature)
        issued = False
        try:
            scope = scope_ids(plan)
            if approval.scope != scope:
                raise LeaseIssueError(IssueCode.SCOPE_MISMATCH, "scope: differs from the plan")
            lease = Lease(
                uuid.uuid4().hex,
                approval.plan_hash,
                plan.ticket,
                session_id,
                now,
                now + ttl,
                scope,
            )
            gate = ExecutionGate(plan, lease, session_id, self._clock)
            token = self._signer.sign("lease", lease.to_dict())
            credentials = self._mint(plan, lease, ttl)
            with self._lock:
                self._entries[lease.lease_id] = _Entry(gate)
            issued = True
            return IssuedLease(lease, token, credentials)
        finally:
            if not issued:
                with self._lock:
                    self._used_approvals.discard(signature)

    def _mint(self, plan: Any, lease: Lease, ttl: timedelta) -> dict[str, Credentials]:
        if not plan.credentials:
            return {}
        if self._minter is None:
            raise LeaseIssueError(IssueCode.NO_MINTER, "the plan declares scopes; no minter")
        duration = min(MAX_DURATION, max(MIN_DURATION, math.ceil(ttl.total_seconds())))
        name = session_name(lease.lease_id, lease.ticket)
        minted = {}
        for scope in plan.credentials:
            try:
                minted[scope.id] = self._minter.assume(
                    scope.role_arn, name, session_policy(scope), duration
                )
            except MintError as exc:
                raise LeaseIssueError(IssueCode.MINT_FAILED, f"scope {scope.id!r}: {exc}") from exc
            except Exception as exc:
                # The text of an unexpected error is not repeated: it may hold a secret.
                raise LeaseIssueError(
                    IssueCode.MINT_FAILED, f"scope {scope.id!r}: {type(exc).__name__}"
                ) from None
        return minted

    def admit(
        self, lease_id: str, session_id: str, tool: str, args: dict, request_id: str = ""
    ) -> Decision:
        """Decide one call against the lease's gate and record the decision.

        Refuses an unknown lease (``NO_LEASE``) and everything
        ``ExecutionGate.admit`` refuses. An error while deciding is a refusal.
        """
        with self._lock:
            try:
                entry = self._entries.get(lease_id)
                if entry is None:
                    decision = replace(admit_without_lease(tool, args), message="unknown lease")
                else:
                    decision = entry.gate.admit(tool, args, session_id)
                    if decision.allowed:
                        entry.pending[decision.step_index] = (decision, request_id, tool)
            except Exception as exc:  # fail closed
                decision = replace(
                    admit_without_lease(tool, args),
                    code=RefusalCode.NO_LEASE,
                    message=f"{type(exc).__name__}: {exc}",
                )
            self._events.append(
                AdmitEvent(self._now(), request_id, tool, lease_id, session_id, decision)
            )
            return decision

    def complete(self, lease_id: str, decision: Decision, outcome: str) -> None:
        """Record that an admitted call came back. Not verification (M4).

        Refuses (``LeaseServiceError``) an outcome other than ``returned`` or
        ``error``, and a decision this lease did not admit or already completed.
        """
        if outcome not in _OUTCOMES:
            raise LeaseServiceError("outcome: must be 'returned' or 'error'", "BAD_REQUEST")
        with self._lock:
            entry = self._entries.get(lease_id)
            pending = None if entry is None else entry.pending.get(decision.step_index)
            if pending is None or pending[0] != decision:
                raise LeaseServiceError(
                    "decision: not an admitted call awaiting completion", "UNKNOWN_DECISION"
                )
            del entry.pending[decision.step_index]
            _, request_id, tool = pending
            self._events.append(CompleteEvent(self._now(), request_id, tool, outcome))

    def revoke(self, lease_id: str) -> None:
        """Seal the lease's gate. Refuses an unknown lease (``LeaseServiceError``).

        Credentials already minted stay valid until they expire.
        """
        with self._lock:
            entry = self._entries.get(lease_id)
            if entry is None:
                raise LeaseServiceError("unknown lease", "UNKNOWN_LEASE")
            entry.gate.seal()

    @property
    def events(self) -> tuple[AdmitEvent | CompleteEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def _now(self) -> datetime:
        """A broken clock must not lose the event."""
        try:
            return self._clock()
        except Exception:
            return utc_now()
