"""Lease service: issues a lease for a signed approval and holds its cursor (I1).

Enforced: a lease exists only for a valid, unexpired, unused approval of a
registered plan with at least one check, whose ticket is approved and in its
window; one gate per lease, so a step is consumed once however many callers ask;
an admitted call is on disk in the evidence log before it is allowed (I3);
credentials are minted only while issuing a lease; a verdict is accepted only if
signed by the verifier's key, which differs from the other two; a lease's log is
served, and a verdict accepted over it, only while it is what this process wrote;
no lease is issued while the service log is not what this process wrote or
opened.

Not enforced (docs/m3-notes.md, docs/m4-notes.md):

* Leases are held in memory in one process. A restart forgets them, and they
  then never get a verdict. Used approvals are read back from the evidence logs;
  deleting a log, or starting on another directory, frees its approval again.
* Neither the methods nor ``leaseservice_http`` authenticate the caller. A lease
  id is all it takes to revoke or to read the evidence, approval token included;
  with the session id, to consume steps and to file the report.
* The ticket is read at issue only, not on each call.
* A restart forgets each log's head, so a service log rewritten while the service
  was stopped is accepted.
* Issue does not test that the service log can be written. A refusal that cannot
  be recorded still refuses, and is reported as an ERROR to the module's logger.
* Credentials go to whoever called ``issue``. Used directly against the target
  they are bounded by the session policy only, not by the steps or their order.
* Revoking seals the gate; it cannot recall credentials. STS grants at least 900
  seconds, so credentials outlive a shorter lease.
"""

import logging
import math
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from .approval import scope_ids, verify_approval
from .canonical import canonical_json, sha256_hex
from .checks import Verdict, compile_select
from .credentials.aws_sts import (
    MAX_DURATION,
    MIN_DURATION,
    Credentials,
    MintError,
    StsMinter,
)
from .credentials.scope import session_name, session_policy
from .enforcer import AdmitEvent, CompleteEvent, PlanRegistry
from .evidence import Entry, EvidenceLog, EvidenceStore
from .gate import Decision, ExecutionGate, RefusalCode, admit_without_lease, utc_now
from .hashing import plan_hash
from .lease import Lease
from .signing import Signer, Verifier
from .tickets import TicketReader, TicketRecord

_LOG = logging.getLogger(__name__)
# Allowance for an approver's clock running ahead of the service's.
_CLOCK_SKEW = timedelta(seconds=60)
_OUTCOMES = ("returned", "error")
_MAX_REPORT = 4 * 1024
# Caller-chosen text in the log for a refused call or issue is cut to this.
_MAX_LOGGED = 256
# Ends after which the gate already refuses, with a more useful code than sealed.
_UNSEALED_ENDS = ("completed", "expired")


def _logged(value: Any, limit: int | None = None) -> str:
    """Any caller's value as text that can always be written."""
    return str(value).encode("utf-8", "backslashreplace").decode("utf-8")[:limit]


def _signature(token: str) -> str:
    """Identifies an approval: a signature has one spelling (see ``signing``)."""
    return token.partition(".")[2]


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
    NO_CHECKS = "NO_CHECKS"
    UNCHECKABLE_PLAN = "UNCHECKABLE_PLAN"
    TICKET_UNAVAILABLE = "TICKET_UNAVAILABLE"
    TICKET_NOT_APPROVED = "TICKET_NOT_APPROVED"
    TICKET_OUTSIDE_WINDOW = "TICKET_OUTSIDE_WINDOW"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"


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

    ``token`` is the lease signed with the service's key. The verifier checks the
    copy in the evidence log; ``admit`` takes the lease id, not the token.
    """

    lease: Lease
    token: str
    credentials: dict[str, Credentials]


@dataclass
class _Entry:
    gate: ExecutionGate
    lease: Lease
    log: EvidenceLog
    # Admitted calls still awaiting completion, by step index.
    pending: dict[int, tuple[Decision, str, str]] = field(default_factory=dict)
    ended: str | None = None
    ended_at: datetime | None = None
    verdict: str | None = None
    reported: bool = False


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
        evidence: EvidenceStore,
        tickets: TicketReader,
        verdict_verifier: Verifier,
        check_tools: frozenset[str],
        max_ttl: timedelta = timedelta(hours=1),
        approval_max_age: timedelta = timedelta(hours=24),
    ) -> None:
        """Refuses (``ValueError``) a key used for two of approval, lease and verdict.

        Refuses (``EvidenceError``) a lease log that does not show which approval
        it used.
        """
        keys = (verifier, Verifier.from_signer(signer), verdict_verifier)
        if len({key.public_pem() for key in keys}) != len(keys):
            raise ValueError("approval, service and verdict keys must all differ")
        self._evidence = evidence
        self._tickets = tickets
        self._verdicts = verdict_verifier
        self._check_tools = frozenset(check_tools)
        self._registry = registry
        self._verifier = verifier
        self._signer = signer
        self._minter = minter
        self._clock = clock
        self._max_ttl = max_ttl
        self._approval_max_age = approval_max_age
        self._entries: dict[str, _Entry] = {}
        self._used_approvals = {_signature(t) for t in evidence.used_approvals()}
        self._events: list[AdmitEvent | CompleteEvent] = []
        self._lock = threading.Lock()

    def issue(self, approval_token: str, session_id: str, ttl: timedelta) -> IssuedLease:
        """Issue one lease for one approval, or raise ``LeaseIssueError``.

        Refuses, before reading the approval, a service log that is not what this
        service wrote or opened (``EVIDENCE_UNAVAILABLE``). Then: a token that is
        not a valid approval, is dated in the future or names another ticket than
        its plan (``BAD_APPROVAL``); an old approval; an unregistered plan; a ttl
        that is not positive or an empty session id (``BAD_REQUEST``) or is over
        ``max_ttl``; a plan with no checks, or with a check that could not be run;
        a ticket that cannot be read, is not ``approved`` or whose window does not
        hold the whole lease; a used approval; scope ids other than the plan's;
        scopes with no minter; a failed mint; an evidence log that cannot be
        written. A refusal stores no lease, leaves the approval unused and is
        logged if it can be.
        """
        try:
            return self._issue(approval_token, session_id, ttl)
        except LeaseIssueError as exc:
            self._log_service(
                "issue_refused",
                {
                    "code": str(exc.code),
                    "message": _logged(exc, _MAX_LOGGED),
                    "session_id": _logged(session_id, _MAX_LOGGED),
                },
            )
            raise

    def _issue(self, approval_token: str, session_id: str, ttl: timedelta) -> IssuedLease:
        try:
            self._evidence.service.read_unchanged()
        except Exception as exc:  # fail closed: a refusal could not be recorded
            raise LeaseIssueError(
                IssueCode.EVIDENCE_UNAVAILABLE, f"service log: {type(exc).__name__}: {exc}"
            ) from exc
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
        self._require_checkable(plan)
        self._require_ticket(plan.ticket, now, now + ttl)

        # Reserve the approval before minting, so two requests cannot both use it.
        signature = _signature(approval_token)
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
            try:
                log = self._evidence.create(lease.lease_id)
                data = {
                    "plan": plan.to_dict(),
                    "approval_token": approval_token,
                    "lease_token": token,
                }
                log.append("issued", data, now)
            except Exception as exc:  # fail closed
                raise LeaseIssueError(
                    IssueCode.EVIDENCE_UNAVAILABLE, f"evidence log: {type(exc).__name__}: {exc}"
                ) from exc
            try:
                credentials = self._mint(plan, lease, ttl)
            except BaseException:
                try:
                    log.append("ended", {"reason": "mint_failed"}, self._now())
                except Exception:
                    pass  # the refusal stands; no caller ever learns of this lease
                raise
            with self._lock:
                self._entries[lease.lease_id] = _Entry(gate, lease, log)
            issued = True
            return IssuedLease(lease, token, credentials)
        finally:
            if not issued:
                with self._lock:
                    self._used_approvals.discard(signature)

    def _require_checkable(self, plan: Any) -> None:
        if not plan.checks:
            raise LeaseIssueError(IssueCode.NO_CHECKS, "the plan declares no checks")
        for check in plan.checks:
            if check.tool not in self._check_tools:
                raise LeaseIssueError(
                    IssueCode.UNCHECKABLE_PLAN, f"check {check.id!r}: the verifier cannot read it"
                )
            try:
                compile_select(check.select)
            except ValueError as exc:
                raise LeaseIssueError(
                    IssueCode.UNCHECKABLE_PLAN, f"check {check.id!r}: {exc}"
                ) from exc

    def _require_ticket(self, ticket: str, start: datetime, end: datetime) -> None:
        try:
            record = self._tickets.get(ticket)
            if type(record) is not TicketRecord or record.id != ticket:
                raise ValueError("not the ticket's record")
        except Exception as exc:  # fail closed
            raise LeaseIssueError(
                IssueCode.TICKET_UNAVAILABLE, f"ticket {ticket}: {type(exc).__name__}: {exc}"
            ) from exc
        if record.status != "approved":
            raise LeaseIssueError(
                IssueCode.TICKET_NOT_APPROVED, f"ticket {ticket}: status is not 'approved'"
            )
        if not (record.window_start <= start and end <= record.window_end):
            raise LeaseIssueError(
                IssueCode.TICKET_OUTSIDE_WINDOW,
                f"ticket {ticket}: the lease does not fit inside the change window",
            )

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

        Refuses an unknown lease (``NO_LEASE``), everything
        ``ExecutionGate.admit`` refuses, and a call that cannot be logged
        (``EVIDENCE_UNAVAILABLE``, which also ends the lease and leaves the step
        consumed). An allow is returned only after it is on disk. An error while
        deciding is a refusal.
        """
        with self._lock:
            entry = None
            try:
                entry = self._entries.get(lease_id)
                if entry is None:
                    decision = replace(admit_without_lease(tool, args), message="unknown lease")
                else:
                    decision = entry.gate.admit(tool, args, session_id)
                    if decision.allowed and entry.ended is not None:
                        # Only reachable if the clock went back after expiry.
                        decision = replace(
                            decision,
                            allowed=False,
                            code=RefusalCode.GATE_SEALED,
                            message="the lease has ended",
                        )
            except Exception as exc:  # fail closed
                decision = replace(
                    admit_without_lease(tool, args),
                    code=RefusalCode.NO_LEASE,
                    message=f"{type(exc).__name__}: {exc}",
                )
            decision = self._log_admit(entry, lease_id, session_id, tool, decision, request_id)
            if decision.allowed:
                entry.pending[decision.step_index] = (decision, request_id, tool)
            self._events.append(
                AdmitEvent(self._now(), request_id, tool, lease_id, session_id, decision)
            )
            return decision

    def complete(self, lease_id: str, decision: Decision, outcome: str) -> None:
        """Record that an admitted call came back. Not verification (see ``verifier``).

        Refuses (``LeaseServiceError``) an outcome other than ``returned`` or
        ``error``, and a decision this lease did not admit or already completed.
        If it cannot be logged the lease ends and this raises.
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
            data = {
                "request_id": _logged(request_id),
                "tool": _logged(tool),
                "step_index": decision.step_index,
                "step_id": decision.step_id,
                "outcome": outcome,
            }
            self._append(entry, "complete", data)
            self._events.append(
                CompleteEvent(
                    self._now(),
                    request_id,
                    tool,
                    outcome,
                    lease_id,
                    decision.step_index,
                    decision.step_id,
                )
            )
            if outcome == "error":
                self._end(entry, "step_error")
            elif entry.gate.is_complete and not entry.pending:
                self._end(entry, "completed")

    def revoke(self, lease_id: str) -> None:
        """Seal the lease's gate. Refuses an unknown lease (``LeaseServiceError``).

        Credentials already minted stay valid until they expire.
        """
        with self._lock:
            entry = self._find(lease_id)
            entry.gate.seal()
            self._end(entry, "revoked")

    def report(self, lease_id: str, session_id: str, text: str) -> None:
        """Store the agent's own account, once. The verifier never reads it.

        Refuses (``LeaseServiceError``) an unknown lease, another session, a
        second report and text that is not UTF-8 of at most 4 KiB.
        """
        try:
            size = len(text.encode("utf-8")) if type(text) is str else None
        except UnicodeError:
            size = None
        if size is None or size > _MAX_REPORT:
            raise LeaseServiceError("text: must be UTF-8 of at most 4096 bytes", "BAD_REQUEST")
        with self._lock:
            entry = self._find(lease_id)
            if session_id != entry.lease.session_id:
                raise LeaseServiceError("session does not match the lease", "SESSION_MISMATCH")
            if entry.reported:
                raise LeaseServiceError("the lease already has a report", "REPORT_EXISTS")
            self._append(entry, "agent_report", {"text": text})
            entry.reported = True

    def ended_leases(self) -> list[str]:
        """Ids of ended leases with no verdict yet, oldest end first."""
        with self._lock:
            for entry in self._entries.values():
                self._expire(entry)
            found = [e for e in self._entries.values() if e.ended and e.verdict is None]
            return [e.lease.lease_id for e in sorted(found, key=lambda e: e.ended_at)]

    def evidence(self, lease_id: str) -> tuple[Entry, ...]:
        """The lease's log from disk.

        Refuses (``LeaseServiceError``) an unknown lease, and a log that is not
        what this service wrote (``EVIDENCE_UNAVAILABLE``).
        """
        with self._lock:
            return self._read(self._find(lease_id))

    def status(self, lease_id: str) -> dict:
        """``{state, reason, verdict}``; ``not verified`` until a verdict is accepted."""
        with self._lock:
            entry = self._find(lease_id)
            return {
                "state": "active" if entry.ended is None else "ended",
                "reason": entry.ended,
                "verdict": entry.verdict or "not verified",
            }

    def submit_verdict(self, lease_id: str, token: str, outputs: dict | None = None) -> None:
        """Log the verifier's verdict for an ended lease, once.

        Refuses (``LeaseServiceError``) a token not signed by the verdict key,
        one for another lease, plan or ticket, a lease that has not ended or
        already has a verdict, a log that is not what this service wrote, a
        ``log_head`` that is not in the log at
        ``log_count`` or does not cover the end, and outputs that differ from
        the signed digests. Entries after ``log_count`` are allowed, so that
        refused calls cannot keep a verdict out.
        """
        try:
            payload = self._verdicts.verify(token, "verdict")
        except Exception as exc:
            raise LeaseServiceError(f"verdict: {exc}", "BAD_VERDICT") from exc
        outputs = {} if outputs is None else outputs
        with self._lock:
            entry = self._find(lease_id)
            lease = entry.lease
            if (payload.get("lease_id"), payload.get("plan_hash"), payload.get("ticket")) != (
                lease.lease_id,
                lease.plan_hash,
                lease.ticket,
            ):
                raise LeaseServiceError("verdict: is for another lease", "BAD_VERDICT")
            if entry.ended is None:
                raise LeaseServiceError("the lease has not ended", "NOT_ENDED")
            if entry.verdict is not None:
                raise LeaseServiceError("the lease already has a verdict", "VERDICT_EXISTS")
            entries = self._read(entry)
            try:
                count = payload["log_count"]
                if type(count) is not int or not 1 <= count <= len(entries):
                    raise ValueError("log_count is outside the log")
                if entries[count - 1].hash != payload["log_head"]:
                    raise ValueError("log_head does not match the log")
                if not any(e.type == "ended" for e in entries[:count]):
                    raise ValueError("log_head does not cover the end of the lease")
                digests = {c["id"]: c["output_digest"] for c in payload["checks"]}
                for check_id, item in outputs.items():
                    if check_id not in digests or list(item) not in (["output"], ["omitted"]):
                        raise ValueError("outputs do not fit the verdict's checks")
                    if "output" in item:
                        if sha256_hex(canonical_json(item["output"])) != digests[check_id]:
                            raise ValueError("an output differs from its signed digest")
                verdict = Verdict(payload["verdict"])
            except Exception as exc:  # fail closed
                raise LeaseServiceError(f"verdict: {exc}", "BAD_VERDICT") from exc
            self._append(entry, "verdict", {"token": token, "outputs": outputs})
            entry.verdict = verdict.value

    @property
    def events(self) -> tuple[AdmitEvent | CompleteEvent, ...]:
        with self._lock:
            return tuple(self._events)

    # Everything below is called with the lock held, except ``_log_service``.

    def _find(self, lease_id: str) -> _Entry:
        entry = self._entries.get(lease_id)
        if entry is None:
            raise LeaseServiceError("unknown lease", "UNKNOWN_LEASE")
        self._expire(entry)
        return entry

    def _expire(self, entry: _Entry) -> None:
        if entry.ended is None and self._now() >= entry.lease.expires_at:
            self._end(entry, "expired", entry.lease.expires_at)

    def _end(self, entry: _Entry, reason: str, at: datetime | None = None) -> None:
        """A lease ends once. An end that cannot be logged can get no verdict."""
        if entry.ended is not None:
            return
        entry.ended, entry.ended_at = reason, at or self._now()
        if reason not in _UNSEALED_ENDS:
            entry.gate.seal()
        try:
            entry.log.append("ended", {"reason": reason}, self._now())
        except Exception:
            entry.ended = "evidence_failure"
            entry.gate.seal()

    def _append(self, entry: _Entry, type_: str, data: dict) -> None:
        """Append, or end the lease and raise."""
        try:
            entry.log.append(type_, data, self._now())
        except Exception as exc:
            self._end(entry, "evidence_failure")
            raise LeaseServiceError(
                f"evidence log: {type(exc).__name__}", "EVIDENCE_UNAVAILABLE"
            ) from exc

    def _read(self, entry: _Entry) -> tuple[Entry, ...]:
        try:
            return entry.log.read_unchanged()
        except Exception as exc:
            raise LeaseServiceError(f"evidence log: {exc}", "EVIDENCE_UNAVAILABLE") from exc

    def _log_admit(
        self,
        entry: _Entry | None,
        lease_id: str,
        session_id: str,
        tool: str,
        decision: Decision,
        request_id: str,
    ) -> Decision:
        """The decision to return: an allow only if it is on disk. Args are never written."""
        limit = None if decision.allowed else _MAX_LOGGED
        data = {
            "request_id": _logged(request_id, limit),
            "tool": _logged(tool, limit),
            "session_id": _logged(session_id, limit),
            "decision": {**decision.to_dict(), "message": _logged(decision.message, limit)},
        }
        if entry is None:
            self._log_service("unknown_lease", {**data, "lease_id": _logged(lease_id, limit)})
            return decision
        try:
            entry.log.append("admit", data, self._now())
        except Exception:  # fail closed
            if decision.allowed:
                decision = replace(
                    decision,
                    allowed=False,
                    code=RefusalCode.EVIDENCE_UNAVAILABLE,
                    message="the call could not be written to the evidence log",
                )
            self._end(entry, "evidence_failure")
        return decision

    def _log_service(self, type_: str, data: dict) -> None:
        """The call or issue is refused whether or not this is written; never raises.

        Nothing is added to a log that is not what this service wrote, so putting
        the file back lets it continue. An entry not written is lost, and reported
        as an ERROR with its type and the exception's class only.
        """
        try:
            self._evidence.service.read_unchanged()
            self._evidence.service.append(type_, data, self._now())
        except Exception as exc:
            _LOG.error("service log: %s entry not written: %s", type_, type(exc).__name__)

    def _now(self) -> datetime:
        """A broken clock must not lose the event."""
        try:
            return self._clock()
        except Exception:
            return utc_now()
