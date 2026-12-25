"""Gateway-independent enforcement: finds the gate for a call and records what happened.

There are two admitters. ``Enforcer`` keeps gate cursors and events in this process:
a restart, or a second process sharing the same leases, starts every plan from
its first step again, and this module does not refuse that. ``RemoteAdmitter``
holds no cursor; it asks the lease service, which holds one per lease (I1).
"""

import json
import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from .gate import (
    Decision,
    ExecutionGate,
    GateError,
    RefusalCode,
    admit_without_lease,
    utc_now,
)
from .hashing import plan_hash
from .lease import Lease
from .plan import Plan, PlanError

if TYPE_CHECKING:
    from .leaseservice_http import LeaseServiceClient

_LOG = logging.getLogger(__name__)
# Marks the older ``complete(ctx, result)`` form.
_OMITTED: Any = object()


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict:
    """Refuse a JSON object with a repeated key, which would silently keep the last."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise PlanError("duplicate key in JSON object")
    return result


class PlanRegistry:
    """Plans keyed by ``plan_hash``."""

    def __init__(self) -> None:
        self._plans: dict[str, Plan] = {}

    def add(self, plan: Plan) -> str:
        """Store a private copy of ``plan`` and return its hash."""
        snapshot = Plan.from_dict(plan.to_dict())
        digest = plan_hash(snapshot)
        self._plans[digest] = snapshot
        return digest

    def get(self, plan_hash: str) -> Plan | None:
        return self._plans.get(plan_hash)

    def load_dir(self, path: str | Path) -> None:
        """Load every ``*.json`` plan file in ``path``, all or none.

        Refuses a path that is not a directory (``NotADirectoryError``), and a
        file that cannot be read, is not valid JSON, repeats a key, fails plan
        validation or declares a ``plan_hash`` other than the computed one
        (``PlanError`` naming every such file).
        """
        directory = Path(path)
        if not directory.is_dir():
            raise NotADirectoryError(f"plans directory not found: {directory}")
        plans, errors = [], []
        for file in sorted(directory.glob("*.json")):
            try:
                data = json.loads(file.read_bytes(), object_pairs_hook=_unique_keys)
                declared = None
                if type(data) is dict and "plan_hash" in data:
                    declared = data.pop("plan_hash")
                    if type(declared) is not str:
                        raise PlanError("plan_hash: must be a string")
                plan = Plan.from_dict(data)
                if declared is not None and declared != plan_hash(plan):
                    raise PlanError("plan_hash: does not match the plan in this file")
            except (OSError, ValueError, RecursionError) as exc:
                errors.append(f"{file.name}: {exc}")
                continue
            plans.append(plan)
        if errors:
            raise PlanError("; ".join(errors))
        for plan in plans:
            self.add(plan)


class LeaseStore(Protocol):
    """Looks up leases that a caller has already verified (signing is M3)."""

    def get(self, lease_id: str) -> Lease | None: ...


class InMemoryLeaseStore:
    """A ``LeaseStore`` held in a dict."""

    def __init__(self) -> None:
        self._leases: dict[str, Lease] = {}

    def put(self, lease: Lease) -> None:
        self._leases[lease.lease_id] = lease

    def get(self, lease_id: str) -> Lease | None:
        return self._leases.get(lease_id)


@dataclass(frozen=True)
class CallContext:
    """One tool call as presented: who claims to make it, under which lease."""

    session_id: str
    lease_id: str | None
    tool: str
    args: dict
    request_id: str


@dataclass(frozen=True)
class AdmitEvent:
    """A pre-invoke decision."""

    time: datetime
    request_id: str
    tool: str
    lease_id: str | None
    session_id: str
    decision: Decision


@dataclass(frozen=True)
class CompleteEvent:
    """A call came back: ``outcome`` is ``returned`` or ``error``. Not verification."""

    time: datetime
    request_id: str
    tool: str
    outcome: str
    # Filled by the lease service, which knows which step came back.
    lease_id: str | None = None
    step_index: int | None = None
    step_id: str | None = None


@dataclass(frozen=True)
class _Entry:
    lease: Lease
    gate: ExecutionGate
    # Keeps events for one lease in the order the gate decided them.
    lock: threading.Lock


def outcome_of(result: Any) -> str:
    """``error`` for an exception or a result marked ``isError``, else ``returned``."""
    failed = isinstance(result, BaseException) or (
        isinstance(result, Mapping) and bool(result.get("isError"))
    )
    return "error" if failed else "returned"


class Admitter(Protocol):
    """What a gateway adapter needs: decide a call, then record that it came back.

    ``complete`` takes the ``Decision`` that admitted the call (None if there was
    none) and the call's result or the exception it raised.
    """

    def admit(self, ctx: CallContext) -> Decision: ...

    def complete(self, ctx: CallContext, decision: Decision | None, outcome: Any) -> None: ...

    def refuse(self, ctx: CallContext, code: RefusalCode, message: str) -> Decision: ...

    @property
    def events(self) -> tuple[AdmitEvent | CompleteEvent, ...]: ...


def _refuse(ctx: CallContext, code: RefusalCode, message: str) -> Decision:
    """A refusal made before any gate could judge the call."""
    return replace(admit_without_lease(ctx.tool, ctx.args), code=code, message=message)


class Enforcer:
    """Admits calls through one ``ExecutionGate`` per lease.

    Anything that goes wrong while deciding is a refusal, never an allow.
    """

    def __init__(
        self,
        registry: PlanRegistry,
        store: LeaseStore,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._registry = registry
        self._store = store
        self._clock = clock
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.Lock()
        self._events: list[AdmitEvent | CompleteEvent] = []
        self._events_lock = threading.Lock()

    def admit(self, ctx: CallContext) -> Decision:
        """Decide one call and record the decision.

        Refuses: no lease or an unknown one (``NO_LEASE``); a lease whose plan
        is not registered or does not match it, or that changed in the store
        after its gate was built (``LEASE_PLAN_MISMATCH``); and everything
        ``ExecutionGate.admit`` refuses. An exception is refused with its type
        in the message: ``LEASE_PLAN_MISMATCH`` while resolving the plan,
        ``NO_LEASE`` otherwise.
        """
        code = RefusalCode.NO_LEASE
        try:
            if not ctx.lease_id:
                return self._record(ctx, admit_without_lease(ctx.tool, ctx.args))
            lease = self._store.get(ctx.lease_id)
            if lease is None:
                return self._record(ctx, _refuse(ctx, code, "unknown lease"))
            code = RefusalCode.LEASE_PLAN_MISMATCH
            with self._lock:
                entry = self._entries.get(ctx.lease_id)
                if entry is None:
                    plan = self._registry.get(lease.plan_hash)
                    if plan is None:
                        return self._record(ctx, _refuse(ctx, code, "no plan registered for lease"))
                    # The lease's session, not the caller's, is what the gate binds to.
                    gate = ExecutionGate(plan, lease, lease.session_id, self._clock)
                    entry = self._entries[ctx.lease_id] = _Entry(lease, gate, threading.Lock())
            if lease != entry.lease:
                # Never rebuild the gate: that would make executed steps available again.
                return self._record(ctx, _refuse(ctx, code, "lease changed since first use"))
            code = RefusalCode.NO_LEASE
            with entry.lock:
                return self._record(ctx, entry.gate.admit(ctx.tool, ctx.args, ctx.session_id))
        except GateError as exc:
            return self._record(ctx, _refuse(ctx, exc.code, f"GateError: {exc}"))
        except Exception as exc:  # fail closed
            return self._record(ctx, _refuse(ctx, code, f"{type(exc).__name__}: {exc}"))

    def refuse(self, ctx: CallContext, code: RefusalCode, message: str) -> Decision:
        """Refuse a call for a reason of the caller's own, and record the refusal."""
        return self._record(ctx, _refuse(ctx, code, message))

    def complete(
        self, ctx: CallContext, decision: Decision | None, outcome: Any = _OMITTED
    ) -> None:
        """Record that a call came back. Checks nothing and refuses nothing (M4 verifies).

        The recorded outcome is ``error`` for an exception or a result marked
        ``isError``. ``complete(ctx, result)`` is also accepted; the decision is
        not used here.
        """
        result = decision if outcome is _OMITTED else outcome
        self._append(CompleteEvent(self._now(), ctx.request_id, ctx.tool, outcome_of(result)))

    @property
    def events(self) -> tuple[AdmitEvent | CompleteEvent, ...]:
        with self._events_lock:
            return tuple(self._events)

    def _now(self) -> datetime:
        """A broken clock must not lose the event."""
        try:
            return self._clock()
        except Exception:
            return utc_now()

    def _record(self, ctx: CallContext, decision: Decision) -> Decision:
        self._append(
            AdmitEvent(
                self._now(), ctx.request_id, ctx.tool, ctx.lease_id, ctx.session_id, decision
            )
        )
        return decision

    def _append(self, event: AdmitEvent | CompleteEvent) -> None:
        with self._events_lock:
            self._events.append(event)


class RemoteAdmitter:
    """Forwards ``admit`` and ``complete`` to the lease service, which holds the cursor.

    Fails closed: if the client raises for any reason, the call is refused with
    ``SERVICE_UNAVAILABLE``. A request that timed out may still have reached the
    service and consumed a step; nothing here retries it.

    ``events`` is only what passed through this object. The service's events are
    the record of what was admitted.
    """

    def __init__(
        self, client: "LeaseServiceClient", clock: Callable[[], datetime] = utc_now
    ) -> None:
        self._client = client
        self._clock = clock
        self._events: list[AdmitEvent | CompleteEvent] = []
        self._events_lock = threading.Lock()

    def admit(self, ctx: CallContext) -> Decision:
        """Return the service's decision. A call with no lease is refused here."""
        try:
            if not ctx.lease_id:
                return self._record(ctx, admit_without_lease(ctx.tool, ctx.args))
            decision = self._client.admit(
                ctx.lease_id, ctx.session_id, ctx.tool, ctx.args, ctx.request_id
            )
            if type(decision) is not Decision or type(decision.allowed) is not bool:
                raise TypeError("the client did not return a Decision")
        except Exception as exc:  # fail closed
            message = f"lease service unavailable: {type(exc).__name__}: {exc}"
            decision = _refuse(ctx, RefusalCode.SERVICE_UNAVAILABLE, message)
        return self._record(ctx, decision)

    def refuse(self, ctx: CallContext, code: RefusalCode, message: str) -> Decision:
        """Refuse locally; the service is not told."""
        return self._record(ctx, _refuse(ctx, code, message))

    def complete(self, ctx: CallContext, decision: Decision | None, outcome: Any) -> None:
        """Report an admitted call's outcome. Only ``returned`` or ``error`` is sent.

        Never raises: a failure to report is logged and the service's record then
        lacks the completion.
        """
        word = outcome_of(outcome)
        self._append(CompleteEvent(self._now(), ctx.request_id, ctx.tool, word))
        if decision is None or not decision.allowed or not ctx.lease_id:
            return
        try:
            self._client.complete(ctx.lease_id, decision, word)
        except Exception as exc:
            _LOG.warning(
                "completion of request %r not recorded by the lease service: %s",
                ctx.request_id,
                type(exc).__name__,
            )

    @property
    def events(self) -> tuple[AdmitEvent | CompleteEvent, ...]:
        with self._events_lock:
            return tuple(self._events)

    def _now(self) -> datetime:
        try:
            return self._clock()
        except Exception:
            return utc_now()

    def _record(self, ctx: CallContext, decision: Decision) -> Decision:
        self._append(
            AdmitEvent(
                self._now(), ctx.request_id, ctx.tool, ctx.lease_id, ctx.session_id, decision
            )
        )
        return decision

    def _append(self, event: AdmitEvent | CompleteEvent) -> None:
        with self._events_lock:
            self._events.append(event)
