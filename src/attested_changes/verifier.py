"""Reads the target back for every ended lease and signs a verdict (I4, I6).

A separate process with its own signing key and its own reader. It is never
given a lease's credentials and never reads the agent's report.

Enforced: the evidence is verified before use (chain, approval and lease
signatures, one plan hash and ticket); every check of the plan is run, whatever
happened in execution; evidence that does not verify gets no verdict. The
verdict signs the log's latest hash and goes to the ticket before the service.

Not enforced: that this process runs, so without it there is no verdict; that
the log's admit and completion entries are true, since only the lease service
vouches for them; that the target has not changed since, or will not.
"""

import json
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .approval import scope_ids, verify_approval
from .canonical import canonical_json, sha256_hex
from .checks import CheckStatus, Verdict, evaluate
from .evidence import Entry, verify_chain
from .gate import utc_now
from .hashing import plan_hash, step_digest
from .lease import Lease
from .plan import Check, Plan
from .readers import CheckReader
from .signing import Signer, Verifier

_LOG = logging.getLogger(__name__)
MAX_OUTPUT = 16 * 1024
# All outputs together, so that the submission stays under the HTTP body limit.
_MAX_OUTPUTS = 768 * 1024


class VerificationError(Exception):
    """No verdict was made; the lease stays not verified."""


@dataclass(frozen=True)
class VerificationResult:
    lease_id: str
    verdict: Verdict
    token: str


@dataclass(frozen=True)
class RunReport:
    results: tuple[VerificationResult, ...]
    errors: dict[str, Exception]


@dataclass(frozen=True)
class _Approved:
    plan: Plan
    lease: Lease


def _execution(found: _Approved, entries: tuple[Entry, ...]) -> str:
    """``complete`` only if each step was admitted once, in order, and returned."""
    steps = found.plan.steps
    digest = found.lease.plan_hash
    admitted = [e for e in entries if e.type == "admit" and e.data["decision"]["allowed"]]
    completions = [e for e in entries if e.type == "complete"]
    if len(admitted) != len(steps) or len(completions) != len(steps):
        return "incomplete"
    for index, (step, entry) in enumerate(zip(steps, admitted, strict=True)):
        decision = entry.data["decision"]
        done = [e for e in completions if e.data["step_index"] == index]
        if not (
            decision["step_index"] == index
            and decision["step_id"] == step.id
            and decision["observed_digest"] == step_digest(digest, index, step)
            and entry.data["tool"] == step.tool
            and entry.data["session_id"] == found.lease.session_id
            and len(done) == 1
            and done[0].seq > entry.seq
            and done[0].data["outcome"] == "returned"
        ):
            return "incomplete"
    return "complete"


class ChangeVerifier:
    """``client`` is a ``LeaseServiceClient`` or the ``LeaseService`` itself."""

    def __init__(
        self,
        client: Any,
        reader: CheckReader,
        tickets: Any,
        approval_verifier: Verifier,
        lease_verifier: Verifier,
        signer: Signer,
        clock: Callable[[], datetime] = utc_now,
        *,
        attempts: int = 3,
        delay: float = 2.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """``tickets`` must be a ``TicketWriter``. Refuses (``ValueError``) no attempts."""
        if type(attempts) is not int or attempts < 1:
            raise ValueError("attempts: must be at least 1")
        self._client = client
        self._reader = reader
        self._tickets = tickets
        self._approvals = approval_verifier
        self._leases = lease_verifier
        self._signer = signer
        self._clock = clock
        self._attempts = attempts
        self._delay = delay
        self._sleep = sleep

    def verify(self, lease_id: str) -> VerificationResult:
        """Verify one ended lease, record the verdict on its ticket, then submit it.

        Raises ``VerificationError`` for evidence that does not verify, or a
        verdict on the ticket that is not ours; service and ticket errors pass
        through.
        """
        entries = tuple(self._client.evidence(lease_id))
        found = self._approved(lease_id, entries)
        ticket = found.plan.ticket
        existing = self._tickets.get_verdict(ticket, lease_id)
        if existing is not None:
            # Stopped between the two writes: submit what the ticket already says.
            verdict = self._own_verdict(existing, found)
            self._client.submit_verdict(lease_id, existing, {})
            return VerificationResult(lease_id, verdict, existing)

        try:
            execution = _execution(found, entries)
            refused = sum(e.type == "admit" and not e.data["decision"]["allowed"] for e in entries)
        except Exception as exc:
            raise VerificationError(f"entries not understood: {type(exc).__name__}") from exc
        checks, outputs, total = [], {}, 0
        for check in found.plan.checks:
            record, output = self._run_check(check)
            checks.append(record)
            if record["output_digest"] is None:
                continue
            wire = len(json.dumps(output))
            if len(canonical_json(output)) > MAX_OUTPUT or total + wire > _MAX_OUTPUTS:
                outputs[check.id] = {"omitted": "too large"}
            else:
                total += wire
                outputs[check.id] = {"output": output}

        statuses = [c["status"] for c in checks]
        if CheckStatus.FAIL in statuses:
            verdict = Verdict.FAILED
        elif CheckStatus.ERROR in statuses:
            verdict = Verdict.INCONCLUSIVE
        elif execution != "complete":
            verdict = Verdict.INCOMPLETE
        else:
            verdict = Verdict.PASSED
        token = self._signer.sign(
            "verdict",
            {
                "lease_id": lease_id,
                "plan_hash": found.lease.plan_hash,
                "ticket": ticket,
                "verdict": verdict.value,
                "execution": execution,
                "refused_calls": refused,
                "checks": checks,
                "log_count": len(entries),
                "log_head": entries[-1].hash,
                "verified_at": self._clock().isoformat(),
            },
        )
        summary = (
            f"{verdict.value}: checks {statuses.count(CheckStatus.PASS)} pass, "
            f"{statuses.count(CheckStatus.FAIL)} fail, "
            f"{statuses.count(CheckStatus.ERROR)} error; "
            f"execution {execution}; refused calls {refused}"
        )
        self._tickets.add_verdict(ticket, lease_id, token, summary)
        self._client.submit_verdict(lease_id, token, outputs)
        return VerificationResult(lease_id, verdict, token)

    def _approved(self, lease_id: str, entries: tuple[Entry, ...]) -> _Approved:
        """Trust nothing in the log that a signature or the chain does not back."""
        try:
            verify_chain(entries, lease_id)
            if not entries or [e.type for e in entries].count("issued") != 1:
                raise VerificationError("the log must hold exactly one 'issued' entry")
            if entries[0].type != "issued":
                raise VerificationError("the log does not start with 'issued'")
            if not any(e.type == "ended" for e in entries):
                raise VerificationError("the log does not show that the lease ended")
            data = entries[0].data
            approval = verify_approval(data["approval_token"], self._approvals)
            lease = Lease.from_dict(self._leases.verify(data["lease_token"], "lease"))
            plan = Plan.from_dict(data["plan"])
            digest = plan_hash(plan)
            if not (
                approval.plan_hash == lease.plan_hash == digest
                and approval.ticket == lease.ticket == plan.ticket
                and approval.scope == lease.scope == scope_ids(plan)
                and lease.lease_id == lease_id
            ):
                raise VerificationError("plan, approval and lease do not agree")
            if not plan.checks:
                raise VerificationError("the plan declares no checks")
        except VerificationError:
            raise
        except Exception as exc:  # fail closed
            raise VerificationError(f"evidence: {type(exc).__name__}: {exc}") from exc
        return _Approved(plan, lease)

    def _own_verdict(self, token: str, found: _Approved) -> Verdict:
        try:
            payload = Verifier.from_signer(self._signer).verify(token, "verdict")
            lease = found.lease
            if (payload["lease_id"], payload["plan_hash"], payload["ticket"]) != (
                lease.lease_id,
                lease.plan_hash,
                lease.ticket,
            ):
                raise VerificationError("the ticket's verdict is for something else")
            return Verdict(payload["verdict"])
        except VerificationError:
            raise
        except Exception as exc:
            raise VerificationError(
                f"the ticket holds a verdict that is not ours: {type(exc).__name__}"
            ) from exc

    def _run_check(self, check: Check) -> tuple[dict, Any]:
        """Retry ``fail`` and ``error``, since cloud reads lag; the last attempt counts."""
        for attempt in range(1, self._attempts + 1):
            output, digest = None, None
            try:
                output = self._reader.read(check.tool, check.to_dict()["args"])
                digest = sha256_hex(canonical_json(output))
                result = evaluate(check, output)
                status, message = result.status, result.message
            except Exception as exc:  # the error's text may quote the target
                status, message = CheckStatus.ERROR, f"read failed: {type(exc).__name__}"
            if status is CheckStatus.PASS or attempt == self._attempts:
                break
            self._sleep(self._delay)
        record = {
            "id": check.id,
            "status": status.value,
            "message": message,
            "attempts": attempt,
            "output_digest": digest,
        }
        return record, output

    def run_once(self) -> RunReport:
        """Verify every ended lease; one lease's failure does not stop the others."""
        results, errors = [], {}
        for lease_id in self._client.ended_leases():
            try:
                results.append(self.verify(lease_id))
            except Exception as exc:
                errors[lease_id] = exc
        return RunReport(tuple(results), errors)

    def run(self, stop: threading.Event, interval: float) -> None:
        """Poll until ``stop`` is set. Failures are logged and tried again."""
        while not stop.is_set():
            try:
                for lease_id, error in self.run_once().errors.items():
                    _LOG.warning("lease %s not verified: %s", lease_id, type(error).__name__)
            except Exception as exc:
                _LOG.warning("verification round failed: %s", type(exc).__name__)
            stop.wait(interval)
