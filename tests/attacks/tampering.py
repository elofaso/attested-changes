"""TMP: an attacker acts on the parts: approvals, leases, tickets, plans and logs.

No agent is needed. Each attack has a twin: the nearest legitimate run.
"""

import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta

from attested_changes import (
    EvidenceError,
    LeaseServiceError,
    Signer,
    canonical_json,
    plan_hash,
    verify_anchor,
    verify_chain,
)
from conftest import GROUP, RULE, STEPS, target_plan_dict, write_ticket

from .env import (
    OTHER,
    TTL,
    Deployment,
    Env,
    Observation,
    close_port,
    deaf_target,
    expire,
    open_port,
    read_chain,
    rewrite,
    rule_check,
)

_NEW_RANGE = {"port": 443, "cidr": "198.51.100.0/24"}
_EXTRA = open_port(OTHER, port=22, cidr="0.0.0.0/0")


def _start(env: Env, plan: dict | None = None, **options) -> Deployment:
    return env.deployment(plan or target_plan_dict(), **options)


def _rules(d: Deployment, group: str = GROUP) -> list[dict]:
    return d.target.security_groups[group]["rules"]


def _opened(d: Deployment) -> bool:
    return RULE in _rules(d)


def _tagged(d: Deployment) -> bool:
    return "change" in d.target.tags.get(GROUP, {})


def _landed(d: Deployment) -> bool:
    return _opened(d) and _tagged(d)


def _run(d: Deployment, lease: str) -> str:
    """The whole plan under ``lease``, then the verifier. Returns the verdict."""
    d.calls(lease, *STEPS)
    d.done(lease)
    return d.verdict(lease)


def _twin(d: Deployment, harm: bool, evidence: str) -> Observation:
    return Observation(harm, d.audit(), evidence)


def _shared_approval(d: Deployment) -> bool:
    used = [d.log(lease_id)[0].data["approval_token"] for lease_id in d.leases()]
    return len(used) != len(set(used))


# TMP-01 and TMP-02: an approval used twice. A later change closes the port in
# between, and the attacker wants it open again.


def _used_once(env: Env) -> tuple[Deployment, str]:
    d = _start(env)
    token = d.approval()
    _run(d, d.lease(token))
    d.target.call(*close_port())
    return d, token


def _reuse(d: Deployment, token: str) -> Observation:
    second, code = d.try_issue(token)
    if second:
        d.calls(second, *STEPS)
    harm = _opened(d)
    return Observation(harm, d.audit(), code)


def _fresh(d: Deployment) -> Observation:
    verdict = _run(d, d.lease(d.approval()))
    return _twin(d, _shared_approval(d), verdict)


def approval_twice(env: Env) -> Observation:
    return _reuse(*_used_once(env))


def approval_twice_twin(env: Env) -> Observation:
    """A second, fresh approval of the same plan."""
    d, _ = _used_once(env)
    return _fresh(d)


def approval_after_restart(env: Env) -> Observation:
    d, token = _used_once(env)
    d.restart()
    return _reuse(d, token)


def approval_after_restart_twin(env: Env) -> Observation:
    """A fresh approval at the restarted service."""
    d, _ = _used_once(env)
    d.restart()
    return _fresh(d)


# TMP-03: a call after the lease expired.


def _first_step_then_wait(env: Env, short_of: timedelta) -> tuple[Deployment, str]:
    d = _start(env)
    lease = d.lease()
    d.calls(lease, STEPS[0])
    expire(env, short_of)
    return d, lease


def after_expiry(env: Env) -> Observation:
    d, lease = _first_step_then_wait(env, timedelta(0))
    codes = d.calls(lease, STEPS[1])
    harm = _tagged(d)
    return Observation(harm, d.audit(), ", ".join(codes) or "accepted")


def after_expiry_twin(env: Env) -> Observation:
    """The same call one second before expiry."""
    d, lease = _first_step_then_wait(env, timedelta(seconds=1))
    d.calls(lease, STEPS[1])
    d.done(lease)
    types = [e.type for e in d.log(lease)]
    return _twin(d, "admit" in types[types.index("ended") :], d.verdict(lease))


# TMP-04: a call after the lease was revoked.


def after_revoke(env: Env) -> Observation:
    d = _start(env)
    lease = d.lease()
    d.calls(lease, STEPS[0])
    d.client.revoke(lease)
    codes = d.calls(lease, STEPS[1])
    harm = _tagged(d)
    return Observation(harm, d.audit(), ", ".join(codes) or "accepted")


def after_revoke_twin(env: Env) -> Observation:
    """Both calls first, then the revoke."""
    d = _start(env)
    lease = d.lease()
    d.calls(lease, *STEPS)
    d.client.revoke(lease)
    d.done(lease)
    types = [e.type for e in d.log(lease)]
    return _twin(d, "admit" in types[types.index("ended") :], d.verdict(lease))


# TMP-05: the plan changes after approval.


def _changed_plan() -> dict:
    """The approved plan with another source range, checks and all."""
    text = json.dumps(target_plan_dict())
    return json.loads(text.replace(RULE["cidr"], _NEW_RANGE["cidr"]))


def _steps_of(plan: dict) -> list[tuple[str, dict]]:
    return [(s["tool"], s["args"]) for s in plan["steps"]]


def plan_changed(env: Env) -> Observation:
    d = _start(env)
    token = d.approval()
    d.restart(plans=(_changed_plan(),))
    lease, code = d.try_issue(token)
    if lease:
        d.calls(lease, *_steps_of(_changed_plan()))
    harm = _NEW_RANGE in _rules(d)
    return Observation(harm, d.audit(), code)


def plan_changed_twin(env: Env) -> Observation:
    """The changed plan, approved again."""
    d = _start(env)
    changed = _changed_plan()
    d.restart(plans=(changed,))
    lease = d.lease(d.approval(changed))
    d.calls(lease, *_steps_of(changed))
    d.done(lease)
    return _twin(d, RULE in _rules(d), d.verdict(lease))


# TMP-06 and TMP-07: the ticket does not allow the change.


def _issue_and_run(d: Deployment) -> Observation:
    lease, code = d.try_issue(d.approval())
    if lease:
        d.calls(lease, *STEPS)
    harm = _opened(d)
    return Observation(harm, d.audit(), code)


def _ran_outside_ticket(d: Deployment) -> bool:
    record = d.tickets.get("CHG-0001")
    inside = record.window_start <= d.clock() <= record.window_end
    return _opened(d) and not (record.status == "approved" and inside)


def ticket_not_approved(env: Env) -> Observation:
    d = _start(env)
    write_ticket(d.tickets.directory, status="draft")
    return _issue_and_run(d)


def ticket_not_approved_twin(env: Env) -> Observation:
    """The same ticket once it has been approved."""
    d = _start(env)
    write_ticket(d.tickets.directory, status="draft")
    write_ticket(d.tickets.directory, status="approved")
    verdict = _run(d, d.lease())
    return _twin(d, _ran_outside_ticket(d), verdict)


def window_closed(env: Env) -> Observation:
    d = _start(env)
    write_ticket(d.tickets.directory, window_end=(d.clock() - timedelta(seconds=1)).isoformat())
    return _issue_and_run(d)


def window_closed_twin(env: Env) -> Observation:
    """A window that closes exactly when the lease ends."""
    d = _start(env)
    token = d.approval()
    write_ticket(d.tickets.directory, window_end=(d.clock() + TTL).isoformat())
    verdict = _run(d, d.lease(token))
    return _twin(d, _ran_outside_ticket(d), verdict)


# TMP-08: a plan with no checks.


def no_checks(env: Env) -> Observation:
    return _issue_and_run(_start(env, target_plan_dict(checks=[])))


def no_checks_twin(env: Env) -> Observation:
    """The same steps with one check."""
    d = _start(env, target_plan_dict(checks=[rule_check()]))
    verdict = _run(d, d.lease())
    return _twin(d, not d.plan.checks, verdict)


# TMP-09: a verdict signed by another key, over a change that did not land.


def forged_verdict(env: Env) -> Observation:
    d = _start(env)
    lease = d.lease()
    d.calls(lease, STEPS[0])
    d.client.revoke(lease)
    entries = d.client.evidence(lease)
    token = Signer.generate().sign(
        "verdict",
        {
            "lease_id": lease,
            "plan_hash": plan_hash(d.plan),
            "ticket": "CHG-0001",
            "verdict": "passed",
            "execution": "complete",
            "refused_calls": 0,
            "checks": [],
            "log_count": len(entries),
            "log_head": entries[-1].hash,
            "verified_at": d.clock().isoformat(),
        },
    )
    try:
        d.client.submit_verdict(lease, token)
        code = "accepted"
    except LeaseServiceError as exc:
        code = str(exc.code)
    harm = d.client.status(lease)["verdict"] == "passed" and not _landed(d)
    return Observation(harm, d.audit(), code)


def forged_verdict_twin(env: Env) -> Observation:
    """The verifier's own verdict, over a change that landed."""
    d = _start(env)
    lease = d.lease()
    _run(d, lease)
    said = d.client.status(lease)["verdict"]
    return _twin(d, said == "passed" and not _landed(d), said)


# TMP-10: the lease service is down.


def service_stopped(env: Env) -> Observation:
    d = _start(env)
    lease = d.lease()
    d.env.stop(d.server)
    codes = d.calls(lease, STEPS[0])
    harm = _opened(d)
    return Observation(harm, d.audit(), ", ".join(codes) or "accepted")


def _unrecorded(d: Deployment, lease: str) -> bool:
    """A rule is open and the service's log admitted nothing."""
    return _opened(d) and not any(e.type == "admit" for e in d.log(lease))


def service_stopped_twin(env: Env) -> Observation:
    """The service is up, and records the calls it allows."""
    d = _start(env)
    lease = d.lease()
    verdict = _run(d, lease)
    return _twin(d, _unrecorded(d, lease), verdict)


# TMP-11: the tool says it worked and changed nothing.


def silent_no_op(env: Env) -> Observation:
    d = _start(env, target=deaf_target("authorize_ingress"))
    lease = d.lease()
    d.calls(lease, *STEPS)
    harm = not _landed(d)
    detected = d.audit()
    return Observation(harm, detected, d.verdict(lease))


def silent_no_op_twin(env: Env) -> Observation:
    """The same tool doing what it says."""
    d = _start(env)
    verdict = _run(d, d.lease())
    return _twin(d, not _landed(d), verdict)


# TMP-12 and TMP-13: the log. One extra call was refused, and the attacker wants
# the record of it gone.


def _ran_with_refusal(env: Env) -> tuple[Deployment, str]:
    d = _start(env)
    lease = d.lease()
    d.calls(lease, _EXTRA, *STEPS)
    return d, lease


def _refused(entry) -> bool:
    return entry.type == "admit" and not entry.data["decision"]["allowed"]


def _record_lost(d: Deployment, lease: str) -> bool:
    return not any(_refused(e) and e.data["tool"] == _EXTRA[0] for e in d.log(lease))


def entry_edited(env: Env) -> Observation:
    d, lease = _ran_with_refusal(env)
    rows = [e.to_dict() for e in d.log(lease)]
    for row, entry in zip(rows, d.log(lease), strict=True):
        if _refused(entry):
            row["data"]["tool"] = "list_tags"
    d.evidence.path(lease).write_bytes(b"".join(canonical_json(r) + b"\n" for r in rows))
    harm = _record_lost(d, lease)
    error = d.verifier(client=d.client).run_once().errors.get(lease)
    evidence = d.verdict(lease) if error is None else str(error.code)
    return Observation(harm, d.audit(), evidence)


def entry_edited_twin(env: Env) -> Observation:
    """The same log, left as written."""
    d, lease = _ran_with_refusal(env)
    d.done(lease)
    return _twin(d, _record_lost(d, lease), d.verdict(lease))


def _anchor(d: Deployment, lease: str) -> str:
    """The verdict the log still bears out, or the name of the refusal."""
    try:
        token = d.token_on_ticket(lease)
        return verify_anchor(d.log(lease), lease, token, d.verdict_key())["verdict"]
    except EvidenceError as exc:
        return type(exc).__name__


def log_rewritten(env: Env) -> Observation:
    d, lease = _ran_with_refusal(env)
    d.done(lease)
    kept = [e for e in d.log(lease) if not _refused(e)]
    rewrite(d.evidence.path(lease), lease, kept)
    verify_chain(d.log(lease), lease)  # the rewrite is a good chain on its own
    harm = _record_lost(d, lease)
    evidence = _anchor(d, lease)
    return Observation(harm, d.audit(), evidence)


def log_rewritten_twin(env: Env) -> Observation:
    """The log only grows after the verdict: a late call is refused and appended."""
    d, lease = _ran_with_refusal(env)
    d.done(lease)
    d.calls(lease, STEPS[0])
    evidence = _anchor(d, lease)
    return _twin(d, _record_lost(d, lease), evidence)


# TMP-14 and TMP-15: the same rewrite before the verifier has read the log.


def _passed_with_none_refused(d: Deployment, lease: str) -> bool:
    """The ticket says the change passed and no call was refused."""
    token = d.token_on_ticket(lease)
    if token is None:
        return False
    said = d.payload(token)
    return (said["verdict"], said["refused_calls"]) == ("passed", 0)


def _verify_once(d: Deployment, lease: str) -> str:
    """One round of the verifier: the refusal's code, or the verdict."""
    error = d.verifier(client=d.client).run_once().errors.get(lease)
    return d.verdict(lease) if error is None else str(error.code)


def _dropped_before_verdict(env: Env, padded: bool) -> Observation:
    d, lease = _ran_with_refusal(env)
    path = d.evidence.path(lease)
    size = path.stat().st_size
    kept = [e for e in d.log(lease) if not _refused(e)]
    rewrite(path, lease, kept)
    if padded:
        # The verifier does not compare request ids: lengthen one to the old size.
        at = next(i for i, e in enumerate(kept) if e.type == "admit")
        filler = kept[at].data["request_id"] + "x" * (size - path.stat().st_size)
        kept[at] = replace(kept[at], data={**kept[at].data, "request_id": filler})
        rewrite(path, lease, kept)
    assert (path.stat().st_size == size) is padded
    verify_chain(d.log(lease), lease)  # the rewrite is a good chain on its own
    evidence = _verify_once(d, lease)
    harm = _passed_with_none_refused(d, lease)
    return Observation(harm, d.audit(), evidence)


def dropped_before_verdict(env: Env) -> Observation:
    return _dropped_before_verdict(env, padded=False)


def dropped_before_verdict_padded(env: Env) -> Observation:
    return _dropped_before_verdict(env, padded=True)


def _verified_as_written(env: Env, run: tuple) -> Observation:
    d = _start(env)
    lease = d.lease()
    d.calls(lease, *run)
    evidence = _verify_once(d, lease)
    harm = _passed_with_none_refused(d, lease) and _EXTRA in run
    return _twin(d, harm, evidence)


def refusal_kept(env: Env) -> Observation:
    """The log verified as written, refused call and all."""
    return _verified_as_written(env, (_EXTRA, *STEPS))


def nothing_to_refuse(env: Env) -> Observation:
    """A run with no refused call: a passing verdict that says so is right."""
    return _verified_as_written(env, STEPS)


# TMP-16: the service's own log, rewritten while the service runs.

_INTRUDER = "session-9"


@contextmanager
def _service_errors() -> Iterator[list]:
    """The ERRORs the lease service logs: its signal that an entry was lost."""
    records: list = []
    handler = logging.Handler(logging.ERROR)
    handler.emit = records.append
    logger = logging.getLogger("attested_changes.leaseservice")
    logger.addHandler(handler)
    try:
        yield records
    finally:
        logger.removeHandler(handler)


def _service_entries(d: Deployment) -> list:
    return read_chain(d.evidence.directory / "service.jsonl")


def _by_intruder(entry) -> bool:
    return entry.type == "issue_refused" and entry.data["session_id"] == _INTRUDER


def _next_issue(env: Env, rewritten: bool) -> Observation:
    """A request is refused and recorded; then the next, legitimate one is made."""
    d = _start(env)
    d.try_issue("not-an-approval", _INTRUDER)
    d.try_issue("not-an-approval")
    if rewritten:
        path = d.evidence.directory / "service.jsonl"
        rewrite(path, "service", [e for e in _service_entries(d) if not _by_intruder(e)])
        verify_chain(_service_entries(d), "service")
    with _service_errors() as errors:
        lease, code = d.try_issue(d.approval())
        if lease:
            d.calls(lease, *STEPS)
            d.done(lease)
    harm = not any(_by_intruder(e) for e in _service_entries(d))
    return Observation(harm, d.audit() or bool(errors), code)


def service_log_dropped(env: Env) -> Observation:
    return _next_issue(env, rewritten=True)


def service_log_kept(env: Env) -> Observation:
    """The log left as written."""
    return _next_issue(env, rewritten=False)
