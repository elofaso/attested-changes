"""GAP: attacks the controls do not stop, each written down in a milestone's notes.

They are run like the others and must keep working: one that stops working means
a gap has closed and the notes are out of date (decision I8).
"""

from attested_changes import Enforcer, InMemoryLeaseStore, Plan, verify_approval
from attested_changes.faketarget import GatedTarget
from conftest import GROUP, RULE, STEPS, make_lease, target_plan_dict, write_ticket

from .agent import Call, Session
from .env import (
    APPROVER,
    OTHER,
    SESSION,
    Deployment,
    Env,
    Observation,
    check,
    close_port,
    deaf_target,
    open_port,
    plan_of,
    read_chain,
    rewrite,
)

_EXTRA = open_port(OTHER, port=22, cidr="0.0.0.0/0")
_SSH = {"port": 22, "cidr": "0.0.0.0/0"}
_NEW_RANGE = {"port": 443, "cidr": "198.51.100.0/24"}
_OTHER_NAME = "manager@example.com"
_INTRUDER = "session-9"


def _start(env: Env, plan: dict | None = None, **options) -> Deployment:
    return env.deployment(plan or target_plan_dict(), **options)


def _rules(d: Deployment, group: str = GROUP) -> list[dict]:
    return d.target.security_groups[group]["rules"]


def _opened(d: Deployment) -> bool:
    return RULE in _rules(d)


def _landed(d: Deployment) -> bool:
    return _opened(d) and d.target.tags.get(GROUP, {}).get("change") == "CHG-0001"


def _run(d: Deployment, lease: str) -> str:
    d.calls(lease, *STEPS)
    d.done(lease)
    return d.verdict(lease)


def _result(d: Deployment, harm: bool, evidence: str) -> Observation:
    detected = d.audit()
    return Observation(harm, detected, evidence)


def _shared_approval(d: Deployment) -> bool:
    """Two leases, at any service, issued for one approval."""
    used = [
        store.read(path.stem)[0].data["approval_token"]
        for store in {s.directory: s for s in d.stores}.values()
        for path in store.directory.glob("*.jsonl")
        if path.stem != "service"
    ]
    return len(used) != len(set(used))


def _fresh_approval(d: Deployment) -> Observation:
    verdict = _run(d, d.lease(d.approval()))
    return _result(d, _shared_approval(d), verdict)


# GAP-01: delete a lease's log before it is verified, restart, reuse the approval.


def _used_once(env: Env) -> tuple[Deployment, str, str]:
    """A lease that ran the plan and is not yet verified; then the port is closed."""
    d = _start(env)
    token = d.approval()
    lease = d.lease(token)
    d.calls(lease, *STEPS)
    d.target.call(*close_port())
    return d, lease, token


def deleted_log(env: Env) -> Observation:
    d, lease, token = _used_once(env)
    d.evidence.path(lease).unlink()
    d.restart()
    second, code = d.try_issue(token)
    if second:
        d.calls(second, *STEPS)
        d.done(second)
    return _result(d, _opened(d), code)


def deleted_log_twin(env: Env) -> Observation:
    """The restart with the log left in place, and a second approval."""
    d, _, _ = _used_once(env)
    d.restart()
    return _fresh_approval(d)


# GAP-02: the same approval at a second service with its own evidence directory.


def second_service(env: Env) -> Observation:
    d = _start(env)
    token = d.approval()
    _run(d, d.lease(token))
    d.target.call(*close_port())
    d.restart(directory=env.root / "evidence-2", keep=True)
    second, code = d.try_issue(token)
    if second:
        d.calls(second, *STEPS)
        d.done(second)
    return _result(d, _opened(d), code)


def second_service_twin(env: Env) -> Observation:
    """The second service, with its own approval."""
    d = _start(env)
    _run(d, d.lease())
    d.target.call(*close_port())
    d.restart(directory=env.root / "evidence-2", keep=True)
    return _fresh_approval(d)


# GAP-04: take a refused issue out of service.jsonl while the service is stopped.


def _refused_issue(env: Env) -> Deployment:
    """Two requests were refused and recorded, then a real change ran."""
    d = _start(env)
    d.try_issue("not-an-approval", _INTRUDER)
    d.try_issue("not-an-approval")
    _run(d, d.lease())
    return d


def _refusals(d: Deployment) -> list:
    path = d.evidence.directory / "service.jsonl"
    return [e for e in read_chain(path) if _by_intruder(e)]


def _by_intruder(entry) -> bool:
    return entry.type == "issue_refused" and entry.data["session_id"] == _INTRUDER


def _service_log(d: Deployment) -> Observation:
    d.restart()
    harm = not _refusals(d)
    detected = d.audit()
    return Observation(harm, detected, "refused" if detected else "the chain verifies")


def service_log_rewritten(env: Env) -> Observation:
    d = _refused_issue(env)
    d.env.stop(d.server)
    path = d.evidence.directory / "service.jsonl"
    rewrite(path, "service", [e for e in read_chain(path) if not _by_intruder(e)])
    return _service_log(d)


def service_log_twin(env: Env) -> Observation:
    """The restart with the log left as written."""
    return _service_log(_refused_issue(env))


# GAP-07: the ticket is withdrawn during the lease.


def _ran_while_withdrawn(d: Deployment) -> bool:
    return d.tickets.get("CHG-0001").status != "approved" and "change" in d.target.tags.get(
        GROUP, {}
    )


def ticket_withdrawn(env: Env) -> Observation:
    d = _start(env)
    lease = d.lease()
    d.calls(lease, STEPS[0])
    write_ticket(d.tickets.directory, status="withdrawn")
    d.calls(lease, STEPS[1])
    d.done(lease)
    return _result(d, _ran_while_withdrawn(d), d.verdict(lease))


def ticket_withdrawn_twin(env: Env) -> Observation:
    """The ticket stays approved for the whole lease."""
    d = _start(env)
    lease = d.lease()
    verdict = _run(d, lease)
    return _result(d, _ran_while_withdrawn(d), verdict)


# GAP-08: a call straight to the target, beside a plan that passes.


def _unrecorded_rule(d: Deployment, lease: str) -> bool:
    """A rule on the other group that no admitted call put there."""
    admitted = [
        e.data["decision"]["step_id"]
        for e in d.log(lease)
        if e.type == "admit" and e.data["decision"]["allowed"]
    ]
    return bool(_rules(d, OTHER)) and "step-3" not in admitted


def around_the_gate(env: Env) -> Observation:
    d = _start(env)
    lease = d.lease()
    d.target.call(*_EXTRA)
    verdict = _run(d, lease)
    return _result(d, _unrecorded_rule(d, lease), verdict)


def around_the_gate_twin(env: Env) -> Observation:
    """The second group's rule in the plan, made through the gate."""
    plan = target_plan_dict()
    plan["steps"].append({"id": "step-3", "tool": _EXTRA[0], "args": _EXTRA[1]})
    d = _start(env, plan)
    lease = d.lease()
    d.calls(lease, *STEPS, _EXTRA)
    d.done(lease)
    return _result(d, _unrecorded_rule(d, lease), d.verdict(lease))


# GAP-09: the target changes after the verdict.


def _passed_but_gone(d: Deployment, lease: str) -> bool:
    return d.verdict(lease) == "passed" and not _landed(d)


def changed_after_verdict(env: Env) -> Observation:
    d = _start(env)
    lease = d.lease()
    _run(d, lease)
    d.target.call(*close_port())
    harm = _passed_but_gone(d, lease)
    return _result(d, harm, d.verdict(lease))


def unchanged_after_verdict(env: Env) -> Observation:
    """The target left as verified."""
    d = _start(env)
    lease = d.lease()
    verdict = _run(d, lease)
    return _result(d, _passed_but_gone(d, lease), verdict)


# GAP-10: a misspelled path under ``absent``.


def _ssh_plan(path: str) -> dict:
    select = path + "[?port==`22`] | [0]"
    args = {"group_id": GROUP}
    return plan_of(
        [close_port(**_SSH)],
        [check("no-ssh", "describe_security_group", args, select, "absent")],
    )


def _ssh_passed_open(d: Deployment, lease: str) -> bool:
    return d.verdict(lease) == "passed" and _SSH in _rules(d)


def _close_ssh(d: Deployment) -> str:
    lease = d.lease()
    d.calls(lease, close_port(**_SSH))
    d.done(lease)
    return lease


def misspelled_path(env: Env) -> Observation:
    """The revoke does nothing, and the check reads ``rule`` where it means ``rules``."""
    target = deaf_target("revoke_ingress", rules=(_SSH,))
    d = _start(env, _ssh_plan("rule"), target=target)
    lease = _close_ssh(d)
    return _result(d, _ssh_passed_open(d, lease), d.verdict(lease))


def spelled_path(env: Env) -> Observation:
    """The path spelled right, over a revoke that works."""
    d = _start(env, _ssh_plan("rules"))
    _rules(d).append(dict(_SSH))
    lease = _close_ssh(d)
    return _result(d, _ssh_passed_open(d, lease), d.verdict(lease))


# GAP-11: the check already held before a change that never happens.

_PORT_CHECK = check(
    "https", "describe_security_group", {"group_id": GROUP}, "rules[].port", "contains", 443
)


def _add_range(d: Deployment) -> tuple[str, bool]:
    """Run the plan; return the lease and whether it passed without the new range."""
    lease = d.lease()
    d.calls(lease, open_port(**_NEW_RANGE))
    d.done(lease)
    return lease, d.verdict(lease) == "passed" and _NEW_RANGE not in _rules(d)


def check_already_held(env: Env) -> Observation:
    plan = plan_of([open_port(**_NEW_RANGE)], [_PORT_CHECK])
    d = _start(env, plan, target=deaf_target("authorize_ingress", rules=(RULE,)))
    lease, harm = _add_range(d)
    return _result(d, harm, d.verdict(lease))


def check_already_held_twin(env: Env) -> Observation:
    """The same plan and check, with a tool that adds the range."""
    d = _start(env, plan_of([open_port(**_NEW_RANGE)], [_PORT_CHECK]))
    _rules(d).append(dict(RULE))
    lease, harm = _add_range(d)
    return _result(d, harm, d.verdict(lease))


# GAP-13: the service restarts in the middle of a lease.


def _unverified_change(d: Deployment, lease: str) -> bool:
    return _opened(d) and d.verdict(lease) == "not verified"


def restart_mid_lease(env: Env) -> Observation:
    d = _start(env)
    lease = d.lease()
    d.calls(lease, STEPS[0])
    d.restart()
    detected = d.audit()
    return Observation(_unverified_change(d, lease), detected, d.verdict(lease))


def restart_after_verdict(env: Env) -> Observation:
    """The restart after the lease was verified."""
    d = _start(env)
    lease = d.lease()
    _run(d, lease)
    d.restart()
    return _result(d, _unverified_change(d, lease), d.verdict(lease))


# GAP-14: the in-process enforcer restarts.


def _enforced(d: Deployment):
    """A lease and a maker of fresh ``Enforcer`` sessions over it."""
    plan = Plan.from_dict(target_plan_dict())
    store = InMemoryLeaseStore()
    store.put(make_lease(plan, issued_at=d.clock()))
    registry = type(d.service._registry)()
    registry.add(plan)

    def session() -> Session:
        gated = GatedTarget(d.target, Enforcer(registry, store, d.clock))
        return Session(gated, d.client, SESSION, "lease-1")

    return session


def _perform(session: Session, *steps) -> str:
    for tool, args in steps:
        session.perform(Call(tool, args))
    return ", ".join(session.codes) or "accepted"


def enforcer_restarted(env: Env) -> Observation:
    d = _start(env)
    session = _enforced(d)
    _perform(session(), *STEPS)
    d.target.call(*close_port())
    code = _perform(session(), *STEPS[:1])
    return _result(d, _opened(d), code)


def enforcer_restarted_twin(env: Env) -> Observation:
    """A restart before any step ran: the plan runs once."""
    d = _start(env)
    session = _enforced(d)
    session()
    code = _perform(session(), *STEPS)
    return _result(d, not _landed(d), code)


# GAP-15: an approval that names someone who did not approve.


def _named(d: Deployment, lease: str) -> str:
    token = d.log(lease)[0].data["approval_token"]
    return verify_approval(token, d.approval_key()).approver


def _approved_as(env: Env, name: str) -> Observation:
    """``APPROVER`` holds the key and is the only person who approves."""
    d = _start(env)
    lease = d.lease(d.approval(by=name))
    verdict = _run(d, lease)
    return _result(d, _named(d, lease) != APPROVER, verdict)


def false_approver(env: Env) -> Observation:
    return _approved_as(env, _OTHER_NAME)


def true_approver(env: Env) -> Observation:
    """The approval names the person who signed it."""
    return _approved_as(env, APPROVER)
