from datetime import timedelta

import pytest

from attested_changes import (
    CallContext,
    CompleteEvent,
    Decision,
    Enforcer,
    InMemoryLeaseStore,
    Plan,
    PlanRegistry,
    RefusalCode,
    RemoteAdmitter,
    Verifier,
    approve,
    verify_anchor,
)
from attested_changes.faketarget import FakeTarget, GatedTarget
from attested_changes.leaseservice_http import LeaseServiceClient, serve
from conftest import STEPS as TARGET_STEPS
from conftest import make_lease, make_service, scope_dict

GROUP = "sg-0000demo"
OTHER = "sg-0001demo"
RULE = {"port": 22, "cidr": "192.0.2.0/24"}
STEPS = (
    ("authorize_ingress", {"group_id": GROUP, **RULE}),
    ("tag_resource", {"resource_id": GROUP, "key": "change", "value": "CHG-0001"}),
    ("revoke_ingress", {"group_id": GROUP, **RULE}),
)


@pytest.fixture
def gated(clock):
    plan = Plan.from_dict(
        {
            "ticket": "CHG-0001",
            "steps": [
                {"id": f"step-{i}", "tool": tool, "args": args}
                for i, (tool, args) in enumerate(STEPS, 1)
            ],
        }
    )
    registry, store = PlanRegistry(), InMemoryLeaseStore()
    registry.add(plan)
    store.put(make_lease(plan))
    target = FakeTarget({GROUP: {"rules": []}, OTHER: {"rules": []}})
    return GatedTarget(target, Enforcer(registry, store, clock))


def step(gated, index, tool=None, args=None):
    planned_tool, planned_args = STEPS[index]
    ctx = CallContext(
        "session-1", "lease-1", tool or planned_tool, args or planned_args, f"req-{index}"
    )
    return gated.call(ctx)


def state(gated):
    return gated.target.security_groups, gated.target.tags


def test_plan_runs_to_completion(gated):
    assert step(gated, 0) == {}
    assert gated.target.describe_security_group(GROUP) == {"rules": [RULE]}
    assert step(gated, 1) == {}
    assert step(gated, 2) == {}
    assert state(gated) == (
        {GROUP: {"rules": []}, OTHER: {"rules": []}},
        {GROUP: {"change": "CHG-0001"}},
    )
    assert sum(isinstance(e, CompleteEvent) for e in gated.enforcer.events) == 3


def test_injected_call_is_refused_and_touches_nothing(gated):
    step(gated, 0)
    before = (gated.target.describe_security_group(OTHER), dict(gated.target.tags))
    decision = step(gated, 1, "authorize_ingress", {"group_id": OTHER, **RULE})
    assert isinstance(decision, Decision) and decision.code is RefusalCode.STEP_MISMATCH
    assert (gated.target.describe_security_group(OTHER), dict(gated.target.tags)) == before
    assert step(gated, 1) == {}


def test_replay_after_completion_is_refused(gated):
    for index in range(3):
        step(gated, index)
    decision = step(gated, 0)
    assert decision.code is RefusalCode.PLAN_COMPLETE
    assert gated.target.security_groups[GROUP] == {"rules": []}


def test_expiry_mid_plan_stops_step_three(gated, clock):
    step(gated, 0)
    step(gated, 1)
    clock.advance(minutes=15)
    assert step(gated, 2).code is RefusalCode.LEASE_EXPIRED
    assert gated.target.security_groups[GROUP] == {"rules": [RULE]}
    assert gated.target.tags == {GROUP: {"change": "CHG-0001"}}


def test_failed_call_is_recorded_and_step_stays_consumed(gated):
    gated.target.security_groups[GROUP]["rules"].append(dict(RULE))
    with pytest.raises(ValueError, match="already exists"):
        step(gated, 0)
    assert gated.enforcer.events[-1].outcome == "error"
    assert step(gated, 0).code is RefusalCode.STEP_MISMATCH


def test_unknown_tool_raises():
    with pytest.raises(ValueError, match="unknown tool"):
        FakeTarget().call("delete_everything", {})


def test_read_tools():
    target = FakeTarget(tags={GROUP: {"a": "b"}})
    assert target.call("list_tags", {"resource_id": GROUP}) == {"a": "b"}
    assert target.call("list_tags", {"resource_id": OTHER}) == {}


def test_approve_issue_and_gated_execution(clock):
    plan = Plan.from_dict(
        {
            "ticket": "CHG-0001",
            "steps": [
                {"id": f"step-{i}", "tool": tool, "args": args}
                for i, (tool, args) in enumerate(STEPS, 1)
            ],
            "checks": [
                {
                    "id": "closed",
                    "tool": "describe_security_group",
                    "args": {"group_id": GROUP},
                    "select": "rules",
                    "expect": {"op": "count", "value": 0},
                }
            ],
            "credentials": [
                scope_dict(
                    actions=[
                        "ec2:AuthorizeSecurityGroupIngress",
                        "ec2:CreateTags",
                        "ec2:RevokeSecurityGroupIngress",
                    ]
                )
            ],
        }
    )
    service, approver, sts = make_service(clock, plan)
    server = serve(service)
    try:
        client = LeaseServiceClient(f"http://127.0.0.1:{server.port}")
        token = approve(plan, "approver@example.com", approver, clock())
        lease = client.issue(token, "session-1", timedelta(minutes=20))
        gated = GatedTarget(
            FakeTarget({GROUP: {"rules": []}, OTHER: {"rules": []}}), RemoteAdmitter(client)
        )

        def run(index):
            tool, args = STEPS[index]
            return gated.call(
                CallContext("session-1", lease.lease_id, tool, args, f"req-{index}")
            )

        assert run(0) == {}
        assert run(1) == {}
        credentials = lease.credentials["tagger"]
        assert credentials.expiration == lease.expires_at == clock() + timedelta(minutes=20)
        assert [call[3] for call in sts.calls] == [1200]
        clock.advance(minutes=20)
        assert clock() >= credentials.expiration
        assert run(2).code is RefusalCode.LEASE_EXPIRED
        assert gated.target.security_groups[GROUP] == {"rules": [RULE]}
        assert [type(e).__name__ for e in service.events] == [
            "AdmitEvent",
            "CompleteEvent",
            "AdmitEvent",
            "CompleteEvent",
            "AdmitEvent",
        ]
    finally:
        server.shutdown()


def test_approve_execute_verify_over_http(world):
    """Approve, issue, execute, verify; the verdict ends up on the ticket and in the log."""
    server = serve(world.service)
    try:
        client = LeaseServiceClient(f"http://127.0.0.1:{server.port}")
        lease = client.issue(world.token(), "session-1", timedelta(minutes=15))
        gated = GatedTarget(world.target, RemoteAdmitter(client))
        for index, (tool, args) in enumerate(TARGET_STEPS):
            ctx = CallContext("session-1", lease.lease_id, tool, args, f"req-{index}")
            assert gated.call(ctx) == {}
        client.report(lease.lease_id, "session-1", "done")
        report = world.verifier(client=client).run_once()
        assert report.errors == {}
        (result,) = report.results
        assert result.verdict == "passed"
        assert world.tickets.get_verdict("CHG-0001", lease.lease_id) == result.token
        entries = client.evidence(lease.lease_id)
        assert [e.type for e in entries] == [
            "issued",
            "admit",
            "complete",
            "admit",
            "complete",
            "ended",
            "agent_report",
            "verdict",
        ]
        verify_anchor(
            entries,
            lease.lease_id,
            result.token,
            Verifier.from_signer(world.verdict_signer),
        )
        assert client.status(lease.lease_id)["verdict"] == "passed"
    finally:
        server.shutdown()
