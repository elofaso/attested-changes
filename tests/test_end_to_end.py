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
)
from attested_changes.faketarget import FakeTarget, GatedTarget
from conftest import make_lease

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
