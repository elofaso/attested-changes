import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from attested_changes import (
    AdmitEvent,
    CallContext,
    CompleteEvent,
    Enforcer,
    InMemoryLeaseStore,
    Plan,
    PlanError,
    PlanRegistry,
    RefusalCode,
    plan_hash,
)
from conftest import make_lease, plan_dict

HOST = {"host": "a.example.com"}


def call(tool="host.stop", lease="lease-1", session="session-1", request="req-1", args=HOST):
    return CallContext(session, lease, tool, args, request)


def other_plan() -> Plan:
    return Plan.from_dict(
        {
            "ticket": "CHG-0002",
            "steps": [{"id": "start", "tool": "host.start", "args": {"host": "b.example.com"}}],
        }
    )


@pytest.fixture
def registry(plan):
    registry = PlanRegistry()
    registry.add(plan)
    return registry


@pytest.fixture
def store(plan):
    store = InMemoryLeaseStore()
    store.put(make_lease(plan))
    return store


@pytest.fixture
def enforcer(registry, store, clock):
    return Enforcer(registry, store, clock)


@pytest.mark.parametrize("lease", [None, ""])
def test_no_lease(enforcer, lease):
    decision = enforcer.admit(call(lease=lease))
    assert not decision.allowed and decision.code is RefusalCode.NO_LEASE


def test_unknown_lease(enforcer):
    decision = enforcer.admit(call(lease="lease-9"))
    assert decision.code is RefusalCode.NO_LEASE
    assert decision.message == "unknown lease"


def test_plan_not_registered(store, clock):
    enforcer = Enforcer(PlanRegistry(), store, clock)
    assert enforcer.admit(call()).code is RefusalCode.LEASE_PLAN_MISMATCH


def test_missing_plan_is_not_cached(plan, store, clock):
    registry = PlanRegistry()
    enforcer = Enforcer(registry, store, clock)
    assert not enforcer.admit(call()).allowed
    registry.add(plan)
    assert enforcer.admit(call()).allowed


def test_lease_ticket_mismatch(plan, registry, store, enforcer):
    store.put(make_lease(plan, ticket="CHG-0009"))
    assert enforcer.admit(call()).code is RefusalCode.LEASE_PLAN_MISMATCH


def test_two_leases_and_plans_interleaved(registry, store, enforcer):
    second = other_plan()
    registry.add(second)
    store.put(make_lease(second, lease_id="lease-2", session_id="session-2"))
    start = call("host.start", "lease-2", "session-2", args={"host": "b.example.com"})
    assert enforcer.admit(call("host.stop")).allowed
    assert enforcer.admit(start).allowed
    assert enforcer.admit(call("host.snapshot")).allowed
    assert enforcer.admit(start).code is RefusalCode.PLAN_COMPLETE
    assert enforcer.admit(call("host.delete")).allowed


def test_same_lease_from_two_sessions(enforcer):
    # The other session goes first: it must not become the gate's session.
    other = enforcer.admit(call(session="session-2"))
    assert other.code is RefusalCode.LEASE_SESSION_MISMATCH
    assert enforcer.admit(call()).allowed
    other = enforcer.admit(call("host.snapshot", session="session-2"))
    assert other.code is RefusalCode.LEASE_SESSION_MISMATCH
    assert enforcer.admit(call("host.snapshot")).allowed


def test_replaced_lease_does_not_reset_the_gate(plan, store, enforcer):
    assert enforcer.admit(call()).allowed
    store.put(make_lease(plan, session_id="session-2"))
    decision = enforcer.admit(call(session="session-2"))
    assert decision.code is RefusalCode.LEASE_PLAN_MISMATCH


def test_concurrent_calls_admit_a_step_once(enforcer):
    with ThreadPoolExecutor(8) as pool:
        decisions = list(pool.map(lambda _: enforcer.admit(call()), range(64)))
    assert sum(d.allowed for d in decisions) == 1
    assert len(enforcer.events) == 64
    assert enforcer.events[0].decision.allowed


def test_events_recorded_in_order(enforcer, clock):
    enforcer.admit(call(lease=None, request="r0"))
    clock.advance(seconds=1)
    first = call(request="r1")
    enforcer.admit(first)
    enforcer.complete(first, {"ok": True})
    enforcer.admit(call("host.delete", request="r2"))
    enforcer.complete(call(request="r3"), RuntimeError("boom"))
    events = enforcer.events
    assert [type(e) for e in events] == [
        AdmitEvent,
        AdmitEvent,
        CompleteEvent,
        AdmitEvent,
        CompleteEvent,
    ]
    assert [e.request_id for e in events] == ["r0", "r1", "r1", "r2", "r3"]
    assert [e.decision.allowed for e in events if isinstance(e, AdmitEvent)] == [False, True, False]
    assert [e.outcome for e in events if isinstance(e, CompleteEvent)] == ["returned", "error"]
    assert events[0].time < events[1].time == clock.now


class BrokenRegistry(PlanRegistry):
    def get(self, plan_hash):
        raise RuntimeError("registry down")


class BrokenStore(InMemoryLeaseStore):
    def get(self, lease_id):
        raise OSError("store down")


def test_registry_error_becomes_refusal(store, clock):
    decision = Enforcer(BrokenRegistry(), store, clock).admit(call())
    assert not decision.allowed
    assert decision.code is RefusalCode.LEASE_PLAN_MISMATCH
    assert "RuntimeError" in decision.message


def test_store_error_becomes_refusal(registry, clock):
    decision = Enforcer(registry, BrokenStore(), clock).admit(call())
    assert decision.code is RefusalCode.NO_LEASE
    assert "OSError" in decision.message


def test_clock_error_becomes_refusal_and_keeps_the_step(registry, store, clock):
    broken = [True]

    def flaky():
        if broken[0]:
            raise RuntimeError("no time")
        return clock()

    enforcer = Enforcer(registry, store, flaky)
    decision = enforcer.admit(call())
    assert not decision.allowed and "RuntimeError" in decision.message
    assert len(enforcer.events) == 1
    broken[0] = False
    assert enforcer.admit(call()).allowed


def write(path, data):
    path.write_text(data if isinstance(data, str) else json.dumps(data))


def test_load_dir_valid(tmp_path, plan):
    write(tmp_path / "a.json", {**plan_dict(), "plan_hash": plan_hash(plan)})
    write(tmp_path / "b.json", other_plan().to_dict())
    write(tmp_path / "notes.txt", "ignored")
    registry = PlanRegistry()
    registry.load_dir(tmp_path)
    assert registry.get(plan_hash(plan)) == plan
    assert registry.get(plan_hash(other_plan())) == other_plan()


@pytest.mark.parametrize(
    "bad, match",
    [
        ({**plan_dict(), "plan_hash": "0" * 64}, "does not match"),
        ({**plan_dict(), "plan_hash": None}, "must be a string"),
        ({**plan_dict(), "ticket": "nope"}, "ticket"),
        ('{"ticket": "CHG-0001", "ticket": "CHG-0002", "steps": []}', "duplicate key"),
        ("{not json", "b.json"),
        ([], "plan"),
    ],
)
def test_load_dir_refuses_and_loads_nothing(tmp_path, plan, bad, match):
    write(tmp_path / "a.json", plan_dict())
    write(tmp_path / "b.json", bad)
    registry = PlanRegistry()
    with pytest.raises(PlanError, match=match):
        registry.load_dir(tmp_path)
    assert registry.get(plan_hash(plan)) is None


def test_load_dir_missing_directory(tmp_path):
    with pytest.raises(NotADirectoryError):
        PlanRegistry().load_dir(tmp_path / "nope")


def test_registry_keeps_a_private_copy(plan):
    registry = PlanRegistry()
    digest = registry.add(plan)
    plan.steps[0].args["host"] = "b.example.com"
    assert registry.get(digest).steps[0].args == HOST


def test_call_context_is_frozen():
    with pytest.raises(AttributeError):
        call().tool = "x"
    assert replace(call(), tool="x").tool == "x"
