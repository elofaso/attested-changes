import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import pytest

from attested_changes import (
    Decision,
    DecisionError,
    ExecutionGate,
    GateError,
    RefusalCode,
    admit_without_lease,
    plan_hash,
    step_digest,
)
from conftest import T0, make_lease

HOST = {"host": "a.example.com"}
TOOLS = ("host.stop", "host.snapshot", "host.delete")


def run(gate, tool, args=HOST, session="session-1"):
    return gate.admit(tool, args, session)


def test_happy_path(gate, plan):
    assert gate.remaining == plan.steps
    for index, tool in enumerate(TOOLS):
        decision = run(gate, tool)
        assert decision.allowed and decision.code is None
        assert decision.step_index == index
        assert decision.step_id == plan.steps[index].id
        assert decision.observed_digest == decision.expected_digest
        assert decision.expected_digest == step_digest(plan_hash(plan), index, plan.steps[index])
    assert gate.is_complete
    assert gate.remaining == ()


def test_out_of_order_refused_and_cursor_unchanged(gate, plan):
    decision = run(gate, "host.delete")
    assert not decision.allowed
    assert decision.code is RefusalCode.STEP_MISMATCH
    assert (decision.step_index, decision.step_id) == (0, "stop")
    assert gate.remaining == plan.steps
    assert run(gate, "host.stop").allowed


def test_altered_args_refused(gate):
    decision = run(gate, "host.stop", {"host": "b.example.com"})
    assert decision.code is RefusalCode.STEP_MISMATCH
    assert run(gate, "host.stop", {**HOST, "force": True}).code is RefusalCode.STEP_MISMATCH


def test_replayed_step_refused(gate):
    assert run(gate, "host.stop").allowed
    assert run(gate, "host.stop").code is RefusalCode.STEP_MISMATCH


def test_call_after_completion_refused(gate):
    for tool in TOOLS:
        run(gate, tool)
    assert run(gate, "host.delete").code is RefusalCode.PLAN_COMPLETE


def test_expired_mid_plan(gate, clock):
    assert run(gate, "host.stop").allowed
    clock.advance(minutes=15)
    assert run(gate, "host.snapshot").code is RefusalCode.LEASE_EXPIRED
    assert len(gate.remaining) == 2


def test_not_yet_valid(gate, clock):
    clock.advance(seconds=-1)
    assert run(gate, "host.stop").code is RefusalCode.LEASE_NOT_YET_VALID


def test_wrong_session_refused(gate):
    assert run(gate, "host.stop", session="other").code is RefusalCode.LEASE_SESSION_MISMATCH


def test_gate_session_must_match_lease_session(plan, clock):
    gate = ExecutionGate(plan, make_lease(plan), "other", clock)
    assert run(gate, "host.stop", session="other").code is RefusalCode.LEASE_SESSION_MISMATCH


def test_check_order(gate, clock):
    gate.seal()
    clock.advance(hours=1)
    assert run(gate, "x", session="other").code is RefusalCode.LEASE_SESSION_MISMATCH
    assert run(gate, "x").code is RefusalCode.LEASE_EXPIRED


def test_sealed_refused(gate):
    gate.seal()
    assert run(gate, "host.stop").code is RefusalCode.GATE_SEALED


def test_sealed_reported_before_complete(gate):
    for tool in TOOLS:
        run(gate, tool)
    gate.seal()
    assert run(gate, "host.stop").code is RefusalCode.GATE_SEALED


@pytest.mark.parametrize(
    "overrides", [{"plan_hash": "0" * 64}, {"ticket": "CHG-0002"}], ids=["hash", "ticket"]
)
def test_constructor_mismatch(plan, clock, overrides):
    with pytest.raises(GateError) as error:
        ExecutionGate(plan, make_lease(plan, **overrides), "session-1", clock)
    assert error.value.code is RefusalCode.LEASE_PLAN_MISMATCH


@pytest.mark.parametrize(
    "args", [{"x": {1}}, {"x": float("nan")}, {"x": "\ud800"}], ids=["set", "nan", "surrogate"]
)
def test_unserializable_args_refused(gate, args):
    decision = run(gate, "host.stop", args)
    assert not decision.allowed
    assert decision.code is RefusalCode.STEP_MISMATCH
    assert decision.observed_digest == ""
    assert "could not be serialized" in decision.message
    assert len(gate.remaining) == 3


def test_cyclic_args_refused(gate):
    args: dict = {}
    args["self"] = args
    assert run(gate, "host.stop", args).code is RefusalCode.STEP_MISMATCH


def test_mutating_plan_after_construction_changes_nothing(gate, plan):
    plan.steps[0].args["host"] = "b.example.com"
    gate.remaining[0].args["host"] = "b.example.com"
    assert not run(gate, "host.stop", {"host": "b.example.com"}).allowed
    assert run(gate, "host.stop").allowed


def test_naive_clock_admits_nothing(plan):
    gate = ExecutionGate(plan, make_lease(plan), "session-1", lambda: datetime(2026, 1, 1, 12))
    with pytest.raises(TypeError):
        run(gate, "host.stop")
    assert len(gate.remaining) == 3


def test_default_clock(plan):
    lease = make_lease(plan, issued_at=T0, expires_at=T0 + timedelta(days=36500))
    decision = ExecutionGate(plan, lease, "session-1").admit("host.stop", HOST, "session-1")
    # Real time may precede T0; either way the decision comes from the real clock.
    assert decision.allowed or decision.code is RefusalCode.LEASE_NOT_YET_VALID


def test_concurrent_calls_consume_a_step_once(gate):
    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(lambda _: run(gate, "host.stop"), range(64)))
    assert sum(d.allowed for d in decisions) == 1


def test_ledger_records_every_decision_in_order(gate, clock):
    made = []
    for tool, session in [
        ("host.delete", "session-1"),
        ("host.stop", "other"),
        ("host.stop", "session-1"),
    ]:
        made.append((clock.now, run(gate, tool, session=session)))
        clock.advance(seconds=1)
    gate.seal()
    made.append((clock.now, run(gate, "host.snapshot")))
    assert gate.ledger == tuple(made)
    assert [d.allowed for _, d in gate.ledger] == [False, False, True, False]


@pytest.mark.parametrize("args", [HOST, {}, {"x": {1}}])
def test_admit_without_lease_never_allows(args):
    decision = admit_without_lease("host.stop", args)
    assert not decision.allowed
    assert decision.code is RefusalCode.NO_LEASE
    assert decision.step_index is None


@pytest.mark.parametrize("tool", ["host.stop", "host.delete"])
def test_decision_round_trip(gate, tool):
    for decision in (
        gate.admit(tool, {"host": "a.example.com"}, "session-1"),
        admit_without_lease(tool, {}),
    ):
        assert Decision.from_dict(json.loads(json.dumps(decision.to_dict()))) == decision


@pytest.mark.parametrize(
    "change",
    [
        {"allowed": "true"},
        {"allowed": 1},
        {"allowed": True},
        {"code": None},
        {"code": "NOPE"},
        {"step_index": True},
        {"message": None},
        {"extra": 1},
    ],
)
def test_decision_from_dict_refuses(change):
    with pytest.raises(DecisionError):
        Decision.from_dict({**admit_without_lease("t", {}).to_dict(), **change})
