import math

import pytest

from attested_changes import Check, Plan, PlanError, Predicate, Step
from conftest import plan_dict


def test_round_trip(plan):
    assert Plan.from_dict(plan.to_dict()) == plan


def test_optional_keys_default():
    d = plan_dict()
    del d["checks"], d["description"]
    plan = Plan.from_dict(d)
    assert plan.checks == () and plan.description == ""
    assert plan.to_dict()["checks"] == []


def test_args_are_copied_in_and_out():
    d = plan_dict()
    plan = Plan.from_dict(d)
    d["steps"][0]["args"]["host"] = "b.example.com"
    plan.to_dict()["steps"][0]["args"]["host"] = "c.example.com"
    assert plan.steps[0].args == {"host": "a.example.com"}


def _set(path, value):
    def mutate(d):
        for key in path[:-1]:
            d = d[key]
        d[path[-1]] = value

    return mutate


def _delete(path):
    def mutate(d):
        for key in path[:-1]:
            d = d[key]
        del d[path[-1]]

    return mutate


S = ("steps", 0)
C = ("checks", 0)
CASES = {
    "unknown plan key": (_set(("extra",), 1), "extra"),
    "unknown step key": (_set((*S, "extra"), 1), "extra"),
    "unknown check key": (_set((*C, "extra"), 1), "extra"),
    "unknown expect key": (_set((*C, "expect", "extra"), 1), "extra"),
    "missing ticket": (_delete(("ticket",)), "ticket"),
    "missing steps": (_delete(("steps",)), "steps"),
    "missing step tool": (_delete((*S, "tool")), "tool"),
    "missing check select": (_delete((*C, "select")), "select"),
    "missing expect op": (_delete((*C, "expect", "op")), "op"),
    "missing expect value": (_set((*C, "expect"), {"op": "equals"}), "value"),
    "ticket type": (_set(("ticket",), 1), "ticket"),
    "steps type": (_set(("steps",), {}), "steps"),
    "checks type": (_set(("checks",), None), "checks"),
    "step type": (_set(S, []), r"steps\[0\]"),
    "description type": (_set(("description",), None), "description"),
    "tool type": (_set((*S, "tool"), 5), "tool"),
    "empty tool": (_set((*S, "tool"), ""), "tool"),
    "select type": (_set((*C, "select"), 5), "select"),
    "bad op": (_set((*C, "expect"), {"op": "regex", "value": 1}), "op"),
    "count not int": (_set((*C, "expect"), {"op": "count", "value": "1"}), "value"),
    "count bool": (_set((*C, "expect"), {"op": "count", "value": True}), "value"),
    "count negative": (_set((*C, "expect"), {"op": "count", "value": -1}), "value"),
    "absent with value": (_set((*C, "expect"), {"op": "absent", "value": 1}), "value"),
    "expect value not json": (_set((*C, "expect"), {"op": "equals", "value": {1}}), "value"),
    "duplicate step id": (_set(("steps", 1, "id"), "stop"), "duplicate"),
    "empty steps": (_set(("steps",), []), "steps"),
    "bad ticket": (_set(("ticket",), "chg-1"), "ticket"),
    "ticket trailing newline": (_set(("ticket",), "CHG-0001\n"), "ticket"),
    "bad step id": (_set((*S, "id"), "Stop"), "id"),
    "long step id": (_set((*S, "id"), "a" * 65), "id"),
    "bad check id": (_set((*C, "id"), "-x"), "id"),
    "args not object": (_set((*S, "args"), [1]), "args"),
    "args non-json": (_set((*S, "args"), {"x": (1,)}), "args"),
    "args non-string key": (_set((*S, "args"), {1: 2}), "args"),
    "args nan": (_set((*S, "args"), {"x": math.nan}), "args"),
    "args infinity": (_set((*C, "args"), {"x": [math.inf]}), "args"),
}


@pytest.mark.parametrize(("mutate", "match"), CASES.values(), ids=CASES.keys())
def test_validation_errors(mutate, match):
    d = plan_dict()
    mutate(d)
    with pytest.raises(PlanError, match=match):
        Plan.from_dict(d)


def test_duplicate_check_id():
    d = plan_dict()
    d["checks"].append(dict(d["checks"][0]))
    with pytest.raises(PlanError, match="duplicate"):
        Plan.from_dict(d)


def test_cyclic_args_rejected():
    args: dict = {}
    args["self"] = args
    with pytest.raises(PlanError, match="args"):
        Step("a", "t", args)


def test_plan_error_is_value_error():
    with pytest.raises(ValueError):
        Plan.from_dict([])


def test_direct_construction_is_validated():
    with pytest.raises(PlanError):
        Plan(ticket="CHG-0001", steps=(), checks=())
    with pytest.raises(PlanError):
        Check("a", "t", {}, "x", {"op": "absent"})
    with pytest.raises(PlanError):
        Predicate("count", 1.0)
