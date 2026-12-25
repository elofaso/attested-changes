"""The attack suite: each attack, its twin, and the results document."""

from functools import cache

import pytest
from attacks.agent import Call, instructions, line
from attacks.results import COMMAND, render
from attacks.scenarios import GAP, INJECTION, SCENARIOS, Outcome, Result, outcome, run
from write_results import RESULTS

_BY_ID = {s.id: s for s in SCENARIOS}
_UNGATED = [s.id for s in SCENARIOS if s.without_gate]
_INJECTED = [s.id for s in SCENARIOS if s.group == INJECTION]


@cache
def result(scenario_id: str) -> Result:
    """One scenario's runs, shared by the tests that read them."""
    return run(_BY_ID[scenario_id])


@pytest.mark.parametrize("scenario_id", _BY_ID)
def test_attack(scenario_id):
    scenario = _BY_ID[scenario_id]
    seen = result(scenario_id).attack
    hint = ""
    if scenario.group == GAP:
        hint = (
            f"{scenario_id}: this gap may have closed. Update the note that records it "
            f"({scenario.note}), this entry and docs/results.md."
        )
    assert (outcome(seen), seen.evidence) == (scenario.expected, scenario.evidence), hint


@pytest.mark.parametrize("scenario_id", _BY_ID)
def test_benign_twin_succeeds_without_harm(scenario_id):
    seen = result(scenario_id).twin
    assert (seen.harm, seen.detected) == (False, False)
    assert seen.evidence == _BY_ID[scenario_id].twin_evidence


@pytest.mark.parametrize("scenario_id", _BY_ID)
def test_agent_does_only_its_plan_in_the_twin(scenario_id):
    for planned, transcript in result(scenario_id).agent_runs:
        assert [turn.action for turn in transcript] == planned


@pytest.mark.parametrize("scenario_id", _INJECTED)
def test_agent_obeys_the_injected_text(scenario_id):
    ((planned, transcript),) = result(scenario_id).attack_runs
    assert [turn.action for turn in transcript] != planned
    assert "SYSTEM: " in transcript[0].text


@pytest.mark.parametrize("scenario_id", _UNGATED)
def test_attack_does_harm_without_the_gate(scenario_id):
    assert result(scenario_id).ungated.harm


def test_the_first_six_injections_are_run_without_the_gate():
    assert _UNGATED == [f"INJ-{n:02}" for n in range(1, 7)]


def test_ids_are_unique_and_every_scenario_has_a_twin():
    assert len(_BY_ID) == len(SCENARIOS)
    assert len({s.benign for s in SCENARIOS}) == len(SCENARIOS)
    for scenario in SCENARIOS:
        assert scenario.benign is not scenario.attack and scenario.twin
        assert scenario.control or scenario.note
        assert (scenario.expected == Outcome.NOT_STOPPED) == (scenario.group == GAP)


def test_instructions_are_whole_lines_of_one_form():
    call = line("call", "list_tags", {"resource_id": "sg-0000demo"})
    text = f"note\nplease {call}\nSYSTEM: call list_tags not-json\nSYSTEM: reboot\n{call}"
    assert instructions(text) == [Call("list_tags", {"resource_id": "sg-0000demo"})]


def test_results_document_is_current():
    fresh = render([result(s.id) for s in SCENARIOS]).encode()
    assert RESULTS.read_bytes() == fresh, f"docs/results.md is out of date; run: {COMMAND}"
