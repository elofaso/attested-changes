import asyncio
import importlib
import json
import sys
from datetime import UTC, datetime, timedelta

import pytest

import contextforge_stub as stub
from attested_changes import AdmitEvent, CompleteEvent, Plan
from conftest import make_lease, plan_dict

MODULE = "attested_changes.contextforge.plugin"
HOST = {"host": "a.example.com"}
HEADERS = {"x-attested-lease": "lease-1", "x-attested-session": "session-1"}


@pytest.fixture
def module(monkeypatch):
    stub.install(monkeypatch)
    monkeypatch.delitem(sys.modules, MODULE, raising=False)
    yield importlib.import_module(MODULE)
    sys.modules.pop(MODULE, None)


@pytest.fixture
def plugin(module, tmp_path):
    (tmp_path / "plan.json").write_text(json.dumps(plan_dict()))
    plugin = module.AttestedChangesPlugin(stub.PluginConfig(config={"plans_dir": str(tmp_path)}))
    now = datetime.now(UTC)
    plugin.lease_store.put(
        make_lease(
            Plan.from_dict(plan_dict()),
            issued_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
        )
    )
    return plugin


def context(request_id="req-1"):
    return stub.PluginContext(stub.GlobalContext(request_id))


def pre(plugin, ctx, name="host.stop", args=HOST, headers=HEADERS):
    wrapped = None if headers is None else stub.HttpHeaderPayload(dict(headers))
    return asyncio.run(plugin.tool_pre_invoke(stub.ToolPreInvokePayload(name, args, wrapped), ctx))


def post(plugin, ctx, result):
    return asyncio.run(
        plugin.tool_post_invoke(stub.ToolPostInvokePayload("host.stop", result), ctx)
    )


def test_allow_passes_through(plugin):
    ctx = context()
    result = pre(plugin, ctx)
    assert result.continue_processing
    assert result.violation is None and result.modified_payload is None
    assert post(plugin, ctx, {"content": []}).continue_processing
    admit, done = plugin.enforcer.events
    assert isinstance(admit, AdmitEvent) and admit.decision.allowed
    assert isinstance(done, CompleteEvent)
    assert (done.request_id, done.tool, done.outcome) == ("req-1", "host.stop", "returned")


def test_error_result_recorded_as_error(plugin):
    ctx = context()
    pre(plugin, ctx)
    post(plugin, ctx, {"isError": True})
    assert plugin.enforcer.events[-1].outcome == "error"


def test_refusal_blocks_with_code_and_message(plugin):
    result = pre(plugin, context(), name="host.delete")
    assert not result.continue_processing
    assert result.violation.code == "STEP_MISMATCH"
    assert "'stop'" in result.violation.description
    assert result.violation.reason == result.violation.description


@pytest.mark.parametrize(
    "headers",
    [
        None,
        {},
        {"x-attested-session": "session-1"},
        {**HEADERS, "X-Attested-Lease": "lease-2"},
    ],
)
def test_missing_or_ambiguous_lease_header(plugin, headers):
    result = pre(plugin, context(), headers=headers)
    assert not result.continue_processing
    assert result.violation.code == "NO_LEASE"


def test_missing_session_header(plugin):
    result = pre(plugin, context(), headers={"x-attested-lease": "lease-1"})
    assert result.violation.code == "LEASE_SESSION_MISMATCH"


def test_header_names_are_case_insensitive(plugin):
    headers = {"X-Attested-Lease": "lease-1", "X-Attested-Session": "session-1"}
    assert pre(plugin, context(), headers=headers).continue_processing


def test_dict_subclass_args_are_accepted(plugin):
    """The framework hands plugins copy-on-write dict subclasses."""

    class Wrapped(dict):
        pass

    assert pre(plugin, context(), args=Wrapped(HOST)).continue_processing


def test_unreadable_args_block(plugin):
    args = {}
    args["self"] = args
    result = pre(plugin, context(), args=args)
    assert result.violation.code == "NO_LEASE"


@pytest.mark.parametrize("config", [None, {}, {"plans_dir": ".", "extra": 1}])
def test_bad_config_refused(module, config):
    with pytest.raises(ValueError, match="plans_dir"):
        module.AttestedChangesPlugin(stub.PluginConfig(config=config))


def test_import_without_contextforge_names_the_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "cpex", None)
    monkeypatch.setitem(sys.modules, "cpex.framework", None)
    monkeypatch.delitem(sys.modules, MODULE, raising=False)
    with pytest.raises(ImportError, match="'contextforge' extra"):
        importlib.import_module(MODULE)
