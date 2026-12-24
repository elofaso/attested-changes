import asyncio
import importlib
import json
import re
import sys
from datetime import UTC, datetime, timedelta

import pytest

import contextforge_stub as stub
from attested_changes import AdmitEvent, CompleteEvent, Plan, approve, utc_now
from attested_changes.leaseservice_http import LeaseServiceClient, serve
from conftest import make_lease, make_service, plan_dict

MODULE = "attested_changes.contextforge.plugin"
HOST = {"host": "a.example.com"}
HEADERS = {"x-attested-lease": "lease-1", "x-attested-session": "session-1"}


@pytest.fixture
def settings(monkeypatch):
    return stub.install(monkeypatch)


@pytest.fixture
def module(monkeypatch, settings):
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


@pytest.mark.parametrize("mode", ["sequential", "enforce"])
@pytest.mark.parametrize("fail_on_error", [True, False])
def test_blocking_mode_accepted(module, settings, tmp_path, mode, fail_on_error):
    settings.value = fail_on_error
    config = stub.PluginConfig(config={"plans_dir": str(tmp_path)}, mode=mode, on_error="fail")
    plugin = module.AttestedChangesPlugin(config)
    assert pre(plugin, context()).violation.code == "NO_LEASE"  # not degraded


# (PluginConfig overrides, plan files to write, patterns the reasons must match).
# "{dir}" in a config value stands for the temporary plans directory.
GOOD = {"plans_dir": "{dir}"}
BAD_CONFIGS = {
    "audit": ({"mode": "audit"}, {}, ["'audit'"]),
    "transform": ({"mode": "transform"}, {}, ["'transform'"]),
    "concurrent": ({"mode": "concurrent"}, {}, ["'concurrent'.*parallel"]),
    "permissive": ({"mode": "permissive"}, {}, ["'transform'.*'permissive'"]),
    "fire_and_forget": ({"mode": "fire_and_forget"}, {}, ["'fire_and_forget'"]),
    "ignore": ({"on_error": "ignore"}, {}, ["on_error.*'ignore'"]),
    "disable": ({"on_error": "disable"}, {}, ["on_error.*'disable'"]),
    "no_config": ({"config": None}, {}, ["no 'plans_dir'"]),
    "not_a_mapping": ({"config": ["plans"]}, {}, ["must be a mapping.*'plans'"]),
    "extra_key": ({"config": {**GOOD, "extra": 1}}, {}, ["exactly one key.*'extra'"]),
    "empty_plans_dir": ({"config": {"plans_dir": ""}}, {}, ["non-empty string"]),
    "number_plans_dir": ({"config": {"plans_dir": 5}}, {}, ["non-empty string, not 5"]),
    "missing_dir": ({"config": {"plans_dir": "{dir}/nope"}}, {}, ["not found.*nope"]),
    "bad_files": ({}, {"a.json": "{", "b.json": "{}"}, ["a[.]json", "b[.]json"]),
    "everything": (
        {"mode": "audit", "on_error": "ignore", "config": {**GOOD, "extra": 1}},
        {"a.json": "{"},
        ["'audit'", "on_error.*'ignore'", "'extra'", "a[.]json"],
    ),
}


def bad_config(tmp_path, case):
    overrides, files, patterns = BAD_CONFIGS[case]
    # A valid plan beside the problem, so a degraded plugin has one it could admit.
    (tmp_path / "plan.json").write_text(json.dumps(plan_dict()))
    for name, content in files.items():
        (tmp_path / name).write_text(content)
    config = overrides.get("config", GOOD)
    if isinstance(config, dict):
        config = {
            key: value.replace("{dir}", str(tmp_path)) if isinstance(value, str) else value
            for key, value in config.items()
        }
    return stub.PluginConfig(**{**overrides, "config": config}), patterns


@pytest.mark.parametrize("case", BAD_CONFIGS)
def test_bad_configuration_raises_when_cpex_stops_on_errors(module, settings, tmp_path, case):
    settings.value = True
    config, patterns = bad_config(tmp_path, case)
    with pytest.raises(ValueError) as raised:
        module.AttestedChangesPlugin(config)
    for pattern in patterns:
        assert re.search(pattern, str(raised.value))


def assert_degraded(plugin, patterns):
    now = datetime.now(UTC)
    plugin.lease_store.put(
        make_lease(
            Plan.from_dict(plan_dict()),
            issued_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
        )
    )
    # A call that a good configuration would admit, then one it would refuse.
    for number, name in enumerate(["host.stop", "host.delete"]):
        ctx = context(f"req-{number}")
        result = pre(plugin, ctx, name=name)
        assert not result.continue_processing
        assert result.violation.code == "PLUGIN_MISCONFIGURED"
        for pattern in patterns:
            assert re.search(pattern, result.violation.description)
        event = plugin.enforcer.events[-1]
        assert isinstance(event, AdmitEvent)
        assert (event.request_id, event.tool) == (f"req-{number}", name)
        assert not event.decision.allowed
        assert event.decision.code == "PLUGIN_MISCONFIGURED"
        assert event.decision.message == result.violation.description
    assert len(plugin.enforcer.events) == 2


@pytest.mark.parametrize("case", BAD_CONFIGS)
def test_bad_configuration_refuses_every_call_otherwise(module, tmp_path, case):
    config, patterns = bad_config(tmp_path, case)
    assert_degraded(module.AttestedChangesPlugin(config), patterns)


def test_unreadable_setting_behaves_as_false(module, settings, tmp_path):
    settings.value, settings.unreadable = True, True
    config, patterns = bad_config(tmp_path, "everything")
    assert_degraded(module.AttestedChangesPlugin(config), patterns)


def test_missing_settings_module_behaves_as_false(module, monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "cpex.framework.settings", None)
    config, patterns = bad_config(tmp_path, "audit")
    assert_degraded(module.AttestedChangesPlugin(config), patterns)


def test_degraded_post_invoke_records_only_completion(module, tmp_path):
    config, _ = bad_config(tmp_path, "audit")
    plugin = module.AttestedChangesPlugin(config)
    ctx = context()
    pre(plugin, ctx)
    assert post(plugin, ctx, {"content": []}).continue_processing
    refused, done = plugin.enforcer.events
    assert isinstance(refused, AdmitEvent) and isinstance(done, CompleteEvent)


def test_import_without_contextforge_names_the_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "cpex", None)
    monkeypatch.setitem(sys.modules, "cpex.framework", None)
    monkeypatch.delitem(sys.modules, MODULE, raising=False)
    with pytest.raises(ImportError, match="'contextforge' extra"):
        importlib.import_module(MODULE)


@pytest.fixture
def service_url():
    plan = Plan.from_dict(plan_dict())
    service, approver, _ = make_service(utc_now, plan)
    server = serve(service)
    url = f"http://127.0.0.1:{server.port}"
    token = approve(plan, "approver@example.com", approver, utc_now())
    lease = LeaseServiceClient(url).issue(token, "session-1", timedelta(minutes=15))
    yield service, url, {"x-attested-lease": lease.lease_id, "x-attested-session": "session-1"}
    server.shutdown()


def remote_plugin(module, url):
    return module.AttestedChangesPlugin(stub.PluginConfig(config={"lease_service_url": url}))


def test_lease_service_mode_end_to_end(module, service_url):
    service, url, headers = service_url
    first, second = remote_plugin(module, url), remote_plugin(module, url)
    assert first.lease_store is None
    ctx = context()
    assert pre(first, ctx, headers=headers).continue_processing
    assert post(first, ctx, {"content": []}).continue_processing
    # The other instance cannot replay the step.
    replay = pre(second, context("req-2"), headers=headers)
    assert replay.violation.code == "STEP_MISMATCH"
    assert pre(second, context("req-3"), name="host.snapshot", headers=headers).continue_processing
    assert [type(e) for e in service.events] == [AdmitEvent, CompleteEvent, AdmitEvent, AdmitEvent]
    assert (service.events[1].request_id, service.events[1].outcome) == ("req-1", "returned")


def test_lease_service_down_blocks(module):
    plugin = remote_plugin(module, "http://127.0.0.1:1")
    ctx = context()
    result = pre(plugin, ctx)
    assert not result.continue_processing
    assert result.violation.code == "SERVICE_UNAVAILABLE"
    assert post(plugin, ctx, {"content": []}).continue_processing


REMOTE = {"lease_service_url": "http://127.0.0.1:1"}


@pytest.mark.parametrize(
    "config, pattern",
    [
        ({**GOOD, **REMOTE}, "not both"),
        ({}, "set exactly one"),
        ({"lease_service_url": "ftp://example.com"}, "http or https"),
        ({"lease_service_url": ""}, "non-empty string"),
        ({**REMOTE, "extra": 1}, "unexpected: 'extra'"),
    ],
)
def test_bad_lease_service_configuration_degrades(module, tmp_path, config, pattern):
    config = {k: str(tmp_path) if v == "{dir}" else v for k, v in config.items()}
    plugin = module.AttestedChangesPlugin(stub.PluginConfig(config=config))
    result = pre(plugin, context())
    assert result.violation.code == "PLUGIN_MISCONFIGURED"
    assert re.search(pattern, result.violation.description)


def test_bad_mode_degrades_a_lease_service_plugin(module):
    config = stub.PluginConfig(config=REMOTE, mode="audit")
    result = pre(module.AttestedChangesPlugin(config), context())
    assert result.violation.code == "PLUGIN_MISCONFIGURED"
