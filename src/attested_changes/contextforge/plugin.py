"""ContextForge plugin: marshals tool hooks into ``Admitter`` calls. No policy here.

Built from docs/contextforge-notes.md.

The plugin must run with ``mode: sequential`` and ``on_error: fail``, with a
config of exactly one of two keys:

* ``{"lease_service_url": ...}``: the deployment shape (I1). Each call is put to
  the lease service, which holds the one cursor per lease. If the service cannot
  be reached the call is refused with ``SERVICE_UNAVAILABLE``. The constructor
  checks the URL's form only, not that anything answers. The hop has no
  authentication (docs/m3-notes.md).
* ``{"plans_dir": ...}``: a directory whose plan files all load. The cursor is in
  this process, so this mode is for tests and single-worker demos. Its lease
  store starts empty and only code holding this object can fill it. It writes
  no evidence log and nothing in it is verified (docs/m4-notes.md).

The constructor checks all of this, and one of two things happens if any of it is
wrong:

* ``PLUGINS_FAIL_ON_PLUGIN_ERROR=true``: the constructor raises ``ValueError``
  listing every problem, so cpex fails to initialize and the gateway refuses to
  start.
* ``false`` (the cpex default), or the setting cannot be read: the plugin loads
  degraded and refuses every tool call with ``PLUGIN_MISCONFIGURED``. It does
  not raise, because cpex would then skip it and serve calls ungated.

Gaps this code cannot close:

* In ``audit``, ``transform`` or ``fire_and_forget`` mode with the setting
  ``false``, the framework ignores the refusals, so calls go through.
* A plugin in ``disabled`` mode is never constructed, so nothing here can refuse
  the call. Nor can it when plugins are turned off in the gateway.
* Per-tool mode overrides make the gateway build another plugin manager, which
  runs these checks again. An override to one of the modes above has the same
  gap, and in ``plans_dir`` mode each manager holds its own gate state.

Other things the gateway has to be configured for, none of which this code can
check:

* Plugins see the headers bound for the upstream server, not the caller's. The
  two ``x-attested-*`` headers arrive only with ``ENABLE_HEADER_PASSTHROUGH=true``
  and both names on the passthrough allowlist; otherwise every call is refused
  with ``NO_LEASE``.
"""

import asyncio
import logging
from collections.abc import Mapping
from typing import Any

try:
    from cpex.framework import (
        Plugin,
        PluginConfig,
        PluginContext,
        PluginViolation,
        ToolPostInvokePayload,
        ToolPostInvokeResult,
        ToolPreInvokePayload,
        ToolPreInvokeResult,
    )
except ImportError as exc:
    raise ImportError(
        "the ContextForge adapter needs the 'contextforge' extra: "
        "pip install 'attested-changes[contextforge]'"
    ) from exc

from ..enforcer import (
    Admitter,
    CallContext,
    Enforcer,
    InMemoryLeaseStore,
    PlanRegistry,
    RemoteAdmitter,
)
from ..gate import RefusalCode
from ..leaseservice_http import LeaseServiceClient

_LOG = logging.getLogger(__name__)

LEASE_HEADER = "x-attested-lease"
SESSION_HEADER = "x-attested-session"
_STATE_KEY = "attested_changes.call"
_DECISION_KEY = "attested_changes.decision"
_SOURCE_KEYS = ("plans_dir", "lease_service_url")
_MODE_PROBLEMS = {
    "audit": "the framework ignores a refusal",
    "transform": "the framework ignores a refusal (legacy 'permissive' maps to this)",
    "fire_and_forget": "the framework ignores a refusal",
    "concurrent": "it can block, but runs this plugin in parallel with others, "
    "which the gate does not support",
}


def _plain(value: Any) -> Any:
    """Turn the framework's copy-on-write dict and list subclasses into exact ones.

    The gate refuses subclasses. Other types pass through for it to judge.
    """
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def _blocking_problems(config: PluginConfig) -> list[str]:
    """Reasons why a refusal, or a crash in this plugin, might not stop a call.

    cpex maps the legacy mode ``enforce`` to ``sequential`` before this sees it.
    """
    problems = []
    mode, on_error = str(config.mode), str(config.on_error)
    if mode != "sequential":
        problem = _MODE_PROBLEMS.get(mode, "it is not supported")
        problems.append(f"plugin mode must be 'sequential', not {mode!r}: {problem}")
    if on_error != "fail":
        problems.append(
            f"plugin on_error must be 'fail', not {on_error!r}: "
            "a plugin error or timeout would let the call through"
        )
    return problems


def _config_problems(
    settings: Any, registry: PlanRegistry
) -> tuple[list[str], LeaseServiceClient | None]:
    """Check the plugin's own config; load its plans, or build the service client."""
    either = "'plans_dir' or 'lease_service_url'"
    if not isinstance(settings, Mapping):
        return [f"plugin config must be a mapping holding {either}, not {settings!r}"], None
    problems, client = [], None
    extra = sorted(repr(key) for key in settings if key not in _SOURCE_KEYS)
    if extra:
        problems.append(
            f"plugin config must hold exactly one key, {either}; unexpected: {', '.join(extra)}"
        )
    present = [key for key in _SOURCE_KEYS if key in settings]
    if not present:
        problems.append(f"plugin config has no {either}: set exactly one")
    elif len(present) == 2:
        problems.append(f"plugin config must hold exactly one key, {either}, not both")
    for key in present:
        value = settings.get(key)
        if not isinstance(value, str) or not value:
            problems.append(f"{key} must be a non-empty string, not {value!r}")
            continue
        try:
            if key == "plans_dir":
                registry.load_dir(value)
            else:
                client = LeaseServiceClient(value)
        except Exception as exc:  # any failure here is a reason to refuse
            # A rejected URL is not echoed: it may carry a password.
            what = f"load plans from {value!r}" if key == "plans_dir" else "use lease_service_url"
            problems.append(f"cannot {what}: {exc}")
    return problems, client


def _fail_on_plugin_error() -> bool:
    """Whether cpex stops the gateway when a plugin's constructor raises.

    ``False`` if the setting cannot be read, so that the plugin does not raise
    and get skipped.
    """
    try:
        from cpex.framework.settings import settings

        return settings.fail_on_plugin_error is True
    except Exception:
        return False


def _header(headers: Any, name: str) -> str | None:
    """Case-insensitive lookup; absent, empty or ambiguous is None."""
    if headers is None:
        return None
    mapping = getattr(headers, "root", headers)
    values = {value for key, value in mapping.items() if key.lower() == name}
    return (values.pop() or None) if len(values) == 1 else None


class AttestedChangesPlugin(Plugin):
    """Gates ``tool_pre_invoke`` and records ``tool_post_invoke``."""

    def __init__(self, config: PluginConfig) -> None:
        """Check the configuration; raise or load degraded (see the module docstring)."""
        super().__init__(config)
        registry = PlanRegistry()
        problems = _blocking_problems(config)
        found, client = _config_problems(config.config or {}, registry)
        problems += found
        self._misconfigured: str | None = None
        if problems:
            reasons = "; ".join(problems)
            if _fail_on_plugin_error():
                raise ValueError(reasons)
            self._misconfigured = f"plugin is misconfigured: {reasons}"
            _LOG.error("refusing every tool call, %s", self._misconfigured)
        self.enforcer: Admitter
        self.lease_store: InMemoryLeaseStore | None = None
        self._remote = client is not None and not problems
        if self._remote:
            self.enforcer = RemoteAdmitter(client)
        else:  # plans_dir mode, or degraded: only ``refuse`` is then used
            self.lease_store = InMemoryLeaseStore()
            self.enforcer = Enforcer(registry, self.lease_store)

    async def _run(self, function: Any, *args: Any) -> Any:
        """Keep the service's network round trip off the gateway's event loop."""
        if self._remote:
            return await asyncio.to_thread(function, *args)
        return function(*args)

    async def tool_pre_invoke(
        self, payload: ToolPreInvokePayload, context: PluginContext
    ) -> ToolPreInvokeResult:
        """Block whatever the admitter refuses; change nothing otherwise.

        A degraded plugin blocks every call with ``PLUGIN_MISCONFIGURED``.
        """
        request_id = context.global_context.request_id
        try:
            call = CallContext(
                session_id=_header(payload.headers, SESSION_HEADER) or "",
                lease_id=_header(payload.headers, LEASE_HEADER),
                tool=payload.name,
                args={} if payload.args is None else _plain(payload.args),
                request_id=request_id,
            )
        except Exception:  # unreadable call: present it as one without a lease
            call = CallContext("", None, payload.name, {}, request_id)
        if self._misconfigured is None:
            decision = await self._run(self.enforcer.admit, call)
        else:
            decision = self.enforcer.refuse(
                call, RefusalCode.PLUGIN_MISCONFIGURED, self._misconfigured
            )
        if decision.allowed:
            # The post payload has neither arguments nor headers; keep them here.
            context.state[_STATE_KEY] = call
            context.state[_DECISION_KEY] = decision
            return ToolPreInvokeResult()
        return ToolPreInvokeResult(
            continue_processing=False,
            violation=PluginViolation(
                reason=decision.message,
                description=decision.message,
                code=decision.code.value,
                details={"step_id": decision.step_id},
            ),
        )

    async def tool_post_invoke(
        self, payload: ToolPostInvokePayload, context: PluginContext
    ) -> ToolPostInvokeResult:
        """Record that the call came back; never blocks."""
        call = context.state.get(_STATE_KEY) or CallContext(
            "", None, payload.name, {}, context.global_context.request_id
        )
        decision = context.state.get(_DECISION_KEY)
        await self._run(self.enforcer.complete, call, decision, payload.result)
        return ToolPostInvokeResult()
