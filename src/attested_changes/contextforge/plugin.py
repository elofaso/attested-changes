"""ContextForge plugin: marshals tool hooks into ``Enforcer`` calls. No policy here.

Built from docs/contextforge-notes.md.

The plugin must run with ``mode: sequential`` and ``on_error: fail``, with a
config of exactly ``{"plans_dir": ...}`` naming a directory whose plan files all
load. The constructor checks all of this, and one of two things happens if any
of it is wrong:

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
  gap, and each manager holds its own gate state.

Other things the gateway has to be configured for, none of which this code can
check:

* Plugins see the headers bound for the upstream server, not the caller's. The
  two ``x-attested-*`` headers arrive only with ``ENABLE_HEADER_PASSTHROUGH=true``
  and both names on the passthrough allowlist; otherwise every call is refused
  with ``NO_LEASE``.
* The lease store is in memory and starts empty. Only code holding this object
  can fill it, so under a real gateway every call is refused until M3 replaces
  it with the lease service.
"""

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

from ..enforcer import CallContext, Enforcer, InMemoryLeaseStore, PlanRegistry
from ..gate import RefusalCode

_LOG = logging.getLogger(__name__)

LEASE_HEADER = "x-attested-lease"
SESSION_HEADER = "x-attested-session"
_STATE_KEY = "attested_changes.call"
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


def _config_problems(settings: Any, registry: PlanRegistry) -> list[str]:
    """Check the plugin's own config and load its plans into ``registry``."""
    if not isinstance(settings, Mapping):
        return [f"plugin config must be a mapping holding 'plans_dir', not {settings!r}"]
    problems = []
    extra = sorted(repr(key) for key in settings if key != "plans_dir")
    if extra:
        problems.append(
            "plugin config must hold exactly one key, 'plans_dir'; "
            f"unexpected: {', '.join(extra)}"
        )
    plans_dir = settings.get("plans_dir")
    if "plans_dir" not in settings:
        problems.append("plugin config has no 'plans_dir'")
    elif not isinstance(plans_dir, str) or not plans_dir:
        problems.append(f"plans_dir must be a non-empty string, not {plans_dir!r}")
    else:
        try:
            registry.load_dir(plans_dir)
        except Exception as exc:  # any failure to load is a reason to refuse
            problems.append(f"cannot load plans from {plans_dir!r}: {exc}")
    return problems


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
        problems += _config_problems(config.config or {}, registry)
        self._misconfigured: str | None = None
        if problems:
            reasons = "; ".join(problems)
            if _fail_on_plugin_error():
                raise ValueError(reasons)
            self._misconfigured = f"plugin is misconfigured: {reasons}"
            _LOG.error("refusing every tool call, %s", self._misconfigured)
        self.lease_store = InMemoryLeaseStore()  # replaced by the lease service in M3
        self.enforcer = Enforcer(registry, self.lease_store)

    async def tool_pre_invoke(
        self, payload: ToolPreInvokePayload, context: PluginContext
    ) -> ToolPreInvokeResult:
        """Block whatever ``Enforcer.admit`` refuses; change nothing otherwise.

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
            decision = self.enforcer.admit(call)
        else:
            decision = self.enforcer.refuse(
                call, RefusalCode.PLUGIN_MISCONFIGURED, self._misconfigured
            )
        if decision.allowed:
            # The post payload has neither arguments nor headers; keep them here.
            context.state[_STATE_KEY] = call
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
        self.enforcer.complete(call, payload.result)
        return ToolPostInvokeResult()
