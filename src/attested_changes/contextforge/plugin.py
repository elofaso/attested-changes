"""ContextForge plugin: marshals tool hooks into ``Enforcer`` calls. No policy here.

Built from docs/contextforge-notes.md. Things the gateway has to be configured
for, none of which this code can check:

* Plugins see the headers bound for the upstream server, not the caller's. The
  two ``x-attested-*`` headers arrive only with ``ENABLE_HEADER_PASSTHROUGH=true``
  and both names on the passthrough allowlist; otherwise every call is refused
  with ``NO_LEASE``.
* The plugin must run with ``mode: sequential`` and ``on_error: fail``. In
  ``audit`` or ``transform`` mode the framework ignores a refusal.
* The lease store is in memory and starts empty. Only code holding this object
  can fill it, so under a real gateway every call is refused until M3 replaces
  it with the lease service.
"""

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

LEASE_HEADER = "x-attested-lease"
SESSION_HEADER = "x-attested-session"
_STATE_KEY = "attested_changes.call"


def _plain(value: Any) -> Any:
    """Turn the framework's copy-on-write dict and list subclasses into exact ones.

    The gate refuses subclasses. Other types pass through for it to judge.
    """
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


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
        """Refuses a config other than exactly ``{"plans_dir": ...}``, and bad plan files."""
        super().__init__(config)
        settings = config.config or {}
        if set(settings) != {"plans_dir"}:
            raise ValueError("plugin config must hold exactly one key, 'plans_dir'")
        registry = PlanRegistry()
        registry.load_dir(settings["plans_dir"])
        self.lease_store = InMemoryLeaseStore()  # replaced by the lease service in M3
        self.enforcer = Enforcer(registry, self.lease_store)

    async def tool_pre_invoke(
        self, payload: ToolPreInvokePayload, context: PluginContext
    ) -> ToolPreInvokeResult:
        """Block whatever ``Enforcer.admit`` refuses; change nothing otherwise."""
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
        decision = self.enforcer.admit(call)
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
