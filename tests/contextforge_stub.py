"""Stand-ins for the ``cpex.framework`` types named in docs/contextforge-notes.md.

Only the fields the adapter uses. ``install`` puts them on ``sys.modules``.
"""

import sys
import types
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PluginConfig:
    name: str = "attested-changes"
    kind: str = "attested_changes.contextforge.plugin.AttestedChangesPlugin"
    config: dict | None = None


class Plugin:
    def __init__(self, config: PluginConfig) -> None:
        self.config = config


@dataclass
class GlobalContext:
    request_id: str


@dataclass
class PluginContext:
    global_context: GlobalContext
    state: dict = field(default_factory=dict)


@dataclass(frozen=True)
class HttpHeaderPayload:
    root: dict


@dataclass(frozen=True)
class ToolPreInvokePayload:
    name: str
    args: dict | None = field(default_factory=dict)
    headers: HttpHeaderPayload | None = None


@dataclass(frozen=True)
class ToolPostInvokePayload:
    name: str
    result: Any


@dataclass
class PluginViolation:
    reason: str
    description: str
    code: str
    details: dict | None = None


@dataclass
class PluginResult:
    continue_processing: bool = True
    modified_payload: Any = None
    violation: PluginViolation | None = None


def install(monkeypatch) -> None:
    framework = types.ModuleType("cpex.framework")
    for item in (
        Plugin,
        PluginConfig,
        PluginContext,
        PluginViolation,
        ToolPostInvokePayload,
        ToolPreInvokePayload,
    ):
        setattr(framework, item.__name__, item)
    framework.ToolPreInvokeResult = PluginResult
    framework.ToolPostInvokeResult = PluginResult
    cpex = types.ModuleType("cpex")
    cpex.framework = framework
    monkeypatch.setitem(sys.modules, "cpex", cpex)
    monkeypatch.setitem(sys.modules, "cpex.framework", framework)
