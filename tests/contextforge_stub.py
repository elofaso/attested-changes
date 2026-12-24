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
    mode: str = "sequential"
    on_error: str = "fail"

    def __post_init__(self) -> None:
        # cpex's PluginConfig migrates these legacy mode names before validation.
        self.mode = {"enforce": "sequential", "permissive": "transform"}.get(self.mode, self.mode)


class Settings:
    """cpex's lazy settings object; ``unreadable`` makes the read raise."""

    def __init__(self) -> None:
        self.value = False  # cpex's default
        self.unreadable = False

    @property
    def fail_on_plugin_error(self) -> bool:
        if self.unreadable:
            raise ValueError("invalid PLUGINS_FAIL_ON_PLUGIN_ERROR")
        return self.value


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


def install(monkeypatch) -> Settings:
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
    settings_module = types.ModuleType("cpex.framework.settings")
    settings_module.settings = Settings()
    cpex = types.ModuleType("cpex")
    cpex.framework = framework
    monkeypatch.setitem(sys.modules, "cpex", cpex)
    monkeypatch.setitem(sys.modules, "cpex.framework", framework)
    monkeypatch.setitem(sys.modules, "cpex.framework.settings", settings_module)
    return settings_module.settings
