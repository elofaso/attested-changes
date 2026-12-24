# ContextForge plugin framework: facts the adapter relies on

Read on 2026-12-24 from the `main` line of IBM/mcp-context-forge and the `0.1.x` line of IBM/cpex (moving heads, not release tags). Nothing was installed or run: everything here comes from reading source and docs, so none of it is verified against a live gateway.

Short names for the sources:

- [gw-pyproject] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/pyproject.toml
- [pypi-gw] https://pypi.org/pypi/mcp-contextforge-gateway/json
- [pypi-cpex] https://pypi.org/pypi/cpex/json
- [plugins-readme] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/plugins/README.md
- [plugins-config] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/plugins/config.yaml
- [docs-plugins] https://ibm.github.io/mcp-context-forge/using/plugins/
- [tool-service] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/mcpgateway/services/tool_service.py
- [gw-plugin-utils] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/mcpgateway/plugins/utils.py
- [passthrough] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/mcpgateway/utils/passthrough_headers.py
- [header-filtering] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/mcpgateway/utils/header_filtering.py
- [gw-config] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/mcpgateway/config.py
- [cpex-tools] https://raw.githubusercontent.com/IBM/cpex/0.1.x/cpex/framework/hooks/tools.py
- [cpex-http] https://raw.githubusercontent.com/IBM/cpex/0.1.x/cpex/framework/hooks/http.py
- [cpex-models] https://raw.githubusercontent.com/IBM/cpex/0.1.x/cpex/framework/models.py
- [cpex-base] https://raw.githubusercontent.com/IBM/cpex/0.1.x/cpex/framework/base.py
- [cpex-manager] https://raw.githubusercontent.com/IBM/cpex/0.1.x/cpex/framework/manager.py
- [cpex-settings] https://raw.githubusercontent.com/IBM/cpex/0.1.x/cpex/framework/settings.py
- [gw-main] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/mcpgateway/main.py
- [gw-plugin-manager] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/mcpgateway/plugins/gateway_plugin_manager.py
- [gw-plugin-init] https://raw.githubusercontent.com/IBM/mcp-context-forge/main/mcpgateway/plugins/__init__.py
- [cpex-memory] https://raw.githubusercontent.com/IBM/cpex/0.1.x/cpex/framework/memory.py

## Versions and packages

- Gateway distribution: `mcp-contextforge-gateway` 1.1.4, `requires-python >=3.12,<3.15` [pypi-gw] [gw-pyproject]. It cannot be installed on Python 3.15.
- The plugin framework is a separate distribution, `cpex` (0.1.5, `>=3.11`), which the gateway requires as `cpex>=0.1.5` [gw-pyproject] [pypi-cpex]. Imports come from `cpex.framework` [plugins-readme] [tool-service].
- The docs site page still shows `mcpgateway.plugins.framework` imports [docs-plugins]. The source and the plugins README use `cpex`; the adapter follows the source.

## Base class and hooks

- Base class `cpex.framework.Plugin`; `__init__(self, config: PluginConfig, hook_payloads=None, hook_results=None)`; optional `async initialize()` and `shutdown()` [cpex-base].
- Hooks `tool_pre_invoke` and `tool_post_invoke` (`ToolHookType.TOOL_PRE_INVOKE` / `TOOL_POST_INVOKE`), found by method name; each must be `async` and take `(payload, context)` or `(payload, context, extensions)` [cpex-tools] [cpex-base].

## Payload and result types

- `ToolPreInvokePayload`: `name: str`, `args: Optional[dict]`, `headers: Optional[HttpHeaderPayload]` [cpex-tools].
- `ToolPostInvokePayload`: `name: str`, `result: Any`. No arguments, no headers [cpex-tools]. The gateway passes `tool_result.model_dump(by_alias=True)`, so a failed call carries `isError` [tool-service].
- `HttpHeaderPayload` is a pydantic `RootModel[dict[str, str]]`; the dict is `.root` [cpex-http].
- `ToolPreInvokeResult` / `ToolPostInvokeResult` are `PluginResult[...]`: `continue_processing` (default True), `modified_payload`, `violation`, `metadata` and others [cpex-tools] [cpex-models].
- Payloads are frozen. When the framework isolates a payload, nested dicts and lists arrive as `CopyOnWriteDict` / `CopyOnWriteList`, subclasses of `dict` / `list` [cpex-manager] [cpex-memory]. The M1 gate refuses subclasses, so the adapter converts them.

## Blocking

- Return `continue_processing=False` with `PluginViolation(reason, description, code, details)`; `reason`, `description` and `code` are required strings [cpex-models].
- It blocks only in `sequential` or `concurrent` mode. In `audit` and `transform` the violation is logged and the call continues [cpex-manager].
- The gateway calls the pre hook with `violations_as_exceptions=True`, so a block surfaces as `PluginViolationError` [tool-service] [cpex-manager].
- A plugin that raises or times out stops the call only with `on_error: fail` (the default). With `ignore` or `disable` the call continues [cpex-manager] [cpex-models].

## Per-request context

`PluginContext`: `state` (dict, this plugin, this request), `global_context`, `metadata` [cpex-models]. The pre hook's context table is handed to the post hook, keyed by request id and plugin [tool-service] [cpex-manager].

`GlobalContext` [cpex-models]:

- `request_id`: a correlation id, or a new UUID hex [tool-service]. Whether a client can choose the correlation id: not traced, so do not treat it as unique.
- `user`: the authenticated caller's email; `server_id`: the tool's gateway id or `"unknown"`; `tenant_id`: the tool's team id [tool-service].
- `user_context`, `content_type`, `state`, `metadata`.
- Headers: none. A session id field: not found.

### Headers

The only header source the gateway fills today is `payload.headers`. `ToolPreInvokePayload.headers` is deprecated in favor of `extensions.http.headers` [cpex-tools], but the gateway's `build_request_extensions()` sets only the trace ids [gw-plugin-utils]. The adapter reads `payload.headers`. If cpex removes the field, every call will be refused with `NO_LEASE` until the adapter is updated.

`payload.headers` is **not** the inbound request's headers. It is the header set being built for the upstream server: upstream credentials plus allowed passthrough headers [tool-service] [passthrough]. So:

- `ENABLE_HEADER_PASSTHROUGH` must be `true` (default `false`) [gw-config].
- `x-attested-lease` and `x-attested-session` must be on the passthrough allowlist (default `X-Tenant-Id`, `X-Trace-Id`; a per-gateway list replaces the global one) [gw-config] [passthrough].
- A2A tools filter sensitive header names before plugins see them; neither name matches the patterns [header-filtering].
- Consequence: both headers are also **forwarded to the upstream server**.

## Plugin configuration

Enabled with `PLUGINS_ENABLED=true` and `PLUGINS_CONFIG_FILE=plugins/config.yaml` [plugins-readme]. Entry fields include `name`, `kind` (dotted class path), `hooks`, `mode`, `on_error`, `priority` (lower runs first), `conditions`, `capabilities`, `config` [cpex-models] [plugins-config]. Legacy `enforce` maps to `sequential`, `permissive` to `transform` [cpex-models].

For this plugin (assembled from the fields above, not run):

```yaml
plugins:
  - name: attested-changes
    kind: attested_changes.contextforge.plugin.AttestedChangesPlugin
    hooks: [tool_pre_invoke, tool_post_invoke]
    mode: sequential
    on_error: fail
    priority: 100
    config:
      plans_dir: /etc/attested-changes/plans
```

Also set `PLUGINS_FAIL_ON_PLUGIN_ERROR=true` (see below).

Since M3 the config holds either `plans_dir` (in-process cursor, tests and single-worker demos) or `lease_service_url` (the deployment shape, decision I1), not both. The gaps of the lease service and its HTTP hop are in [m3-notes.md](m3-notes.md).

Leave `conditions` empty: a plugin whose conditions do not match is skipped [cpex-manager].

Attribute and enum names: `PluginConfig.mode` is a `PluginMode` `StrEnum` (`sequential`, `transform`, `audit`, `concurrent`, `fire_and_forget`, `disabled`; default `sequential`) and `PluginConfig.on_error` is an `OnError` `StrEnum` (`fail`, `ignore`, `disable`; default `fail`). A `mode="before"` validator rewrites `enforce` to `sequential`, `permissive` to `transform`, and `enforce_ignore_error` to `sequential` with `on_error: ignore`, so a plugin never sees the legacy names [cpex-models]. The adapter treats anything but `sequential` + `fail` as a misconfiguration (see below); a `disabled` plugin is not constructed [cpex-manager].

A constructor that raises does **not** stop the gateway by default: `PluginManager.initialize` logs the error and skips the plugin (`if not settings.fail_on_plugin_error: ... continue`, manager.py lines 1765-1772 [cpex-manager]; `fail_on_plugin_error: bool = False`, env `PLUGINS_FAIL_ON_PLUGIN_ERROR` [cpex-settings]). With it `true`, `initialize` raises `RuntimeError`, which the gateway's lifespan re-raises [gw-main]. So a plugin that raises by default leaves every call ungated.

The adapter therefore reads the same value cpex does: `from cpex.framework.settings import settings`, then `settings.fail_on_plugin_error` (a `LazySettingsWrapper` property over `PluginsStartupSettings`, env prefix `PLUGINS_`, also read from `.env`) [cpex-settings]; `manager.py` imports the same object [cpex-manager]. On a misconfiguration it raises if the value is true. If it is false or cannot be read, the adapter loads and refuses every call with `PLUGIN_MISCONFIGURED`. That refusal is ignored in `audit`, `transform` and `fire_and_forget` mode, so still set `PLUGINS_FAIL_ON_PLUGIN_ERROR=true`.

At startup the gateway builds the default manager in its lifespan (`await get_plugin_manager()`, re-raising) when plugins are enabled [gw-main]. Other contexts get their own manager, built on first use from the YAML config plus per-tool bindings and Redis mode overrides, which re-runs the constructor [gw-plugin-manager]. What the client sees if that later build raises: not traced.

## Paths where the gate is not in the way, or behaves unexpectedly

Each matters for the design claim that every call is gated.

- `invoke_tool_direct` (direct proxy mode) bypasses plugins, by its own docstring [tool-service]. It is off by default (`mcpgateway_direct_proxy_enabled=False`) [gw-config].
- `invoke_tool(skip_pre_invoke=True)` skips the pre hook ("trusted Rust fallback path") [tool-service].
- A retry requested by another plugin re-runs `invoke_tool`, including the pre hook [tool-service]. The gate has already consumed the step, so the retry is refused (or consumes the next step if that step is identical).
- Another payload-modifying plugin running after this one can change `name` or `args` after they were admitted. Run this plugin after all of those (highest `priority` number) [cpex-manager].
- The post hook also runs after a failed or timed-out call, and after failures raised before the pre hook ran [tool-service].
- Multiple gateway workers or a restart each hold their own gate state (a property of the M2 in-memory design, not of ContextForge).
- So does each plugin manager. A tool with its own binding, or another team, can get a separate manager and so a separate plugin instance, within one worker [gw-plugin-manager]. One lease then has one cursor per instance.
- A per-tool binding or Redis override can set the plugin to a mode that ignores refusals, or to `disabled`; turning plugins off in the gateway removes the gate altogether [gw-plugin-manager] [gw-plugin-init].

Not checked: the other hook call sites (prompts, resources), whether any other tool execution path exists outside `tool_service.py`, and what the client receives for a blocked call.
