# M2: gateway plugin + fake target, end to end

Scope: wire the M1 library into a request path. Two layers, per decision A in docs/architecture.md: a gateway-independent enforcement layer in the library, and a thin adapter for IBM ContextForge (MCP Context Forge) plugin hooks. Plus an in-process fake target so the whole chain runs in tests with no network and no gateway installed.

## Facts first
Before writing the adapter, read the current ContextForge plugin framework docs (the `plugins` section of the IBM/mcp-context-forge docs site and the repo's `plugins/README` or framework docs) and record in `docs/contextforge-notes.md`: the plugin base class and hook method names (expected `tool_pre_invoke` / `tool_post_invoke`), the payload and result types, how a hook blocks a call (violation/result object), what per-request context is available (request id, user, server id, headers/metadata), how plugins are configured (`plugins/config.yaml` shape), and the ContextForge version and doc URLs these come from. If a fact can't be found, write "not found" rather than guessing. The adapter follows the notes; the notes cite URLs.

## Modules

### `enforcer.py` (gateway-independent)
- `PlanRegistry`: holds plans keyed by `plan_hash`; `add(plan)`, `get(plan_hash) -> Plan | None`, `load_dir(path)` reading `*.json` plan files (each validated with `Plan.from_dict`; a file whose computed hash differs from an optional top-level `plan_hash` field raises).
- `LeaseStore` (protocol) with `get(lease_id) -> Lease | None`; `InMemoryLeaseStore` implementing it with `put(lease)`. Issuance, signing and scoped credentials are M3; M2 only looks leases up.
- `CallContext` (frozen dataclass): `session_id: str`, `lease_id: str | None`, `tool: str`, `args: dict`, `request_id: str`.
- `Enforcer(registry, store, clock=utc_now)`:
  - `admit(ctx) -> Decision`: no `lease_id` → `admit_without_lease`; unknown lease → `NO_LEASE` with message "unknown lease"; otherwise find or create the `ExecutionGate` for `(lease_id)` (one gate per lease, cached; constructing it looks up the plan by `lease.plan_hash`, missing plan → refusal `LEASE_PLAN_MISMATCH`), then `gate.admit(tool, args, session_id)`.
  - `complete(ctx, result)`: post-invoke hook; records `(request_id, tool, outcome)` in the enforcer's event list. M2 does not verify results (M4), it only records that the call returned.
  - `events` property: every pre and post decision in order, as frozen dataclasses with timestamps; this is the in-memory precursor of the M4 evidence log.
  - Thread-safe: one lock around gate lookup/creation; gates have their own lock.
  - Fail closed everywhere: any exception while resolving plan or lease becomes a refusal with the exception type in the message, never an allow.

### `contextforge/plugin.py` (thin adapter)
- `AttestedChangesPlugin(Plugin)` implementing the pre- and post-invoke hooks named in the notes. Pre-invoke: build a `CallContext` from the payload and context (tool name, args, request id; `lease_id` and `session_id` from where the notes say request metadata/headers live, with the key names `x-attested-lease` and `x-attested-session` unless the docs dictate otherwise), call `Enforcer.admit`, and on refusal return the framework's blocking result carrying `code` and `message`; on allow continue unmodified. Post-invoke: `Enforcer.complete`.
- Configuration from the plugin config: `plans_dir` (loaded into the registry at init) and nothing else. The lease store in M2 is the in-memory one, filled by whoever constructs the plugin (tests); document that M3 replaces it.
- `import` of ContextForge types is inside a `try` with a clear `ImportError` message naming the `contextforge` extra. Add `[project.optional-dependencies] contextforge = ["mcp-contextforge-gateway"]` only if that is the real distribution name per the notes; otherwise write the name the notes found.
- The adapter contains no policy: every decision comes from `Enforcer`.

### `faketarget.py`
An in-process stand-in for a cloud target, used by the end-to-end test and later by M5:
- `FakeTarget` with mutable state: `security_groups: dict[str, dict]` (id → `{"rules": [ {"port": int, "cidr": str} ]}`), `tags: dict[str, dict[str, str]]`.
- Mutating tools: `authorize_ingress(group_id, port, cidr)`, `revoke_ingress(group_id, port, cidr)`, `tag_resource(resource_id, key, value)`.
- Read-only tools: `describe_security_group(group_id) -> dict`, `list_tags(resource_id) -> dict`.
- `call(tool, args) -> dict` dispatching by name; unknown tool raises. Identifiers in examples and tests are obviously fake (`sg-0000demo`, `CHG-0001`, account `123456789012`).
- `GatedTarget(target, enforcer)`: `call(ctx)` runs `enforcer.admit`; only on allow does it call the target, then `enforcer.complete`; refused calls return the `Decision` and touch no state.

## Tests
- Enforcer: no lease, unknown lease, lease whose plan isn't registered, happy path across two leases/plans at once, same lease from two sessions, events recorded in order, exception in registry lookup becomes a refusal.
- PlanRegistry: `load_dir` with a valid file, a file with a wrong `plan_hash`, a file failing validation.
- End to end with `FakeTarget`: plan of three steps (authorize ingress, tag, revoke) runs to completion and the state matches; an injected extra call (`authorize_ingress` on another group, mid-plan) is refused and the state is untouched; a replay of step 1 after completion is refused; a lease expired mid-plan stops step 3 and the state shows steps 1–2 only.
- Adapter: tested without ContextForge installed, by stubbing the hook payload/context/result types the notes describe in a `tests/contextforge_stub.py` and injecting them (import the adapter module with the stub on `sys.modules`, or make the adapter take its types from a small internal shim module that tests replace). Must cover: allow passes through, refusal blocks with code and message, missing header → `NO_LEASE`.
- All tests pass with `.venv/bin/pytest -q`; no network in tests.

## Conventions
As M1 (docs/m1-spec.md): standard library only at runtime for the library and fake target; ContextForge only behind the optional extra; type hints; docstrings stating what each check refuses. Update `tasks/todo.md` M2 with ticked items naming files. Do not commit.
