# attested-changes: tasks

Decisions and milestones: docs/architecture.md.

## M1 Plan schema, hashing, gating logic
- [x] Plan schema (steps, checks) and canonical JSON: plan.py, canonical.py (code-point key order, pinned by test)
- [x] plan_hash and per-step call digest: hashing.py, pinned hash test
- [x] Gate state machine: next-step match, single consumption, expiry: gate.py and lease.py
- [x] Unit tests, including altered-args and out-of-order refusals: tests/, 102 passed

## M2 Gateway plugin + fake target
- [x] ContextForge facts with source URLs: docs/contextforge-notes.md (read from source; not run against a gateway)
- [x] PlanRegistry, InMemoryLeaseStore, Enforcer with events: src/attested_changes/enforcer.py, tests/test_enforcer.py
- [x] Thin ContextForge adapter and optional extra: src/attested_changes/contextforge/plugin.py, pyproject.toml, tests/contextforge_stub.py, tests/test_contextforge_plugin.py
- [x] FakeTarget, GatedTarget and end-to-end run: src/attested_changes/faketarget.py, tests/test_end_to_end.py
- [x] All tests pass without ContextForge installed: 148 passed
- [x] A1, adapter fails closed on any init problem (mode, on_error, config, plan files): raises if PLUGINS_FAIL_ON_PLUGIN_ERROR is true, else refuses every call with PLUGIN_MISCONFIGURED: src/attested_changes/contextforge/plugin.py, 182 passed (blocks still ignored in audit/transform/fire_and_forget with the setting false; disabled never constructed)
## M3 Lease service with scoped AWS credentials
## M4 Verifier and evidence write-back
## M5 Injection and tampering suite
## M6 Control map, README, demo recording
