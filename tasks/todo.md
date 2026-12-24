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
Spec: docs/m3-spec.md. Gaps: docs/m3-notes.md.
- [x] signing.py: Ed25519 tokens with one accepted spelling; cryptography added to dependencies; tests/test_signing.py
- [x] approval.py: signed approval of plan_hash and scope ids; tests/test_approval.py
- [x] plan.py CredentialScope and Plan.credentials, omitted from canonical output when empty (M1 pinned hash unchanged); tests/test_plan.py
- [x] credentials/: scope.py (session policy and name), aws_sts.py (Credentials, FakeSts, BotoSts); aws extra; tests/test_scope.py
- [x] tests/test_sts_integration.py written, skipped without ATTESTED_CHANGES_STS_ROLE_ARN (not run against any account)
- [x] leaseservice.py: one lease per approval, central cursor, complete and revoke; tests/test_leaseservice.py
- [x] enforcer.py: Admitter protocol and RemoteAdmitter (fails closed with SERVICE_UNAVAILABLE); gate.py Decision.to_dict/from_dict
- [x] leaseservice_http.py: stdlib server (loopback only) and client; tests/test_leaseservice_http.py
- [x] contextforge/plugin.py: plans_dir or lease_service_url; tests/test_contextforge_plugin.py
- [x] End to end: approve, issue (FakeSts), gated execution over HTTP; tests/test_end_to_end.py
- [x] All tests pass: 367 passed, 1 skipped (the real STS test)

Open gaps, not closed by M3 (docs/m3-notes.md):
- [ ] No auth or TLS on the gateway-to-service hop; needs mutual auth before any real deployment
- [ ] Credentials go to the issue caller and are bounded only by the session policy; decide who holds them
- [ ] STS minimum is 900 s and revoke cannot recall credentials, so they can outlive the lease
- [ ] State is in memory: a restart forgets used approvals
## M4 Verifier and evidence write-back
## M5 Injection and tampering suite
## M6 Control map, README, demo recording
