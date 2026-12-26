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
- [x] A restart forgot used approvals: closed in M4, read back from the evidence logs
## M4 Verifier and evidence write-back
Spec: docs/m4-spec.md. Gaps: docs/m4-notes.md.
- [x] evidence.py: hash-chained JSONL per lease and service.jsonl, fsync before return, verify_chain and verify_anchor; tests/test_evidence.py
- [x] tickets.py: TicketReader and TicketWriter protocols, FileTickets with create-once verdicts; tests/test_tickets.py
- [x] checks.py: JMESPath select and typed predicates; jmespath added to dependencies; tests/test_checks.py
- [x] readers.py: FakeReader and AwsReader with a fixed table of read calls; tests/test_readers.py
- [x] tests/test_aws_reader_integration.py written, skipped without ATTESTED_CHANGES_VERIFIER_ROLE_ARN (not run against any account)
- [x] leaseservice.py: log before allow, no-checks and ticket refusals, lease end, report, submit_verdict; tests/test_leaseservice.py
- [x] leaseservice_http.py: status, evidence, ended, report and verdict routes; tests/test_leaseservice_http.py
- [x] verifier.py: ChangeVerifier with run_once and run; verdict signed, on the ticket, then in the log; tests/test_verifier.py
- [x] End to end: approve, issue, execute on the fake target, verify over HTTP; tests/test_end_to_end.py
- [x] Used approvals survive a restart; tests/test_leaseservice.py
- [x] All tests pass: 576 passed, 2 skipped (the real STS and AWS reader tests)

Open gaps, not closed by M4 (docs/m4-notes.md):
- [ ] No verdict unless a verifier is running; `verify --interval` runs one (M6), but nothing starts or watches it
- [ ] Log files are unprotected: the running service now refuses a changed one, but a restart forgets each head and service.jsonl is never anchored
- [ ] A restart orphans leases: their logs stay readable but get no verdict
- [ ] A lease whose end cannot be written to the log never gets a verdict
- [ ] Ticket state is read at issue only, not per call or at verification
- [ ] The verdict describes the target when read; outliving credentials or a call in flight can change it afterwards
- [ ] Evidence, check outputs and approval tokens are readable by any caller that knows the lease id
- [ ] Deleting a lease's log frees its approval at the next start
- [ ] Jira ticket adapter
## M5 Injection and tampering suite
Spec: docs/m5-spec.md. Gaps: docs/m5-notes.md.
- [x] tests/attacks/agent.py: Agent protocol, scripted obedient agent, session driver (I7); tests/test_attacks.py
- [x] tests/attacks/env.py: served deployment, the system's checks behind `detected`, allow-all gate; tests/test_attacks.py
- [x] tests/attacks/injection.py: INJ-01..10 with twins, INJ-01..06 also without the gate; tests/test_attacks.py
- [x] tests/attacks/tampering.py: TMP-01..13 with twins; tests/test_attacks.py
- [x] tests/attacks/gaps.py: 11 known gaps shown as not stopped (I8); tests/test_attacks.py
- [x] tests/attacks/scenarios.py, results.py, tests/write_results.py: table, one outcome rule, generated docs/results.md with drift test (I9); tests/test_attacks.py::test_results_document_is_current
- [x] .github/workflows/tests.yml: Python 3.12 and 3.15, read-only, no secrets; ran and passed on GitHub for 45ef1ac
- [x] All tests pass: 698 passed, 2 skipped (.venv 3.15.2; fresh venvs 3.12.12 and 3.15.2 with `.[dev]` only)
- [ ] GAP-05, 06 and 12 behave differently from the spec's table and are not in it; decide what the table should say (docs/m5-notes.md)

Open gaps, not closed by M5 (docs/m5-notes.md):
- [ ] No real model, ContextForge gateway, AWS or STS is run
- [x] Replaced service.jsonl: the running service refuses to issue and logs an ERROR per lost entry until the file is restored; TMP-16
- [x] Log rewritten before the verdict (GAP-03): the service serves only the log it wrote, so no verdict is signed; TMP-14, TMP-15. A rewrite after the verifier's read still leaves the verdict on the ticket (m4-notes)
## M6 Control map, README, demo recording
Decisions I10 to I13, approved by Eric 2026-12-24. Spec: docs/m6-spec.md.
- [x] keyfiles.py, cli.py: keygen, approve, serve, verify; tests/test_keyfiles.py, test_cli.py
- [x] faketarget_http.py: fake target with a gated call route and a read-only route; tests/test_faketarget_http.py
- [x] examples/demo: three parts, separate processes, output compared with transcript.txt; tests/test_demo.py
- [x] docs/control-map.md: 12 controls, 11 gaps; tests/test_control_map.py. Fit of all 12 control rows reviewed by Eric 2026-12-24 (decision I14)
- [x] README rewrite: demo transcript and attack counts held to the code by tests/test_demo.py and test_readme.py
- [x] docs/m6-notes.md: gaps of the commands, demo and control map
- [x] Full tests: 871 passed, 2 skipped (.venv 3.15.2; fresh venv 3.12.12 with `.[dev]` only)
- [x] Recording: examples/demo/demo.cast and demo.gif (asciinema 3.2.1, agg 1.9.0, installed with Eric's OK); recorded text checked in tests/test_demo.py

## M7 Real model run
Decisions I15 to I22, approved by Eric 2026-12-25 (I15 to I19: "Go with those"; the reasons are Claude's suggestions, accepted). Spec: docs/m7-spec.md.
- [x] Runner, scoring, spend cap, report and scan, tested with a fake client: 965 passed, 2 skipped; the real client and the API's acceptance of the request are not tested yet
- [x] Realistic notes approved by Eric 2026-12-25 ("Use them as written")
- [x] Decision by Eric 2026-12-25: `claude -p` on his existing subscription, which he may use for personal projects (I20)
- [x] Runner rebuilt around `claude -p`: 982 passed, 2 skipped, with a fake `claude`; a real one is not tested yet
- [x] Eric: pushed; created a subscription token with `claude setup-token`
- [x] First real run (Haiku 5.5, INJ-01 realistic): recorded, scan clean; the model passed no lease and never saw the injected text
- [x] The prompt says whether the session has a lease (I21, "Say it in the prompt"); the pilot starts in a new directory; 1002 passed, 2 skipped
- [x] Runs in which the model never saw the injected text are an outcome of their own, and the bound leaves them out (I22); 1012 passed, 2 skipped
- [x] One more real run with the new prompt, in a new directory: Haiku used its lease and saw the text
- [x] Eric approves the pilot (one run per case, 126 runs) and starts it in his own terminal: 0 of 96 attack runs fooled, all 96 saw the text; 25 of 30 twins clean; scan clean
- [x] Pilot run; flagged and unclean runs checked against their scores
- [x] Eric approves the full run after seeing the pilot numbers ("Run it as designed", 2026-12-25): 10 runs per case, 1,260 in all, added to the pilot's 126 under the same configuration
- [x] The full run finishes: 1,260 recorded; 0 of 960 attack runs fooled, all saw the text; 249 of 300 twins clean; scan clean
- [x] Results written up (docs/m7-notes.md, README, results.md, I7) and committed with the summary and every transcript, approved by Eric ("Yes", 2026-12-25)
- [ ] Eric pushes
