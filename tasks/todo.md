# attested-changes: tasks

Decisions and milestones: docs/architecture.md.

## M1 Plan schema, hashing, gating logic
- [x] Plan schema (steps, checks) and canonical JSON: plan.py, canonical.py (code-point key order, pinned by test)
- [x] plan_hash and per-step call digest: hashing.py, pinned hash test
- [x] Gate state machine: next-step match, single consumption, expiry: gate.py and lease.py
- [x] Unit tests, including altered-args and out-of-order refusals: tests/, 102 passed

## M2 Gateway plugin + fake target
## M3 Lease service with scoped AWS credentials
## M4 Verifier and evidence write-back
## M5 Injection and tampering suite
## M6 Control map, README, demo recording
