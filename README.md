# attested-changes

Approval-bound, lease-gated execution of AI-agent changes, with out-of-band verification of the result.

Most agent gateways decide *before* a call whether it may run, and some sign a receipt *after*. None of the ones surveyed reads the target system back to decide whether the change actually happened as approved. attested-changes closes that gap: it extends cryptographic pre-execution gating into a deterministic, closed-loop control plane, binding change-ticket context, scoped credential leases and declared post-conditions to out-of-band read-back verification instead of relying on agent self-reports.

## How it works

1. The agent submits a **plan**: ordered tool calls with exact arguments, plus declared **checks** (a read-only call and an expected result). The plan is canonicalized and hashed.
2. The plan is bound to a **change record** that must be approved and inside its window.
3. A human approves the **plan hash**. The approval is signed (Ed25519).
4. The approval yields a short-lived, single-plan **lease**: a signed token carrying the plan hash, session, expiry and the credential scope the plan needs. Scoped credentials are minted per lease; the agent never holds target credentials beforehand.
5. A gateway plugin **gates** each call: valid lease, call digest equals the next unexecuted step, not expired. Anything else is refused and logged.
6. A separate **verifier** identity, with read-only credentials, runs every check after execution and decides pass or fail in code. The agent's own report is stored but never used for the verdict.
7. An append-only, hash-chained **evidence** record (plan, approval, lease, every permitted and refused call, check outputs, verdict) is kept per lease, and the signed verdict, with the log's latest hash, is written back to the change record.

Design goal: a change is equally safe whoever or whatever runs it. Every control above is enforced by code; the agent's instructions carry nothing load-bearing. Known gap: calls not routed through the gateway are invisible to it, so the agent must hold no direct target credentials.

## Status

Design stage. See [docs/architecture.md](docs/architecture.md) for the components, decisions and milestones.

## Prior art

Hash-bound, single-use approval exists in the Microsoft Agent Governance Toolkit (ADR 0030), agent-custody and the paper "Execution-Bound Authorization" (arXiv 2612.00103). Continuous verification of real state against a declared target is how Argo CD and Flux work. This project combines those with declared per-check expected results, credential leases and change-ticket binding. It does not claim to be first.

## License

Apache-2.0. See [LICENSE](LICENSE).
