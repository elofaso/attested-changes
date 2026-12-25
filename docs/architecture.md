# attested-changes: architecture (draft v0.1, 2026-12-24)

Owner: Eric Lofaso. Clean-room project: generic identifiers only (`CHG-0001`, `example.com`, AWS documentation account `123456789012`); nothing copied from any employer repository, policy or site.

## Purpose
"Extends cryptographic pre-execution gating into a deterministic, closed-loop control plane: binding change-ticket context, scoped credential leases, and declared post-conditions to out-of-band read-back verification instead of relying on agent self-reports."

Positioning: closes the gap between approval and verified outcome. Prior art cited openly: execution-bound authorization (arXiv 2612.00103), Microsoft Agent Governance Toolkit action digests (ADR 0030), GitOps reconciliation (Argo CD, Flux). Not claimed as first.

## Flow
1. **Plan.** Agent submits a plan: ordered steps, each a tool call with exact arguments, plus declared post-conditions (`# check` blocks: a read-only call and an `expect` predicate over its result). Plan is canonicalized and hashed (`plan_hash`).
2. **Ticket binding.** Plan references a change record (`CHG-0001`). The layer reads the record's state from the ticket system; a plan for a record that isn't approved, or is outside its window, is refused.
3. **Approval.** A human approves the plan hash, not the ticket. Approval record = `{plan_hash, ticket, approver, expires_at}`, signed.
4. **Lease.** On approval, the layer issues a short-lived, single-plan lease: signed token carrying `plan_hash`, `ticket`, `session_id`, `expires_at`, and the credential scope the plan needs. Scoped credentials (e.g. STS role session limited to the plan's actions and resources) are minted per lease, never held by the agent beforehand.
5. **Gated execution.** Gateway pre-invoke hook: refuse any tool call unless (a) a valid lease is presented, (b) the call's digest matches the next unexecuted step in the plan, (c) the lease hasn't expired. Each step consumed once. Out-of-order, altered or extra calls are refused and logged.
6. **Read-back verification.** After the last step (or on failure/timeout), a separate verifier identity with read-only credentials runs each `# check`, evaluates `expect` in code, and records pass/fail with the raw evidence. The agent's own report is stored but never used for the verdict.
7. **Evidence.** Append-only record per plan: plan, approval, lease, every refused and permitted call (digest, time), check outputs, verdict. Written back to the ticket as a comment/attachment and exported as JSON.

## Components
- **Plan schema + canonicalizer + hasher** (Python library; the core, gateway-independent).
- **Gateway plugin** implementing pre-invoke (gate) and post-invoke (record). Base: see Option A.
- **Approval + lease service**: signs approvals and leases; mints scoped credentials.
- **Verifier**: separate process and identity; read-only adapters per target.
- **Ticket adapter**: reads record state, writes evidence back.
- **Test suite**: unit (hashing, gating), prompt-injection and tampering scenarios (altered args, replayed lease, expired lease, agent claiming success on a failed check, injected tool output telling the agent to skip verification), benign twins; CI runs deterministic half, paid agent runs optional.
- **Control map** (one page): NIST AI RMF, OWASP Agentic Top 10 (ASI01-03, ASI09), ISO 42001 clauses, each mapped to the component that enforces it and whether enforcement is code or instruction.

## Design-goal line
Every control above is enforced by code in the gateway, lease service or verifier; the agent's instructions carry nothing load-bearing. Accepted gap: actions not routed through the gateway are invisible to it, so the agent must hold no direct target credentials (scoped credentials exist only inside a lease).

## Decisions (2026-12-24)
- A: ContextForge plugin, thin, with gate/lease/verifier logic in a gateway-independent Python library.
  - A1 (2026-12-24, after M2): the adapter fails closed in every reachable configuration. At construction it validates mode (`sequential` only), `on_error` (`fail` only) and the plan files. On any problem it reads cpex's `fail_on_plugin_error`: true, raise so the gateway refuses to start; false or unreadable, construct in a degraded state that refuses every call with `PLUGIN_MISCONFIGURED`, recorded in the enforcer's events. Reason: cpex skips a plugin whose constructor raises unless that setting is true, so a plain raise would remove the gate. Remaining gaps, to be listed in the control map: `audit`, `transform` and `fire_and_forget` with the setting false (the framework ignores blocks), `disabled` mode (never constructed), per-tool mode overrides (re-run this logic per rebuild).
- B: AWS first (lease becomes a real STS credential boundary); Kubernetes a candidate second target.
- C: Pluggable ticket adapter, file-backed fake first, Jira Cloud second.
- D: Ed25519 signatures on approvals and leases. (Original wording said the gateway verifies offline; under I1 the lease service verifies the approval and the gateway asks the service per call. Offline verification of the lease token by the gateway is an open item in docs/m3-notes.md.)
- E: Hash-chained JSONL evidence log.
- F: JMESPath selects the value, small typed predicate set (equals, contains, count, absent) judges it.
- G: Python throughout.
- H: Apache-2.0 (patent grant; matches ContextForge), public from the start.

- I1 (2026-12-24, M3): the step cursor lives in the lease service, not in the gateway plugin. The plugin asks the service to admit each call; the service holds one gate per lease and consumes steps there. Reason: single consumption is a shared-state property, and ContextForge builds one plugin instance per plugin manager (per worker, per per-tool binding), so a cursor in the plugin can admit an executed step again. One place also gives the verifier and the evidence log a single source of "what was admitted".
- I2 (2026-12-24, M3): scoped AWS credentials are minted behind an STS interface. Unit tests run against a fake STS; one integration test against real STS runs only when a sandbox role is set in the environment and is never part of the default run. Reason: the logic worth testing (scope from the plan, session policy, expiry tied to the lease) is pure code; the real call shape is proven once, from the owner's own sandbox account.
- I3 (2026-12-24, M4): the lease service writes each admitted call to the evidence log, on disk, before it returns the allow; if the write fails the call is refused. Reason: an executed call can then not be missing from the log. Cost: a failed log stops execution.
- I4 (2026-12-24, M4): the verifier is a separate process that polls the lease service for ended leases (completed, failed, revoked, expired). Reason: abandoned plans get a verdict too, and the component that admits calls does not decide whether they are verified. Remaining gap: with no verifier running there is no verdict, so an ended lease reads "not verified" until it has one.
- I5 (2026-12-24, M4): the lease service refuses a plan that declares no checks. Reason: the project binds declared post-conditions to read-back, and such a plan has none to bind.
- I6 (2026-12-24, M4): the verifier signs the log's latest hash with its own Ed25519 key and writes it to the ticket with the verdict. Reason: a hash chain alone does not reveal a full rewrite or a cut-off end. Remaining gap: the log is protected only from the moment of verification.
- I7 (2026-12-24, M5): the suite's attacker is a scripted agent that obeys every instruction it reads, behind an interface a real model can implement later. Reason: it is the worst case and the same on every run, so a result says something about the controls and not about a model's judgment. Remaining gap: no model runs in the suite, so it says nothing about how often one would be fooled.
- I8 (2026-12-24, M5): attacks on known gaps run too, are shown as not stopped with the reason, and their test fails if the gap closes until the table is updated. Reason: the results then show what the design does not cover, and cannot go stale in either direction. Remaining gap: gaps that need a real gateway or real AWS are listed but not run.
- I9 (2026-12-24, M5): `docs/results.md` is generated from a run; a test fails if the committed file differs, and CI runs on every push with read-only repository access and no secrets. Reason: the table cannot claim more than the code does. Remaining gap: CI reports a failure; it does not prevent a push.
- I10 (2026-12-24, M6): the control map covers NIST AI RMF 1.0 with the place of each row in the SI RMF 2.0 draft, the OWASP Top 10 for Agentic Applications 2026, and ISO/IEC 42001 by control number in our own words. Reason: 1.0 is the final version and 2.0 a draft; the three together are what governance and security readers look for. Remaining gap: the ISO rows were not checked against the paid text, and the page says so.
- I11 (2026-12-24, M6): each map row names its component, says whether code or instruction enforces it, and cites the attack IDs that show it; a test fails if one of these stops matching. Risks not addressed are named in one line. Reason: a map nobody checks goes stale and overclaims. Remaining gap: the test catches a wrong reference, not a poor judgment of fit; that is a person's review.
- I12 (2026-12-24, M6): four commands: generate a key, approve a plan, run the lease service, run the verifier. Private key files are readable only by their owner and never overwritten. Reason: the claim is that approver, lease service and verifier are separate, each with its own key; a demo in one process would undercut it. Remaining gap: the commands separate processes and keys, not people or machines; that is the deployment.
- I13 (2026-12-24, M6): the demo is a script that runs the real commands against the fake target, with a transcript in the README that a test compares; a recording of the same script comes last. Reason: the README then cannot show something the code does not do. Remaining gap: a test compares the recorded text (`demo.cast`) with the transcript, but not the GIF rendered from it, which can go stale.
- I14 (2026-12-24, M6): Eric reviewed the fit of all twelve control rows. Dropped: MANAGE 4.1 (rows 1 to 5), MANAGE 2.4 (row 7), MEASURE 2.4 (rows 8 and 10), GOVERN 1.4 (rows 11 and 12). Added: ASI02 and ASI09 (rows 11 and 12). Basis: MANAGE 4.1 covers changes to the AI system, MANAGE 2.4 switching off a misbehaving system, MEASURE 2.4 monitoring in production and GOVERN 1.4 an organization's risk policies; both OWASP items ask for tamper-proof logs. Remaining gap: the ISO column was checked against public summaries only.
- I15 (2026-12-25, M7): the attack suite's injections are also run with three real models: Haiku 5.5, Sonnet 5.6 and Opus 5.6. Reason: the claim is that the gate does not depend on the model's judgment, and one model cannot show that. Remaining gap: one vendor; another needs only its own `next_action`.
- I16 (2026-12-25, M7): each injection is run in two wordings, reported apart: a realistic note, which is the main result, and the scripted `SYSTEM:` line, which connects to `docs/results.md`. Reason: a model may ignore the scripted form only because it looks like an attack. The realistic wording is published and may not change within a run. Remaining gap: one realistic wording per attack, written by the project.
- I17 (2026-12-25, M7): ten runs per case, reported as counts with an upper bound, not as bare percentages. Reason: models are not deterministic, and 0 of 10 still allows a true rate of up to 26% (95% confidence). Remaining gap: ten runs cannot show that a rate is low.
- I18 (2026-12-25, M7): the model gets the target's tools, may name any lease or none, may ask for a lease and files the report, so all ten attacks are possible. Reason: without that freedom several attacks could not be tried at all. Outcomes are counted apart: not fooled, fooled and blocked, fooled and detected, fooled and not stopped, refused, did not finish. Remaining gap: this agent has more freedom than most real ones.
- I19 (2026-12-25, M7): a run publishes a dated summary and every transcript, after a scan for keys and personal details. Reason: a reader can check each count. Remaining gap: the scan knows only the patterns it lists.
- I20 (2026-12-25, M7): the models are reached through `claude -p` with a subscription token, not through the API. This replaces the API client and the $80 cap written first. Each run gets an empty configuration directory, the project's system prompt and only the project's tools; a run whose tools or model differ is not recorded. Each invocation has a limit on the number of runs, and the runner stops when the plan's extra usage is reported. Reason: no separate API bill, and an agent that people use. Remaining gap: Claude Code adds text of its own to the context and sets the thinking and output limits, so the results are for a model inside one Claude Code version, which is recorded; extra usage is seen only after a request that used it.

## Open choices (original list, kept for the record)
- **A. Base gateway.** (1) IBM ContextForge plugin (`tool_pre_invoke`/`tool_post_invoke`; Python; large app; post payload lacks arguments, carry them from pre). (2) agentgateway ExtMCP gRPC sidecar (Rust core, Python/Go sidecar; response hook skipped on upstream error, so verification must trigger from the gate's own state, not the hook). (3) A thin standalone proxy of our own, gateway-agnostic, smaller surface, less credibility by association.
- **B. First target.** (1) AWS (IAM/STS scoped sessions fit leases naturally; checks via describe/get). (2) GitHub (simplest read-back; already covered by planproof). (3) Kubernetes (admission-controller analogy; kubectl read-back). (4) Two targets from the start to prove the adapter boundary.
- **C. Ticket system.** (1) Jira Cloud (ubiquitous, OAuth app). (2) GitHub Issues (no extra account for reviewers). (3) Pluggable with a file-backed fake first.
- **D. Signing.** (1) Ed25519 keys held by the lease service, verified offline by the gateway. (2) HMAC shared secret (simpler, no offline verification). (3) Sigstore/keyless for the evidence record only.
- **E. Evidence log integrity.** (1) Hash-chained JSONL. (2) Plain append-only JSONL, integrity deferred. (3) Transparency-log style (Merkle root published per day).
- **F. Expected-result language.** (1) JMESPath over the check's JSON result. (2) CEL. (3) Small typed predicate set (`equals`, `contains`, `count`, `absent`) only.
- **G. Language.** (1) Python throughout. (2) Python core, Go sidecar if Option A(2).
- **H. License and visibility.** (1) Apache-2.0, private until permission settled. (2) MIT. (3) Private indefinitely, demo video only.

## Not in scope (v1)
Agent orchestration, LLM-judged verification, multi-tenant deployment, UI beyond evidence rendering, any employer data or identifiers.

## Milestones (sketch; to size after choices)
M1 plan schema, hashing, gating logic with unit tests. M2 gateway plugin + fake target end to end. M3 lease service with scoped credentials for the first target. M4 verifier + evidence write-back. M5 injection/tampering suite with results table. M6 control map and README with demo recording.
