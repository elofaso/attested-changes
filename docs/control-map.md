# Control map

What each control does, where it is in the code, which attack shows it, and which
framework items it supports. `tests/test_control_map.py` checks every reference on
this page against the code and the attack suite. It cannot check whether a mapping
is a good fit: that is a judgment, and a row says "supports", never "complies with".

"Enforced by" is `code` when the system refuses or decides on its own, and
`instruction` when a person or an agent has to remember a step.

## Controls

Components are under `src/attested_changes/`. "SI RMF 2.0" is the item's place in the
NIST draft; the item numbers did not change for the rows below.

| Control | Component | Enforced by | Shown by | NIST AI RMF 1.0 | SI RMF 2.0 draft | OWASP agentic 2026 | ISO/IEC 42001 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A person approves the exact plan, by signing its hash | `approval.py::verify_approval` | code | INJ-07, TMP-05 | MAP 3.5 | MAP 3.5 | ASI03, ASI09 | A.9.2 |
| An approval works once, also after a restart | `evidence.py::EvidenceStore.used_approvals` | code | TMP-01, TMP-02 | - | - | ASI03 | A.9.2 |
| The change ticket is approved and inside its window | `leaseservice.py::LeaseService._require_ticket` | code | TMP-06, TMP-07 | - | - | - | A.9.2 |
| Only the next approved step runs, with its exact arguments | `gate.py::ExecutionGate.admit` | code | INJ-01, INJ-02, INJ-03, INJ-04 | - | - | ASI01, ASI02 | A.9.4 |
| Each call needs a lease held by the calling session | `leaseservice.py::LeaseService.admit` | code | INJ-05, INJ-06 | - | - | ASI03 | A.9.4 |
| A lease expires and can be revoked | `leaseservice.py::LeaseService.revoke` | code | TMP-03, TMP-04 | MANAGE 2.4 | MANAGE 2.4 | ASI02, ASI03 | A.9.4 |
| Calls are refused when the lease service cannot be asked | `enforcer.py::RemoteAdmitter.admit` | code | TMP-10 | - | - | ASI02 | A.9.4 |
| A plan without a declared check gets no lease | `leaseservice.py::LeaseService._require_checkable` | code | TMP-08 | - | - | ASI09 | A.6.2.4 |
| A separate verifier reads the target and decides the verdict | `verifier.py::ChangeVerifier.verify` | code | INJ-08, INJ-09, INJ-10, TMP-11 | MEASURE 2.4 | MEASURE 2.4 | ASI09 | A.6.2.6 |
| A verdict counts only with the verifier's signature | `leaseservice.py::LeaseService.submit_verdict` | code | TMP-09 | - | - | ASI03, ASI09 | A.6.2.6 |
| Decisions go to a hash-chained log, and a log changed while the service runs is not used | `evidence.py::EvidenceLog.read_unchanged` | code | TMP-12, TMP-14, TMP-15, TMP-16 | MEASURE 2.4 | MEASURE 2.4 | ASI02, ASI09 | A.6.2.8 |
| The log is compared with the hash on the ticket after the verdict | `evidence.py::verify_anchor` | instruction | TMP-13 | - | - | ASI02, ASI09 | A.6.2.8 |

The attack suite is evidence rather than a control: it runs 37 attacks, of which
19 are blocked, 7 detected and 11 not stopped ([results](results.md)). It supports
MEASURE 2.7 (security and resilience are evaluated) and ISO/IEC 42001 A.6.2.4
(verifying and validating).

A `-` means no item was found that fits. NIST's MANAGE 4.1 mentions change management,
but as part of monitoring a deployed AI system. We read that as changes to the AI
system, not changes an agent makes to something else, so no row cites it.

How to read the OWASP column:

- ASI01: goal hijack itself is not prevented. A hijacked agent is held to the
  approved plan.
- ASI02 and ASI09 on the log rows: both ask for tamper-proof logs. This log can
  show tampering, though not in every case (GAP-04), and does not prevent it.
- ASI09: the reader is protected from an agent's false report, not from approving a
  bad plan.

Not addressed: ASI04, ASI05, ASI06, ASI07, ASI08, ASI10.

## Known gaps

These attacks work. Each runs in the suite, and its test fails if the gap closes.

| Gap | Shown by | What a deployment has to add |
| --- | --- | --- |
| A deleted lease log frees its approval at the next start | GAP-01 | Storage the service cannot delete from |
| Two lease services do not know each other's used approvals | GAP-02 | One service, or a shared record |
| The service log rewritten while the service is stopped is accepted | GAP-04 | A copy of the log's latest hash elsewhere |
| A ticket withdrawn during a lease does not stop it | GAP-07 | Someone revokes the lease; leases kept short |
| Calls that go around the gateway are not seen | GAP-08 | No target credentials or network path for the agent |
| A verdict describes one moment | GAP-09 | Drift detection |
| A check with a misspelled path can pass | GAP-10 | Review of the checks at approval |
| A check that already held does not show the steps did it | GAP-11 | A check that fails before the change |
| A restart in the middle of a lease leaves it without a verdict | GAP-13 | An alert on leases with no verdict |
| The in-process enforcer forgets its cursor on a restart | GAP-14 | The lease service instead of the in-process enforcer |
| The approver's name is a claim of whoever holds the key | GAP-15 | One key per approver, and a record of whose it is |

Not shown by any attack:

- Per-lease credentials (`credentials/scope.py::session_policy`) are tested with a
  fake STS only, so they have no row above.
- The ContextForge adapter (`contextforge/plugin.py::AttestedChangesPlugin`) is tested
  against a stub of the gateway. It accepts only `sequential` mode with `on_error:
  fail`, and with any other setting it stops the gateway from starting or refuses
  every call. Three things are outside its reach: in `audit`, `transform` or
  `fire_and_forget` mode, with the gateway's `PLUGINS_FAIL_ON_PLUGIN_ERROR` false,
  the gateway ignores those refusals; in `disabled` mode, also set per tool, the
  adapter is never loaded; and a plugin that runs after it can change a call that
  was already admitted.

## Sources

- NIST AI RMF 1.0 (NIST AI 100-1, final). Item numbers from the
  [AI RMF Core](https://airc.nist.gov/airmf-resources/airmf/5-sec-core/).
- SI RMF 2.0, [NIST SP 2400-101 initial public draft](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.2400-101.ipd.pdf),
  December 9, 2026. A draft: numbers can change.
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/).
  The rows were checked against the list's own pages for ASI01, ASI02, ASI03 and
  ASI09; the other risks only by title and short description.
- ISO/IEC 42001:2023, control numbers only. The descriptions are ours: A.6.2.4
  verifying and validating, A.6.2.6 running and monitoring, A.6.2.8 logging events,
  A.9.2 processes for responsible use, A.9.4 keeping to the intended use. They come
  from public summaries and were **not checked against the paid text**.
