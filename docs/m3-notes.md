# M3 notes: what the lease service does not enforce

Spec: [m3-spec.md](m3-spec.md). What it does enforce: a lease exists only for a signed, unexpired, unused approval of a registered plan; each step is consumed once, in the service; credentials are minted only while issuing a lease, with a session policy built from the plan.

## Gaps

- **No authentication or TLS on the HTTP hop.** Anything that can reach the port can read `GET /v1/events` (which names lease and session ids), consume steps with those ids, revoke leases, and issue with any approval token it has. An issue reply carries the credentials in clear text. `serve` accepts loopback hosts only, which does not keep out other local processes. The gateway-to-service hop needs mutual authentication before any real deployment.
- **Credentials go to whoever calls `issue`.** Used directly against AWS they are limited by the session policy (and the role), not by the plan's steps, arguments or order, and nothing records their use here. Nothing in M3 hands them to the upstream tool that needs them. The design line "the agent holds no target credentials outside a lease" holds; "the agent's calls are gated" holds only for calls through the gateway.
- **Credentials can outlive the lease.** STS grants at least 900 seconds, so a shorter lease leaves usable credentials behind. `revoke` seals the gate and does not recall credentials.
- **State is in memory, in one process.** A restart forgets every lease. Since M4 the used approvals are read back from the evidence logs at start. A second service instance does not see the first one's, so it would accept an approval the first has used.
- **The lease token is not checked by anything.** `admit` takes the lease id, so the id works as a bearer value. The gateway adapter reads it from a header that is also forwarded to the upstream server (see [contextforge-notes.md](contextforge-notes.md)).
- **A lost reply is not retried.** If an `admit` times out after the service decided, the step is consumed and the call refused; if an `issue` reply is lost, the approval is used up.
- **A lost completion report is only logged.** The service's events then show an admitted call with no completion.
- **Large calls cannot be admitted remotely.** A request body over 64 KiB is refused.
- **Approver identity is a claim.** Whoever holds the approval signing key can name any approver.
