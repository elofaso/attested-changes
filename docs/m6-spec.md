# M6 spec: commands, demo, control map, README

Implements decisions I10 to I13.

## Design goal line

The commands add two controls, both enforced in code: a private key file others
can read is refused, and an approval is signed only for the hash the approver
names. The control map and the README transcript are held to the code by tests.
Accepted gaps: whether a mapping is a good fit is a person's judgment, and the
commands cannot tell whether one person holds all three keys.

## Files

- `src/attested_changes/keyfiles.py`, `cli.py`, `__main__.py`, `faketarget_http.py`
- `examples/demo/run.py`, `agent.py`, `plans/*.json`, `transcript.txt`
- `docs/control-map.md`, `docs/m6-notes.md`, `README.md`
- `tests/test_keyfiles.py`, `test_cli.py`, `test_faketarget_http.py`,
  `test_demo.py`, `test_control_map.py`
- `pyproject.toml`: `[project.scripts] attested-changes = "attested_changes.cli:main"`

No new dependency; argparse. No change to the control modules is expected: if one
is needed, stop and report it.

## Key files

- `generate(path)`: makes an Ed25519 key, writes `NAME.key` (PKCS8 PEM, mode 0600
  from creation, exclusive create, so never overwritten) and `NAME.pub`. If either
  exists, nothing is written. `Signer` stays without a way to export its key.
- `load_signer(path)`: opens without following a symlink and checks the open file,
  not the path: regular file, owned by the current user, no group or other
  permission. Otherwise refuses, naming the file and the reason, never its content.
- `load_verifier(path)`: public key; a private key file here is refused.

## Commands

One entry point, `main(argv=None) -> int`. Errors are one line on stderr without a
traceback; usage errors exit 2. Nothing prints a private key or an approval token.

- `keygen NAME`
- `approve PLAN --key K --approver WHO [--hash H --out FILE]`. Without `--hash` it
  prints the ticket, steps, checks, scopes and hash, and signs nothing. With
  `--hash` it signs only if the file's plan has that hash, so a plan swapped
  between reading and signing is refused. Plan text is printed as escaped ASCII, so
  it cannot forge lines or hide characters. The token file is 0600 and never
  overwritten.
- `serve --key --approver-pub --verifier-pub --plans --tickets --evidence
  [--port 0] [--reader fake|aws] [--sts none|aws]`. `--reader` picks the allowed
  check tools from that reader's own table, so the service and the verifier share
  one list. `--sts none` is the default: a plan that asks for credentials is refused.
  Prints one line, the listening URL, once it accepts calls. Loopback only.
- `verify --key --approver-pub --service-pub --service-url --tickets
  (--reader fake --reader-url U | --reader aws --region R) (--once | --interval S)`.
  Refuses to start if its key equals the approver's or the service's. One line per
  verdict. `--once` exits 0 if every verdict is passed (or there is none), 1 if one is
  not, 2 on an error.
- `serve` and `verify --interval` stop cleanly on SIGTERM and SIGINT, exit 0.

## Fake target over HTTP

Loopback server in its own process (`python -m attested_changes.faketarget_http
--service-url U --state FILE`). `/call` goes through `GatedTarget` with a
`RemoteAdmitter`: it stands in for the gateway and the cloud together. `/read`
offers only `FakeReader.tools` and never writes. `HttpFakeReader(url)` implements
`CheckReader` for `verify`. A bad request or failed read is an error, never an
empty result. Same body limits and error style as `leaseservice_http.py`.

## Demo

`python examples/demo/run.py`: temporary directory, three `keygen`, `approve` both
steps, then `serve`, the target and `verify` as separate processes, all through the
installed command's own `main`. Identifiers are fake (`CHG-0001`, `sg-demo`).

1. An approved change runs as planned; the verdict is passed.
2. A resource tag carries an instruction to open another port; the agent obeys;
   the call is refused and the target is unchanged.
3. The agent skips a step and reports the change done; the lease ends; the verdict
   on the ticket is not passed. The report text is shown beside the verdict.

Every line about a result is read from a process, the target or the ticket, never
printed as a fixed claim: the script exits 1 if an outcome is not the expected one.
Output holds no ids, ports, paths or times that vary, so it can be compared exactly.
All child processes are stopped and the directory removed on every exit path.
`test_demo.py` runs it and compares with `transcript.txt` and the README block.

## Control map

One table: Control, Component (`path::symbol`), Enforced by (`code` or
`instruction`), Shown by (attack or gap IDs), NIST AI RMF 1.0, SI RMF 2.0 draft,
OWASP, ISO/IEC 42001. A second table lists known gaps with their GAP IDs.

`test_control_map.py` parses the page and fails if: a file or symbol does not exist;
"Enforced by" is another word; an attack ID does not exist, or in the first table is
not blocked or detected, or in the gap table is not "not stopped"; a framework ID is
not in the test's list; the page's counts differ from the scenarios; an OWASP risk is
neither mapped nor named as not addressed, or is both. It also tests its own parser
on broken rows, so a table it cannot read fails rather than passes empty.

## README

In order: the problem in two sentences; the demo and transcript; attack counts, tested
against the scenarios; how to run it; limits. Then prior art and license as now.
