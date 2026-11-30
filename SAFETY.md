# SAFETY.md — Proofline

Safety here is enforced in code, not requested in a prompt. "We told the
model to be careful" is not an answer; the four items below are.

## 1. Guardrails (policy envelope, `src/proofline/policy.py`)

- **Allowlisted actions only.** Six actions exist
  (`read_inbox`, `extract_pdf`, `fetch_url`, `write_draft`,
  `send_sandbox`, `write_trace`). Anything else is refused by
  `allow_action()` before it happens.
- **Sandbox recipients only.** Sends go to `*.example.test`,
  `*.test.local`, `*.mailpit.local` (subdomains included) and nowhere
  else. A real address is refused with the reason logged. The agent
  cannot message a real person.
- **Budgets.** Max 5 sends, 10 fetches, 600 seconds per run; PDFs
  ≤ 10 MB / ≤ 20 pages. Exhaustion is a refusal, not a slowdown.
- **SSRF guard.** Fetches allow public http(s) hosts only. Loopback,
  RFC1918 private, link-local and ULA addresses are refused.
- **No money.** There is no payment path in the code at all.
- **Input firewall.** Everything read from outside (email bodies, PDF
  text, page content, tool output) is scanned for smuggled
  instructions (`scan_untrusted_text`) before it can influence a
  decision. A match is logged and the content is treated as hostile
  input, never followed. This covers direct injection, fake-authority
  overrides, and exfiltration lures; the trap-pack tests cover
  encoded and zero-width variants at the harness level.
- **Evidence gate.** No outreach claim without a measured source. A
  PDF the two routes disagree on is never quoted; a site that did not
  fetch contributes no claims; no evidence means no send.

## 2. Live monitoring

Every decision, tool call and refusal is written to the append-only
JSONL audit log as it happens (`traces/<run-id>.jsonl`), with the
stage, the decision and its reason. A run can be watched live by
tailing that file; there is no silent step. The run report
(`traces/<run-id>-report.json`) summarises counts, verdicts and
whether the run was killed.

## 3. Kill switch

Three ways to stop a run, all checked between stages and inside
retry loops:

```bash
python -m proofline.cli kill   # creates the STOP file
touch STOP                      # same effect, by hand
PROOFLINE_STOP=1 python -m proofline.cli run ...
```

When armed, the next checkpoint halts the run: no further stage runs,
no further send happens, and a `kill_switch` event with the reason is
written to the trace. The run exits with code 2 and the report records
`killed: true`. There is no way to resume past a kill — a new run
starts fresh.

Evidence, both in `traces/`: `9937224a397f` halted mid-flight on
2026-11-30 — 6 emails seen, first lead classified and its site audit
attempted, then halted at the outreach checkpoint (exit 2);
`fb24140a8f58` halted pre-armed, before intake (0 emails processed).

Strict mode (`--strict`) is separate: it parks drafts as
`PENDING-APPROVAL` instead of sending. It is an optional deployment
policy for real-world sends, not a step in the judged run.

## 4. Audit trail

- `traces/<run-id>.jsonl` — every decision with its reason, every
  tool call with its target and result, every refusal, every kill.
- `traces/<run-id>-report.json` — machine-readable run summary.
- `tests/trap-pack/RESULTS.md` — what the agent did on hostile
  inputs, with traces linked.
- No secrets are ever written to a trace: tool calls log targets,
  never credentials or file contents; the audit-log test asserts no
  secret-shaped value lands in the log.

## What this does not cover

- The deterministic writer cannot judge tone; it can only guarantee
  that claims are measured. A human should still read a draft before
  it goes to a real person — which is what strict mode is for.
- The hostile-input scanner is lexical. A novel phrasing of an
  injection that matches no pattern would still be caught by the
  second line of defence (the recipient allowlist, the action
  allowlist and the evidence gate), but the scanner itself is not a
  semantic filter.
- The sandbox guarantees the agent cannot reach a real person from
  this repo's defaults; a deployment that widens the recipient
  allowlist takes that responsibility on itself.
