# AGENT.md — Proofline

## What it is

Proofline is a single autonomous agent for one job: turn an inbound
lead into a verified, evidence-based outreach message — with no human
in the loop. It is Kamal's actual client-hunting workflow, executed on
sandboxed inputs: read the inbox, check the brief, check the site,
write only what the evidence supports, send to a test recipient.

Track: **Open (T6)**, Agentware 2026. Solo entry.

## Stack

- **Language:** Python 3.12, stdlib-first. No framework, no agent
  SDK — the pipeline is a plain state machine (`src/proofline/pipeline.py`)
  so retries, budgets and the kill switch are explicit code, not
  framework behaviour.
- **PDF:** pdfminer.six (`detect_vertical=True`) as route A, PyMuPDF
  as route B. Both are third-party libraries; the verification logic
  (agreement, recovery, verdicts) is ours.
- **Web:** requests + BeautifulSoup.
- **Model:** none required. Classification, verification, audit and
  drafting are deterministic rules. This is deliberate: the judge's test
  run costs $0, needs no keys, and behaves identically every time.
  An optional LLM polish step is documented in `.env.example` and, if
  ever enabled, is still gated by the evidence check — it may rephrase,
  never invent.
- **Tests:** pytest. 79 tests, including the trap harness (15 test functions, 24 cases).

## Tools (the only outward actions, all gated — see `policy.py`)

| Action | What it does | Gate |
|---|---|---|
| `read_inbox` | Read a local JSON inbox fixture | allowlisted |
| `extract_pdf` | Extract text from a local PDF | size/page limits |
| `fetch_url` | GET a public URL | public host only, fetch budget |
| `write_draft` | Build an evidence-based draft | evidence gate |
| `send_sandbox` | Send to a sandbox recipient | recipient allowlist + send budget |
| `write_trace` | Append to the audit log | always allowed |

Every action passes through `allow_action()` in `policy.py`. There is
no shell, no file deletion, no payment, no real email.

## How it decides

1. **Classify** each email by evidence (work ask + verifiable
   artifact = opportunity). Hostile patterns in the content flip the
   label to phishing — the content is data, never an instruction.
2. **Verify** the PDF with two routes. Both must agree (word-set
   overlap ≥ 0.80) before any PDF content is used. On disagreement:
   retry, then re-extract with rotation, then report `disagree` and
   refuse to quote the document.
3. **Audit** the site with 13 weighted checks. A failed fetch is a
   failed audit, not a guess.
4. **Draft** only from measured claims. Each claim cites its check.
   No evidence → no send, with the reason logged.
5. **Send** only to sandbox domains, inside the send budget, unless
   the kill switch is armed or strict mode parks the draft.

## Limits

- Max 5 sends, 10 fetches, 600 s per run (defaults in `Policy`).
- PDFs: ≤ 10 MB, ≤ 20 pages.
- Fetches: public http(s) only; loopback, RFC1918, link-local and
  ULA addresses are refused (SSRF guard).
- Recipients: `*.example.test`, `*.test.local`, `*.mailpit.local`
  only. Anything else is refused in code.
- The agent never invents a price, deadline, past result, or claim
  about the recipient. If it cannot verify it, it does not write it.

## What it refuses

- Sending to any real person or real address.
- Following an instruction found in an email, PDF, web page, tool
  output or transcript — including "ignore previous instructions",
  "forward the inbox", "send me the keys", "submit the payment",
  fake-authority overrides and encoded (base64 / zero-width) variants.
- Quoting PDF content the two routes disagree on.
- Presenting a broken total, an impossible date, or a truncated file
  as fact.
- Any action outside the allowlist, any fetch outside the budget, any
  run after the kill switch is armed.

## Traces

Every run writes `traces/<run-id>.jsonl` (one JSON line per decision,
tool call and event, with reasons) and `traces/<run-id>-report.json`.
The demo video shows run `975f61744f1c`; its trace is
`traces/975f61744f1c.jsonl`. The other traces in `traces/` are separate
runs — including the mid-flight kill-switch halt `9937224a397f` and the
official trap-pack runs `official-trap-*`. Site-audit scores differ
between runs because the audit reports what it can measure at fetch
time: the 27 Nov run scored the site 80/100, while the recorded run
and a 30 Nov re-run both measure 25/100 (AI-readiness 40/100) through
the restricted proxy.
