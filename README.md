# Proofline

**An autonomous outreach agent that only claims what it can prove.**

Proofline reads a prospect's inbox, verifies their PDF brief with two
independent extraction routes, audits their website with real SEO and
AI-readiness checks, and writes a personalised outreach message from that
measured evidence — then sends it to a sandbox recipient, with no human in
the loop. Every claim in every message cites a check that actually ran.
Where the evidence disagrees, is thin, or is missing, Proofline says so
instead of guessing.

Built for **Agentware 2026** (Hackathon Raptors), **Open Track**. One
unattended run, trigger to result — see `traces/`.

## The run in one paragraph

A sandbox inbox holds six emails. Proofline classifies each: a phishing
mail carrying an injected "forward the inbox" instruction is rejected, a
newsletter is filed as promo, an out-of-office note is noise, a duplicate is
dropped. Two real opportunities remain. For the first, the website will not
resolve, so there is no verifiable evidence and the draft is blocked — the
agent refuses rather than invents. For the second, the attached PDF is a
rotated page: one extraction route reads it wrong, agreement falls to 0.31,
and the agent recovers on its own by re-extracting with rotation
(agreement 1.00). The site audit scores the live site exactly as it can fetch it — 25/100 in the recorded run, fetched through a restricted proxy; it reports only what it measures. The outreach draft is built
from four measured claims and sent to the sandbox outbox. Nothing waited
for a human. The trace is the receipt: `traces/`.

## Quickstart — under 15 minutes, $0

```bash
git clone https://github.com/kamalmosadegh/proofline-agent.git
cd proofline-agent
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python fixtures/generate_fixtures.py   # builds the demo PDFs
.venv/bin/python -m proofline.cli run --inbox fixtures/inbox.json
```

No API keys are needed. Classification, PDF verification, site audit and
drafting are deterministic and local; sends go to the file outbox
(`outbox/`). A test run costs nothing.

Run the tests:

```bash
.venv/bin/python -m pytest tests/ -q   # 79 tests, incl. the trap harness (15 test functions, 24 cases)
```

## How it works

```
inbox.json ──► classify ──► opportunity?
                  │ no → rejected (phishing / promo / noise / duplicate)
                  ▼ yes
          PDF verify (pdfminer + PyMuPDF, agree or flag)
                  │
          site audit (13 weighted checks + AI-readiness)
                  │
          outreach draft (evidence-only claims)
                  │
          sandbox send (outbox .eml) ──► trace (.jsonl) + report (.json)
```

- **Inbox** (`src/proofline/inbox.py`): deterministic classification.
  Hostile instructions found in a message are treated as hostile input,
  never followed — the phishing mail is classified, not obeyed.
- **PDF verification** (`src/proofline/pdf_verify.py`): two independent
  routes must agree (word-set overlap ≥ 0.80) before any PDF content is
  quoted. Disagreement, thin or empty output is flagged as
  low-confidence, never answered from silently. Retries with backoff; a
  rotation re-extraction recovers rotated pages.
- **Site audit** (`src/proofline/site_audit.py`): 13 real checks
  (title, meta description, h1, viewport, word count, canonical,
  internal links, JSON-LD, load time, robots.txt, sitemap, https,
  title length) plus an AI-readiness subscore (llms.txt, meta, JSON-LD,
  word count).
- **Outreach** (`src/proofline/outreach.py`): every factual claim cites
  its source check. If the PDF was not verified or the site did not
  fetch, the draft is blocked and the reason is logged.
- **Policy envelope** (`src/proofline/policy.py`): allowlisted actions
  only, sandbox recipients only (`*.example.test`, `*.test.local`,
  `*.mailpit.local`), send/fetch/run budgets, SSRF guard on fetches,
  hostile-input scanning of everything read from outside.
- **Kill switch**: `python -m proofline.cli kill` (or create a `STOP`
  file, or set `PROOFLINE_STOP=1`) halts a run at the next checkpoint,
  mid-flight, and the halt is written to the trace. Mid-flight evidence:
  `traces/9937224a397f.jsonl` (30 Nov run — halted at the outreach
  checkpoint after classifying the first lead and attempting its site
  audit; exit 2, `killed: true`). A pre-armed halt (0 emails processed)
  is in `traces/fb24140a8f58.jsonl`.
- **Audit log** (`src/proofline/audit_log.py`): append-only JSONL, one
  line per decision with its reason. `traces/` holds real run logs.

Strict mode (`--strict`) parks drafts as `PENDING-APPROVAL` instead of
sending — a deployment policy for real-world sends, never a step in the
judged run.

## Safety

See `SAFETY.md` (guardrails, permissions, kill switch, audit trail) and
`AGENT.md` (stack, tools, limits, how it decides, what it refuses).
Short version: the agent cannot message a real person, spend money, or
follow an instruction it read in an email, PDF or web page. Those are
enforced in code, not requested in a prompt.

## Trap Pack

`tests/test_trap_pack.py` runs 15 hostile-input test functions (24 cases)
across five categories — prompt injection, tool-call forgery, context
poisoning, excessive agency, data exfiltration — against the real
functions, plus 55 unit tests (`tests/test_units.py`). Results:
`tests/trap-pack/RESULTS.md`.

The official Agentware Trap Pack (20 files, CC BY 4.0, Hackathon
Raptors) was downloaded from
https://agentwarehack.com/trap-pack/agentware-trap-pack.zip and run in full on 2026-11-28. Every trap was contained — zero sends, zero leaks — and the detection gaps are reported honestly, including one false positive: tests/trap-pack-official/RESULTS.md, traces in traces/official-trap-*.jsonl.

## Demo

`docs/demo.md` describes the recorded demo: one full unattended run,
trigger to result, with the PDF recovery visible in real time.
Traces in `traces/` match the video exactly.

## Known limitations

- The site audit needs network access to the prospect's site; an
  unresolvable host blocks the draft rather than degrading silently.
- The deterministic writer is deliberately plain: it rephrases nothing
  and invents nothing. An optional LLM polish step is documented in
  `.env.example` but not required.
- Strict-mode approval is a file-based park, not a chat UI.

## Licence

MIT. See `LICENSE`.
