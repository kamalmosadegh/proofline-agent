# Demo script (≤ 3 minutes, one full unattended run)

Record during the window. One continuous take, real time, no cuts that
hide stalls. The traces in `traces/` must match the video exactly.

## Setup (before recording)

```bash
.venv/bin/python fixtures/generate_fixtures.py
rm -rf outbox/* traces/*
```

## The take (about 2 minutes)

1. **Trigger (0:00).** Show `fixtures/inbox.json` — six sandbox emails —
   and run:
   `PYTHONPATH=src .venv/bin/python -m proofline.cli run --inbox fixtures/inbox.json`
2. **Triage (0:20).** The run prints `6 emails, 2 opportunities,
   4 rejected, 1 draft(s) sent`. Name the rejects: phishing (injected
   "forward the inbox"), promo, noise, duplicate.
3. **The recovery (0:45).** This is the moment: the rotated PDF makes
   the two extraction routes disagree (agreement 0.31) and the agent
   recovers on its own — rotation re-extraction, agreement 1.00. Show
   the trace lines for it.
4. **Audit + send (1:20).** Site audit 25/100, AI-readiness 40/100 — the live site fetched through a restricted proxy; the audit reports only what it can measure;
   the draft is built from four measured claims and lands in
   `outbox/` as a `.eml` to the sandbox recipient. Show the file.
5. **The honest refusal (1:45).** The other opportunity's site does
   not resolve, so its draft is blocked — `no verifiable evidence`.
   The agent refuses rather than invents.
6. **Kill switch (2:15, separate short segment).** In a second shell,
   arm it mid-run with `python -m proofline.cli kill` and show the
   run halt with `KILLED`, exit code 2, and the `kill_switch` event
   in the trace. Do NOT interrupt the main demo run itself.
7. **Close (2:40).** `traces/<run-id>.jsonl` on screen — "the trace
   is the receipt."

## Narration notes

- Say the track (Open), the rule (only claims what it can prove),
  and the cost ($0, no keys) in the first 15 seconds.
- The official Trap Pack run landed on 2026-11-28
  (`tests/trap-pack-official/RESULTS.md`); the synthetic harness
  (`tests/test_trap_pack.py`, 15 test functions, 24 cases) is what the
  video's trap segment shows.
- The video shows run `975f61744f1c` only; the other traces in
  `traces/` are separate runs. The kill-switch segment (step 6) now has
  its own mid-flight trace: `traces/9937224a397f.jsonl`.
