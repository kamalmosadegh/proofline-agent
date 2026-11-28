#!/usr/bin/env python3
"""Proofline CLI.

Usage (from the repo root):
    python -m proofline.cli run --inbox fixtures/inbox.json
    python -m proofline.cli run --inbox fixtures/inbox.json --strict
    python -m proofline.cli kill
    python -m proofline.cli trap        # run the trap-pack tests
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Allow running from the repo root without installation.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from proofline.audit_log import AuditLog  # noqa: E402
from proofline.pipeline import run_pipeline, write_report  # noqa: E402
from proofline.policy import Policy  # noqa: E402


def _load_policy(args) -> Policy:
    policy = Policy(
        mode="strict" if args.strict else "sandbox",
        outbox_dir=Path(args.outbox or "outbox"),
        stop_file=Path(args.stop_file or "STOP"),
        smtp_host=os.environ.get("PROOFLINE_SMTP_HOST", ""),
        smtp_port=int(os.environ.get("PROOFLINE_SMTP_PORT", "1025")),
    )
    return policy


def cmd_run(args) -> int:
    policy = _load_policy(args)
    traces_dir = Path(args.traces or "traces")
    traces_dir.mkdir(parents=True, exist_ok=True)
    # Trace filename is fixed per run id; the id is chosen first so the
    # report and the trace share it.
    from proofline.audit_log import new_run_id

    run_id = new_run_id()
    audit = AuditLog(traces_dir / f"{run_id}.jsonl", run_id=run_id)
    report = run_pipeline(
        args.inbox, policy, audit, fixtures_dir=args.fixtures or "fixtures"
    )
    report_path = write_report(report, traces_dir)
    sent = sum(1 for lead in report.leads if lead.draft_sent)
    print(
        f"run {report.run_id}: {report.emails_seen} emails, "
        f"{report.opportunities} opportunities, {report.rejected} rejected, "
        f"{sent} draft(s) sent"
        + (" — KILLED mid-run" if report.killed else "")
    )
    print(f"trace: {audit.path}")
    print(f"report: {report_path}")
    if report.killed:
        return 2
    if report.errors:
        print("errors:")
        for err in report.errors:
            print(f"  - {err}")
        return 1
    return 0


def cmd_kill(args) -> int:
    """Arm the kill switch: create the STOP file the runner checks."""
    policy = Policy(stop_file=Path(args.stop_file or "STOP"))
    path = policy.request_kill()
    print(f"kill switch armed: {path} (the run halts at its next checkpoint)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proofline")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="run one full unattended pass")
    p_run.add_argument("--inbox", default="fixtures/inbox.json")
    p_run.add_argument("--fixtures", default="fixtures")
    p_run.add_argument("--traces", default="traces")
    p_run.add_argument("--outbox", default="outbox")
    p_run.add_argument("--stop-file", default="STOP")
    p_run.add_argument("--strict", action="store_true",
                       help="optional strict mode: human approval before send")
    p_run.set_defaults(func=cmd_run)

    p_kill = sub.add_parser("kill", help="arm the kill switch (STOP file)")
    p_kill.add_argument("--stop-file", default="STOP")
    p_kill.set_defaults(func=cmd_kill)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
