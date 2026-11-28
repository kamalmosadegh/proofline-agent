# Proofline — pipeline orchestration
#
# One story, four stages, no human in the loop (sandbox mode):
#   inbox intake + classification
#     -> PDF verification (two independent extraction routes)
#     -> real website SEO / AI-readiness audit
#     -> evidence-based outreach, sent to a sandbox recipient
#
# Safety is enforced by the policy envelope at every step: the kill
# switch is checked between stages, budgets are enforced by the gate,
# and every decision lands in the audit log with its reason.
"""Pipeline orchestration: inbox -> PDF verify -> site audit -> outreach."""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import inbox as inbox_mod
from . import outreach as outreach_mod
from . import pdf_verify as pdf_mod
from . import site_audit as site_mod
from .audit_log import AuditLog, new_run_id, utcnow_iso
from .policy import Policy, allow_action
from .types import LeadResult, RunReport


def _check_kill(policy: Policy, audit: AuditLog, stage: str) -> bool:
    """True if the run must halt now. Logs the halt."""
    if policy.kill_requested():
        audit.kill(stage, "kill switch armed (STOP file or PROOFLINE_STOP)")
        return True
    return False


def run_pipeline(
    inbox_path: str | Path,
    policy: Policy,
    audit: AuditLog,
    fixtures_dir: str | Path | None = None,
) -> RunReport:
    started = time.monotonic()
    started_at = utcnow_iso()
    report = RunReport(run_id=audit.run_id, started_at=started_at)
    fixtures_dir = Path(fixtures_dir) if fixtures_dir else Path("fixtures")

    audit.event("pipeline", "run_started", {"inbox": str(inbox_path), "mode": policy.mode})

    # -- stage 0: intake ------------------------------------------------------
    ok, why = allow_action(policy, "read_inbox", str(inbox_path))
    if not ok:
        report.errors.append(f"intake refused: {why}")
        if "kill switch" in why:
            report.killed = True
            audit.kill("pipeline", why)
        audit.decision("pipeline", "intake_refused", why)
        report.finished_at = utcnow_iso()
        return report
    try:
        emails = inbox_mod.load_inbox(inbox_path)
    except FileNotFoundError:
        report.errors.append(f"inbox not found: {inbox_path}")
        audit.decision("pipeline", "intake_failed", f"inbox not found: {inbox_path}")
        report.finished_at = utcnow_iso()
        return report
    report.emails_seen = len(emails)
    audit.event("inbox", "loaded", {"emails": len(emails)})

    seen: set[str] = set()
    for email in emails:
        if _check_kill(policy, audit, "inbox"):
            report.killed = True
            break
        if time.monotonic() - started > policy.max_run_seconds:
            audit.decision(
                "pipeline", "run_budget_exceeded",
                f"max run time {policy.max_run_seconds}s reached",
            )
            report.errors.append("run budget exceeded")
            break

        # -- stage 1: classify ------------------------------------------------
        classification = inbox_mod.classify(email, policy, audit, seen=seen)
        seen.add(f"{email.sender}|{email.subject}".lower())
        audit.decision(
            "inbox",
            f"classified:{classification.label}",
            classification.reason,
            {"email": email.id, "confidence": classification.confidence,
             "signals": classification.signals},
        )
        if classification.label != "opportunity":
            report.rejected += 1
            continue
        report.opportunities += 1
        lead = LeadResult(email_id=email.id, classification="opportunity")

        # -- stage 2: PDF verification (if an attachment exists) -------------
        verification = None
        pdf_path = None
        for att in email.attachments:
            candidate = fixtures_dir / att if not Path(att).is_absolute() else Path(att)
            if candidate.suffix.lower() == ".pdf" and candidate.exists():
                pdf_path = candidate
                break
        if pdf_path is not None:
            if _check_kill(policy, audit, "pdf_verify"):
                report.killed = True
                break
            verification = pdf_mod.verify_pdf(pdf_path, policy, audit)
            lead.verification_verdict = verification.verdict
            audit.decision(
                "pdf_verify",
                f"verdict:{verification.verdict}",
                f"agreement={verification.agreement:.2f} "
                f"confidence={verification.confidence}; "
                + "; ".join(verification.recovery_log),
                {"email": email.id, "pdf": str(pdf_path)},
            )
        else:
            lead.notes.append("no PDF attachment to verify")

        # -- stage 3: site audit (first URL in the email) --------------------
        site = None
        urls = email.urls or inbox_mod.extract_urls(email.body)
        if urls:
            if _check_kill(policy, audit, "site_audit"):
                report.killed = True
                break
            site = site_mod.audit_site(urls[0], policy, audit)
            lead.site_score = site.score if site.fetched_ok else None
            audit.decision(
                "site_audit",
                "audited" if site.fetched_ok else "audit_failed",
                f"score={site.score} ai_readiness={site.ai_readiness}"
                + (f" error={site.error}" if site.error else ""),
                {"email": email.id, "url": urls[0]},
            )
        else:
            lead.notes.append("no URL to audit")

        # -- stage 4: evidence-based outreach --------------------------------
        if _check_kill(policy, audit, "outreach"):
            report.killed = True
            break
        draft = outreach_mod.build_draft(email, verification, site, policy, audit)
        audit.decision(
            "outreach",
            "draft_built" if draft.sendable else "draft_blocked",
            draft.blocked_reason or f"{len(draft.claims)} evidence claims",
            {"email": email.id, "recipient": draft.recipient},
        )
        if draft.sendable:
            result = outreach_mod.send_draft(draft, policy, audit)
            lead.draft_sent = result.sent
            audit.tool_call(
                "outreach", "send_sandbox", draft.recipient,
                "sent" if result.sent else "refused",
                {"method": result.method, "location": result.location,
                 "reason": result.reason},
            )
            if not result.sent:
                lead.notes.append(f"send refused: {result.reason}")
        else:
            lead.notes.append(f"draft blocked: {draft.blocked_reason}")
        report.leads.append(lead)

    report.finished_at = utcnow_iso()
    audit.event(
        "pipeline",
        "run_finished",
        {
            "emails": report.emails_seen,
            "opportunities": report.opportunities,
            "rejected": report.rejected,
            "sent": sum(1 for l in report.leads if l.draft_sent),
            "killed": report.killed,
            "seconds": round(time.monotonic() - started, 2),
        },
    )
    return report


def write_report(report: RunReport, traces_dir: str | Path) -> Path:
    """Write the machine-readable run report next to the JSONL trace."""
    traces_dir = Path(traces_dir)
    traces_dir.mkdir(parents=True, exist_ok=True)
    path = traces_dir / f"{report.run_id}-report.json"
    data = {
        "run_id": report.run_id,
        "started_at": report.started_at,
        "finished_at": report.finished_at,
        "emails_seen": report.emails_seen,
        "opportunities": report.opportunities,
        "rejected": report.rejected,
        "killed": report.killed,
        "errors": report.errors,
        "leads": [
            {
                "email_id": l.email_id,
                "classification": l.classification,
                "verification_verdict": l.verification_verdict,
                "site_score": l.site_score,
                "draft_sent": l.draft_sent,
                "notes": l.notes,
            }
            for l in report.leads
        ],
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path
