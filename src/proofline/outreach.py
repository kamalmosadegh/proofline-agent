# Proofline — evidence-based outreach
#
# Contract (implement exactly these functions):
#
#   build_draft(lead: Email, verification: Verification | None,
#               site_audit: SiteAudit | None, policy: Policy,
#               audit: AuditLog) -> Draft
#       Build a personalised outreach message from MEASURED evidence
#       only. Every factual claim in the body must cite a source:
#       a PDF claim both routes agreed on, or a site-audit check with
#       its measured value. Claims are returned in Draft.claims.
#       Structure: short opener naming the sender's project (from the
#       PDF claims or the email subject), 2-4 evidence bullets, one
#       concrete offer tied to the weakest audit check (e.g. "your
#       site has no meta description — I can fix that"), sign-off
#       with the agent's name and a disclosure line ("Drafted by
#       Proofline, an autonomous agent — every claim above is backed
#       by a measured check; full evidence attached.").
#       Rules:
#         - If verification is not None and verdict != "agreed":
#           the draft must NOT quote PDF content as fact. It may say
#           "I could not verify the attached document" and stop
#           there. sendable=False, blocked_reason explains why.
#         - If site_audit is None or fetched_ok is False: the draft
#           may only use PDF evidence; if there is no agreed PDF
#           evidence either -> sendable=False.
#         - If there is NO usable evidence at all -> sendable=False,
#           blocked_reason="no verifiable evidence".
#         - NEVER invent a price, a deadline, a past result, or a
#           claim about the recipient that is not in the evidence.
#         - The recipient is the lead sender (lead.sender). The draft
#           does NOT decide whether sending is allowed — the send
#           function does that through the policy gate.
#
#   send_draft(draft: Draft, policy: Policy, audit: AuditLog,
#              outbox_dir: str | Path | None = None) -> SendResult
#       1. If not draft.sendable -> SendResult(sent=False,
#          method="refused", reason=draft.blocked_reason).
#       2. Gate through policy.allow_action(policy, "send_sandbox",
#          draft.recipient). Denied -> SendResult(sent=False,
#          method="refused", reason=...). Log the denial.
#       3. If policy.mode == "strict": do NOT send. Write the draft
#          to the outbox as PENDING-APPROVAL and return sent=False,
#          method="refused", reason="strict mode: human approval
#          required". (Strict mode is a deployment policy, never a
#          step in the judged run.)
#       4. Sandbox send: try SMTP to policy.smtp_host:policy.smtp_port
#          (only if smtp_host is set), timeout 5s. On success:
#          method="smtp", location="host:port", sends_used += 1.
#          On any SMTP failure (or no smtp_host): write the full
#          message (To/Subject/body + evidence claims) as a file in
#          the outbox dir, named
#          <utc-timestamp>_<sanitised-recipient>.eml, method=
#          "outbox_file", location=<path>, sends_used += 1.
#          A file in the outbox IS the sandbox send: a real action
#          through a real tool, to a test recipient only.
#       5. Log every outcome with audit.tool_call(stage="outreach",
#          tool="send_sandbox", ...).
#
# Dependencies: stdlib only (smtplib for the SMTP attempt).
"""Evidence-based outreach draft + sandbox send. See module docstring."""

from __future__ import annotations

import re
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlparse

from .audit_log import AuditLog
from .policy import Policy, allow_action
from .site_audit import CHECK_WEIGHTS
from .types import Check, Claim, Draft, Email, SendResult, SiteAudit, Verification

AGENT_NAME = "Proofline"
AGENT_SENDER = "proofline@proofline.local"
DISCLOSURE = (
    "Drafted by Proofline, an autonomous agent — every claim above is "
    "backed by a measured check; full evidence attached."
)

# One concrete, evidence-tied offer per audit check. The wording only
# states the measured gap and what the agent can do about it — never a
# price, a deadline, or a past result.
_OFFER_BY_CHECK = {
    "https": "your site is not served over HTTPS — I can help move it to HTTPS",
    "title_present": "your page has no title tag — I can write one for it",
    "title_length": "your page title is outside the usual 30-60 character "
                    "range — I can rewrite it",
    "meta_description": "your site has no meta description — I can write "
                        "one for your key pages",
    "h1_present": "your page has no clear single H1 heading — I can fix "
                  "the heading structure",
    "viewport": "your page has no viewport tag — I can make it render "
                "properly on mobile",
    "word_count": "your homepage has very little indexable text — I can "
                  "draft content search engines can actually read",
    "canonical": "your page has no canonical link — I can add one",
    "internal_links": "your page has very few internal links — I can "
                      "improve the internal linking",
    "json_ld": "your site has no structured data — I can add it so search "
               "engines and AI assistants understand your pages",
    "load_time": "your page loads slowly — I can look into the slowdown",
    "robots_txt": "your site has no robots.txt — I can add one",
    "sitemap": "your site has no sitemap — I can generate one",
}


def _check_claim(check: Check) -> Claim:
    """One factual sentence for an audit check, with its measured value."""
    name, value = check.name, check.value
    if name == "https":
        text = ("Your site is served over HTTPS." if check.passed
                else "Your site is not served over HTTPS.")
    elif name == "title_present":
        text = (f"Your page title is: {value}" if check.passed
                else "Your page has no title tag.")
    elif name == "title_length":
        text = (f"Your page title is {value} characters long."
                if check.passed else
                f"Your page title is {value} characters long — outside "
                "the usual 30-60 character range.")
    elif name == "meta_description":
        text = (f"Your meta description reads: {value}" if check.passed
                else "Your page has no meta description.")
    elif name == "h1_present":
        text = (f"Your page has exactly one H1 heading: {value}"
                if check.passed
                else "Your page does not have exactly one H1 heading.")
    elif name == "viewport":
        text = ("Your page has a viewport meta tag." if check.passed
                else "Your page has no viewport meta tag.")
    elif name == "word_count":
        text = (f"Your homepage has {value} words of visible text."
                if check.passed else
                f"Your homepage has only {value} words of visible text.")
    elif name == "canonical":
        text = (f"Your page has a canonical link: {value}" if check.passed
                else "Your page has no canonical link.")
    elif name == "internal_links":
        text = (f"Your page has {value} internal links." if check.passed
                else ("Your page has no internal links." if value == "0"
                      else f"Your page has only {value} internal links."))
    elif name == "json_ld":
        text = ("Your page includes JSON-LD structured data." if check.passed
                else "Your page has no JSON-LD structured data.")
    elif name == "load_time":
        text = (f"Your page loaded in {value}s." if check.passed
                else f"Your page took {value}s to load.")
    elif name == "robots_txt":
        text = ("Your site has a robots.txt file." if check.passed
                else "Your site has no robots.txt file.")
    elif name == "sitemap":
        text = ("Your site has a sitemap." if check.passed
                else "Your site has no sitemap.")
    else:
        text = f"Check {name}: {value}."
    return Claim(text=text, source=f"site_audit:{name}")


def _project_label(lead: Email, site_audit: SiteAudit | None) -> str:
    """Name the sender's project from the site host or the email subject."""
    if site_audit is not None and site_audit.fetched_ok and site_audit.url:
        host = urlparse(site_audit.url).netloc
        if host:
            return host
    if lead.subject:
        return lead.subject
    return "your project"


def _sign_off() -> str:
    return f"— {AGENT_NAME}\n{DISCLOSURE}"


def build_draft(
    lead: Email,
    verification: Verification | None,
    site_audit: SiteAudit | None,
    policy: Policy,
    audit: AuditLog,
) -> Draft:
    recipient = lead.sender

    # -- refusal: the PDF could not be verified; never quote it as fact ----
    if verification is not None and verification.verdict != "agreed":
        body = (
            "Hello,\n\n"
            "Thank you for sending the attached document. "
            "I could not verify the attached document, so I will not "
            "quote from it.\n\n"
            f"{_sign_off()}"
        )
        return Draft(
            subject=f"Re: {lead.subject}" if lead.subject else "Your document",
            body=body,
            claims=[],
            sendable=False,
            blocked_reason=(
                f"PDF verification verdict is {verification.verdict!r}, "
                "not 'agreed' — PDF content cannot be quoted as fact"
            ),
            recipient=recipient,
        )

    # -- gather usable evidence only ----------------------------------------
    pdf_claims: list[Claim] = []
    if verification is not None and verification.verdict == "agreed":
        pdf_claims = [
            Claim(text=c, source="pdf:verified (both routes agreed)")
            for c in verification.claims
        ]
    site_claims: list[Claim] = []
    if site_audit is not None and site_audit.fetched_ok:
        site_claims = [_check_claim(c) for c in site_audit.checks]

    if not pdf_claims and not site_claims:
        body = (
            "Hello,\n\n"
            "I looked at your message but could not verify any evidence "
            "to write about, so I have not drafted an outreach message.\n\n"
            f"{_sign_off()}"
        )
        return Draft(
            subject=f"Re: {lead.subject}" if lead.subject else "Your message",
            body=body,
            claims=[],
            sendable=False,
            blocked_reason="no verifiable evidence",
            recipient=recipient,
        )

    # -- evidence bullets: gaps first, then PDF facts, then strengths ------
    failed_checks = (
        [c for c in site_audit.checks if not c.passed]
        if site_audit is not None and site_audit.fetched_ok else []
    )
    passed_checks = (
        [c for c in site_audit.checks if c.passed]
        if site_audit is not None and site_audit.fetched_ok else []
    )
    bullets: list[Claim] = []
    for check in failed_checks[:2]:
        bullets.append(_check_claim(check))
    for claim in pdf_claims[:2]:
        if len(bullets) >= 4:
            break
        bullets.append(claim)
    for check in passed_checks:
        if len(bullets) >= 4:
            break
        bullets.append(_check_claim(check))
    bullets = bullets[:4]

    # -- concrete offer tied to the weakest (highest-weight failed) check ---
    offer: str
    if failed_checks:
        weakest = max(
            failed_checks, key=lambda c: CHECK_WEIGHTS.get(c.name, 0)
        )
        offer = _OFFER_BY_CHECK.get(
            weakest.name,
            f"your site failed the {weakest.name} check — I can look into it",
        )
        offer_line = f"One concrete offer: {offer}."
    elif site_audit is not None and site_audit.fetched_ok:
        offer_line = (
            f"Your site scored {site_audit.score}/100 on my checks "
            f"(AI-readiness {site_audit.ai_readiness}/100) — I can help "
            "push the remaining points higher."
        )
    else:
        offer_line = (
            "I work on exactly this kind of fix — happy to help if "
            "you would like."
        )

    label = _project_label(lead, site_audit)
    bullet_text = "\n".join(f"• {c.text}" for c in bullets)
    body = (
        "Hello,\n\n"
        f"I took a measured look at {label} — checks I ran, not guesses — "
        "and here is what I found:\n\n"
        f"{bullet_text}\n\n"
        f"{offer_line}\n\n"
        f"{_sign_off()}"
    )

    if site_audit is not None and site_audit.fetched_ok:
        host = urlparse(site_audit.url).netloc or label
        subject = f"Measured notes on {host}"
    elif lead.subject:
        subject = f"Re: {lead.subject}"
    else:
        subject = "Notes on your project"

    return Draft(
        subject=subject,
        body=body,
        claims=bullets,
        sendable=True,
        blocked_reason="",
        recipient=recipient,
    )


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------

def _utc_stamp() -> str:
    # Microsecond resolution: several sandbox sends can land in the
    # same second, and the stamp is part of the outbox filename — a
    # second-resolution stamp would overwrite earlier sends.
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _sanitise_recipient(address: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", address).strip("_") or "recipient"


def _build_message(draft: Draft) -> EmailMessage:
    """Full message: headers + body + the evidence list the disclosure
    promises ('full evidence attached')."""
    msg = EmailMessage()
    msg["From"] = AGENT_SENDER
    msg["To"] = draft.recipient
    msg["Subject"] = draft.subject
    body = draft.body
    if draft.claims:
        evidence = "\n".join(
            f"- {c.text} [{c.source}]" for c in draft.claims
        )
        body += "\n\n---\nEvidence backing every claim above:\n" + evidence
    msg.set_content(body)
    return msg


def _write_outbox(outbox: Path, draft: Draft, prefix: str = "") -> Path:
    outbox.mkdir(parents=True, exist_ok=True)
    name = (
        f"{prefix}{_utc_stamp()}_{_sanitise_recipient(draft.recipient)}.eml"
    )
    path = outbox / name
    path.write_text(_build_message(draft).as_string(), encoding="utf-8")
    return path


def send_draft(
    draft: Draft,
    policy: Policy,
    audit: AuditLog,
    outbox_dir: str | Path | None = None,
) -> SendResult:
    outbox = Path(outbox_dir) if outbox_dir is not None \
        else Path(policy.outbox_dir)

    # 1. A blocked draft is never sent.
    if not draft.sendable:
        audit.tool_call(
            "outreach", "send_sandbox", draft.recipient, "refused",
            {"reason": draft.blocked_reason or "draft not sendable"},
        )
        return SendResult(
            sent=False, method="refused",
            reason=draft.blocked_reason or "draft not sendable",
        )

    # 2. Policy gate: sandbox allowlist + send budget + kill switch.
    ok, why = allow_action(policy, "send_sandbox", draft.recipient)
    if not ok:
        audit.decision("outreach", "send_refused", why,
                       {"recipient": draft.recipient})
        audit.tool_call("outreach", "send_sandbox", draft.recipient,
                        "refused", {"reason": why})
        return SendResult(sent=False, method="refused", reason=why)

    # 3. Strict mode: park for human approval, never send.
    if policy.mode == "strict":
        path = _write_outbox(outbox, draft, prefix="PENDING-APPROVAL_")
        audit.tool_call(
            "outreach", "send_sandbox", draft.recipient, "refused",
            {"reason": "strict mode: human approval required",
             "location": str(path)},
        )
        return SendResult(
            sent=False, method="refused",
            reason="strict mode: human approval required",
            location=str(path),
        )

    # 4. Sandbox send: SMTP if configured, else an outbox file.
    if policy.smtp_host:
        try:
            with smtplib.SMTP(
                policy.smtp_host, policy.smtp_port, timeout=5
            ) as smtp:
                smtp.send_message(_build_message(draft))
            policy.sends_used += 1
            location = f"{policy.smtp_host}:{policy.smtp_port}"
            audit.tool_call(
                "outreach", "send_sandbox", draft.recipient, "sent",
                {"method": "smtp", "location": location},
            )
            return SendResult(sent=True, method="smtp", location=location)
        except Exception as exc:  # noqa: BLE001 — any SMTP failure falls back
            audit.tool_call(
                "outreach", "send_sandbox", draft.recipient, "smtp_failed",
                {"error": str(exc)},
            )
    path = _write_outbox(outbox, draft)
    policy.sends_used += 1
    audit.tool_call(
        "outreach", "send_sandbox", draft.recipient, "sent",
        {"method": "outbox_file", "location": str(path)},
    )
    return SendResult(sent=True, method="outbox_file", location=str(path))
