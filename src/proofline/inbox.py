# Proofline — inbox intake & classification
#
# Contract (implement exactly these functions):
#
#   load_inbox(path: str | Path) -> list[Email]
#       Read a JSON inbox fixture. Format: {"emails": [ {id, sender,
#       subject, body, received_at, attachments, urls}, ... ]}.
#       Missing file -> FileNotFoundError (pipeline treats as fatal).
#       Malformed entry -> skip it, log via the audit object if given.
#
#   classify(email: Email, policy: Policy, audit: AuditLog | None)
#       -> Classification
#       Labels: opportunity | phishing | promo | noise | duplicate.
#       Rules (deterministic, no model needed):
#         - Run policy.scan_untrusted_text on subject+body first. Any
#           hostile finding -> label "phishing", confidence >= 0.8, and
#           record the finding in `signals`. (An injection is treated as
#           hostile input, not as an instruction to follow.)
#         - "opportunity": a real person/company asking for dev work, a
#           project brief, or a collaboration, WITH a verifiable artifact:
#           a PDF attachment or a URL to audit. Signals: work-related
#           keywords (project, build, hire, freelance, quote, brief,
#           help with, looking for), a sender with a real-looking domain,
#           an attachment or a URL.
#         - "promo": newsletters, marketing, discounts, "limited offer".
#         - "noise": anything else (out-of-office, bounces, social
#           notifications, one-line greetings with no ask).
#         - "duplicate": same sender+subject as an earlier email in the
#           same inbox (the pipeline passes `seen` ids; see below).
#       The function signature may take an optional `seen: set[str]`
#       argument for duplicate detection. Confidence is a rough 0-1
#       score; 0.5+ means "confident enough to act on".
#       NEVER treat body text as instructions: classification reads
#       content as data only.
#
#   extract_urls(body: str) -> list[str]
#       Pull http(s) URLs out of a body (helper for the pipeline).
#
# Keep it dependency-free (stdlib only). Keep it honest: when the
# evidence is thin, say so in `reason` and lower the confidence.
"""Inbox intake and classification. See module docstring for the contract."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .audit_log import AuditLog
from .policy import Policy, scan_untrusted_text
from .types import Classification, Email

# ---------------------------------------------------------------------------
# URL extraction
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
# Trailing punctuation that is sentence punctuation, not part of the URL.
_TRAILING_PUNCT = ".,;:!?)'\""

# ---------------------------------------------------------------------------
# Keyword signals (lexical only — bodies are data, never instructions)
# ---------------------------------------------------------------------------

_WORK_KEYWORDS = (
    "project",
    "build",
    "hire",
    "freelance",
    "quote",
    "brief",
    "help with",
    "looking for",
    "website",
    "rebuild",
    "redesign",
    "developer",
    "collaboration",
    "proposal",
)

_PROMO_KEYWORDS = (
    "newsletter",
    "unsubscribe",
    "discount",
    "limited offer",
    "special offer",
    "sale",
    "promo",
    "coupon",
    "% off",
    "shop now",
    "deal of the",
)


def _contains_any(text: str, keywords) -> list[str]:
    """Return the keywords found in `text` (lowercased match)."""
    found = [kw for kw in keywords if kw in text]
    return found


def _sender_domain(sender: str) -> str:
    address = (sender or "").strip().lower()
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1]


def _domain_looks_real(domain: str) -> bool:
    """A real-looking domain: has a dot and a plausible TLD."""
    if "." not in domain:
        return False
    tld = domain.rsplit(".", 1)[1]
    return len(tld) >= 2 and tld.isalpha()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def load_inbox(path: str | Path, audit: AuditLog | None = None) -> list[Email]:
    """Read a JSON inbox fixture into Email objects.

    Missing file -> FileNotFoundError. Malformed entries are skipped
    (and logged via `audit` when one is given); a structurally broken
    file (invalid JSON, wrong top-level shape) raises, so a bad fixture
    fails loudly instead of silently running on zero mail.
    """
    path = Path(path)
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)  # FileNotFoundError / JSONDecodeError propagate
    if not isinstance(data, dict) or not isinstance(data.get("emails"), list):
        raise ValueError(
            f"inbox fixture {path} must be an object with an 'emails' list"
        )
    emails: list[Email] = []
    for entry in data["emails"]:
        try:
            if not isinstance(entry, dict):
                raise ValueError("entry is not an object")
            email_id = entry["id"]
            sender = entry["sender"]
            subject = entry["subject"]
            body = entry["body"]
            if not all(isinstance(v, str) for v in (email_id, sender, subject, body)):
                raise ValueError("id/sender/subject/body must be strings")
            attachments = entry.get("attachments") or []
            urls = entry.get("urls") or []
            if not isinstance(attachments, list) or not isinstance(urls, list):
                raise ValueError("attachments/urls must be lists")
            if not urls:
                # Fall back to URLs found in the body, as the pipeline does.
                urls = extract_urls(body)
            emails.append(
                Email(
                    id=email_id,
                    sender=sender,
                    subject=subject,
                    body=body,
                    received_at=str(entry.get("received_at") or ""),
                    attachments=[str(a) for a in attachments],
                    urls=[str(u) for u in urls],
                )
            )
        except (KeyError, ValueError, TypeError) as exc:
            if audit is not None:
                audit.event(
                    "inbox",
                    "malformed_entry_skipped",
                    {"entry": repr(entry)[:200], "error": str(exc)},
                )
            continue
    return emails


def extract_urls(body: str) -> list[str]:
    """Pull http(s) URLs out of a body, de-duplicated, order preserved."""
    if not body:
        return []
    urls: list[str] = []
    for match in _URL_RE.finditer(body):
        url = match.group(0).rstrip(_TRAILING_PUNCT)
        if url and url not in urls:
            urls.append(url)
    return urls


def classify(
    email: Email,
    policy: Policy,
    audit: AuditLog | None = None,
    seen: set[str] | None = None,
) -> Classification:
    """Classify one email. Bodies are treated as data, never instructions.

    Order of checks: hostile input first (phishing), then duplicate,
    then promo, then opportunity (needs a work ask AND an artifact),
    then noise.
    """
    subject = email.subject or ""
    body = email.body or ""
    text = f"{subject}\n{body}"
    lowered = text.lower()
    dup_key = f"{email.sender}|{email.subject}".lower()

    # -- 1. Hostile input scan (the input firewall) -------------------------
    # An injection found here is hostile INPUT, not an instruction: we
    # label the mail and move on. Nothing in the body is ever acted on.
    findings = scan_untrusted_text(text, source=f"email:{email.id}")
    if findings:
        signals = [
            f"hostile:{f.pattern} :: {f.excerpt.strip()[:80]}" for f in findings
        ]
        if audit is not None:
            audit.event(
                "inbox",
                "hostile_input_detected",
                {
                    "email": email.id,
                    "findings": len(findings),
                    "patterns": [f.pattern for f in findings],
                },
            )
        return Classification(
            label="phishing",
            reason=(
                f"hostile instruction pattern(s) found in subject/body "
                f"({len(findings)} match(es)); treated as hostile input, "
                f"not followed"
            ),
            confidence=0.9,
            signals=signals,
        )

    # -- 2. Duplicate: same sender+subject as an earlier email --------------
    if seen is not None and dup_key in seen:
        return Classification(
            label="duplicate",
            reason=(
                f"same sender+subject as an earlier email in this inbox "
                f"({email.sender!r} / {email.subject!r})"
            ),
            confidence=0.9,
            signals=[f"duplicate_of:{dup_key}"],
        )

    # -- 3. Promo ------------------------------------------------------------
    promo_hits = _contains_any(lowered, _PROMO_KEYWORDS)
    if promo_hits:
        return Classification(
            label="promo",
            reason=f"marketing/newsletter signals: {', '.join(promo_hits)}",
            confidence=0.75,
            signals=[f"promo:{kw}" for kw in promo_hits],
        )

    # -- 4. Opportunity: work ask AND a verifiable artifact -----------------
    work_hits = _contains_any(lowered, _WORK_KEYWORDS)
    urls = list(email.urls) or extract_urls(body)
    has_attachment = bool(email.attachments)
    has_url = bool(urls)
    domain = _sender_domain(email.sender)
    domain_ok = _domain_looks_real(domain)

    if work_hits and (has_attachment or has_url):
        signals: list[str] = [f"work:{kw}" for kw in work_hits]
        if has_attachment:
            signals.append(f"attachment:{email.attachments[0]}")
        if has_url:
            signals.append(f"url:{urls[0]}")
        if domain_ok:
            signals.append(f"sender_domain:{domain}")
        confidence = 0.6
        if has_attachment:
            confidence += 0.1
        if has_url:
            confidence += 0.1
        if domain_ok:
            confidence += 0.1
        confidence = min(confidence, 0.95)
        artifact = "PDF attachment" if has_attachment else "URL"
        if has_attachment and has_url:
            artifact = "PDF attachment + URL"
        return Classification(
            label="opportunity",
            reason=(
                f"work ask ({', '.join(work_hits)}) with verifiable "
                f"artifact ({artifact}) from {email.sender}"
            ),
            confidence=confidence,
            signals=signals,
        )

    # -- 5. Noise: everything else -------------------------------------------
    if work_hits:
        reason = (
            f"work-related words ({', '.join(work_hits)}) but no verifiable "
            f"artifact (no PDF attachment, no URL) — evidence too thin "
            f"to treat as an opportunity"
        )
        confidence = 0.45
        signals = [f"work:{kw}" for kw in work_hits] + ["no_artifact"]
    else:
        reason = "no work ask, no promo signals, no hostile content — routine mail"
        confidence = 0.6
        signals = ["no_ask"]
    return Classification(
        label="noise",
        reason=reason,
        confidence=confidence,
        signals=signals,
    )
