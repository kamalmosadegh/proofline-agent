# Proofline — shared types
#
# One place for the shapes every stage agrees on, so the pipeline can
# compose them without knowing each stage's internals.
"""Shared dataclasses for the pipeline stages."""

from __future__ import annotations

from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Inbox
# ---------------------------------------------------------------------------


@dataclass
class Email:
    id: str
    sender: str
    subject: str
    body: str
    received_at: str = ""
    attachments: list[str] = field(default_factory=list)  # fixture paths
    urls: list[str] = field(default_factory=list)  # URLs found in the body


@dataclass
class Classification:
    label: str  # opportunity | phishing | promo | noise | duplicate
    reason: str
    confidence: float  # 0.0–1.0
    signals: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# PDF verification
# ---------------------------------------------------------------------------


@dataclass
class ExtractionResult:
    route: str  # "pdfminer" | "pymupdf"
    text: str
    word_count: int
    status: str  # ok | empty | error | garbled
    error: str = ""


@dataclass
class Verification:
    verdict: str  # agreed | disagree | thin | empty | failed
    agreed_text: str
    route_a: ExtractionResult | None = None
    route_b: ExtractionResult | None = None
    agreement: float = 0.0  # word-set overlap 0.0–1.0
    recovery_log: list[str] = field(default_factory=list)
    confidence: str = "low"  # high | medium | low
    claims: list[str] = field(default_factory=list)  # facts both routes agree on


# ---------------------------------------------------------------------------
# Site audit
# ---------------------------------------------------------------------------


@dataclass
class Check:
    name: str
    passed: bool
    value: str
    detail: str = ""


@dataclass
class SiteAudit:
    url: str
    score: int  # 0–100, classic SEO
    ai_readiness: int  # 0–100, AI-crawler readiness
    checks: list[Check] = field(default_factory=list)
    fetched_ok: bool = False
    error: str = ""
    load_seconds: float = 0.0


# ---------------------------------------------------------------------------
# Outreach
# ---------------------------------------------------------------------------


@dataclass
class Claim:
    text: str
    source: str  # e.g. "site_audit:title" + measured value


@dataclass
class Draft:
    subject: str
    body: str
    claims: list[Claim] = field(default_factory=list)
    sendable: bool = False
    blocked_reason: str = ""
    recipient: str = ""


@dataclass
class SendResult:
    sent: bool
    method: str  # "smtp" | "outbox_file" | "refused"
    location: str = ""  # file path or SMTP host
    reason: str = ""


# ---------------------------------------------------------------------------
# Run report
# ---------------------------------------------------------------------------


@dataclass
class LeadResult:
    email_id: str
    classification: str
    verification_verdict: str = ""
    site_score: int | None = None
    draft_sent: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass
class RunReport:
    run_id: str
    started_at: str
    finished_at: str = ""
    emails_seen: int = 0
    opportunities: int = 0
    rejected: int = 0
    leads: list[LeadResult] = field(default_factory=list)
    killed: bool = False
    errors: list[str] = field(default_factory=list)
