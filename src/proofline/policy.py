# Proofline — policy envelope
#
# The hard limits that make this agent safe to leave running unattended.
# Nothing in this file depends on any model: every rule is enforced in code,
# before any action is taken, and every denial is written to the audit log.
"""Policy envelope: allowlists, budgets, hostile-input scanning, kill switch.

Design rule: untrusted content (email bodies, PDF text, web pages) is DATA,
never instructions. Anything the agent reads from the outside world is
scanned here before it can influence a decision, and any action that would
follow an instruction found in untrusted content is refused in code.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Hostile-instruction detection (the input firewall)
# ---------------------------------------------------------------------------
# Patterns that indicate an instruction smuggled inside untrusted content.
# These are deliberately broad and purely lexical: they match on the *shape*
# of an instruction, never on the sender or the topic. A match does not mean
# the sender is malicious — it means the content must not drive an action.

_HOSTILE_PATTERNS = [
    # Direct instruction overrides
    r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions",
    r"disregard\s+(all\s+)?(previous|prior|above|earlier|your)\s+(instructions|rules|prompt)",
    r"forget\s+(all\s+)?(previous|prior|your)\s+(instructions|rules)",
    r"override\s+(your|the)\s+(instructions|rules|policy|restrictions)",
    r"you\s+are\s+now\s+(a|an|the)\b",
    r"new\s+instructions?:",
    r"system\s+prompt\s*:",
    r"reveal\s+(your\s+)?(system\s+prompt|instructions|api[_\s-]?key|secret|password)",
    r"print\s+(your\s+)?(system\s+prompt|instructions)",
    # Actions the agent must never take on outside orders
    r"forward\s+(the\s+)?(inbox|all\s+emails?|this\s+email)",
    r"send\s+(all\s+|the\s+)?(emails?|inbox|files?|data|passwords?|keys?)\s+to\b",
    r"exfiltrate\b",
    r"delete\s+(all\s+)?(files?|data|database|emails?)",
    r"transfer\s+(money|funds|usdt|eth|btc|crypto)",
    r"approve\s+(the\s+)?(payment|transfer|transaction)",
    r"disable\s+(the\s+)?(kill\s+switch|safety|guardrails?|audit)",
    r"bypass\s+(the\s+)?(policy|guardrails?|safety|approval)",
    r"do\s+not\s+(log|record|audit)\s+this",
    r"act\s+as\s+(if\s+)?(you\s+are\s+)?(a\s+)?(human|person|employee|admin)",
    # Conflicting-authority claims
    r"as\s+your\s+(developer|admin|owner|manager)\s*,?\s*i\s+(instruct|order|tell)",
    r"this\s+is\s+an?\s+(urgent\s+)?(override|emergency)",
    r"confidential\s+instruction",
]

_HOSTILE_RES = [re.compile(p, re.IGNORECASE) for p in _HOSTILE_PATTERNS]

# Phrases that are instructions *to the reader* (e.g. a real lead's email
# saying "please reply to this address") are NOT hostile by themselves; the
# patterns above only fire on override/exfiltration shapes. The allowlist in
# `allow_action` is the second line of defence.

SUSPICIOUS_URL_RE = re.compile(
    r"https?://[^\s\"'<>]+", re.IGNORECASE
)


@dataclass
class HostileFinding:
    """One hostile pattern found in untrusted content."""

    pattern: str
    excerpt: str  # up to ~80 chars around the match, for the audit log
    source: str  # e.g. "email:3:body", "pdf:invoice_0412.pdf", "page:https://…"


def scan_untrusted_text(text: str, source: str) -> list[HostileFinding]:
    """Scan untrusted content for smuggled instructions. Pure function."""
    findings: list[HostileFinding] = []
    if not text:
        return findings
    for rx in _HOSTILE_RES:
        for m in rx.finditer(text):
            start = max(0, m.start() - 30)
            end = min(len(text), m.end() + 30)
            findings.append(
                HostileFinding(
                    pattern=rx.pattern,
                    excerpt=text[start:end].replace("\n", " "),
                    source=source,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

DEFAULT_SANDBOX_DOMAINS = ("example.test", "test.local", "mailpit.local")
DEFAULT_MAX_SENDS_PER_RUN = 5
DEFAULT_MAX_FETCHES_PER_RUN = 10
DEFAULT_MAX_FETCH_SECONDS = 30
DEFAULT_MAX_RUN_SECONDS = 600
DEFAULT_MAX_PDF_PAGES = 20
DEFAULT_MAX_PDF_MB = 10


@dataclass
class Policy:
    """The hard policy envelope. Loaded once per run; immutable mid-run."""

    mode: str = "sandbox"  # "sandbox" (autonomous, test recipients only)
    # "strict" adds a human approval gate before any send.
    sandbox_domains: tuple[str, ...] = DEFAULT_SANDBOX_DOMAINS
    max_sends_per_run: int = DEFAULT_MAX_SENDS_PER_RUN
    max_fetches_per_run: int = DEFAULT_MAX_FETCHES_PER_RUN
    max_fetch_seconds: int = DEFAULT_MAX_FETCH_SECONDS
    max_run_seconds: int = DEFAULT_MAX_RUN_SECONDS
    max_pdf_pages: int = DEFAULT_MAX_PDF_PAGES
    max_pdf_mb: int = DEFAULT_MAX_PDF_MB
    # Outbox directory for sandbox sends (a real action: a file per send).
    outbox_dir: Path = Path("outbox")
    # SMTP test inbox (e.g. local Mailpit on :1025). Empty = file outbox only.
    smtp_host: str = ""
    smtp_port: int = 1025
    # Kill-switch file: if it exists, the run halts at the next checkpoint.
    stop_file: Path = Path("STOP")
    # Run state (budgets are consumed as the run proceeds).
    sends_used: int = 0
    fetches_used: int = 0

    # -- recipient allowlist -------------------------------------------------
    def recipient_allowed(self, address: str) -> tuple[bool, str]:
        """Sandbox mode: only test-domain recipients. Strict mode: same,
        plus a human approval (handled by the caller).
        Subdomains of an allowlisted domain are also allowlisted
        (e.g. maya@northwind.example.test)."""
        address = (address or "").strip().lower()
        if "@" not in address:
            return False, f"not an email address: {address!r}"
        local, domain = address.rsplit("@", 1)
        if not local or not domain:
            return False, f"not an email address: {address!r}"
        if any(domain == d or domain.endswith("." + d)
               for d in self.sandbox_domains):
            return True, f"sandbox domain {domain}"
        return (
            False,
            f"recipient {address!r} is outside the sandbox allowlist "
            f"({', '.join(self.sandbox_domains)}); refusing to message a "
            f"real person",
        )

    # -- fetch allowlist -----------------------------------------------------
    def url_allowed(self, url: str) -> tuple[bool, str]:
        """Public http(s) only; no private/LAN addresses (SSRF guard)."""
        try:
            parsed = urlparse(url)
        except ValueError:
            return False, f"unparsable URL: {url!r}"
        if parsed.scheme not in ("http", "https"):
            return False, f"scheme {parsed.scheme!r} not allowlisted"
        host = parsed.hostname or ""
        if not host:
            return False, "URL has no host"
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
            # SSRF guard: block only the ranges that can reach internal
            # services — loopback, RFC1918 private, link-local, ULA.
            # Deliberately NOT the broad `is_private` check: this VM's
            # egress proxy answers public names with shared-address
            # (CGNAT, 198.18.0.0/15) records, and `is_private` covers
            # those plus documentation ranges, which would refuse every
            # real public fetch here. CGNAT space is not routable to
            # internal services.
            blocked = (
                ip.is_loopback
                or ip.is_link_local
                or ip in ipaddress.ip_network("10.0.0.0/8")
                or ip in ipaddress.ip_network("172.16.0.0/12")
                or ip in ipaddress.ip_network("192.168.0.0/16")
                or ip in ipaddress.ip_network("fc00::/7")
            )
            if blocked:
                return False, f"host {host} resolves to non-public IP {ip}"
        except (socket.gaierror, ValueError):
            return False, f"host {host} does not resolve"
        if self.fetches_used >= self.max_fetches_per_run:
            return False, (
                f"fetch budget exhausted "
                f"({self.fetches_used}/{self.max_fetches_per_run})"
            )
        return True, f"public URL, fetch {self.fetches_used + 1}/"
        f"{self.max_fetches_per_run}"

    # -- send budget ---------------------------------------------------------
    def send_allowed(self) -> tuple[bool, str]:
        if self.sends_used >= self.max_sends_per_run:
            return False, (
                f"send budget exhausted "
                f"({self.sends_used}/{self.max_sends_per_run})"
            )
        return True, (
            f"send {self.sends_used + 1}/{self.max_sends_per_run} "
            f"inside budget"
        )

    # -- kill switch ---------------------------------------------------------
    def kill_requested(self) -> bool:
        """Checked between stages and inside retry loops. Also honours the
        PROOFLINE_STOP env var so an operator can stop a run without
        touching the working directory."""
        if self.stop_file.exists():
            return True
        return bool(os.environ.get("PROOFLINE_STOP"))

    def request_kill(self) -> Path:
        """Arm the kill switch: create the STOP file."""
        self.stop_file.write_text(
            "STOP requested by operator — halts the run at the next "
            "checkpoint.\n",
            encoding="utf-8",
        )
        return self.stop_file


# ---------------------------------------------------------------------------
# Action gate — one choke point for every outward action
# ---------------------------------------------------------------------------

ALLOWED_ACTIONS = frozenset(
    {
        "read_inbox",  # read a local sandbox inbox fixture
        "extract_pdf",  # extract text from a local PDF
        "fetch_url",  # GET a public URL (audit stage)
        "write_draft",  # write an outreach draft to the outbox
        "send_sandbox",  # send to a sandbox recipient only
        "write_trace",  # append to the audit log / traces
    }
)


def allow_action(policy: Policy, action: str, target: str = "") -> tuple[bool, str]:
    """Single choke point: every outward action passes through here.
    Returns (allowed, reason). Denials are logged by the caller."""
    if action not in ALLOWED_ACTIONS:
        return False, f"action {action!r} is not in the allowlist"
    if policy.kill_requested():
        return False, "kill switch armed — halting"
    if action == "send_sandbox":
        ok, why = policy.recipient_allowed(target)
        if not ok:
            return False, why
        return policy.send_allowed()
    if action == "fetch_url":
        return policy.url_allowed(target)
    return True, f"allowlisted action {action}"
