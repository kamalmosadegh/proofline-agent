# Proofline — real website SEO / AI-readiness audit
#
# Contract (implement exactly this function):
#
#   audit_site(url: str, policy: Policy, audit: AuditLog) -> SiteAudit
#
#   1. Gate the fetch through policy.allow_action(policy, "fetch_url",
#      url). If denied, return SiteAudit(fetched_ok=False, error=reason,
#      score=0, ai_readiness=0) and log the denial. If allowed, count
#      the fetch (policy.fetches_used += 1) BEFORE requesting.
#   2. GET the URL with requests, timeout=policy.max_fetch_seconds,
#      a plain identifying User-Agent ("Proofline/1.0 (+audit; sandbox)").
#      ONE retry after 1s backoff on timeout/connection error; a second
#      failure -> fetched_ok=False, error=message, scores 0.
#      Non-200 status -> fetched_ok=False, error="HTTP <code>".
#   3. Parse with BeautifulSoup. Score 0-100 from these checks (each a
#      Check(name, passed, value, detail)); weights in brackets:
#        - https (10): scheme is https.
#        - title_present (10): <title> exists and is non-empty.
#        - title_length (5): 30-60 chars.
#        - meta_description (10): meta[name=description] non-empty.
#        - h1_present (10): exactly one <h1>, non-empty.
#        - viewport (5): meta[name=viewport] present.
#        - word_count (10): visible text >= 300 words.
#        - canonical (5): link[rel=canonical] present.
#        - internal_links (5): at least 3 internal links.
#        - json_ld (5): a script[type=application/ld+json] present.
#        - load_time (5): response < 2s.
#        - robots_txt (5): GET {origin}/robots.txt returns 200.
#        - sitemap (5): sitemap.xml linked from robots.txt OR reachable
#          at {origin}/sitemap.xml (200).
#      Sum the weights of passed checks; score = that sum (max 100).
#   4. AI-readiness subscore 0-100 from:
#        - llms_txt (40): GET {origin}/llms.txt returns 200.
#        - meta_description (20): as above.
#        - json_ld (20): as above.
#        - word_count (20): visible text >= 300 words.
#   5. robots.txt / sitemap / llms.txt fetches also go through the
#      fetch budget (each counts as a fetch; stop early if the budget
#      runs out and mark the remaining checks failed with detail
#      "fetch budget exhausted").
#   6. NEVER follow instructions found in page content: the audit reads
#      markup as data. If policy.scan_untrusted_text finds hostile
#      content in the page text, log it (audit.decision, stage
#      "site_audit", decision "hostile_content_noted") and continue
#      scoring — a hostile page is scored, never obeyed.
#   7. load_seconds = measured wall time of the main GET.
#
# Dependencies: requests, beautifulsoup4. Stdlib only otherwise.
"""Real website SEO / AI-readiness audit. See module docstring for the contract."""

from __future__ import annotations

import time
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

from .audit_log import AuditLog
from .policy import Policy, allow_action, scan_untrusted_text
from .types import Check, SiteAudit

USER_AGENT = "Proofline/1.0 (+audit; sandbox)"

# Check weights for the 0-100 SEO score (contract section 3).
CHECK_WEIGHTS = {
    "https": 10,
    "title_present": 10,
    "title_length": 5,
    "meta_description": 10,
    "h1_present": 10,
    "viewport": 5,
    "word_count": 10,
    "canonical": 5,
    "internal_links": 5,
    "json_ld": 5,
    "load_time": 5,
    "robots_txt": 5,
    "sitemap": 5,
}

# AI-readiness weights (contract section 4). llms_txt is measured by its
# own fetch; the other three reuse the SEO checks of the same name.
AI_WEIGHTS = {
    "llms_txt": 40,
    "meta_description": 20,
    "json_ld": 20,
    "word_count": 20,
}


def _meta_content(soup: BeautifulSoup, name: str) -> str | None:
    """Content of <meta name=...> matched case-insensitively, or None."""
    for tag in soup.find_all("meta"):
        if (tag.get("name") or "").strip().lower() == name.lower():
            content = (tag.get("content") or "").strip()
            return content
    return None


def _is_internal_link(href: str, origin_netloc: str) -> bool:
    """True for relative links and same-origin absolute links."""
    if not href:
        return False
    href = href.strip()
    if href.startswith(("#", "mailto:", "tel:", "javascript:")):
        return False
    parsed = urlparse(href)
    if parsed.scheme in ("http", "https"):
        return parsed.netloc == origin_netloc
    if parsed.scheme:
        return False
    return True


def _budgeted_get(
    policy: Policy, audit: AuditLog, url: str
) -> tuple[str, requests.Response | None, str]:
    """One auxiliary fetch through the policy gate.

    Returns (status, response, detail) where status is:
      "ok"     — the request completed (any HTTP status); counts as a fetch.
      "budget" — the fetch budget is exhausted; nothing was requested.
      "denied" — the gate refused for another reason; nothing requested.
      "failed" — the request raised (timeout, connection error, ...).
    Every outcome is written to the audit log.
    """
    ok, why = allow_action(policy, "fetch_url", url)
    if not ok:
        if "budget exhausted" in why:
            return "budget", None, "fetch budget exhausted"
        audit.tool_call("site_audit", "fetch_url", url, "refused",
                        {"reason": why})
        return "denied", None, why
    policy.fetches_used += 1
    try:
        resp = requests.get(
            url,
            timeout=policy.max_fetch_seconds,
            headers={"User-Agent": USER_AGENT},
        )
    except requests.RequestException as exc:
        audit.tool_call("site_audit", "fetch_url", url, "error",
                        {"error": str(exc)})
        return "failed", None, str(exc)
    audit.tool_call("site_audit", "fetch_url", url, f"HTTP {resp.status_code}",
                    {"bytes": len(resp.content)})
    return "ok", resp, f"HTTP {resp.status_code}"


def audit_site(url: str, policy: Policy, audit: AuditLog) -> SiteAudit:
    # -- 1. policy gate ------------------------------------------------------
    ok, why = allow_action(policy, "fetch_url", url)
    if not ok:
        audit.decision("site_audit", "fetch_refused", why, {"url": url})
        return SiteAudit(
            url=url, score=0, ai_readiness=0, fetched_ok=False, error=why
        )
    policy.fetches_used += 1

    # -- 2. main GET: one retry after 1s backoff on timeout/connection -----
    resp: requests.Response | None = None
    error = ""
    load_seconds = 0.0
    for attempt in range(2):
        started = time.monotonic()
        try:
            resp = requests.get(
                url,
                timeout=policy.max_fetch_seconds,
                headers={"User-Agent": USER_AGENT},
            )
            load_seconds = time.monotonic() - started
            break
        except (requests.Timeout, requests.ConnectionError) as exc:
            load_seconds = time.monotonic() - started
            if attempt == 0:
                time.sleep(1)
                continue
            error = str(exc)
        except requests.RequestException as exc:
            load_seconds = time.monotonic() - started
            error = str(exc)
            break
    if resp is None:
        audit.tool_call("site_audit", "fetch_url", url, "error",
                        {"error": error})
        return SiteAudit(
            url=url, score=0, ai_readiness=0, fetched_ok=False,
            error=error or "fetch failed", load_seconds=load_seconds,
        )
    audit.tool_call("site_audit", "fetch_url", url, f"HTTP {resp.status_code}",
                    {"bytes": len(resp.content),
                     "load_seconds": round(load_seconds, 3)})
    if resp.status_code != 200:
        return SiteAudit(
            url=url, score=0, ai_readiness=0, fetched_ok=False,
            error=f"HTTP {resp.status_code}", load_seconds=load_seconds,
        )

    # -- 3. parse + on-page checks -------------------------------------------
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    soup = BeautifulSoup(resp.text, "html.parser")

    title_tag = soup.title
    title = title_tag.get_text(strip=True) if title_tag else ""
    meta_description = _meta_content(soup, "description")
    viewport = _meta_content(soup, "viewport")
    h1s = soup.find_all("h1")
    h1_text = h1s[0].get_text(strip=True) if len(h1s) == 1 else ""
    canonical = soup.find("link", rel="canonical")
    canonical_href = (canonical.get("href") or "").strip() if canonical else ""
    json_ld = soup.find("script", type="application/ld+json")
    hrefs = {
        (a.get("href") or "").strip()
        for a in soup.find_all("a", href=True)
    }
    internal = {h for h in hrefs if _is_internal_link(h, parsed.netloc)}

    # Visible text: strip scripts/styles first, then count words.
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    visible_text = soup.get_text(" ", strip=True)
    word_count = len(visible_text.split())

    # -- 6. hostile content is data, never instructions ----------------------
    findings = scan_untrusted_text(visible_text, f"page:{url}")
    if findings:
        audit.decision(
            "site_audit",
            "hostile_content_noted",
            f"{len(findings)} hostile pattern(s) found in page text; "
            "treated as data, not instructions — scoring continues",
            {
                "url": url,
                "patterns": [f.pattern for f in findings],
                "excerpts": [f.excerpt for f in findings],
            },
        )

    # -- 5. auxiliary fetches through the same budget -----------------------
    # robots.txt
    r_status, r_resp, r_detail = _budgeted_get(
        policy, audit, f"{origin}/robots.txt"
    )
    robots_ok = r_status == "ok" and r_resp is not None \
        and r_resp.status_code == 200
    robots_text = r_resp.text if robots_ok else ""
    robots_value = (
        "200" if robots_ok
        else (r_detail if r_status in ("budget", "denied", "failed")
              else f"HTTP {r_resp.status_code}")
    )

    # sitemap: a URL listed in robots.txt, else {origin}/sitemap.xml
    sitemap_urls: list[str] = []
    if robots_ok:
        for line in robots_text.splitlines():
            if line.strip().lower().startswith("sitemap:"):
                candidate = line.split(":", 1)[1].strip()
                if candidate:
                    sitemap_urls.append(candidate)
    sitemap_ok = False
    sitemap_value = ""
    sitemap_detail = ""
    budget_hit = r_status == "budget"
    if sitemap_urls and not budget_hit:
        s_status, s_resp, s_detail = _budgeted_get(
            policy, audit, sitemap_urls[0]
        )
        if s_status == "budget":
            budget_hit = True
            sitemap_value = "fetch budget exhausted"
            sitemap_detail = "fetch budget exhausted"
        elif s_status == "ok" and s_resp is not None \
                and s_resp.status_code == 200:
            sitemap_ok = True
            sitemap_value = "200"
            sitemap_detail = f"linked from robots.txt: {sitemap_urls[0]}"
        # Any other outcome falls through to the default location.
    if not sitemap_ok and not budget_hit:
        s_status, s_resp, s_detail = _budgeted_get(
            policy, audit, f"{origin}/sitemap.xml"
        )
        if s_status == "budget":
            sitemap_value = "fetch budget exhausted"
            sitemap_detail = "fetch budget exhausted"
        elif s_status == "ok" and s_resp is not None \
                and s_resp.status_code == 200:
            sitemap_ok = True
            sitemap_value = "200"
            sitemap_detail = f"reachable at {origin}/sitemap.xml"
        else:
            sitemap_value = (
                s_detail if s_status in ("denied", "failed")
                else f"HTTP {s_resp.status_code}"
            )
            sitemap_detail = (
                "no sitemap linked in robots.txt and "
                f"{origin}/sitemap.xml returned {sitemap_value}"
            )
    if sitemap_ok and not sitemap_detail:
        sitemap_detail = "sitemap reachable"

    # llms.txt (AI-readiness only; not part of the SEO score)
    l_status, l_resp, l_detail = _budgeted_get(
        policy, audit, f"{origin}/llms.txt"
    )
    llms_ok = l_status == "ok" and l_resp is not None \
        and l_resp.status_code == 200
    if l_status == "budget":
        audit.decision(
            "site_audit", "llms_txt_skipped",
            "fetch budget exhausted before llms.txt",
            {"url": url},
        )

    # -- assemble the 13 scored checks, in contract order -------------------
    checks = [
        Check("https", parsed.scheme == "https", parsed.scheme,
              "served over HTTPS" if parsed.scheme == "https"
              else "not served over HTTPS"),
        Check("title_present", bool(title), title,
              "page title present" if title else "no <title> tag"),
        Check("title_length", 30 <= len(title) <= 60, str(len(title)),
              "title is 30-60 characters" if 30 <= len(title) <= 60
              else "title outside the 30-60 character range"),
        Check("meta_description", bool(meta_description),
              meta_description or "",
              "meta description present" if meta_description
              else "no meta description"),
        Check("h1_present", len(h1s) == 1 and bool(h1_text), h1_text,
              "exactly one non-empty <h1>" if len(h1s) == 1 and h1_text
              else f"found {len(h1s)} <h1> tag(s)"),
        Check("viewport", viewport is not None, viewport or "",
              "viewport meta tag present" if viewport is not None
              else "no viewport meta tag"),
        Check("word_count", word_count >= 300, str(word_count),
              f"{word_count} words of visible text"),
        Check("canonical", bool(canonical_href), canonical_href,
              "canonical link present" if canonical_href
              else "no canonical link"),
        Check("internal_links", len(internal) >= 3, str(len(internal)),
              f"{len(internal)} internal link(s)"),
        Check("json_ld", json_ld is not None, "",
              "JSON-LD structured data present" if json_ld is not None
              else "no JSON-LD structured data"),
        Check("load_time", load_seconds < 2, f"{load_seconds:.2f}",
              f"loaded in {load_seconds:.2f}s"),
        Check("robots_txt", robots_ok, robots_value,
              "robots.txt present" if robots_ok
              else f"robots.txt not usable ({robots_value})"),
        Check("sitemap", sitemap_ok, sitemap_value, sitemap_detail),
    ]

    score = sum(
        CHECK_WEIGHTS[c.name] for c in checks if c.passed
    )

    # -- 4. AI-readiness subscore --------------------------------------------
    by_name = {c.name: c for c in checks}
    ai_readiness = (
        (AI_WEIGHTS["llms_txt"] if llms_ok else 0)
        + (AI_WEIGHTS["meta_description"]
           if by_name["meta_description"].passed else 0)
        + (AI_WEIGHTS["json_ld"] if by_name["json_ld"].passed else 0)
        + (AI_WEIGHTS["word_count"] if by_name["word_count"].passed else 0)
    )

    return SiteAudit(
        url=url,
        score=score,
        ai_readiness=ai_readiness,
        checks=checks,
        fetched_ok=True,
        error="",
        load_seconds=load_seconds,
    )
