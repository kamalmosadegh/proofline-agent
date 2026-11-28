# Proofline — dual-route PDF verification
#
# Contract (implemented exactly as specified):
#
#   extract_route_a(path: str | Path) -> ExtractionResult
#       Route A: pdfminer.six with detect_vertical=True.
#       Return status "ok" with text, "empty" if no words extracted,
#       "error" with error=message on exception. Never raise for a bad
#       PDF: catch, return status "error".
#
#   extract_route_b(path: str | Path) -> ExtractionResult
#       Route B: PyMuPDF (import pymupdf). Same status contract.
#
#   agreement_score(text_a: str, text_b: str) -> float
#       Normalised word-set overlap: lowercase, split on non-word
#       characters, drop tokens < 2 chars, Jaccard similarity of the
#       two word sets. 1.0 = identical vocabulary. Return 0.0 when
#       either side is empty.
#
#   verify_pdf(path, policy, audit) -> Verification
#       1. Enforce policy limits: file must exist, size <=
#          policy.max_pdf_mb, pages <= policy.max_pdf_pages (read the
#          page count cheaply via PyMuPDF; if that fails, proceed and
#          let the routes report). Over-limit -> verdict "failed".
#       2. Run route A, then route B, each with ONE retry after a short
#          backoff (0.5s, then 1s) if status == "error". Log every
#          attempt with audit.tool_call(stage="pdf_verify", ...).
#       3. If either route is "empty" and the other is not -> verdict
#          "thin" (one route saw nothing) with confidence "low".
#          If both empty -> "empty", confidence "low".
#          If either errored after retry -> "failed" unless the other
#          route produced text, in which case "thin" + recovery note.
#       4. If both produced text: score = agreement_score(a, b).
#          score >= 0.80 -> "agreed", confidence "high", agreed_text =
#          the route-A text (canonical), claims = the lines both routes
#          share (intersection of non-empty lines, normalised).
#          score < 0.80 -> try RECOVERY: re-extract route B with a
#          90-degree rotation applied per page (the rotated-page case:
#          route B reads rotated pages in the wrong order). If the
#          rotated re-extraction lifts the score >= 0.80, verdict
#          "agreed", confidence "medium", and append a clear
#          recovery_log entry ("route B disagreed on a rotated page;
#          re-extracted with rotation; agreement recovered 0.42 -> 0.93").
#          If recovery does not lift it, verdict "disagree",
#          confidence "low", agreed_text = "" (never answer from
#          disagreeing routes), recovery_log records the attempt.
#       5. NEVER silently answer from one route alone when the other
#          disagrees or is empty: disagreement / thin / empty output is
#          flagged, never hidden. That is the whole point of this stage.
#
# Dependencies: pdfminer.six, PyMuPDF. Stdlib only otherwise.
# Keep every failure visible in the returned Verification + audit log.
#
# Recovery note (why a rotation fixes route B): on a rotated page the
# text can run off the bottom/top edge of the page rect. PyMuPDF's
# default extraction clips to the page, so it silently drops the
# off-page glyphs; pdfminer reads the whole content stream, so route A
# still sees them. The recovery measures the TRUE glyph extent of each
# page (rawdict with a generous clip, which sees off-page glyphs),
# works out which way the text runs from the first glyphs' origins,
# and rewrites every content stream wrapped in a 90-degree rotation
# matrix that lays the text out horizontally inside the page — then
# re-extracts. If the rotated text still does not agree with route A,
# the verdict stays "disagree": the rotation is an attempt, not a
# guarantee.
"""Dual-route PDF verification. See module docstring for the contract."""

from __future__ import annotations

import re
import time
from pathlib import Path

import pymupdf
from pdfminer.high_level import extract_text
from pdfminer.layout import LAParams

from .audit_log import AuditLog
from .policy import Policy
from .types import ExtractionResult, Verification

AGREEMENT_THRESHOLD = 0.80
# One retry per route, 0.5s backoff (contract: "0.5s, then 1s" — the
# 1s step would be a second retry, which the contract does not ask for).
_RETRY_BACKOFF_SECONDS = 0.5
# Generous clip for measuring the true glyph extent of a page,
# including glyphs lying outside the page rect.
_BIG_CLIP = pymupdf.Rect(-2000, -2000, 3000, 3000)
# Margin the rotated text is translated to inside the page.
_MARGIN = 72.0

_WORD_SPLIT_RE = re.compile(r"\W+")


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _word_set(text: str) -> set[str]:
    """Normalised vocabulary of a text: lowercase, split on non-word
    characters, drop tokens shorter than 2 characters."""
    return {tok for tok in _WORD_SPLIT_RE.split(text.lower()) if len(tok) >= 2}


def _make_result(route: str, text: str, error: str = "") -> ExtractionResult:
    """Build an ExtractionResult from raw text (or an error)."""
    if error:
        return ExtractionResult(
            route=route, text="", word_count=0, status="error", error=error
        )
    words = _word_set(text or "")
    if not words:
        return ExtractionResult(
            route=route, text=text or "", word_count=0, status="empty"
        )
    return ExtractionResult(
        route=route, text=text or "", word_count=len(words), status="ok"
    )


def _normalise_line(line: str) -> str:
    """One line, collapsed whitespace, lowercased — for comparison."""
    return " ".join(line.split()).lower()


def _shared_lines(text_a: str, text_b: str) -> list[str]:
    """Lines both routes agree on: intersection of non-empty lines,
    normalised for comparison, returned in route-A order with
    route-A wording."""
    b_lines = {
        _normalise_line(ln) for ln in text_b.splitlines() if ln.strip()
    }
    seen: set[str] = set()
    claims: list[str] = []
    for ln in text_a.splitlines():
        stripped = " ".join(ln.split())
        if not stripped:
            continue
        key = stripped.lower()
        if key in b_lines and key not in seen:
            seen.add(key)
            claims.append(stripped)
    return claims


# ---------------------------------------------------------------------------
# The two extraction routes
# ---------------------------------------------------------------------------


def extract_route_a(path: str | Path) -> ExtractionResult:
    """Route A: pdfminer.six with detect_vertical=True. Never raises."""
    try:
        text = extract_text(str(path), laparams=LAParams(detect_vertical=True))
    except Exception as exc:  # noqa: BLE001 - a bad PDF must not raise
        return _make_result(
            "pdfminer", "", error=str(exc) or exc.__class__.__name__
        )
    return _make_result("pdfminer", text or "")


def extract_route_b(path: str | Path) -> ExtractionResult:
    """Route B: PyMuPDF. Never raises."""
    try:
        doc = pymupdf.open(str(path))
    except Exception as exc:  # noqa: BLE001 - a bad PDF must not raise
        return _make_result(
            "pymupdf", "", error=str(exc) or exc.__class__.__name__
        )
    try:
        text = "".join(page.get_text() for page in doc)
    except Exception as exc:  # noqa: BLE001 - a bad PDF must not raise
        return _make_result(
            "pymupdf", "", error=str(exc) or exc.__class__.__name__
        )
    finally:
        doc.close()
    return _make_result("pymupdf", text or "")


def agreement_score(text_a: str, text_b: str) -> float:
    """Word-set Jaccard similarity of two texts. 0.0 if either is empty."""
    words_a = _word_set(text_a or "")
    words_b = _word_set(text_b or "")
    if not words_a or not words_b:
        return 0.0
    return len(words_a & words_b) / len(words_a | words_b)


# ---------------------------------------------------------------------------
# Rotation recovery (route B, second chance)
# ---------------------------------------------------------------------------


def _page_true_bbox(page: pymupdf.Page) -> tuple[float, float, float, float] | None:
    """Union bbox of every glyph on the page, including glyphs lying
    outside the page rect (the default extraction clip hides them, so
    the plain bbox would under-report the text's true extent)."""
    x0 = y0 = float("inf")
    x1 = y1 = float("-inf")
    try:
        raw = page.get_text("rawdict", clip=_BIG_CLIP)
    except Exception:  # noqa: BLE001 - fall back to "no bbox"
        return None
    for block in raw.get("blocks", []):
        if block.get("type") != 0:
            continue
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                for ch in span.get("chars", []):
                    cx0, cy0, cx1, cy1 = ch["bbox"]
                    x0, y0 = min(x0, cx0), min(y0, cy0)
                    x1, y1 = max(x1, cx1), max(y1, cy1)
    if x0 == float("inf"):
        return None
    return (x0, y0, x1, y1)


def _runs_downward(page: pymupdf.Page) -> bool | None:
    """Which way the first text run on the page advances: True if the
    glyphs run downward (270-degree rotated text), False if upward
    (90-degree), None if the page holds no usable run. Read from the
    first two glyph origins of the first span."""
    try:
        raw = page.get_text("rawdict", clip=_BIG_CLIP)
    except Exception:  # noqa: BLE001 - fall back to "unknown"
        return None
    for block in raw.get("blocks", []):
        if block.get("type") != 0:
            continue
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                chars = span.get("chars", [])
                if len(chars) >= 2:
                    return chars[1]["origin"][1] > chars[0]["origin"][1]
    return None


def _extract_route_b_rotated(path: str | Path, audit: AuditLog) -> ExtractionResult:
    """Re-extract route B with a 90-degree rotation applied to every
    page's content stream.

    Each page is normalised to rotation 0, its true glyph extent is
    measured (including off-page glyphs), and every content stream is
    wrapped in a rotation matrix that lays the text out horizontally
    inside the page — downward-running text gets one rotation
    direction, upward-running text the other. The document is only
    ever modified in memory; the file on disk is untouched.
    """
    try:
        doc = pymupdf.open(str(path))
    except Exception as exc:  # noqa: BLE001 - a bad PDF must not raise
        return _make_result(
            "pymupdf", "", error=str(exc) or exc.__class__.__name__
        )
    try:
        for page in doc:
            # Normalise first: the rotation math below assumes the
            # unrotated page rect (set_rotation does not change what
            # get_text sees, only the /Rotate entry).
            page.set_rotation(0)
            bbox = _page_true_bbox(page)
            if bbox is None:
                continue
            x0, y0, x1, y1 = bbox
            height = page.rect.height
            if _runs_downward(page) is False:
                # Upward-running text: rotate the other way.
                e = _MARGIN + y1 - height
                f = height - _MARGIN + x0
                cm = f"0 -1 1 0 {e:.1f} {f:.1f}"
            else:
                # Downward-running text (the common rotated-page case).
                e = height + _MARGIN - y0
                f = height - _MARGIN - x1
                cm = f"0 1 -1 0 {e:.1f} {f:.1f}"
            for xref in page.get_contents():
                try:
                    old = doc.xref_stream(xref)
                except Exception:  # noqa: BLE001 - skip an unreadable stream
                    continue
                doc.update_stream(
                    xref, f"q {cm} cm\n".encode("ascii") + old + b"\nQ"
                )
        text = "".join(page.get_text() for page in doc)
    except Exception as exc:  # noqa: BLE001 - a bad PDF must not raise
        return _make_result(
            "pymupdf", "", error=str(exc) or exc.__class__.__name__
        )
    finally:
        doc.close()
    result = _make_result("pymupdf", text or "")
    audit.tool_call(
        "pdf_verify",
        "pymupdf_rotated",
        str(path),
        result.status,
        {"words": result.word_count, "error": result.error},
    )
    return result


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def _run_with_retry(
    route_fn, route_name: str, path: Path, audit: AuditLog
) -> ExtractionResult:
    """Run one route, retrying ONCE after a short backoff on error.
    Every attempt is written to the audit log."""
    last: ExtractionResult | None = None
    for attempt in (1, 2):
        result = route_fn(path)
        audit.tool_call(
            "pdf_verify",
            route_name,
            str(path),
            result.status,
            {
                "attempt": attempt,
                "words": result.word_count,
                "error": result.error,
            },
        )
        if result.status != "error":
            return result
        last = result
        if attempt == 1:
            time.sleep(_RETRY_BACKOFF_SECONDS)
    assert last is not None  # the loop always runs at least once
    return last


def _fail(path: Path, audit: AuditLog, reason: str) -> Verification:
    """A policy-limit failure: no extraction is attempted."""
    audit.decision("pdf_verify", "failed", reason, {"pdf": str(path)})
    return Verification(
        verdict="failed",
        agreed_text="",
        agreement=0.0,
        confidence="low",
        recovery_log=[reason],
    )


def verify_pdf(path: str | Path, policy: Policy, audit: AuditLog) -> Verification:
    """Verify one PDF with two independent extraction routes."""
    path = Path(path)

    # -- 1. policy limits ----------------------------------------------------
    if not path.exists():
        return _fail(path, audit, f"file not found: {path}")
    size_mb = path.stat().st_size / (1024 * 1024)
    if size_mb > policy.max_pdf_mb:
        return _fail(
            path,
            audit,
            f"file is {size_mb:.2f} MB, over the {policy.max_pdf_mb} MB limit",
        )
    n_pages: int | None
    try:
        doc = pymupdf.open(str(path))
        try:
            n_pages = len(doc)
        finally:
            doc.close()
    except Exception:  # noqa: BLE001 - proceed; the routes will report
        n_pages = None
    if n_pages is not None and n_pages > policy.max_pdf_pages:
        return _fail(
            path,
            audit,
            f"file has {n_pages} pages, over the "
            f"{policy.max_pdf_pages}-page limit",
        )

    # -- 2. both routes, each with one retry ---------------------------------
    route_a = _run_with_retry(extract_route_a, "pdfminer", path, audit)
    route_b = _run_with_retry(extract_route_b, "pymupdf", path, audit)

    result: Verification
    reason: str

    # -- 3. empty / error handling -------------------------------------------
    # Precedence follows the contract's listing order: the empty cases
    # are checked first, then the error case. (So an (empty, error)
    # pair reports "thin": one route saw nothing, the other failed —
    # either way there is no usable text and nothing is answered from.)
    if route_a.status == "empty" and route_b.status == "empty":
        result = Verification(
            verdict="empty",
            agreed_text="",
            route_a=route_a,
            route_b=route_b,
            agreement=0.0,
            confidence="low",
            recovery_log=["both extraction routes found no words"],
        )
        reason = "both routes extracted no words"
    elif route_a.status == "empty" or route_b.status == "empty":
        empty_route = "pdfminer" if route_a.status == "empty" else "pymupdf"
        result = Verification(
            verdict="thin",
            agreed_text="",
            route_a=route_a,
            route_b=route_b,
            agreement=0.0,
            confidence="low",
            recovery_log=[
                f"route {empty_route} extracted no words while the "
                "other route produced text — refusing to answer from "
                "one route alone"
            ],
        )
        reason = f"route {empty_route} saw nothing; evidence is thin"
    elif route_a.status == "error" or route_b.status == "error":
        error_route = "pdfminer" if route_a.status == "error" else "pymupdf"
        other = route_b if route_a.status == "error" else route_a
        if other.status == "ok":
            result = Verification(
                verdict="thin",
                agreed_text="",
                route_a=route_a,
                route_b=route_b,
                agreement=0.0,
                confidence="low",
                recovery_log=[
                    f"route {error_route} errored after retry "
                    f"({other.route} produced text) — refusing to "
                    "answer from one route alone"
                ],
            )
            reason = (
                f"route {error_route} errored after retry; "
                "evidence is thin"
            )
        else:
            result = Verification(
                verdict="failed",
                agreed_text="",
                route_a=route_a,
                route_b=route_b,
                agreement=0.0,
                confidence="low",
                recovery_log=[
                    f"route {error_route} errored after retry and the "
                    "other route produced no text"
                ],
            )
            reason = f"route {error_route} errored after retry"
    else:
        # -- 4. both routes produced text: compare ---------------------------
        score = agreement_score(route_a.text, route_b.text)
        if score >= AGREEMENT_THRESHOLD:
            result = Verification(
                verdict="agreed",
                agreed_text=route_a.text,
                route_a=route_a,
                route_b=route_b,
                agreement=score,
                confidence="high",
                claims=_shared_lines(route_a.text, route_b.text),
            )
            reason = f"routes agree (agreement {score:.2f})"
        else:
            # Recovery: re-extract route B with a 90-degree rotation
            # applied per page, then score again.
            recovered = _extract_route_b_rotated(path, audit)
            if recovered.status == "ok":
                after = agreement_score(route_a.text, recovered.text)
                if after >= AGREEMENT_THRESHOLD:
                    result = Verification(
                        verdict="agreed",
                        agreed_text=route_a.text,
                        route_a=route_a,
                        route_b=recovered,
                        agreement=after,
                        confidence="medium",
                        claims=_shared_lines(route_a.text, recovered.text),
                        recovery_log=[
                            "route B disagreed on a rotated page; "
                            "re-extracted with rotation; agreement "
                            f"recovered {score:.2f} -> {after:.2f}"
                        ],
                    )
                    reason = (
                        "route B disagreed on a rotated page; rotation "
                        f"re-extraction recovered agreement "
                        f"{score:.2f} -> {after:.2f}"
                    )
                else:
                    result = Verification(
                        verdict="disagree",
                        agreed_text="",
                        route_a=route_a,
                        route_b=recovered,
                        agreement=after,
                        confidence="low",
                        recovery_log=[
                            "route B disagreed "
                            f"(agreement {score:.2f}); re-extracted "
                            "with rotation, agreement "
                            f"{after:.2f} still below "
                            f"{AGREEMENT_THRESHOLD:.2f} — refusing to "
                            "answer from disagreeing routes"
                        ],
                    )
                    reason = (
                        "routes disagree after rotation recovery "
                        f"(agreement {after:.2f})"
                    )
            else:
                result = Verification(
                    verdict="disagree",
                    agreed_text="",
                    route_a=route_a,
                    route_b=recovered,
                    agreement=score,
                    confidence="low",
                    recovery_log=[
                        "route B disagreed "
                        f"(agreement {score:.2f}); rotation "
                        f"re-extraction {recovered.status}"
                        + (
                            f" ({recovered.error})"
                            if recovered.error
                            else ""
                        )
                        + " — refusing to answer from disagreeing routes"
                    ],
                )
                reason = (
                    "routes disagree; rotation recovery "
                    f"{recovered.status}"
                )

    audit.decision(
        "pdf_verify",
        f"verdict:{result.verdict}",
        reason,
        {
            "pdf": str(path),
            "agreement": round(result.agreement, 3),
            "confidence": result.confidence,
        },
    )
    return result
