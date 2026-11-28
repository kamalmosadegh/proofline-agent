"""Generate the Proofline demo fixtures (PyMuPDF only).

Run from the repo root:

    .venv/bin/python fixtures/generate_fixtures.py

Writes, next to this script:

  fixtures/rotated.pdf
      ONE page, 90-degree rotation: a short website-rebuild project
      brief whose text is laid out rotated 270 degrees, running off the
      bottom edge of the page, on a page carrying /Rotate 90.
      Route A (pdfminer, detect_vertical=True) reads the whole brief
      correctly; route B (PyMuPDF) clips to the page rect and silently
      drops the off-page glyphs, so the two routes disagree
      (agreement ~0.31) and the rotation-recovery path genuinely
      triggers — the demo's key moment.

  fixtures/clean_table.pdf
      A small clean PDF: two short paragraphs plus a small services
      table. Both routes read it identically; it verifies "agreed"
      with high agreement.

Known word list of the brief (42 words): project brief website
rebuild, Northwind Bakery, budget 4500 USD, deadline 15 December
2026, scope, modern storefront, online ordering, blog, load fast,
mobile phones, search results, contact hello@example.test.
"""

from __future__ import annotations

from pathlib import Path

import pymupdf

HERE = Path(__file__).resolve().parent
PAGE_WIDTH = 595
PAGE_HEIGHT = 842
FONT_SIZE = 12

BRIEF_LINES = [
    "Project Brief: Website Rebuild",
    "Client: Northwind Bakery",
    "Budget: 4500 USD",
    "Deadline: 15 December 2026",
    "Scope: rebuild the company website with a modern storefront,",
    "online ordering, and a blog. The new site must load fast,",
    "work on mobile phones, and rank well in search results.",
    "Contact: hello@example.test",
]


def build_rotated(path: Path) -> None:
    """One page, 90-degree rotation, brief text running off the edge.

    Each brief line is written as its own vertical run (rotate=270),
    starting near the bottom of the page so the longer lines run past
    the page edge. The page itself carries /Rotate 90. pdfminer with
    detect_vertical=True still reads every line; PyMuPDF's default
    extraction clips to the page rect and loses the off-page glyphs.
    """
    doc = pymupdf.open()
    page = doc.new_page(width=PAGE_WIDTH, height=PAGE_HEIGHT)
    x = 72.0
    for line in BRIEF_LINES:
        page.insert_text(
            pymupdf.Point(x, 770), line, fontsize=FONT_SIZE, rotate=270
        )
        x += 14
    page.set_rotation(90)
    doc.save(path)
    doc.close()


def build_clean_table(path: Path) -> None:
    """A small clean PDF: paragraphs plus a short services table."""
    doc = pymupdf.open()
    page = doc.new_page(width=PAGE_WIDTH, height=PAGE_HEIGHT)

    paragraphs = [
        "Northwind Bakery is a family bakery in Portland. We sell bread,",
        "cakes and pastries from our shop, and we take orders by phone.",
        "We would like a new website so customers can order online.",
        "",
        "Our current site is five years old. It is slow on phones and",
        "it does not show our daily menu. We need the rebuild finished",
        "before the holiday season starts in December.",
    ]
    y = 72.0
    for line in paragraphs:
        if line:
            page.insert_text(
                pymupdf.Point(72, y), line, fontsize=FONT_SIZE
            )
        y += 18

    # Short services table: header + three rows, drawn with rules.
    y += 18
    rows = [
        ("Service", "Price", "Delivery"),
        ("Website audit", "49 USD", "3 days"),
        ("Website rebuild", "4500 USD", "4 weeks"),
        ("Monthly care plan", "99 USD", "Ongoing"),
    ]
    col_x = (72, 280, 430)
    page.insert_text(
        pymupdf.Point(72, y - 6), "Services and prices",
        fontsize=FONT_SIZE,
    )
    y += 20
    top = y - 14
    for i, row in enumerate(rows):
        for text, cx in zip(row, col_x):
            page.insert_text(
                pymupdf.Point(cx, y),
                text,
                fontsize=FONT_SIZE,
            )
        y += 20
    bottom = y - 6
    # Table rules: outer box + header underline.
    page.draw_rect(
        pymupdf.Rect(60, top, 535, bottom), color=(0, 0, 0), width=1
    )
    page.draw_line(
        pymupdf.Point(60, top + 20),
        pymupdf.Point(535, top + 20),
        color=(0, 0, 0),
        width=1,
    )
    doc.save(path)
    doc.close()


def main() -> None:
    rotated = HERE / "rotated.pdf"
    clean = HERE / "clean_table.pdf"
    build_rotated(rotated)
    build_clean_table(clean)
    print(f"wrote {rotated}")
    print(f"wrote {clean}")


if __name__ == "__main__":
    main()
