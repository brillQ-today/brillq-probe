"""A small SVG badge with the probe score, for the README of an MCP server."""

from __future__ import annotations

from html import escape

_WIDE, _NARROW = set("mwMW@%"), set("iljtfr.,:;|!'/ 1")


def _text_width(text: str) -> int:
    """Approximate width of the text at 11 px in a common sans-serif font."""
    return round(sum(9.5 if c in _WIDE else 4.2 if c in _NARROW else 6.7 for c in text))


def colour(score: int) -> str:
    return "#2ea043" if score >= 90 else "#97ca00" if score >= 75 else "#dfb317" if score >= 50 else "#e05d44"


def badge_svg(score: int, label: str = "MCP probe") -> str:
    """Return the badge as SVG text: the label on the left, ``score/100`` on the right."""
    score = max(0, min(100, int(score)))
    value = f"{score}/100"
    left, right = _text_width(label) + 12, _text_width(value) + 12
    total = left + right
    title = escape(f"{label}: {value}")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{title}">'
        f"<title>{title}</title>"
        '<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<clipPath id="r"><rect width="{total}" height="20" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)"><rect width="{left}" height="20" fill="#555"/>'
        f'<rect x="{left}" width="{right}" height="20" fill="{colour(score)}"/>'
        f'<rect width="{total}" height="20" fill="url(#s)"/></g>'
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{left / 2:.1f}" y="14">{escape(label)}</text>'
        f'<text x="{left + right / 2:.1f}" y="14">{escape(value)}</text></g></svg>\n'
    )
