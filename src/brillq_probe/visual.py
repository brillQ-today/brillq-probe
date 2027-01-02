"""The picture and the report of a probed MCP server, marked like a school paper: a grade, ticks and red pen."""

from __future__ import annotations

from collections.abc import Sequence

from ._stage import Stage, cell, fit, grid, page, section, wrap
from .probe import KINDS, LEVELS, Report, counted
from .words import Finding

_AREAS = {"security": "Security", "protocol": "Protocol", "tools": "Tool definitions", "behaviour": "Behaviour"}


def _worst(findings: Sequence[Finding]) -> Finding | None:
    return min((f for f in findings if f.level != "info"), key=lambda f: (LEVELS.index(f.level), f.area != "security"), default=None)


def _verdict(report: Report) -> tuple[str, str, bool]:
    security = [f for f in report.findings if f.area == "security" and f.level == "error"]
    if not report.tools and not report.connected:
        return "The server did not answer the way an agent needs.", "did not answer", False
    if security:
        names = sorted({f.tool for f in security if f.tool})
        marked = f"{len(names)} poisoned tool{'' if len(names) == 1 else 's'}" if names else "Hidden instructions"
        return f"{marked}: do not connect an agent to this server.", marked, False
    if report.errors:
        marked = f"{report.errors} formal error{'' if report.errors == 1 else 's'}"
        return f"An agent will run into {marked} here.", marked, False
    marked = "ready for agents"
    return f"This server is {marked}." if report.score >= 80 else "This server works, and an agent will struggle with it.", marked, report.score >= 80


def draw(report: Report) -> Stage:
    """Draw the grade, the four areas and every tool with the weight of its definition and the worst remark."""
    verdict, marked, good = _verdict(report)
    by_tool: dict[str, list[Finding]] = {}
    for finding in report.findings:
        by_tool.setdefault(finding.tool, []).append(finding)
    sizes = report.tool_tokens()
    sizes.sort(key=lambda item: LEVELS.index(worst.level) if (worst := _worst(by_tool.get(item[0], []))) else len(LEVELS))
    shown = sizes[:6]
    row = 74.0
    stage = Stage(1200, int(270 + row * max(4, len(shown))), f"brillQ Probe: {verdict}", "The grade of the server, its four areas and its tools with remarks.")
    server = (report.session.server_info.get("name") if report.session else "") or report.target
    top = stage.heading("Probe", verdict, marked, str(server), "good" if good else "bad") + 30
    silent = not report.tools and not report.connected
    grade = "?" if silent else str(report.score)
    stage.text(178, top + 104, grade, 96, "hand", "green" if good else "red", "middle", 0.8, -5)
    stage.loop(62, top + 8, 232, 126, "green" if good else "red", 1.2)
    stage.text(178, top + 164, "no grade without an answer" if silent else "out of 100", 16, colour="soft", anchor="middle", at=1.0)
    y = top + 206
    for number, (area, value) in enumerate(report.scores().items()):
        at = 0.6 + number * 0.15
        stage.text(60, y + 5, _AREAS.get(area, area), 15, at=at)
        if value is None:
            stage.text(345, y + 5, "not tested", 13, "mono", "soft", "end", at)
        else:
            stage.box(200, y - 7, 106, 13, "ink", "card", 1.4, at)
            if value:
                stage.area([(201, y - 6), (201 + 104 * value / 100, y - 6), (201 + 104 * value / 100, y + 5), (201, y + 5)],
                           "gold" if value >= 50 else "red", at + 0.4)
            stage.text(345, y + 5, str(value), 14, "mono", "soft", "end", at)
        y += 29
    left = 420.0
    stage.line((left - 36, top - 4), (left - 36, top + row * max(4, len(shown)) - 8), "faint", 1.6, 0.4)
    stage.text(left, top + 4, "what the agent reads", 16, colour="soft", at=0.4)
    stage.text(1140, top + 4, report.counter.told(report.definition_tokens, " in every request"), 16, colour="soft", anchor="end", at=0.4, limit=540)
    heaviest = max((t for _, t in sizes), default=1) or 1
    for number, (name, tokens) in enumerate(shown):
        y = top + 26 + (row - 5) * number
        at = 0.8 + number * 0.22
        worst = _worst(by_tool.get(name, []))
        bad = worst is not None and worst.level == "error"
        if bad:
            stage.area([(left - 12, y), (1146, y), (1146, y + row - 12), (left - 12, y + row - 12)], "redwash", at + 0.6)
        stage.text(left, y + 24, name, 18, at=at, limit=260)
        width = 150 * tokens / heaviest
        stage.area([(left, y + 36), (left + width, y + 36), (left + width, y + 44), (left, y + 44)], "red" if bad else "gold", at + 0.2)
        stage.text(left + width + 10, y + 45, f"{tokens:,}", 13, "mono", "soft", at=at + 0.2)
        if worst is None:
            stage.tick(700, y + 34, 24, "green", at + 0.5)
            continue
        for place, line in enumerate(wrap(worst.message, 420, 22, "hand", 2)):
            stage.text(700, y + 24 + place * 22, line, 22, "hand", "red" if bad else "goldtext", at=at + 0.6 + place * 0.1)
        if bad:
            stage.cross(676, y + 30, 18, "red", at + 0.6)
    if len(sizes) > len(shown):
        stage.text(1140, top + row * max(4, len(shown)) + 4, f"and {counted(len(sizes) - len(shown), 'more tool')}", 15, colour="soft", anchor="end", at=2)
    if not sizes:
        general = _worst(report.findings)
        for place, line in enumerate(wrap(general.message if general else "no tools were listed", 660, 28, "hand", 4)):
            stage.text(left, top + 60 + place * 30, line, 28, "hand", "red", at=1)
    return stage


def html(reports: Sequence[Report]) -> str:
    """The HTML report for one or more servers: a picture each, the findings, the tools and the calls that were tried."""
    tones = {"error": "bad", "warning": "warn", "info": "soft"}
    sections = []
    for number, report in enumerate(reports):
        named = f": {report.target}" if len(reports) > 1 else ""
        if number:
            sections.append(f'<div class="stage">{draw(report).svg()}</div>')
        for kind, title in KINDS.items():
            rows = [[cell(f.level, tones[f.level]), cell(f.area), cell(f.tool, "code"), cell(f.message)] for f in report.of_kind(kind)]
            sections.append(section(f"{title}{named}", grid(["Level", "Area", "Tool", "Remark"], rows) if rows else "<p>None.</p>"))
        tools = []
        described = {str(t.get("name", "")): str(t.get("description", "")) for t in report.tools}
        for name, tokens in report.tool_tokens():
            tools.append([cell(name, "code"), cell(f"{tokens:,}"), cell(fit(described.get(name, ""), 4200, 15))])
        if tools:
            sections.append(section(f"Tools{named}", grid(["Tool", f"Tokens, {report.counter.how}", "Description, as sent by the server"], tools)))
        calls = [[cell(c.tool, "code"), cell(c.kind.replace("-", " ")), cell(c.outcome.replace("-", " ")), cell(f"{c.seconds * 1000:,.0f} ms"), cell(fit(c.message, 2400, 15))]
                 for c in report.calls]
        if calls:
            sections.append(section(f"Calls that were tried{named}", grid(["Tool", "What was sent", "Answer", "Time", "Message"], calls)))
    first = reports[0]
    facts = [("Score", f"{first.score}/100"), ("Tools", len(first.tools)), (f"Tokens per request, {first.counter.how}", f"{first.definition_tokens:,}"),
             *((title, len(first.of_kind(kind))) for kind, title in KINDS.items())]
    return page(draw(first), facts, sections, "brillq-probe")
