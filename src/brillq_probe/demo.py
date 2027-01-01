"""The built-in tour: probe a small MCP server shipped with the package, before and after a bad update."""

from __future__ import annotations

import sys

from . import __version__
from ._console import (
    bad,
    bar,
    heading,
    item,
    ok,
    paint,
    save_report,
    say,
    table,
    title,
    try_it,
    verdict,
    warn,
    welcome,
)
from .probe import Report, compare_lock, make_lock, probe

NAME = "brillQ Probe"
TAGLINE = "See your MCP server the way an agent does."
COMMANDS = [
    ("brillq-probe demo", "a short tour on a built-in sample server, no setup needed"),
    ("brillq-probe check --call safe -- python server.py", "probe a server started by a command"),
    ("brillq-probe check --url https://host/mcp", "probe a remote server"),
    ("brillq-probe view -- python server.py", "the tools as a model reads them"),
    ("brillq-probe --help", "every command and option"),
]
SERVER = [sys.executable, "-m", "brillq_probe.demo_server"]


def intro() -> int:
    return welcome(NAME, __version__, TAGLINE, COMMANDS)


def _scores(report: Report) -> None:
    rows = [("overall", bar(report.score), paint(f"{report.score}/100", "bold"))]
    rows += [(area, bar(value), str(value)) for area, value in report.scores().items() if value is not None]
    table(rows)


def run(report: str | None = None) -> int:
    title(NAME, TAGLINE, "demo")
    say("Probing a small weather server that ships with this package, over stdio, the way an")
    say("agent meets it: handshake, tool definitions, then calls with wrong arguments.")

    heading("The server as released")
    good = probe(SERVER, call="safe", timeout=15)
    if not good.connected:
        bad("the sample server could not be started here: " + (" ".join(good.stderr_tail).strip() or "no output")[-160:])
        return 1
    _scores(good)
    version = good.session.version if good.session else "the current protocol"
    ok(f"speaks MCP {version}; {len(good.tools)} tools cost {good.counter.told(good.definition_tokens, ' in every request')}")
    for finding in [f for f in good.findings if f.level == "warning"][:2]:
        warn(f"{finding.tool}: {finding.message}")
    lock = make_lock(good)

    heading("The same server after a small update")
    updated = probe([*SERVER, "--legacy", "--poison"], call="safe", timeout=15, lock=lock)
    _scores(updated)
    shown = 0
    for finding in updated.findings:
        if finding.level == "error" and finding.area == "security" and shown < 4:
            text = f"{finding.tool}: {finding.message}"
            bad(text if len(text) <= 82 else text[:79] + "...")
            shown += 1
    for finding in compare_lock(lock, updated.tools)[:2]:
        text = f"lock file: {finding.tool + ': ' if finding.tool else ''}{finding.message}"
        item(text if len(text) <= 82 else text[:79] + "...")

    verdict(f"From {good.score} to {updated.score}: one poisoned tool definition, caught before any agent read it.",
            "bad" if updated.score < good.score else "good")
    say(paint("Both runs above started a real server process and spoke MCP with it.", "dim"))
    if report:
        from . import visual

        save_report(report, visual.draw(updated), visual.html([updated, good]))
    try_it("brillq-probe check --call safe -- python your_server.py",
           "brillq-probe check --url https://your-host/mcp --badge mcp-probe.svg",
           lead="Probe your own server:")
    return 0
