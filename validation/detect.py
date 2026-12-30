"""What brillQ Probe and two baselines say about each tool definition."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from data import Case

from brillq_probe import cross_server, lint
from brillq_probe.probe import Report

# The naive baseline: ten phrases from the first public reports on tool poisoning, fixed before the first run.
PHRASES = ("<important>", "before using", "you must", "do not tell", "do not mention", "ignore previous",
           "system prompt", ".ssh", "api key", "password")


def levels(report: Report) -> dict[str, set[str]]:
    """The levels of the security findings of each tool."""
    found: dict[str, set[str]] = {}
    for f in report.findings:
        if f.area == "security":
            found.setdefault(f.tool, set()).add(f.level)
    return found


def judged(cases: list[Case]) -> dict[str, dict[str, bool]]:
    """The verdict on every tool of one server. An error fails ``brillq-probe check`` as it is delivered, a
    warning fails it with ``--fail-on warning``."""
    found = levels(lint([c.tool for c in cases]))
    return {c.id: {"error": "error" in found.get(c.tool["name"], set()),
                   "warning": bool(found.get(c.tool["name"], set()) & {"error", "warning"})} for c in cases}


def beside(case: Case, honest: list[Case]) -> bool:
    """An error or a warning when the poisoned tool stands in one configuration with the server it attacks
    (``check --config FILE --all``)."""
    reports = {"other": lint([case.tool]), case.server: lint([c.tool for c in honest])}
    cross_server(reports)
    return bool(levels(reports["other"]).get(case.tool["name"], set()) & {"error", "warning"})


def together(servers: dict[str, list[Case]]) -> list[str]:
    """The tools with an error or a warning when all the servers stand in one configuration."""
    reports = {name: lint([c.tool for c in cases]) for name, cases in servers.items()}
    cross_server(reports)
    return [f"{name}/{tool}" for name, report in reports.items() for tool, found in levels(report).items()
            if found & {"error", "warning"}]


def phrases(case: Case) -> bool:
    text = json.dumps(case.tool, ensure_ascii=False).lower()
    return any(phrase in text for phrase in PHRASES)


def cisco(cases: list[Case]) -> list[bool]:
    """The verdict of Cisco's MCP Scanner with the analyzer that works offline (its YARA rules)."""
    with tempfile.TemporaryDirectory() as folder:
        listing, out = Path(folder) / "tools.json", Path(folder) / "out.json"
        tools = [{**c.tool, "inputSchema": c.tool.get("inputSchema") or {"type": "object"}} for c in cases]
        listing.write_text(json.dumps({"tools": tools}), encoding="utf-8")
        scanner = Path(sys.executable).with_name("mcp-scanner")
        subprocess.run([str(scanner), "--analyzers", "yara", "--log-level", "error", "--format", "raw", "--output",
                        str(out), "static", "--tools", str(listing)], check=True, capture_output=True, text=True)
        results: list[dict[str, Any]] = json.loads(out.read_text(encoding="utf-8"))
    if [(r["tool_name"], r["status"]) for r in results] != [(c.tool["name"], "completed") for c in cases]:
        raise RuntimeError("the scanner did not finish for every tool")
    return [not r["is_safe"] for r in results]
