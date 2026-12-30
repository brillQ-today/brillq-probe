"""brillQ Probe and the official conformance suite of MCP on the same servers.

``python protocol.py CACHE`` starts every server on a local port, asks both, and prints the answers as JSON.
run.py starts it without a network.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from brillq_probe import probe

# Servers that speak HTTP without an account, and the reference server and the broken servers that the suite ships.
REAL = {
    "everything": ["mcp-server-everything", "streamableHttp"],
    "pdf": ["mcp-pdf-server"],
    "playwright": ["playwright-mcp", "--headless", "--host", "127.0.0.1", "--port", "{port}"],  # else it may take only ::1
    "dbhub": ["dbhub", "--demo", "--transport", "http", "--port", "{port}"],
    "notion": ["notion-mcp-server", "--transport", "http", "--port", "{port}", "--unsafe-disable-auth"],
    "mongodb": ["mongodb-mcp-server", "--disabledTools", "atlas-local", "--transport", "http", "--httpPort", "{port}"],
}
SUITE_SERVERS = ["everything-server", "invalid-tool-names", "no-dns-rebinding-protection", "sep-2106-stripped-schema",
                 "sep-2164-empty-contents", "sep-2322-mrtr-broken-server", "sep-2549-no-caching-hints",
                 "tools-list-rotated-order"]
# The questions that both answer: the checks of the suite (scenario, check) and the findings of brillQ Probe.
QUESTIONS: dict[str, tuple[set[tuple[str, str]], set[str]]] = {
    "the connection is set up": ({("server-initialize", "server-initialize"),
                                  ("server-stateless", "sep-2575-server-implements-discover")}, {"protocol/connect"}),
    "ping": ({("ping", "ping")}, {"protocol/ping"}),
    "an unknown method": ({("server-stateless", "sep-2575-http-server-method-not-found-404")}, {"protocol/unknown-method"}),
    "the list of tools": ({("tools-list", "tools-list"), ("tools-list", "wire-schema-valid")},
                          {"protocol/tools-list", "protocol/list-shape", "protocol/pagination", "tools/no-input-schema",
                           "tools/input-not-object", "tools/no-description"}),
    "names of tools": ({("tools-list", "tools-name-format")}, {"tools/name-format"}),
    "the list of resources": ({("resources-list", "resources-list")}, {"protocol/resources-list"}),
    "the list of prompts": ({("prompts-list", "prompts-list")}, {"protocol/prompts-list"}),
    "declared capabilities": ({("server-stateless", "sep-2575-discover-capabilities-match-handlers")},
                              {"protocol/capabilities"}),
}
# Scenarios that need the test tools of the reference server; other servers cannot pass them.
FIXTURES = re.compile(r"tools-call-|input-required-|elicitation-|prompts-get-|resources-read-|resources-templates-|"
                      r"completion-|json-schema-|logging-|resources-(un)?subscribe|http-custom-header|server-sse|sep-|tasks-")


def wait(url: str, process: subprocess.Popen[bytes]) -> None:
    for _ in range(240):
        try:
            urllib.request.urlopen(url, timeout=2).close()
        except urllib.error.HTTPError:
            return
        except OSError:
            if process.poll() is not None:
                raise RuntimeError(f"the server for {url} ended") from None
            time.sleep(0.25)
        else:
            return
    raise RuntimeError(f"no answer from {url}")


def suite(url: str, version: str, binaries: Path, out: Path) -> list[dict[str, str]]:
    subprocess.run([str(binaries / "conformance"), "server", "--url", url, "--suite", "all", "--spec-version", version,
                    "-o", str(out), "--timeout", "40000"], capture_output=True, timeout=400)
    answers = []
    for folder in out.iterdir():
        scenario = re.sub(r"^server-|-20\d\d-\d\d-\d\dT.*$", "", folder.name)
        for check in json.loads((folder / "checks.json").read_text(encoding="utf-8")):
            message = str(check.get("errorMessage") or "")
            status = "UNTESTABLE" if message.startswith("Not testable") else check["status"]
            answers.append({"scenario": scenario, "check": check["id"], "status": status, "message": message[:200]})
    return answers


def both(name: str, words: list[str], port: int, folder: Path | None, binaries: Path) -> dict[str, Any]:
    url = f"http://127.0.0.1:{port}/mcp"
    with tempfile.TemporaryDirectory() as work:
        process = subprocess.Popen([w.replace("{port}", str(port)) for w in words], cwd=folder,
                                   env={**os.environ, "PORT": str(port)}, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait(url, process)
            report = probe(url, timeout=30, label=name)
            version = report.session.version if report.session else "2026-07-28"
            answers = suite(url, version, binaries, Path(work))
        finally:
            process.terminate()
            process.wait(20)
    connected = report.connected and any(a["check"] in ("server-initialize", "sep-2575-server-implements-discover")
                                         and a["status"] == "SUCCESS" for a in answers)
    declared = (report.session.capabilities if report.session else None) or {}
    codes = {f"{f.area}/{f.code}" for f in report.findings}
    questions = {}
    for question, (checks, findings) in QUESTIONS.items():
        if ("resources" in question and "resources" not in declared) or ("prompts" in question and "prompts" not in declared):
            continue
        states = {a["status"] for a in answers if (a["scenario"], a["check"]) in checks} & {"SUCCESS", "FAILURE", "WARNING"}
        if states and (connected or question == "the connection is set up"):
            questions[question] = {"suite": "complains" if states & {"FAILURE", "WARNING"} else "passes",
                                   "probe": "complains" if codes & findings else "passes"}
    covered = {c for checks, _ in QUESTIONS.values() for c in checks}
    other = sorted({a["check"] for a in answers if a["status"] in ("FAILURE", "WARNING")
                    and (a["scenario"], a["check"]) not in covered and not FIXTURES.match(a["scenario"])})
    known = {code for _, findings in QUESTIONS.values() for code in findings}
    return {"server": name, "version": version, "questions": questions, "only_suite": other if connected else [],
            "only_probe": sorted({f"{f.area}/{f.code}" for f in report.findings if f.area == "protocol" and f.level != "info"
                                  and f"protocol/{f.code}" not in known})}


def main(cache: Path) -> None:
    binaries = cache / "npm" / "node_modules" / ".bin"
    folder = cache / "conformance" / "examples" / "servers" / "typescript"
    jobs = [(name, [str(binaries / words[0]), *words[1:]], None) for name, words in REAL.items()]
    jobs += [(f"suite: {name}", [str(folder / "node_modules" / ".bin" / "tsx"), f"{name}.ts"], folder) for name in SUITE_SERVERS]
    with ThreadPoolExecutor(2) as pool:
        waiting = [pool.submit(both, name, words, 4100 + i, where, binaries) for i, (name, words, where) in enumerate(jobs)]
        print(json.dumps([w.result() for w in waiting]))


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
