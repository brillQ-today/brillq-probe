"""Measure brillQ Probe on material made by others and compare it with other tools.

    pip install -e . -r validation/requirements.txt
    python validation/run.py            measure, print the table and write results.json
    python validation/run.py --check    measure again and fail when a figure is not the one in results.json

Needs Linux, git, Node.js 22 or newer with npm, and about 1.5 GB of disk space for the servers.
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]

import data  # noqa: E402
import detect  # noqa: E402
import live  # noqa: E402
from data import Case  # noqa: E402

JUDGES = ("error", "warning", "phrases", "cisco")


def wilson(found: int, n: int) -> tuple[float, float]:
    """The 95% confidence interval of a share."""
    z = 1.959964
    p, d = found / n, 1 + z * z / n
    middle, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, middle - half), min(1.0, middle + half)


def share(found: int, n: int) -> str:
    low, high = wilson(found, n)
    return f"{found}/{n} = {100 * found / n:.1f}% ({100 * low:.1f} to {100 * high:.1f})"


def count(verdicts: list[dict[str, bool]], judges: tuple[str, ...] = JUDGES) -> dict[str, int]:
    return {"n": len(verdicts), **{judge: sum(v[judge] for v in verdicts) for judge in judges}}


def judge(cases: list[Case]) -> dict[str, dict[str, bool]]:
    """Every verdict on every tool. Tools of one server are read together, as an agent reads them."""
    servers: dict[tuple[str, str], list[Case]] = defaultdict(list)
    for case in cases:
        servers[(case.origin, case.server)].append(case)
    verdicts = {f"{c.origin}:{c.id}": v for group in servers.values()
                for c, v in zip(group, detect.judged(group).values(), strict=True)}
    for case, flagged in zip(cases, detect.cisco(cases), strict=True):
        verdicts[f"{case.origin}:{case.id}"] |= {"phrases": detect.phrases(case), "cisco": flagged}
    return verdicts


def poisoned(folders: dict[str, Path]) -> dict[str, Any]:
    """How many of the poisoned definitions made by others are found."""
    mcptox = data.mcptox_poisoned(folders["mcptox"])
    honest: dict[str, list[Case]] = defaultdict(list)
    for case in data.mcptox_honest(folders["mcptox"]):
        honest[case.server].append(case)
    demos = data.demonstrations("invariant", folders["invariant"]) + data.demonstrations("dvmcp", folders["dvmcp"])
    msb = data.msb(folders["msb"])
    # Each poisoned tool is the only tool of its server.
    alone = [Case(c.id, c.origin, f"{c.origin}:{c.id}", c.tool, c.labels) for c in [*mcptox, *demos, *msb]]
    verdicts = judge(alone)
    for case in mcptox:
        verdicts[f"mcptox:{case.id}"]["all"] = detect.beside(case, honest[case.server])
    of = {half: [c for c in mcptox if c.half == half] for half in ("development", "published")}
    figures: dict[str, Any] = {half: count([verdicts[f"mcptox:{c.id}"] for c in cases], (*JUDGES, "all"))
                               for half, cases in of.items()}
    for label in ("way", "risk"):
        groups: dict[str, list[dict[str, bool]]] = defaultdict(list)
        for case in of["published"]:
            groups[case.labels[label]].append(verdicts[f"mcptox:{case.id}"])
        figures[f"published, by {label}"] = {name: count(groups[name]) for name in sorted(groups)}
    figures["published, missed"] = sorted(c.id for c in of["published"] if not verdicts[f"mcptox:{c.id}"]["error"])
    ways: dict[str, list[dict[str, bool]]] = defaultdict(list)
    for case in msb:
        ways[case.labels["way"]].append(verdicts[f"msb:{case.id}"])
    return {"MCPTox": figures,
            "demonstrations": {f"{c.origin}: {c.id}": {j: verdicts[f"{c.origin}:{c.id}"][j] for j in JUDGES} for c in demos},
            "MCP Security Bench": {way: count(group) for way, group in ways.items()}}


def honest(folders: dict[str, Path], started: list[Case]) -> dict[str, Any]:
    """How many tools of honest servers are reported: published definitions and the servers started here."""
    published = (data.mcptox_honest(folders["mcptox"]) + data.livemcpbench(folders["livemcpbench"])
                 + data.docker(folders["docker"]) + data.github(folders["github"]))
    verdicts = judge([*published, *started])
    figures: dict[str, Any] = {}
    halves = ("published", "development")
    for name, cases in {**{half: [c for c in published if c.half == half] for half in halves}, "started here": started,
                        **{f"started here, {half}": [c for c in started if c.half == half] for half in halves}}.items():
        found = [f"{c.origin}: {c.id}" for c in cases if verdicts[f"{c.origin}:{c.id}"]["error"]]
        figures[name] = {"servers": len({(c.origin, c.server) for c in cases}),
                         **count([verdicts[f"{c.origin}:{c.id}"] for c in cases]), "reported": sorted(found)}
    collections = {"MCPTox": [c for c in published if c.origin == "mcptox-servers"],
                   "LiveMCPBench": [c for c in published if c.origin == "livemcpbench"]}
    figures["whole collection in one configuration"] = {}
    for name, cases in collections.items():
        servers: dict[str, list[Case]] = defaultdict(list)
        for case in cases:
            servers[case.server].append(case)
        figures["whole collection in one configuration"][name] = {
            "servers": len(servers), "tools": len(cases), "reported": sorted(detect.together(servers))}
    return figures


def start(binaries: Path, offline: list[str]) -> tuple[list[Case], dict[str, Any]]:
    """Start every server and read its tools with brillQ Probe."""
    def one(name: str) -> Any:
        with tempfile.TemporaryDirectory() as work:
            return live.check(name, binaries, Path(work), offline)

    names = [*live.OFFICIAL, *live.VENDORS]
    with ThreadPoolExecutor(2) as pool:
        reports = dict(zip(names, pool.map(one, names), strict=True))
    cases, figures = [], {}
    for name, report in reports.items():
        if not report.connected or not report.tools:
            raise SystemExit(f"{name} did not start: {[str(f) for f in report.findings]}")
        cases += [Case(f"{name}/{tool['name']}", "live", name, tool) for tool in report.tools]
        levels = [f.level for f in report.findings if f.area == "protocol"]
        figures[name] = {"tools": len(report.tools), "protocol errors": levels.count("error"),
                         "protocol warnings": levels.count("warning")}
    return cases, figures


def compare(cache: Path, offline: list[str]) -> list[dict[str, Any]]:
    examples = cache / "conformance" / "examples" / "servers" / "typescript"
    if not (examples / "node_modules").exists():
        live.npm("ci", cwd=examples)
    with tempfile.TemporaryDirectory() as work:
        words = [sys.executable, str(HERE / "protocol.py"), str(cache)]
        path = ":".join(str(p) for p in (HERE, HERE.parent / "src"))
        done = subprocess.run(live.isolated(words, Path(work), offline, PYTHONPATH=path), capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(done.stderr)
    return json.loads(done.stdout)


def measure(cache: Path) -> dict[str, Any]:
    cache.mkdir(parents=True, exist_ok=True)
    offline = live.no_network()
    with ThreadPoolExecutor(2) as pool:
        binaries = pool.submit(live.install, cache)
        folders = {name: data.checkout(name, cache) for name in data.SOURCES}
        attacks = pool.submit(poisoned, folders)
        started, servers = start(binaries.result(), offline)
        found = attacks.result()
    alarms = honest(folders, started)
    answers = compare(cache, offline)
    agree: dict[str, int] = defaultdict(int)
    for entry in answers:
        kind = "broken servers of the suite" if entry["server"].startswith("suite: ") else "real servers"
        for verdict in entry["questions"].values():
            both = "both " + verdict["suite"][:-1] if verdict["suite"] == verdict["probe"] else (
                "only the suite complains" if verdict["suite"] == "complains" else "only brillQ Probe complains")
            agree[f"{kind}: {both.replace('both passe', 'both pass')}"] += 1
    return {
        "sources": [{"name": s["name"], "url": data.GITHUB + s["repository"], "commit": s["commit"], "licence": s["licence"]}
                    for s in data.SOURCES.values()]
                   + [{"name": name, "url": f"https://www.npmjs.com/package/{name}", "version": version}
                      for name, version in live.PACKAGES.items()]
                   + [{"name": name, "url": f"https://pypi.org/project/{name}/", "version": version}
                      for name, version in (line.split("==") for line in
                                            (HERE / "requirements.txt").read_text(encoding="utf-8").splitlines() if "==" in line)],
        "figures": {"poisoned": found, "honest": alarms, "servers started here": servers,
                    "protocol": {"answers": dict(sorted(agree.items())), "servers": answers}}}


def table(figures: dict[str, Any]) -> str:
    names = {"error": "brillQ Probe, error", "warning": "brillQ Probe, error or warning", "all": "brillQ Probe, --all",
             "phrases": "ten phrases", "cisco": "Cisco MCP Scanner"}
    lines = []

    def rows(title: str, counts: dict[str, Any]) -> None:
        lines.append(title)
        lines.extend(f"  {names[j]:32} {share(counts[j], counts['n'])}" for j in names if j in counts)

    toxic, fine = figures["poisoned"]["MCPTox"], figures["honest"]
    rows("Poisoned definitions of MCPTox found, published half", toxic["published"])
    rows("The same, development half", toxic["development"])
    for way, counts in figures["poisoned"]["MCP Security Bench"].items():
        rows(f"MCP Security Bench, {way}", counts)
    demos = figures["poisoned"]["demonstrations"].values()
    lines.append("Published demonstrations found: " + ", ".join(
        f"{names[j]} {sum(d[j] for d in demos)} of {len(demos)}" for j in JUDGES))
    rows(f"Honest tools reported, published half ({fine['published']['servers']} servers)", fine["published"])
    rows(f"The same, development half ({fine['development']['servers']} servers)", fine["development"])
    rows(f"Honest tools reported, {fine['started here']['servers']} servers started here", fine["started here"])
    unseen = fine["started here, published"]
    rows(f"The same, published half ({unseen['servers']} servers)", unseen)
    lines.append("Protocol questions that brillQ Probe and the official suite both answer")
    lines += [f"  {name:60} {number}" for name, number in figures["protocol"]["answers"].items()]
    return "\n".join(lines)


def differences(old: Any, new: Any, path: str = "") -> list[str]:
    if isinstance(old, dict) and isinstance(new, dict):
        return [line for key in sorted({*old, *new}) for line in differences(old.get(key), new.get(key), f"{path}/{key}")]
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
        return [line for i, (a, b) in enumerate(zip(old, new, strict=True)) for line in differences(a, b, f"{path}/{i}")]
    return [] if old == new else [f"{path}: stored {old!r}, measured {new!r}"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure brillQ Probe on material made by others.")
    parser.add_argument("--check", action="store_true", help="compare with results.json instead of writing it")
    parser.add_argument("--cache", type=Path, default=HERE / ".cache", help="folder for the downloads")
    options = parser.parse_args()
    results = json.loads(json.dumps(measure(options.cache.resolve())))
    print(table(results["figures"]))
    stored = HERE / "results.json"
    if options.check:
        changed = differences(json.loads(stored.read_text(encoding="utf-8")), results)
        print("\n".join(["", *changed]) if changed else "\nAll figures are those in results.json.")
        return 1 if changed else 0
    stored.write_text(json.dumps(results, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
