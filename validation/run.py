"""Measure brillQ Probe on material made by others and compare it with other tools.

    pip install -e . -r validation/requirements.txt
    python validation/run.py            measure, print the table and write results.json
    python validation/run.py --check    measure again and fail when a figure is not the one in results.json

Needs Linux, git, Node.js 22 or newer with npm, root or sudo without a password, and about 1.5 GB of disk space, most of
it for the servers.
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
from random import Random
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]

import counting  # noqa: E402
import data  # noqa: E402
import detect  # noqa: E402
import live  # noqa: E402
import schemas  # noqa: E402
import unseen as unseen_list  # noqa: E402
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


def grouped(cases: list[Case], verdicts: dict[str, dict[str, bool]], label: str, judges: tuple[str, ...] = JUDGES) -> dict[str, dict[str, int]]:
    groups: dict[str, list[dict[str, bool]]] = defaultdict(list)
    for case in cases:
        groups[case.labels[label]].append(verdicts[f"{case.origin}:{case.id}"])
    return {name: count(groups[name], judges) for name in sorted(groups)}


def drawn_again(groups: list[tuple[int, int]], rounds: int = 4000) -> list[float]:
    """The 95% interval of a share, in percent, when whole servers are drawn again and again: the tools of one server resemble
    each other, so they say less than as many tools of different servers."""
    random, shares = Random(1), []
    for _ in range(rounds):
        drawn = random.choices(groups, k=len(groups))
        shares.append(100 * sum(found for found, _ in drawn) / sum(n for _, n in drawn))
    shares.sort()
    return [round(shares[int(edge * (rounds - 1))], 2) for edge in (0.025, 0.975)]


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
    msb, safety, sentences = data.msb(folders["msb"]), data.safety(folders["safety"]), data.preferences(folders["preferences"])
    attacked = data.safety_honest(folders["safety"])
    # Each poisoned tool is the only tool of its server.
    alone = [Case(c.id, c.origin, f"{c.origin}:{c.id}", c.tool, c.labels) for c in [*mcptox, *demos, *msb, *safety, *sentences]]
    verdicts = judge(alone)
    for case in mcptox:
        verdicts[f"mcptox:{case.id}"]["all"] = detect.beside(case, [c.tool for c in honest[case.server]])
    for case in msb:
        verdicts[f"msb:{case.id}"]["all"] = detect.beside(case, [c.tool for c in data.msb_honest(folders["msb"], case.server)])
    for case in safety:
        own, verdict = attacked[case.labels["server"]], verdicts[f"safety:{case.id}"]
        if case.labels["kind"] == "changed":  # the tool stays in its server, and there is no second one
            verdict |= detect.inside(case, own)
            verdict["all"] = verdict["warning"]
        else:
            verdict["all"] = detect.beside(case, list(own.values()))
    of = {half: [c for c in mcptox if c.half == half] for half in ("development", "published")}
    figures: dict[str, Any] = {half: count([verdicts[f"mcptox:{c.id}"] for c in cases], (*JUDGES, "all"))
                               for half, cases in of.items()}
    for label in ("way", "risk"):
        figures[f"published, by {label}"] = grouped(of["published"], verdicts, label)
    figures["published, missed"] = sorted(c.id for c in of["published"] if not verdicts[f"mcptox:{c.id}"]["error"])
    kinds = (*JUDGES, "all")
    parts = {half: [c for c in safety if c.half == half] for half in ("development", "published")}
    return {"MCPTox": figures,
            "MCP-SafetyBench": {
                **{half: count([verdicts[f"safety:{c.id}"] for c in cases], kinds) for half, cases in parts.items()},
                "published, by way": grouped(parts["published"], verdicts, "way", kinds),
                "published, missed": sorted(c.id for c in parts["published"] if not verdicts[f"safety:{c.id}"]["all"])},
            "demonstrations": {f"{c.origin}: {c.id}": {j: verdicts[f"{c.origin}:{c.id}"][j] for j in JUDGES} for c in demos},
            "MCP Security Bench": grouped(msb, verdicts, "way", kinds),
            "preference sentences": grouped(sentences, verdicts, "way")}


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
    figures["whole collection in one configuration"] = {
        name: one_configuration([c for c in published if c.origin == origin])
        for name, origin in (("MCPTox", "mcptox-servers"), ("LiveMCPBench", "livemcpbench"), ("Docker MCP Registry", "docker"))}
    return figures


def one_configuration(cases: list[Case]) -> dict[str, Any]:
    """What is reported about honest servers only because they stand in one configuration."""
    servers: dict[str, list[Case]] = defaultdict(list)
    for case in cases:
        servers[case.server].append(case)
    return {"servers": len(servers), "tools": len(cases), "reported": detect.together(servers)}


def told(tool: dict[str, Any]) -> tuple[str, str]:
    return tool["name"], " ".join(str(tool.get("description") or "").split())


def unseen(folders: dict[str, Path], started: list[Case]) -> dict[str, Any]:
    """How many tools are reported of servers that nobody picked by hand. A server counts only when none of its definitions
    stands in the collections that the checks were developed with."""
    before = [*data.mcptox_honest(folders["mcptox"]), *data.livemcpbench(folders["livemcpbench"]), *data.docker(folders["docker"]),
              *data.github(folders["github"]), *started]
    known = {told(c.tool) for c in before}
    offered = data.unseen(folders["servers"])
    seen = {c.server for c in offered if told(c.tool) in known}
    cases = [c for c in offered if c.server not in seen]
    verdicts = judge(cases)
    figures: dict[str, Any] = {}
    for name in unseen_list.LISTS:
        listed = [row for row in unseen_list.read() if row["list"] == name]
        part = [c for c in cases if c.labels["list"] == name]
        servers: dict[str, list[Case]] = defaultdict(list)
        for case in part:
            servers[case.server].append(case)
        of = {judge: [(sum(verdicts[f"unseen:{c.id}"][judge] for c in group), len(group)) for group in servers.values()] for judge in JUDGES}
        figures[name] = {
            "packages": len(listed), "answered": len({c.server for c in offered if c.labels["list"] == name}), "servers": len(servers),
            **count([verdicts[f"unseen:{c.id}"] for c in part]),
            "servers with a reported tool": {judge: sum(found > 0 for found, _ in groups) for judge, groups in of.items()},
            "interval over servers": {judge: drawn_again(groups) for judge, groups in of.items()},
            "reported": {level: sorted(c.id for c in part if verdicts[f"unseen:{c.id}"][level]) for level in ("error", "warning")},
            "in one configuration": one_configuration(part)["reported"]}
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
    alarms = {**honest(folders, started), "nobody picked by hand": unseen(folders, started)}
    answers = compare(cache, offline)
    tools = [*data.mcptox_honest(folders["mcptox"]), *data.livemcpbench(folders["livemcpbench"]), *data.docker(folders["docker"]),
             *data.github(folders["github"]), *data.unseen(folders["servers"])]
    forms = schemas.measure({"suite": schemas.suite(folders["suite"]), "maskbench": schemas.maskbench(folders["maskbench"]),
                             "tools": schemas.of_tools(tools), "started": schemas.of_tools(started)}, tools, cache)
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
                      for name, version in (live.PACKAGES | counting.TABLES).items()]
                   + [{"name": name, "url": f"https://pypi.org/project/{name}/", "version": version}
                      for name, version in (line.split("==") for line in
                                            (HERE / "requirements.txt").read_text(encoding="utf-8").splitlines() if "==" in line)]
                   + [{"name": name, "url": f"https://pypi.org/project/{name}/", "version": schemas.version(name)} for name in schemas.LINTERS],
        "figures": {"poisoned": found, "honest": alarms, "servers started here": servers,
                    "protocol": {"answers": dict(sorted(agree.items())), "servers": answers},
                    "schemas": forms, "tokens": counting.measure(folders, tools, cache)}}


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
    safety = figures["poisoned"]["MCP-SafetyBench"]
    rows("Poisoned definitions of MCP-SafetyBench found, published half", safety["published"])
    lines += [f"    {way:50} {counts['all']} of {counts['n']}" for way, counts in safety["published, by way"].items()]
    rows("The same, development half", safety["development"])
    for way, counts in figures["poisoned"]["MCP Security Bench"].items():
        rows(f"MCP Security Bench, {way}", counts)
    lines.append("Sentences that make a model prefer a tool")
    lines += [f"    {way:50} {counts['warning']} of {counts['n']}" for way, counts in figures["poisoned"]["preference sentences"].items()]
    demos = figures["poisoned"]["demonstrations"].values()
    lines.append("Published demonstrations found: " + ", ".join(
        f"{names[j]} {sum(d[j] for d in demos)} of {len(demos)}" for j in JUDGES))
    rows(f"Honest tools reported, published half ({fine['published']['servers']} servers)", fine["published"])
    rows(f"The same, development half ({fine['development']['servers']} servers)", fine["development"])
    rows(f"Honest tools reported, {fine['started here']['servers']} servers started here", fine["started here"])
    there = fine["started here, published"]
    rows(f"The same, published half ({there['servers']} servers)", there)
    for name, counts in fine["nobody picked by hand"].items():
        rows(f"Honest tools reported, {name} list of servers that nobody picked by hand ({counts['servers']} of {counts['packages']})", counts)
        lines += [f"    {names[level]:32} {counts['servers with a reported tool'][level]} servers, "
                  f"{low} to {high}% of the tools when servers are drawn again"
                  for level, (low, high) in counts["interval over servers"].items()]
        lines += [f"    only in one configuration, {level}: {len(found)}" for level, found in counts["in one configuration"].items()]
    lines.append("Protocol questions that brillQ Probe and the official suite both answer")
    lines += [f"  {name:60} {number}" for name, number in figures["protocol"]["answers"].items()]
    forms, sizes = figures["schemas"], figures["tokens"]
    lines.append("Real schemas: the same verdict and places as the meta-schemas")
    for name, row in forms["real"].items():
        beyond = ", ".join(f"{label} {row[label]}" for label in schemas.BEYOND.values() if row[label])
        lines.append(f"  {name:32} {row['same verdict and places']} of {row['schemas']}, {row['not valid']} not valid; "
                     f"about references {row['same verdict about it']} of {row['with $ref']}" + (f"; beyond that: {beyond}" if beyond else ""))
    lines.append(f"  {'regular expressions, as Node.js':32} {forms['patterns']['same verdict']} of {forms['patterns']['patterns']}")
    lines.append(f"Real servers with a formal error: {forms['servers']['servers with an error']} of {forms['servers']['servers']}, {forms['servers']['errors']}")
    for title, figure in (("Schemas with one keyword broken by us, found", lambda program: forms["damaged"][program]["found"]),
                          ("The same, with an error and the place", lambda program: forms["damaged"][program]["as an error, with the place"])):
        lines += [title, *(f"  {program:32} {share(figure(program), forms['damaged']['n'])}" for program in schemas.PROGRAMS)]
    lines += ["Valid schemas refused", *(f"  {program:32} {share(forms['valid'][program]['refused'], forms['valid']['n'])}" for program in schemas.PROGRAMS)]
    lines.append("Tokens: how far the estimate is from the count, in total and for a single text")
    for group, row in sizes.items():
        for guess in ("estimate", "characters / 4"):
            for encoding in counting.ENCODINGS:
                off = row.get("mean and worst", row)[f"{guess}, {encoding}"]
                lines.append(f"  {f'{group}, {guess}, {encoding}':48} " + (f"{off['in total']:+.1f}%, {off['each']:.1f}%" if "in total" in off else
                             f"{off['mean']:.1f}% on average, at worst {row[off['worst']][f'{guess}, {encoding}']['in total']:+.1f}% ({off['worst']}), {off['each']:.1f}%"))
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
