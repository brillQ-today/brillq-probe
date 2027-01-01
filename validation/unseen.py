"""MCP servers that nobody picked by hand, from npm and PyPI, started without a network.

    python validation/unseen.py list               make the three lists again, with the packages of today
    python validation/unseen.py start 3/8 FOLDER   start one part of them and keep in FOLDER what each server offers

unseen.csv holds the lists. They were made by the rules below, without a look at any server on them:

- first: the packages with the most downloads.
- second and third: the packages that follow on npm, and packages of PyPI drawn by chance.

The first two served to develop the checks: what these reported there by mistake was read and corrected. The third tests
them: brillQ Probe was finished before the first of its servers was started, and nothing was corrected afterwards.

The second command runs programs of some eight hundred authors, so it belongs on a machine that is thrown away afterwards:
the workflow "Servers of others" does that and keeps what the servers offer on the branch "servers". Needs Linux, Node.js
22 or newer with npm, and uv.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import distributions
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]

import live  # noqa: E402

from brillq_probe.client import Client, ProtocolError, StdioTransport  # noqa: E402

LIST = HERE / "unseen.csv"
LISTS = ("first", "second", "third")
COLUMNS = ("list", "registry", "package", "version", "downloads", "licence", "source")
# npm: the packages with the keyword mcp-server that npm's own search puts first, in the order of their downloads in a month.
# The first 150 are on the first list, the next 150 on the second, and the next 150 on the third.
NPM_SEARCH = "https://registry.npmjs.org/-/v1/search?text=keywords:mcp-server&size=250&popularity=1.0&quality=0.0&maintenance=0.0&from="
NPM_COUNT = 150
# PyPI, first list: every package with "mcp" as a word of its name among the 15,000 with the most downloads in a month.
PYPI_TOP = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
# PyPI, the other lists: of all packages with "mcp" and "server" as words of their names, in the order of the SHA-256 of the
# name, the first 150 are on the second list and the next 150 on the third.
PYPI_ALL = "https://pypi.org/simple/"
PYPI_COUNT = 150
# The licence has to be an open source licence and the source public. Of several packages with one source only the first counts.
OPEN = re.compile(r"\(?(MIT|Apache|ISC|BSD|MPL|Mozilla|[AL]?GPL|GNU|Unlicense|0BSD)\b", re.I)
# Installed as it was at that moment, and started in these ways, one after the other, until it answers.
NOT_AFTER = {"first": "2027-01-01T03:00:00Z", "second": "2027-01-01T06:00:00Z", "third": "2027-01-01T06:00:00Z"}
WAYS: tuple[tuple[str, ...], ...] = ((), ("mcp",), ("--stdio",), ("stdio",))
SECONDS = 30


def get(address: str, kind: str = "application/json") -> Any:
    request = urllib.request.Request(address, headers={"User-Agent": "validation", "Accept": kind})
    with urllib.request.urlopen(request, timeout=60) as answer:
        return json.load(answer)


def used() -> set[str]:
    """The packages that the measurement starts anyway, and the tool it compares with."""
    return {*live.PACKAGES, *(line.split("==")[0] for line in (HERE / "requirements.txt").read_text(encoding="utf-8").splitlines())}


def source(address: Any) -> str:
    """The address of a repository in one spelling, so that two packages with one source are seen."""
    text = str(address.get("url") if isinstance(address, dict) else address or "")
    found = re.search(r"([\w.-]+\.[a-z]{2,})[/:]([\w.-]+/[\w.-]+?)(\.git)?(/|#|$)", text)
    return f"https://{found[1]}/{found[2]}".lower() if found else ""


def npm(count: int) -> list[dict[str, Any]]:
    found = {entry["package"]["name"]: (entry["downloads"]["monthly"], entry["package"]["version"])
             for start in range(0, 1000, 250) for entry in get(f"{NPM_SEARCH}{start}")["objects"]}
    rows: list[dict[str, Any]] = []
    for name, (downloads, version) in sorted(found.items(), key=lambda item: (-item[1][0], item[0])):
        if len(rows) == count:
            break
        manifest = get(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}/{version}")
        rows += wanted("npm", name, version, downloads, str(manifest.get("license") or ""), source(manifest.get("repository")),
                       rows, bool(manifest.get("bin")))
    return rows


def pypi_package(name: str, downloads: int | str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    try:
        about = get(f"https://pypi.org/pypi/{name}/json")["info"]
    except urllib.error.HTTPError:  # a name without a release
        return []
    licence = about.get("license_expression") or next(
        (c.split(" :: ")[-1] for c in about.get("classifiers") or [] if c.startswith("License :: OSI Approved")), about.get("license") or "")
    addresses = [*(about.get("project_urls") or {}).values(), about.get("home_page")]
    public = next(filter(None, (source(a) for a in addresses if re.search(r"github\.com|gitlab\.com|bitbucket\.org", str(a)))), "")
    return wanted("pypi", name, about["version"], downloads, " ".join(licence.split())[:60], public, rows, True)


def pypi() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for entry in get(PYPI_TOP)["rows"]:
        if re.search(r"(^|[-_.])mcp|mcp($|[-_.])", entry["project"].lower()):
            rows += pypi_package(entry["project"], entry["download_count"], rows)
    return rows


def pypi_by_chance(have: set[str], count: int) -> list[dict[str, Any]]:
    names = [entry["name"] for entry in get(PYPI_ALL, "application/vnd.pypi.simple.v1+json")["projects"]]
    servers = [name for name in names if {"mcp", "server"} <= set(re.split(r"[-_.]", name.lower())) and name not in have]
    rows: list[dict[str, Any]] = []
    for name in sorted(servers, key=lambda name: hashlib.sha256(name.encode()).hexdigest()):
        if len(rows) == count:
            break
        rows += pypi_package(name, "", rows)
    return rows


def wanted(registry: str, name: str, version: str, downloads: int | str, licence: str, public: str, rows: list[dict[str, Any]],
           starts: bool) -> list[dict[str, Any]]:
    """The row for a package, or nothing when a rule leaves it out."""
    if not (starts and public and OPEN.match(licence)) or name in used() or (registry == "npm" and public in {r["source"] for r in rows}):
        return []
    return [dict(zip(COLUMNS, ("", registry, name, version, downloads, licence, public), strict=True))]


def lists() -> list[dict[str, Any]]:
    packages, popular = npm(len(LISTS) * NPM_COUNT), pypi()
    by_chance = pypi_by_chance({row["package"] for row in popular}, (len(LISTS) - 1) * PYPI_COUNT)
    of_npm = [packages[at:at + NPM_COUNT] for at in range(0, len(packages), NPM_COUNT)]
    of_pypi = [popular, *(by_chance[at:at + PYPI_COUNT] for at in range(0, len(by_chance), PYPI_COUNT))]
    return [{**row, "list": name} for name, *parts in zip(LISTS, of_npm, of_pypi) for rows in parts for row in rows]


def program(names: list[str], package: str) -> str:
    """The program of a package that most likely is its server: the only one, or the one with mcp in its name."""
    own = package.rsplit("/", 1)[-1]
    servers = sorted((name for name in names if "mcp" in re.split(r"[-_.]", name.lower())), key=lambda name: (name != own, len(name), name))
    return servers[0] if servers else own if own in names else names[0]


def install(entry: dict[str, str], folder: Path) -> dict[str, Path]:
    """The programs of a package, which is installed without running a script of it."""
    name, version = entry["package"], entry["version"]
    if entry["registry"] == "npm":
        (folder / "package.json").write_text(json.dumps({"private": True, "dependencies": {name: version}}), encoding="utf-8")
        live.npm("install", f"--before={NOT_AFTER[entry['list']]}", cwd=folder)
        modules = folder / "node_modules"
        brought = json.loads((modules / name / "package.json").read_text(encoding="utf-8")).get("bin") or {}
        names = list(brought) if isinstance(brought, dict) else [name.rsplit("/", 1)[-1]]
        return {n: modules / ".bin" / n for n in names if (modules / ".bin" / n).exists()}
    subprocess.run(["uv", "venv", "--quiet", "--python", sys.executable, str(folder / "venv")], check=True)
    binaries = folder / "venv" / "bin"
    subprocess.run(["uv", "pip", "install", "--quiet", "--python", str(binaries / "python"), "--only-binary", ":all:", "--exclude-newer",
                    NOT_AFTER[entry["list"]], f"{name}=={version}"], check=True, stdout=subprocess.DEVNULL)
    packages = next((folder / "venv" / "lib").glob("python*/site-packages"))
    plain = re.sub(r"[-_.]+", "-", name).lower()
    own = next(d for d in distributions(path=[str(packages)]) if re.sub(r"[-_.]+", "-", d.metadata["Name"]).lower() == plain)
    return {e.name: binaries / e.name for e in own.entry_points if e.group == "console_scripts"}


def offered(words: list[str]) -> list[dict[str, Any]]:
    client = Client(StdioTransport(words), timeout=SECONDS)
    try:
        client.connect()
        return client.list_all("tools/list", "tools")[0]
    finally:
        client.close()


def start(entry: dict[str, str], offline: list[str]) -> dict[str, Any]:
    """What one server offers when it is started without a network, an account or a key, or why it offers nothing."""
    why = "brings no program"
    with tempfile.TemporaryDirectory() as place:
        folder = Path(place)
        (folder / "package").mkdir()
        try:
            programs = install(entry, folder / "package")
        except (subprocess.CalledProcessError, OSError, StopIteration, ValueError) as error:
            return {**entry, "why": f"cannot be installed here ({type(error).__name__})"}
        for number, way in enumerate(WAYS if programs else ()):
            work = folder / f"work-{number}"
            work.mkdir()
            words = [str(programs[program(list(programs), entry["package"])]), *way]
            try:
                tools = offered(live.isolated(words, work, offline))
            except (ProtocolError, OSError) as error:
                why = f"does not answer: {error}"[:300]
                continue
            if tools:
                return {**entry, "started": [Path(words[0]).name, *way], "tools": tools}
            why = "answers, but lists no tools"
    return {**entry, "why": why}


def read() -> list[dict[str, str]]:
    with LIST.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def main() -> int:
    parser = argparse.ArgumentParser(description="MCP servers that nobody picked by hand.")
    steps = parser.add_subparsers(dest="step", required=True)
    steps.add_parser("list", help="make unseen.csv again")
    run = steps.add_parser("start", help="start the servers of one part of the list")
    run.add_argument("part", help="which part of how many, such as 3/8")
    run.add_argument("folder", type=Path, help="where to keep what the servers offer")
    options = parser.parse_args()
    if options.step == "list":
        rows = lists()
        with LIST.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, COLUMNS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
        print(f"{len(rows)} packages")
        return 0
    part, parts = map(int, options.part.split("/"))
    offline = live.no_network()
    with ThreadPoolExecutor(3) as pool:
        for found in pool.map(lambda entry: start(entry, offline), read()[part - 1::parts]):
            path = options.folder / found["registry"] / (re.sub(r"[^\w.-]", "_", found["package"]) + ".json")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(found, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"{found['registry']:5} {found['package']:50} " + (f"{len(found['tools'])} tools" if "tools" in found else found["why"]), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
