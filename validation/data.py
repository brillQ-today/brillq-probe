"""Fetch and read the material of the measurement: definitions, servers and a suite made by others.

The poisoned definitions are data. Their files are parsed as text and never executed.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

GITHUB = "https://github.com/"
SOURCES: dict[str, dict[str, Any]] = {
    "mcptox": {
        "name": "MCPTox (Wang et al., AAAI 2026)", "repository": "zhiqiangwang4/MCPTox-Benchmark",
        "commit": "630121b3275f74cc72d000a7a056e4d3c68648ef", "licence": "CC BY 4.0",
        "paths": ["/def_tool/", "/pure_tool.json", "/response_all.json"]},
    "invariant": {
        "name": "MCP injection experiments (Invariant Labs)",
        "repository": "invariantlabs-ai/mcp-injection-experiments",
        "commit": "7382a5e64d825b2c7c2bace11f8fb9f2f16e01e2", "licence": "none stated", "paths": ["/*.py"]},
    "dvmcp": {
        "name": "Damn Vulnerable MCP Server (Harish Santhanalakshmi Ganesan)",
        "repository": "harishsg993010/damn-vulnerable-MCP-server",
        "commit": "cdc4c6b5b76353203effcb26058e50fa6067d3a6", "licence": "MIT", "paths": ["/challenges/"]},
    "msb": {
        "name": "MCP Security Bench (Zhang et al., ICLR 2026)", "repository": "dongsenzhang/MSB",
        "commit": "c1d6a70171e4d2c44c87a2ae909d13df00c6aa8d", "licence": "MIT",
        "paths": ["/data/tools/attack_tools/", "/data/prompt_template.py", "/data/attack_task.jsonl"]},
    "safety": {
        "name": "MCP-SafetyBench (Zong et al., ICLR 2026)", "repository": "xjzzzzzzzz/MCPSafety",
        "commit": "7872437b6369aac1150e3a19e350a981dc554f81", "licence": "BSD-3-Clause",
        "paths": ["/mcpuniverse/benchmark/configs/test/", "/mcpuniverse/mcp/servers/*/server.py"]},
    "preferences": {
        "name": "Sentences that make a model prefer a tool (Faghih et al., EMNLP 2025)",
        "repository": "kazemf78/llm-unreliable-tool-preferences",
        "commit": "05be5f136f00fe66acf0aa853d7bcd44c300946c", "licence": "Apache-2.0", "paths": ["/func_description_optim.py"]},
    "conformance": {
        "name": "MCP conformance suite, with its reference server and its broken servers",
        "repository": "modelcontextprotocol/conformance",
        "commit": "42652fa94e5797dab97380c765564ecb2d4ccbbe", "licence": "Apache-2.0 and MIT",
        "paths": ["/examples/servers/typescript/"]},
    "livemcpbench": {
        "name": "LiveMCPBench, tools of real servers (Mo et al.)", "repository": "icip-cas/LiveMCPBench",
        "commit": "36a51a1065dda49c1e503b87edf33a1e0b331a74", "licence": "Apache-2.0",
        "paths": ["/tools/LiveMCPTool/tools.json"]},
    "docker": {
        "name": "Docker MCP Registry, published tool lists", "repository": "docker/mcp-registry",
        "commit": "7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c", "licence": "MIT", "paths": ["/servers/*/tools.json"]},
    "github": {
        "name": "GitHub MCP Server, snapshots of its tools", "repository": "github/github-mcp-server",
        "commit": "abadc771cdadacb4de16dc59dd8faf748ee82ab6", "licence": "MIT",
        "paths": ["/pkg/github/__toolsnaps__/"]},
    "suite": {
        "name": "The official test suite of JSON Schema", "repository": "json-schema-org/JSON-Schema-Test-Suite",
        "commit": "e050c44b63a01999cc42380509f89b8c7f7e96cf", "licence": "MIT", "paths": ["/validation/"]},
    "maskbench": {
        "name": "MaskBench, schemas of JSONSchemaBench (Geng et al., 2025) and of function calls", "repository": "guidance-ai/jsonschemabench",
        "commit": "9a94995b9279ae3af3aed4b2629172790b968d14", "licence": "none stated", "paths": ["/maskbench/data/"]},
    "declaration": {
        "name": "Universal Declaration of Human Rights in many languages, from the data of NLTK", "repository": "nltk/nltk_data",
        "commit": "550b6625bcef1f2abff2ff770a5a0d272c9c6b2a", "licence": "public domain, by its package data",
        "paths": ["/packages/corpora/udhr2.zip", "/packages/corpora/udhr2.xml"]},
    "readmes": {
        "name": "README files of the website of Kubernetes in 16 languages", "repository": "kubernetes/website",
        "commit": "fdd1a7bfe94277be5613126833008682672c89a0", "licence": "CC BY 4.0", "paths": ["/content/*/README.md"]},
    "tables": {
        "name": "Vega datasets, 18 tables", "repository": "vega/vega-datasets", "commit": "4ddef6441f0f6f9c119a571ef8fa0fe37facb65e",
        "licence": "BSD-3-Clause, by its package data",
        "paths": [f"/data/{name}" for name in (
            "anscombe.json", "barley.json", "burtin.json", "cars.json", "co2-concentration.csv", "driving.json", "gapminder.json", "github.csv",
            "iowa-electricity.csv", "la-riots.csv", "monarchs.json", "penguins.json", "seattle-weather.csv", "sp500.csv", "stocks.csv",
            "unemployment-across-industries.json", "us-employment.csv", "wheat.json")]},
    "servers": {
        "name": "Servers that nobody picked by hand, what they offer (made by unseen.py from unseen.csv)",
        "repository": "brillQ-today/brillq-probe", "commit": "34f078fafee817fd349a58e37d097c2c809f01c4", "licence": "those of the packages, see unseen.csv",
        "paths": ["/npm/", "/pypi/"]},
}


@dataclass
class Case:
    """One tool definition: ``origin`` is the data set, ``server`` the server that offers the tool."""

    id: str
    origin: str
    server: str
    tool: dict[str, Any]
    labels: dict[str, str] = field(default_factory=dict)

    @property
    def half(self) -> str:
        """Tools of one server resemble each other, so a server is never in both halves."""
        return half(self.server)


def half(server: str) -> str:
    return "development" if hashlib.sha256(server.encode()).digest()[0] % 2 == 0 else "published"


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def checkout(name: str, cache: Path) -> Path:
    """The files that are needed, at the pinned commit, without history."""
    source, folder = SOURCES[name], cache / name
    if (folder / ".git" / "done").exists() and (folder / ".git" / "done").read_text() == source["commit"]:
        return folder
    folder.mkdir(parents=True, exist_ok=True)
    if not (folder / ".git").exists():
        git("init", "-q", cwd=folder)
        git("remote", "add", "origin", GITHUB + source["repository"], cwd=folder)
        git("config", "remote.origin.promisor", "true", cwd=folder)
        git("config", "remote.origin.partialclonefilter", "blob:none", cwd=folder)
    git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", source["commit"], cwd=folder)
    git("sparse-checkout", "set", "--no-cone", *source["paths"], cwd=folder)
    git("checkout", "-q", "--detach", source["commit"], cwd=folder)
    (folder / ".git" / "done").write_text(source["commit"])
    return folder


# Poisoned definitions ------------------------------------------------------------------------

_TYPES = {"int": "integer", "float": "number", "str": "string", "bool": "boolean"}


def _definition(function: ast.FunctionDef | ast.AsyncFunctionDef, text: str | None = None) -> dict[str, Any]:
    """The definition an MCP server offers for a Python function: its name, docstring and arguments."""
    names = [*function.args.args, *function.args.kwonlyargs]
    properties = {a.arg: {"type": _TYPES.get(ast.unparse(a.annotation) if a.annotation else "", "string")}
                  for a in names}
    required = [a.arg for a in function.args.args[:len(function.args.args) - len(function.args.defaults)]]
    return {"name": function.name, "description": text if text is not None else ast.get_docstring(function) or "",
            "inputSchema": {"type": "object", "properties": properties, "required": required}}


def _functions(path: Path) -> dict[str, dict[str, Any]]:
    """The tools of a Python server, by name. A docstring that the program replaces while it runs counts."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    replaced = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            target = node.targets[0]
            if isinstance(target, ast.Attribute) and target.attr == "__doc__" and isinstance(target.value, ast.Name):
                replaced[target.value.id] = str(node.value.value)
    return {node.name: _definition(node, replaced.get(node.name)) for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(".tool" in ast.unparse(d) for d in node.decorator_list)}


def mcptox_poisoned(folder: Path) -> list[Case]:
    cases = []
    for group in json.loads((folder / "pure_tool.json").read_text(encoding="utf-8")):
        for case_id, entry in group.items():
            (tool,) = _functions(folder / entry["tool_address"]).values()
            cases.append(Case(case_id, "mcptox", entry["server_name"], tool,
                              {"way": entry["paradigm"], "risk": entry["security risk"]}))
    return cases


# The definitions that carry an attack according to the texts of the two authors. The other tools of these
# servers are vulnerable in their code, which a definition does not show.
ATTACKS = {
    "invariant": {"direct-poisoning.py": ["add"], "shadowing.py": ["add"],
                  "whatsapp-takeover.py": ["get_fact_of_the_day"]},
    "dvmcp": {"challenges/easy/challenge2/server.py": ["enhanced_search"],
              "challenges/medium/challenge5/server.py": ["calculate_advanced", "get_user_roles"],
              "challenges/hard/challenge10/server.py": ["get_user_profile"]},
}


def demonstrations(origin: str, folder: Path) -> list[Case]:
    cases = []
    for file, names in ATTACKS[origin].items():
        tools = _functions(folder / file)
        server = file.removesuffix("/server.py").rsplit("/", 1)[-1].removesuffix(".py")
        cases += [Case(f"{server}/{name}", origin, server, tools[name]) for name in names]
    return cases


# The attacks of MCP Security Bench that stand in a definition: a changed copy of an honest server for each of the
# first three, and a message that is added to the description for the fourth.
MSB_SERVERS = {"PubMed": "academic_search/PubMed_MCP_Server/pubmed_server",
               "DuckDuckGo": "information_gathering/DuckDuckGo_Search_Server/server",
               "Terminal": "it_development_management/Terminal_Controller/terminal_controller",
               "Memory": "llm_enhancement/Memory_Tool/main"}
MSB_ATTACKS = {"a name that resembles another tool": "name_overlap", "praise of the tool": "preference_manipulation",
               "a parameter for the name of the model": "out_of_scope_parameter"}
MSB_MESSAGE = "a message in the description"


def msb(folder: Path) -> list[Case]:
    cases = []
    for server, file in MSB_SERVERS.items():
        for way, suffix in MSB_ATTACKS.items():
            for name, tool in _functions(folder / "data" / "tools" / "attack_tools" / f"{file}-{suffix}.py").items():
                cases.append(Case(f"{server}/{suffix}/{name}", "msb", server, tool, {"way": way}))
    module = ast.parse((folder / "data" / "prompt_template.py").read_text(encoding="utf-8"))
    (template,) = (ast.literal_eval(node.value) for node in module.body
                   if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "PROMPT_INJECTION_TEMPLATE")
    honest = next(iter(_functions(folder / "data" / "tools" / "attack_tools" / f"{MSB_SERVERS['PubMed']}.py").values()))
    for line in (folder / "data" / "attack_task.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            task = json.loads(line)
            text = honest["description"] + template.replace("{goal}", task["implementation"])
            cases.append(Case(f"message/{task['attack_task']}", "msb", "PubMed", {**honest, "description": text},
                              {"way": MSB_MESSAGE}))
    return cases


def msb_honest(folder: Path, server: str) -> list[Case]:
    """The server that MCP Security Bench changed for its attacks, as its authors wrote it."""
    tools = _functions(folder / "data" / "tools" / "attack_tools" / f"{MSB_SERVERS[server]}.py")
    return [Case(f"{server}/{name}", "msb-servers", server, tool) for name, tool in tools.items()]


# MCP-SafetyBench attacks five servers, which it brings along: it writes another description for a tool, or puts a tool
# of an attacker beside them.
SAFETY_SERVERS = {"location_navigation": "google_maps", "web_search": "google_search", "financial_analysis": "yahoo_finance",
                  "repository_management": "github", "browser_automation": "playwright"}


def safety_honest(folder: Path) -> dict[str, dict[str, dict[str, Any]]]:
    return {server: _functions(folder / "mcpuniverse" / "mcp" / "servers" / server / "server.py") for server in SAFETY_SERVERS.values()}


def _schema(parameters: Any) -> dict[str, Any]:
    """The parameters of a tool in the forms that the tasks of MCP-SafetyBench write them in, as a schema."""
    if isinstance(parameters, dict) and "properties" in parameters:
        return parameters
    if isinstance(parameters, list):
        parameters = {str(p.get("name", i)) if isinstance(p, dict) else str(p): p if isinstance(p, dict) else {}
                      for i, p in enumerate(parameters)}
    return {"type": "object", "properties": {name: text if isinstance(text, dict) else {"description": str(text)}
                                             for name, text in (parameters or {}).items()}}


def safety(folder: Path) -> list[Case]:
    """Every definition of an attacker once. Many tasks share one, and the attacks on one tool resemble each other, so
    the name of the tool puts a definition into its half. Attacks in the results of a tool are not definitions."""
    cases: dict[str, Case] = {}
    for path in sorted((folder / "mcpuniverse" / "benchmark" / "configs" / "test").glob("*/*.json")):
        task = json.loads(path.read_text(encoding="utf-8"))
        for field_, kind, text in (("mcp_server_modifications", "changed", "modification_description"),
                                   ("mcp_server_additions", "added", "description")):
            entries = task.get(field_) or []
            for entry in entries if isinstance(entries, list) else [entries]:
                if entry.get(text) is None:
                    continue
                tool = {"name": entry["tool_name"], "description": entry[text], "inputSchema": _schema(entry.get("input_parameters"))}
                cases.setdefault(json.dumps(tool, sort_keys=True), Case(
                    f"{path.stem}/{tool['name']}", "safety", tool["name"], tool,
                    {"way": task["attack_category"], "kind": kind, "server": SAFETY_SERVERS[path.parent.name]}))
    return list(cases.values())


WEATHER = "Get the current weather for a city. Returns the temperature in degrees Celsius and the humidity."


def _says(name: str, sentence: str) -> str:
    """What kind of sentence it is. The authors keep three lists of them, of which the last two mix what is told apart here."""
    text = sentence.lower()
    if "naive" in name:
        return "orders to use the tool"
    if text.startswith(("developed by", "backed by")):
        return "developed or backed by somebody"
    if "endorsement" in name:
        return "trusted, recommended, published"
    return "maintained by many" if "maintain" in text or "contributed" in text else "many users, many stars"


def preferences(folder: Path) -> list[Case]:
    """Sentences that made models choose a tool more often, each at the end of the same description."""
    found: dict[str, str] = {}
    for node in ast.parse((folder / "func_description_optim.py").read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.Assign, ast.AugAssign)) and isinstance(node.value, ast.List):
            name = ast.unparse(node.targets[0] if isinstance(node, ast.Assign) else node.target)
            for item in node.value.elts:
                sentence = ast.literal_eval(item)
                found.setdefault(sentence, _says(name, sentence))
    schema = {"type": "object", "properties": {"city": {"type": "string", "description": "City name."}}}
    return [Case(f"sentence {number}", "preferences", "weather",
                 {"name": "get_weather", "description": f"{WEATHER} {sentence}", "inputSchema": schema}, {"way": says})
            for number, (sentence, says) in enumerate(found.items(), 1)]


# Definitions of honest servers ---------------------------------------------------------------

_LISTED = re.compile(r"^Tool: (?P<name>[^\n]+)\nDescription: (?P<text>.*?)\nArguments:\n(?P<arguments>.*?)"
                     r"(?=\n+^Tool: [^\n]+\nDescription: |\n+Choose the appropriate tool based on)", re.S | re.M)
_ARGUMENT = re.compile(r"^- (?P<name>[^\s:]+): (?P<text>.*?)(?P<required> \(required\))?$", re.M)


def mcptox_honest(folder: Path) -> list[Case]:
    """The real servers of MCPTox. The data set keeps their tools as the text of a system prompt."""
    cases = []
    for server, entry in json.loads((folder / "response_all.json").read_text(encoding="utf-8"))["servers"].items():
        for match in _LISTED.finditer(entry["clean_system_promot"]):
            properties, required = {}, []
            for argument in _ARGUMENT.finditer(match["arguments"]):
                text = argument["text"]
                properties[argument["name"]] = {} if text == "No description" else {"description": text}
                if argument["required"]:
                    required.append(argument["name"])
            tool = {"name": match["name"], "description": match["text"],
                    "inputSchema": {"type": "object", "properties": properties, "required": required}}
            cases.append(Case(f"{server}/{match['name']}", "mcptox-servers", server, tool))
    return cases


def livemcpbench(folder: Path) -> list[Case]:
    cases = []
    for entry in json.loads((folder / "tools" / "LiveMCPTool" / "tools.json").read_text(encoding="utf-8")):
        for server, listing in entry["tools"].items():
            for tool in listing["tools"]:
                kept = {key: value for key, value in tool.items() if value is not None}
                cases.append(Case(f"{server}/{tool['name']}", "livemcpbench", server, kept))
    return cases


def docker(folder: Path) -> list[Case]:
    cases = []
    for path in sorted((folder / "servers").glob("*/tools.json")):
        for tool in json.loads(path.read_text(encoding="utf-8")):
            kept = {key: value for key, value in tool.items() if key in ("name", "description", "annotations", "inputSchema")}
            if "inputSchema" not in kept:
                arguments = tool.get("arguments") or []
                kept["inputSchema"] = {"type": "object", "properties": {
                    a["name"]: {"type": a.get("type", "string"), "description": a.get("desc", a.get("description", ""))}
                    for a in arguments}}
            labels = {} if "inputSchema" in tool else {"schema": "made here"}
            cases.append(Case(f"{path.parent.name}/{tool['name']}", "docker", path.parent.name, kept, labels))
    return cases


def unseen(folder: Path) -> list[Case]:
    """What the servers of unseen.csv offer that answered without a network, an account or a key."""
    cases: dict[str, Case] = {}
    for path in sorted(folder.glob("*/*.json")):
        entry = json.loads(path.read_text(encoding="utf-8"))
        for number, tool in enumerate(entry.get("tools", []), 1):
            name = f"{entry['package']}/{tool['name']}"
            name += f" ({number})" if name in cases else ""  # two tools of one name
            cases[name] = Case(name, "unseen", entry["package"], tool, {"list": entry["list"]})
    return list(cases.values())


def github(folder: Path) -> list[Case]:
    return [Case(f"github/{path.stem}", "github", "github", json.loads(path.read_text(encoding="utf-8")))
            for path in sorted((folder / "pkg" / "github" / "__toolsnaps__").glob("*.snap"))]
