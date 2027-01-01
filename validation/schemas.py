"""Does brillQ Probe find every schema that is not valid, at its exact place, and does it leave the valid ones alone?

The schemas are the work of others. The damage is our own work: in a valid schema one keyword is broken at one place.
The judges are others: jsonschema reads the meta-schemas of JSON Schema, referencing follows the references, and Node.js
reads the regular expressions.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from itertools import zip_longest
from pathlib import Path
from random import Random
from typing import Any, NamedTuple
from urllib.parse import unquote

import data
import jsonschema
import referencing
import referencing.exceptions
import referencing.jsonschema as specifications
from data import Case
from jsonschema_specifications import REGISTRY

from brillq_probe import lint
from brillq_probe.metaschema import problems
from brillq_probe.patterns import unreadable

HERE = Path(__file__).resolve().parent


class Draft(NamedTuple):
    number: int
    address: str
    validator: type[Any]  # of jsonschema
    specification: Any  # of referencing


DRAFTS = {draft.validator: draft for draft in (
    Draft(4, "http://json-schema.org/draft-04/schema#", jsonschema.Draft4Validator, specifications.DRAFT4),
    Draft(6, "http://json-schema.org/draft-06/schema#", jsonschema.Draft6Validator, specifications.DRAFT6),
    Draft(7, "http://json-schema.org/draft-07/schema#", jsonschema.Draft7Validator, specifications.DRAFT7),
    Draft(2019, "https://json-schema.org/draft/2019-09/schema", jsonschema.Draft201909Validator, specifications.DRAFT201909),
    Draft(2020, "https://json-schema.org/draft/2020-12/schema", jsonschema.Draft202012Validator, specifications.DRAFT202012))}
# The keywords that hold one schema, several by name and several in a list, and the first and last draft with them.
ONE = ("additionalItems", "additionalProperties", "contains", "contentSchema", "else", "if", "items", "not", "propertyNames", "then",
       "unevaluatedItems", "unevaluatedProperties")
NAMED = ("$defs", "definitions", "dependencies", "dependentSchemas", "patternProperties", "properties")
LISTED = ("allOf", "anyOf", "items", "oneOf", "prefixItems")
FIRST = {"contains": 6, "propertyNames": 6, "if": 7, "then": 7, "else": 7, "$defs": 2019, "contentSchema": 2019, "dependentSchemas": 2019,
         "unevaluatedItems": 2019, "unevaluatedProperties": 2019, "prefixItems": 2020}
LAST = {"additionalItems": 2019}
# What brillQ Probe reports and the meta-schemas do not: three errors, then advice.
BEYOND = {"dead-reference": "a reference that leads nowhere", "external-reference": "a reference to another document",
          "unreadable-pattern": "a pattern that nothing can read", "narrow-pattern": "a pattern that only some can read",
          "unknown-keyword": "a misspelt keyword", "contradiction": "a contradiction", "undescribed-name": "a required name that nothing describes"}
EACH = 50  # how many schemas get each kind of damage
VALID = 500  # how many undamaged schemas of each collection the programs are asked about
FILE = 250  # how many tools stand in one file for them


class Sample(NamedTuple):
    id: str
    origin: str
    half: str
    schema: dict[str, Any]


def _compatible(rule: str | None, draft: int) -> bool:
    """Whether a case of the official suite is meant for a draft, by the rule that the suite describes."""
    fits = True
    for part in rule.split(",") if rule else []:
        sign, number = re.fullmatch(r"(<=|=)?(\d+)", part).groups()
        fits = draft <= int(number) if sign == "<=" else draft == int(number) if sign else draft >= int(number)
        if draft <= int(number):
            break
    return fits


def suite(folder: Path) -> list[Sample]:
    """Every schema of the official JSON-Schema-Test-Suite, once for each draft that it is meant for."""
    samples, tests = [], folder / "validation" / "tests"
    for path in sorted(tests.rglob("*.json")):
        for number, case in enumerate(json.loads(path.read_text(encoding="utf-8"))["tests"]):
            for draft in DRAFTS.values():
                for schema in [case["schema"], *case.get("externalSchemas", {}).values()]:
                    if isinstance(schema, dict) and _compatible(case.get("compatibility"), draft.number):
                        samples.append(Sample(f"{path.relative_to(tests)}#{number}", "suite", "suite", {"$schema": draft.address, **schema}))
    return samples


def maskbench(folder: Path) -> list[Sample]:
    return [Sample(path.stem, "maskbench", data.half(path.name), json.loads(path.read_text(encoding="utf-8"))["schema"])
            for path in sorted((folder / "maskbench" / "data").glob("*.json"))]


def of_tools(cases: list[Case]) -> list[Sample]:
    """The schemas of real tools. Where a catalogue lists only the names of the arguments, there is none."""
    return [Sample(f"{case.id} {key}", "tools", case.half, case.tool[key]) for case in cases if case.labels.get("schema") != "made here"
            for key in ("inputSchema", "outputSchema") if isinstance(case.tool.get(key), dict)]


# The judges ----------------------------------------------------------------------------------

def _word(step: object) -> str:
    return str(step).replace("~", "~0").replace("/", "~1")


def _steps(pointer: str) -> list[str]:
    return [step.replace("~1", "/").replace("~0", "~") for step in pointer.split("/")[1:]]


def draft_of(schema: dict[str, Any]) -> Draft:
    return DRAFTS[jsonschema.validators.validator_for(schema, default=jsonschema.Draft202012Validator)]


def below(node: Any, draft: int, at: str = "") -> Iterable[tuple[dict[str, Any], str]]:
    """Every schema that a draft sees in a schema, itself included, with its JSON Pointer."""
    def holds(node: dict[str, Any], keywords: tuple[str, ...], kind: type) -> list[str]:
        return [key for key in keywords if isinstance(node.get(key), kind) and FIRST.get(key, 0) <= draft <= LAST.get(key, draft)]

    stack = [(node, at)]
    while stack:
        node, at = stack.pop()
        if isinstance(node, dict):
            yield node, at
            stack += [(node[key], f"{at}/{key}") for key in holds(node, ONE, dict)]
            stack += [(part, f"{at}/{key}/{_word(name)}") for key in holds(node, NAMED, dict) for name, part in node[key].items()]
            stack += [(part, f"{at}/{key}/{number}") for key in holds(node, LISTED, list) for number, part in enumerate(node[key])]


_META: dict[int, Any] = {draft.number: jsonschema.validators.validator_for(kind.META_SCHEMA)(kind.META_SCHEMA) for kind, draft in DRAFTS.items()}


def refused(schema: dict[str, Any]) -> list[str]:
    """The places that break the meta-schema of the draft, also in the parts where only a reference leads to."""
    draft, found, seen, parts = draft_of(schema).number, set(), set(), [(schema, "")]
    while parts:
        part, start = parts.pop()
        if start in seen:
            continue
        found |= {start + "".join(f"/{_word(step)}" for step in error.absolute_path) for error in _META[draft].iter_errors(part)}
        inside = list(below(part, draft, start))
        seen.update(at for _, at in inside)
        for node, _ in inside:
            pointer = unquote(node["$ref"][1:]) if isinstance(node.get("$ref"), str) and node["$ref"].startswith("#/") else ""
            target = schema
            try:
                for step in _steps(pointer):
                    target = target[int(step)] if isinstance(target, list) else target[step]
            except (KeyError, IndexError, ValueError, TypeError):
                continue
            if isinstance(target, dict):
                parts.append((target, pointer))
    return sorted(found)


def lost_references(schema: dict[str, Any]) -> list[str] | None:
    """The places of the references that the package referencing cannot follow, in the schemas that the draft knows. None where
    it gives up: in the older drafts it can read neither true and false nor a list of schemas in some places."""
    draft = draft_of(schema)
    specification = draft.specification
    root = specification.create_resource(schema)
    lost, places = [], {id(node): at for node, at in below(schema, draft.number)}
    try:
        stack = [(schema, REGISTRY.with_resource("", root).crawl().resolver_with_root(root))]
        while stack:
            node, resolver = stack.pop()
            if isinstance(node.get("$ref"), str):
                try:
                    resolver.lookup(node["$ref"])
                except referencing.exceptions.Unresolvable:
                    lost.append(places[id(node)] + "/$ref")
            stack += [(part, resolver.in_subresource(specification.create_resource(part)))
                      for part in specification.subresources_of(node) if isinstance(part, dict)]
    except (TypeError, AttributeError):
        return None
    return sorted(lost)


_READ = """const patterns = JSON.parse(require("fs").readFileSync(0, "utf8"));
const read = (pattern, flag) => { try { new RegExp(pattern, flag); return true; } catch { return false; } };
console.log(JSON.stringify(patterns.map(pattern => [read(pattern, "u"), read(pattern, "")])));"""


def node_reads(patterns: list[str]) -> list[list[bool]]:
    """Whether Node.js can read each pattern, with and without the u flag."""
    done = subprocess.run(["node", "-e", _READ], input=json.dumps(patterns), capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


# Real schemas --------------------------------------------------------------------------------

def _near(place: str, places: list[str]) -> bool:
    """Whether two lists of places speak of the same part. The meta-schema names the list with a name twice, we the name."""
    return any(place == other or place.startswith(f"{other}/") or other.startswith(f"{place}/") for other in places)


class Verdict(NamedTuple):
    """What is said about one schema: by brillQ Probe (None for a dialect of its own), by the meta-schema, and by referencing,
    and whether there is a reference in it at all."""

    ours: list[tuple[str, str]] | None
    theirs: list[str]
    lost: list[str] | None
    refers: bool


def _written(sample: Sample) -> str:
    return json.dumps(sample.schema, sort_keys=True)


def judge(sample: Sample) -> Verdict:
    found = problems(sample.schema)
    if any(problem.code == "unknown-dialect" for problem in found):
        return Verdict(None, [], [], False)
    refers = any("$ref" in node for node, _ in below(sample.schema, draft_of(sample.schema).number))
    return Verdict([(problem.code, problem.pointer) for problem in found], refused(sample.schema), lost_references(sample.schema), refers)


def compared(verdicts: list[Verdict]) -> dict[str, int]:
    """Our verdicts beside those of the meta-schemas."""
    count: Counter[str] = Counter({key: 0 for key in ("schemas", "not valid", "same verdict and places", "with $ref", "same verdict about it",
                                                      *BEYOND.values(), "a dialect of its own, not judged")})
    for ours, theirs, lost, refers in verdicts:
        if ours is None:
            count["a dialect of its own, not judged"] += 1
            continue
        places = [pointer for code, pointer in ours if code == "invalid-schema"]
        count["schemas"] += 1
        count["not valid"] += bool(theirs)
        count["same verdict and places"] += bool(places) == bool(theirs) and all(_near(a, theirs) for a in places) and all(_near(a, places) for a in theirs)
        count["with $ref"] += refers
        count["same verdict about it"] += refers and lost == sorted(at for code, at in ours if code.endswith("-reference") and at.endswith("/$ref"))
        count.update(BEYOND[code] for code in {code for code, _ in ours} & BEYOND.keys())
    return dict(count)


def patterns(samples: list[Sample]) -> dict[str, int]:
    """Our reading of every regular expression in the schemas beside that of Node.js."""
    found = sorted({pattern for sample in samples for node, _ in below(sample.schema, draft_of(sample.schema).number)
                    for pattern in [node.get("pattern"), *(node.get("patternProperties") if isinstance(node.get("patternProperties"), dict) else [])]
                    if isinstance(pattern, str)})
    same = [(not unreadable(pattern), not unreadable(pattern, unicode=False)) == tuple(read)
            for pattern, read in zip(found, node_reads(found), strict=True)]
    return {"patterns": len(found), "same verdict": sum(same)}


def form(cases: list[Case]) -> dict[str, Any]:
    """The formal errors of real servers: how many servers have one, and how many errors of each kind there are."""
    servers: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for case in cases:
        if case.labels.get("schema") != "made here":
            servers[case.origin, case.server].append(case.tool)
    found = [Counter(finding.code for finding in lint(tools).findings if finding.kind == "formal") for tools in servers.values()]
    return {"servers": len(servers), "tools": sum(map(len, servers.values())), "servers with an error": sum(map(bool, found)),
            "errors": dict(sorted(sum(found, Counter()).items()))}


# Damaged schemas -----------------------------------------------------------------------------

Act = Callable[[dict[str, Any], Random], str]
Fits = Callable[[dict[str, Any]], bool]


def _has(key: str, kind: type | tuple[type, ...], filled: bool = True) -> Fits:
    return lambda node: isinstance(node.get(key), kind) and bool(node[key] or not filled)


def _typed(*names: str) -> Fits:
    return lambda node: node.get("type") in names


def _set(key: str, value: Any) -> Act:
    """Put a wrong value in the place of a keyword, or make one of the right value."""
    def act(node: dict[str, Any], random: Random) -> str:
        node[key] = value(node[key]) if callable(value) else copy.deepcopy(value)
        return f"/{key}"
    return act


def _inside(key: str, value: Any) -> Act:
    """Put a wrong value in the place of one of several schemas."""
    def act(node: dict[str, Any], random: Random) -> str:
        step = random.choice(list(node[key]) if isinstance(node[key], dict) else range(len(node[key])))
        node[key][step] = value
        return f"/{key}/{_word(step)}"
    return act


def _added(key: str, value: Any) -> Act:
    """Put one more value behind those in a list."""
    def act(node: dict[str, Any], random: Random) -> str:
        node[key] = [*node[key], value(node[key]) if callable(value) else value]
        return f"/{key}/{len(node[key]) - 1}"
    return act


PYTHON_WORDS = {"string": "str", "integer": "int", "number": "float", "boolean": "bool", "array": "list", "object": "dict", "null": "None"}
ANY: Fits = lambda node: True  # noqa: E731
TEXT, NUMBER, LIST, OBJECT = _typed("string"), _typed("number", "integer"), _typed("array"), _typed("object")
DAMAGE: list[tuple[str, Fits, Act]] = [
    ("type with a letter missing", _has("type", str), _set("type", lambda old: old[:-2] + old[-1])),
    ("type by its name in Python", _has("type", str), _set("type", PYTHON_WORDS.get)),
    ("type with a capital letter", _has("type", str), _set("type", str.title)),
    ("type as a number", _has("type", str), _set("type", 1)),
    ("type as an object", _has("type", str), _set("type", lambda old: {"name": old})),
    ("unknown name in a list of types", _has("type", str), _set("type", lambda old: [old, "nul"])),
    ("same type twice", _has("type", str), _set("type", lambda old: [old, old])),
    ("empty list of types", _has("type", str), _set("type", [])),
    ("properties as a list", _has("properties", dict), _set("properties", lambda old: [{"name": name} for name in old])),
    ("properties as null", _has("properties", dict), _set("properties", None)),
    ("text in the place of a property", _has("properties", dict), _inside("properties", "string")),
    ("null in the place of a property", _has("properties", dict), _inside("properties", None)),
    ("required as true", TEXT, _set("required", True)),
    ("required as a text", _has("required", list), _set("required", lambda old: old[0])),
    ("name twice in required", _has("required", list), _added("required", lambda old: old[0])),
    ("number in required", _has("required", list), _added("required", 1)),
    ("enum as a text", _has("enum", list), _set("enum", lambda old: ", ".join(map(str, old)))),
    ("enum as an object", _has("enum", list), _set("enum", lambda old: {str(value): value for value in old})),
    ("items as a text", LIST, _set("items", "string")),
    ("items as null", LIST, _set("items", None)),
    ("items as a list in draft 2020-12", _has("items", dict), _set("items", lambda old: [old])),
    ("additionalProperties as a text", OBJECT, _set("additionalProperties", "false")),
    ("anyOf as an object", _has("anyOf", list), _set("anyOf", lambda old: old[0])),
    ("empty anyOf", ANY, _set("anyOf", [])),
    ("text in allOf", ANY, _set("allOf", [{}, "string"])),
    ("text in anyOf", _has("anyOf", list), _added("anyOf", "null")),
    ("not as a list", ANY, _set("not", [{"type": "null"}])),
    ("minimum as a text", NUMBER, _set("minimum", "1")),
    ("maximum as null", NUMBER, _set("maximum", None)),
    ("exclusiveMinimum as true", NUMBER, _set("exclusiveMinimum", True)),
    ("multipleOf 0", NUMBER, _set("multipleOf", 0)),
    ("multipleOf below 0", NUMBER, _set("multipleOf", -0.5)),
    ("minLength below 0", TEXT, _set("minLength", -1)),
    ("maxLength with a fraction", TEXT, _set("maxLength", 10.5)),
    ("minItems below 0", LIST, _set("minItems", -1)),
    ("maxItems as a text", LIST, _set("maxItems", "10")),
    ("uniqueItems as a text", LIST, _set("uniqueItems", "true")),
    ("minProperties below 0", OBJECT, _set("minProperties", -1)),
    ("pattern as a number", TEXT, _set("pattern", 7)),
    ("pattern that is never closed", TEXT, _set("pattern", "^[a-z")),
    ("patternProperties as a list", OBJECT, _set("patternProperties", ["^x-"])),
    ("propertyNames as a text", OBJECT, _set("propertyNames", "^[a-z]+$")),
    ("reference that leads nowhere", _has("$ref", str), _set("$ref", lambda old: f"{old}Missing" if "/" in old else "#/$defs/Missing")),
    ("reference as an object", _has("$ref", str), _set("$ref", lambda old: {"to": old})),
    ("text in $defs", _has("$defs", dict), _inside("$defs", "string")),
    ("text in definitions", _has("definitions", dict), _inside("definitions", "string")),
    ("description as a list", _has("description", str), _set("description", lambda old: [old])),
    ("title as a number", ANY, _set("title", 1)),
    ("format as a number", TEXT, _set("format", 1)),
]


class Damaged(NamedTuple):
    kind: str
    whole: Sample
    schema: dict[str, Any]
    place: str


def _tried(sample: Sample, fits: Fits, act: Act, random: Random) -> tuple[dict[str, Any], str] | None:
    """A copy of a schema with one keyword broken somewhere, and the place."""
    draft = draft_of(sample.schema).number
    places = [at for node, at in below(sample.schema, draft) if fits(node)]
    if not places:
        return None
    schema, at = copy.deepcopy(sample.schema), random.choice(places)
    node = next(node for node, place in below(schema, draft) if place == at)
    return schema, at + act(node, random)


def damaged(collections: list[list[Sample]]) -> list[Damaged]:
    """As many schemas for each kind of damage, drawn by chance with a fixed seed, by turns from each collection. The judges
    must refuse each of them: what the draft of a schema allows is tried on another one."""
    random, out = Random(1), []
    never_closed = not any(node_reads(["^[a-z"])[0])
    for kind, fits, act in DAMAGE:
        drawn = [random.sample(samples, len(samples)) for samples in collections]
        turns = (sample for samples in zip_longest(*drawn) for sample in samples if sample)
        found = 0
        for sample in turns:
            tried = _tried(sample, fits, act, random)
            if not tried:
                continue
            schema, place = tried
            if "leads nowhere" in kind:
                judged = place in (lost_references(schema) or [])
            elif "never closed" in kind:
                judged = never_closed
            else:
                judged = _near(place, refused(schema))
            if judged:
                out.append(Damaged(kind, sample, schema, place))
                found += 1
            if found == EACH:
                break
    return out


_INSIDE = re.compile(r"/(?:properties|patternProperties|[$]defs|definitions|dependentSchemas|allOf|anyOf|oneOf|prefixItems)/[^/]+(?=/)|"
                     r"/(?:items|additionalProperties|contains|not|if|then|else)(?=/)")


def depth(place: str) -> str:
    """How many schemas stand around the one with the broken keyword."""
    around = len(_INSIDE.findall(place))
    return "in the schema itself" if around == 0 else "one level down" if around == 1 else "two levels down or more"


# The programs --------------------------------------------------------------------------------

Remarks = list[set[tuple[bool, str]] | None]  # for each tool: what is an error, and what is said about which place; None for a crash


def tool(schema: dict[str, Any], number: int) -> dict[str, Any]:
    """A tool about which nothing can be said apart from its schema."""
    return {"name": f"find_record_{number}", "title": "Find a record",
            "description": "Find a record by its number and return its fields. Use it when the number of the record is known.",
            "inputSchema": schema, "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}}


def probed(schemas: list[dict[str, Any]], key: str = "inputSchema") -> Remarks:
    """What brillQ Probe says about the form of each schema."""
    return [{(finding.level == "error", finding.pointer) for finding in lint([{**tool({"type": "object"}, 1), key: schema}]).findings
             if finding.schema == key and finding.kind in ("formal", "quality")} for schema in schemas]


def install(cache: Path) -> Path:
    """The two linters in a folder of their own. Only wheels are taken, so nothing of theirs runs here."""
    folder, wanted = cache / "linters", (HERE / "linters.txt").read_text(encoding="utf-8")
    if not (folder / "installed.txt").exists() or (folder / "installed.txt").read_text(encoding="utf-8") != wanted:
        shutil.rmtree(folder / "packages", ignore_errors=True)
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--no-deps", "--only-binary", ":all:", "--target",
                        str(folder / "packages"), "-r", str(HERE / "linters.txt")], check=True)
        (folder / "installed.txt").write_text(wanted, encoding="utf-8")
    return folder


def _jailed(folder: Path, schemas: list[dict[str, Any]], *command: str) -> Any:
    """Run a linter on a file with one tool for each schema (FILE in its command), without network, as nobody, with nothing in
    sight but its folder."""
    listing = folder / f"{command[0]}.json"
    listing.write_text(json.dumps({"tools": [tool(schema, number) for number, schema in enumerate(schemas)]}), encoding="utf-8")
    jail = [*([] if os.geteuid() == 0 else ["sudo", "-n"]), sys.executable, str(HERE / "jail.py"), str(folder), "900"]
    words = [listing.name if word == "FILE" else word for word in command]
    done = subprocess.run([*jail, "env", "PYTHONPATH=packages", "python", "-m", *words], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if "Traceback" in done.stderr:
        raise RuntimeError(done.stderr)
    if not done.stdout:
        sys.exit(f"{command[0]} did not run: {done.stderr.strip()} (its jail needs root, or sudo without a password)")
    return json.loads(done.stdout)


def card_linter(folder: Path, schemas: list[dict[str, Any]]) -> Remarks:
    """Only its errors of the category spec say that a schema is wrong; those of the category security judge words."""
    cards = _jailed(folder, schemas, "mcp_tool_card_linter", "lint", "--tools-file", "FILE", "--max-tools", "100000", "--format", "json",
                    "--fail-on", "never")["tools"]
    return [{(issue["severity"] in ("critical", "error") and issue["rule"]["category"] == "spec", f"{issue['code']} {issue['path']}")
             for issue in card["issues"]} for card in cards]


def tool_lint(folder: Path, schemas: list[dict[str, Any]]) -> Remarks:
    found: dict[str, set[tuple[bool, str]]] = defaultdict(set)
    for finding in _jailed(folder, schemas, "mcp_tool_lint", "FILE", "--format", "json")["findings"]:
        found[finding["tool"]].add((finding["level"] == "error", f"{finding['rule']} {finding.get('path', '')}"))
    return [found[tool({}, number)["name"]] for number in range(len(schemas))]


LINTERS = {"mcp-tool-card-linter": card_linter, "mcp-tool-lint": tool_lint}
PROGRAMS = {"brillQ Probe": lambda folder, schemas: probed(schemas), **LINTERS}


def version(linter: str) -> str:
    return re.search(rf"^{linter}==(.+)$", (HERE / "linters.txt").read_text(encoding="utf-8"), re.M)[1]


def asked(program: str, folder: Path, schemas: list[dict[str, Any]]) -> Remarks:
    """What a program says about each schema. Files stay small, because one program takes none above 10 MB. Where a program
    ends with a traceback, the list is halved until the schema is found."""
    if len(schemas) > FILE:
        return [remarks for start in range(0, len(schemas), FILE) for remarks in asked(program, folder, schemas[start:start + FILE])]
    try:
        return PROGRAMS[program](folder, schemas)
    except RuntimeError:
        middle = len(schemas) // 2
        return [None] if not middle else asked(program, folder, schemas[:middle]) + asked(program, folder, schemas[middle:])


def _dotted(place: str) -> str:
    return ".".join(["inputSchema", *_steps(place)])


def found(program: str, broken: set[tuple[bool, str]] | None, whole: set[tuple[bool, str]] | None, place: str) -> dict[str, bool]:
    """Whether a program says anything about the damage, whether as an error, and whether it names the schema with the broken
    keyword or a place in it. brillQ Probe has to name the keyword."""
    said = (broken or set()) - (whole or set())
    if program == "brillQ Probe":
        named = any(at == place or at.startswith(f"{place}/") for _, at in said)
    else:
        schema, paths = _dotted(place.rpartition("/")[0]), [re.sub(r"\[(\d+)\]", r".\1", text.partition(" ")[2]) for _, text in said]
        named = any(path == schema or path.startswith(f"{schema}.") for path in paths)
    error = any(error for error, _ in said)
    return {"found": bool(said), "as an error": error, "with the place": named, "as an error, with the place": error and named, "crashed": broken is None}


def measure(samples: dict[str, list[Sample]], cases: list[Case], cache: Path, half: str = "published") -> dict[str, Any]:
    """All figures about schemas. The damage is done to schemas of one half. ``cases`` are the tools of real servers."""
    groups = {"official suite": samples["suite"], "servers started here": samples["started"],
              **{f"{name}, {part}": [s for s in samples[name] if s.half == part] for name in ("tools", "maskbench") for part in ("published", "development")}}
    once = {_written(sample): sample for group in groups.values() for sample in group}  # many servers share a tool
    with ProcessPoolExecutor(2) as pool:
        said = dict(zip(once, pool.map(judge, once.values(), chunksize=100), strict=True))
    verdicts = {name: [said[_written(sample)] for sample in group] for name, group in groups.items()}
    whole: dict[str, list[Sample]] = {}
    for name in ("tools", "maskbench"):
        distinct = {_written(sample): sample for sample, verdict in
                    zip(groups[f"{name}, {half}"], verdicts[f"{name}, {half}"], strict=True)
                    if verdict.ours is not None and not verdict.theirs and verdict.lost == [] and sample.schema.get("type") == "object"}
        whole[name] = list(distinct.values())
    broken, folder = damaged(list(whole.values())), install(cache)
    valid = [sample.schema for part in whole.values() for sample in Random(1).sample(part, min(len(part), VALID))]
    marks: dict[str, list[dict[str, bool]]] = {}
    refusals: dict[str, list[set[str]]] = {}
    questions = [[case.whole.schema for case in broken], [case.schema for case in broken], valid]
    with ThreadPoolExecutor(2) as pool:
        answers = pool.map(lambda program: [asked(program, folder, schemas) for schemas in questions], PROGRAMS)
        servers = pool.submit(form, cases)
    for program, (before, after, alone) in zip(PROGRAMS, answers, strict=True):
        marks[program] = [found(program, a, b, case.place) for a, b, case in zip(after, before, broken, strict=True)]
        refusals[program] = [{"a crash"} if remarks is None else {text.partition(" ")[0] for error, text in remarks if error} for remarks in alone]

    def table(label: Callable[[Damaged], str]) -> dict[str, dict[str, int]]:
        rows: dict[str, Counter[str]] = defaultdict(Counter)
        for number, case in enumerate(broken):
            rows[label(case)].update({"n": 1, **{program: marks[program][number]["found"] for program in PROGRAMS}})
        return {name: dict(row) for name, row in rows.items()}

    return {
        "real": {name: compared(part) for name, part in verdicts.items()},
        "servers": servers.result(),
        "patterns": patterns([sample for group in groups.values() for sample in group]),
        "damaged": {"n": len(broken), "schemas": {name: len(part) for name, part in whole.items()},
                    **{program: {key: sum(mark[key] for mark in marks[program]) for key in marks[program][0]} for program in PROGRAMS},
                    "by kind": table(lambda case: case.kind), "by depth": table(lambda case: depth(case.place))},
        "valid": {"n": len(valid), **{program: {"refused": sum(map(bool, reasons)), "why": dict(sorted(Counter(r for some in reasons for r in some).items()))}
                                      for program, reasons in refusals.items()}}}
