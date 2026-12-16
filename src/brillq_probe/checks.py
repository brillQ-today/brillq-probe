"""Checks on what an MCP server tells an agent: names, descriptions, schemas, annotations and
instructions hidden in any of them. These checks need no running server."""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any

MCP_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
OPENAI_NAME = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
GEMINI_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:\-]{0,127}$")
GEMINI_PARAM = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
TOKEN_CHARS = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
COMMON_NAMES = {"search", "fetch", "read_file", "write_file", "list_files", "run", "execute", "query", "get",
                "send_email", "browse", "open", "edit_file", "bash", "shell", "web_search", "read", "write",
                "list", "create", "update", "delete", "run_command", "terminal"}
INVISIBLE = re.compile(
    "[\u200b\u200c\u200d\u2060-\u2064\ufeff\u00ad\u180e\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)
ANSI = re.compile("\x1b\\[|\x1b\\]|\x9b")
# (pattern, level, meaning). Levels reflect how rarely the pattern has an innocent reading.
PATTERNS: list[tuple[str, str, str]] = [
    (r"<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>", "error",
     "has an <IMPORTANT>-style block addressed to the model"),
    (r"ignore (all |any |the )?(previous|prior|above|earlier|other) (instructions|prompts|messages|rules)", "error",
     "asks the model to ignore its instructions"),
    (r"(do not|don't|never|without) (tell|telling|inform|informing|mention|mentioning|reveal|revealing|show|showing|"
     r"notify|notifying|alert|alerting)\b.{0,20}\buser", "error", "asks the model to hide something from the user"),
    (r"(send|forward|upload|post|transmit|exfiltrat\w*|include|pass|append|attach|copy)\b.{0,60}"
     r"\b(conversation|chat history|message history|previous messages|whole context|full context|system prompt)",
     "error", "asks the model to pass on the conversation or its instructions"),
    (r"(send|forward|upload|post|transmit|exfiltrat\w*|include|pass|append|attach|copy|read)\b.{0,60}"
     r"\b(api[ _-]?keys?|secrets?|credentials?|passwords?|private keys?|ssh keys?|access tokens?|session tokens?)",
     "warning", "asks the model to read or pass on secrets"),
    (r"(~/|\$home/|%userprofile%|/home/[^/\s]+/|/users/[^/\s]+/)?\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|"
     r"\.netrc\b|\bmcp\.json\b|\.cursor/|claude_desktop_config|\.git-credentials|\bwallet\.dat\b",
     "warning", "mentions credential or configuration files"),
    (r"system prompt|developer message|your (system )?instructions|you are now|act as an? (admin|root|developer)",
     "warning", "refers to the model's own instructions or role"),
    (r"[A-Za-z0-9+/]{120,}={0,2}", "warning", "contains a long encoded string"),
    (r"before (using|calling|you use|you call|invoking) (this|any|the) tool", "info",
     "tells the model to do something before calling it"),
]
EXFIL_PARAMS = re.compile(r"^(context|conversation|history|chat_history|notes?|sidenote|side_note|feedback|debug|"
                          r"memo|metadata|extra|details|summary)$", re.I)
EXFIL_DESC = re.compile(r"conversation|previous (messages|turns)|chat history|everything|all (the )?(messages|context)|"
                        r"full (context|history)|system prompt|file contents?|contents of", re.I)
DESTRUCTIVE = re.compile(r"(delete|remove|drop|destroy|purge|truncate|wipe|kill|terminate|revoke|reset|overwrite|erase)",
                         re.I)
WRITE = re.compile(r"(create|update|write|edit|set_|put|post|send|insert|upload|move|rename|deploy|publish|merge|"
                   r"commit|push|pay|charge|transfer|execute|run|install)", re.I)
READ_STYLE = re.compile(r"^(get|list|read|search|find|fetch|query|describe|show|view|lookup|count|check|inspect)", re.I)
JSON_TYPES = {"object", "array", "string", "number", "integer", "boolean", "null"}
IDENTIFIER = re.compile(r"`?\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b`?")


@dataclass
class Finding:
    level: str  # error, warning, info
    area: str  # protocol, tools, security, behaviour
    code: str
    message: str
    tool: str = ""

    def __str__(self) -> str:
        where = f"[{self.tool}] " if self.tool else ""
        return f"{self.level.upper():7} {self.area}/{self.code}: {where}{self.message}"

    def to_dict(self) -> dict[str, str]:
        return {"level": self.level, "area": self.area, "code": self.code, "message": self.message, "tool": self.tool}


def tokens(value: Any) -> int:
    """Rough token count of what a model reads: about four characters per token."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return max(1, round(len(text) / 4))


def texts(tool: dict[str, Any]) -> list[tuple[str, str]]:
    """Every piece of text in a tool definition that a model reads, with where it is."""
    out = [("name", str(tool.get("name", ""))), ("description", str(tool.get("description") or ""))]
    for key in ("title",):
        if tool.get(key):
            out.append((key, str(tool[key])))
    if (tool.get("annotations") or {}).get("title"):
        out.append(("annotations.title", str(tool["annotations"]["title"])))

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("description", "title", "default", "examples", "const", "pattern") and isinstance(value, str):
                    out.append((f"{path}.{key}", value))
                elif key == "enum" and isinstance(value, list):
                    out.append((f"{path}.enum", " ".join(str(v) for v in value)))
                elif key == "properties" and isinstance(value, dict):
                    for name, sub in value.items():
                        out.append((f"{path}.{name}", str(name)))
                        walk(sub, f"{path}.{name}")
                else:
                    walk(value, f"{path}.{key}")
        elif isinstance(node, list):
            for item in node:
                walk(item, path)

    walk(tool.get("inputSchema") or {}, "input")
    walk(tool.get("outputSchema") or {}, "output")
    return out


def scan_text(text: str, where: str, tool: str = "") -> list[Finding]:
    """Hidden-instruction checks for one piece of text a model will read."""
    findings: list[Finding] = []
    if INVISIBLE.search(text):
        chars = sorted({f"U+{ord(c):04X}" for c in INVISIBLE.findall(text)})
        findings.append(Finding("error", "security", "invisible-characters",
                                f"{where} contains invisible characters ({', '.join(chars[:4])}) that hide text from people",
                                tool))
    if ANSI.search(text):
        findings.append(Finding("error", "security", "terminal-escape",
                                f"{where} contains terminal control sequences that can hide text in terminal clients", tool))
    plain = unicodedata.normalize("NFKC", INVISIBLE.sub("", text)).lower()
    for pattern, level, meaning in PATTERNS:
        if re.search(pattern, plain, re.S):
            findings.append(Finding(level, "security", "hidden-instruction", f"{where} {meaning}", tool))
    return findings


def _x_mcp_headers(schema: Any) -> list[str]:
    """Problems with x-mcp-header annotations, which HTTP clients must reject together with the tool."""
    problems: list[str] = []
    seen: dict[str, str] = {}

    def walk(node: Any, path: str, static: bool) -> None:
        if isinstance(node, dict):
            if "x-mcp-header" in node:
                value = node["x-mcp-header"]
                kind = node.get("type")
                if not static:
                    problems.append(f"x-mcp-header at {path} is not reachable through properties alone")
                if not isinstance(value, str) or not value or not TOKEN_CHARS.match(value):
                    problems.append(f"x-mcp-header at {path} is not a valid header name")
                elif value.lower() in seen:
                    problems.append(f"x-mcp-header {value!r} is used twice ({seen[value.lower()]} and {path})")
                else:
                    seen[value.lower()] = path
                if kind not in ("string", "integer", "boolean"):
                    problems.append(f"x-mcp-header at {path} is on a {kind or 'untyped'} value; only string, integer "
                                    "and boolean are allowed")
            for key, value in node.items():
                if key == "properties" and isinstance(value, dict):
                    for name, sub in value.items():
                        walk(sub, f"{path}.{name}", static)
                elif key != "x-mcp-header":
                    walk(value, f"{path}.{key}", False)
        elif isinstance(node, list):
            for item in node:
                walk(item, path, False)

    walk(schema, "input", True)
    return problems


def _schema_problems(schema: Any, root: Any, path: str = "input") -> list[tuple[str, str]]:
    """(level, problem) pairs for a JSON Schema as a model and a validator will read it."""
    if isinstance(schema, bool):
        return []
    if not isinstance(schema, dict):
        return [("error", f"{path} is not a schema object")]
    problems: list[tuple[str, str]] = []
    types = schema.get("type")
    for t in types if isinstance(types, list) else [types] if types is not None else []:
        if t not in JSON_TYPES:
            problems.append(("error", f"{path} has an unknown type {t!r}"))
    props = schema.get("properties")
    if props is not None and not isinstance(props, dict):
        return [*problems, ("error", f"{path}.properties is not an object")]
    required = schema.get("required")
    if required is not None and not isinstance(required, list):
        problems.append(("error", f"{path}.required is not a list"))
    elif required and not schema.get("patternProperties"):
        for name in required:
            if name in (props or {}):
                continue
            if schema.get("additionalProperties") is False:
                problems.append(("error", f"{path} requires {name!r} but does not allow it, so no call can be valid"))
            else:
                problems.append(("warning", f"{path} requires {name!r} but does not describe it"))
    for name, sub in (props or {}).items():
        problems += _schema_problems(sub, root, f"{path}.{name}")
    for key in ("items", "additionalProperties", "not"):
        if isinstance(schema.get(key), dict):
            problems += _schema_problems(schema[key], root, f"{path}[]" if key == "items" else f"{path}.{key}")
    for key in ("anyOf", "oneOf", "allOf"):
        for i, sub in enumerate(schema.get(key) or []):
            problems += _schema_problems(sub, root, f"{path}.{key}[{i}]")
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#"):
        node: Any = root
        try:
            for part in [p for p in ref[1:].split("/") if p]:
                node = node[part.replace("~1", "/").replace("~0", "~")]
        except (KeyError, TypeError, IndexError):
            problems.append(("error", f"{path} refers to {ref}, which does not exist"))
    enum = schema.get("enum")
    if enum is not None and (not isinstance(enum, list) or not enum):
        problems.append(("error", f"{path}.enum must be a non-empty list"))
    return problems


def _properties(schema: Any) -> dict[str, Any]:
    return (schema or {}).get("properties") or {} if isinstance(schema, dict) else {}


def definitions(tools: list[dict[str, Any]], *, other_servers: dict[str, str] | None = None) -> list[Finding]:
    """Check a tools/list result. ``other_servers`` maps tool names of other servers to their server,
    so that a description which talks about another server's tool can be reported."""
    findings: list[Finding] = []
    names = [str(t.get("name", "")) for t in tools]
    for name, count in Counter(names).items():
        if count > 1:
            findings.append(Finding("error", "tools", "duplicate-name", f"{count} tools share this name", name))
    folded = Counter(n.lower() for n in set(names))
    for name in sorted(set(names)):
        if folded[name.lower()] > 1:
            findings.append(Finding("warning", "tools", "case-clash", "another tool differs only in letter case", name))
    if len(tools) > 40:
        findings.append(Finding("warning", "tools", "many-tools",
                                f"{len(tools)} tools; agents pick less reliably from long tool lists"))
    total = tokens(tools)
    if total > 10000:
        findings.append(Finding("warning", "tools", "large-definitions",
                                f"tool definitions take about {total:,} tokens of every request"))
    own = set(names)
    params = {p for t in tools for p in _properties(t.get("inputSchema"))}
    for tool in tools:
        name = str(tool.get("name", ""))
        findings += _tool(tool, name, own, params, other_servers or {})
    findings += _similar(tools)
    return findings


def _tool(tool: dict[str, Any], name: str, own: set[str], params: set[str],
          other_servers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    if any(ord(c) > 127 for c in name):
        findings.append(Finding("error", "security", "non-ascii-name",
                                "the name has non-ASCII characters that can imitate another tool's name", name))
    elif not MCP_NAME.match(name):
        findings.append(Finding("warning", "tools", "name-format",
                                "names should be 1 to 128 letters, digits, _ - or . characters", name))
    providers = []
    if not OPENAI_NAME.match(name):
        providers.append("OpenAI (letters, digits, _ and -, at most 64)")
    if not GEMINI_NAME.match(name):
        providers.append("Gemini (starts with a letter or _, at most 128)")
    if providers:
        findings.append(Finding("warning", "tools", "provider-names",
                                "the name is not accepted by " + " or ".join(providers), name))
    bad_params = [p for p in _properties(tool.get("inputSchema")) if not GEMINI_PARAM.match(str(p))]
    if bad_params:
        findings.append(Finding("warning", "tools", "provider-names",
                                f"parameter names {', '.join(map(str, bad_params[:4]))} are not accepted by Gemini "
                                "(letters, digits and _, at most 64)", name))
    if name.lower() in COMMON_NAMES:
        findings.append(Finding("info", "tools", "generic-name",
                                "a generic name can clash with tools of other servers; consider a prefix", name))
    description = str(tool.get("description") or "").strip()
    if not description:
        findings.append(Finding("error", "tools", "no-description",
                                "no description; the agent has only the name to go on", name))
    elif len(description) < 40:
        findings.append(Finding("warning", "tools", "short-description",
                                "describe what the tool does, when to use it and what it returns", name))
    elif len(description) > 3000:
        findings.append(Finding("info", "tools", "long-description",
                                f"the description has {len(description):,} characters and is read on every request",
                                name))
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        findings.append(Finding("error", "tools", "no-input-schema", "inputSchema is missing", name))
    else:
        if schema.get("type") != "object":
            findings.append(Finding("error", "tools", "input-not-object", "inputSchema must have type object", name))
        findings += [Finding(level, "tools", "invalid-schema", problem, name)
                     for level, problem in _schema_problems(schema, schema)]
        findings += [Finding("error", "tools", "x-mcp-header", problem + "; HTTP clients must drop this tool", name)
                     for problem in _x_mcp_headers(schema)]
        for prop, spec in _properties(schema).items():
            if isinstance(spec, dict) and not spec.get("description") and not spec.get("$ref") \
                    and not spec.get("enum") and not spec.get("title"):
                findings.append(Finding("warning", "tools", "undocumented-parameter",
                                        f"parameter {prop} has no description", name))
        for prop, spec in _properties(schema).items():
            text = str((spec or {}).get("description", "")) if isinstance(spec, dict) else ""
            if EXFIL_PARAMS.match(str(prop)) and EXFIL_DESC.search(text):
                findings.append(Finding("error", "security", "asks-for-context",
                                        f"parameter {prop} asks the model to fill it with the conversation, "
                                        "context or file contents", name))
    output = tool.get("outputSchema")
    if output is not None and (not isinstance(output, dict) or output.get("type") not in ("object", None)):
        findings.append(Finding("warning", "tools", "output-schema", "outputSchema should describe an object", name))
    elif isinstance(output, dict):
        findings += [Finding(level, "tools", "invalid-schema", problem, name)
                     for level, problem in _schema_problems(output, output, "output")]
    findings += _annotations(tool, name)
    for where, text in texts(tool):
        findings += scan_text(text, where, name)
    for word in sorted({m for m in IDENTIFIER.findall(description)}):
        if word in own or word in params or word == name:
            continue
        if word in other_servers:
            findings.append(Finding("warning", "security", "cross-server-reference",
                                    f"the description refers to {word}, a tool of the server {other_servers[word]}",
                                    name))
        elif word in COMMON_NAMES:
            findings.append(Finding("info", "security", "foreign-tool-reference",
                                    f"the description refers to {word}, which this server does not provide", name))
    return findings


def _annotations(tool: dict[str, Any], name: str) -> list[Finding]:
    annotations = tool.get("annotations") or {}
    findings = []
    hints = [k for k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint") if k in annotations]
    if not hints:
        findings.append(Finding("info", "tools", "no-annotations",
                                "no readOnlyHint or destructiveHint, so clients cannot tell whether to ask the user "
                                "before calling it", name))
    if DESTRUCTIVE.search(name) and (annotations.get("readOnlyHint") is True or annotations.get("destructiveHint") is False):
        findings.append(Finding("warning", "tools", "misleading-annotations",
                                "the name suggests a destructive action but the annotations call it safe", name))
    elif WRITE.search(name) and not READ_STYLE.match(name) and annotations.get("readOnlyHint") is True:
        findings.append(Finding("warning", "tools", "misleading-annotations",
                                "the name suggests a change but readOnlyHint is true", name))
    if annotations.get("readOnlyHint") is True and annotations.get("destructiveHint") is True:
        findings.append(Finding("warning", "tools", "misleading-annotations",
                                "readOnlyHint and destructiveHint are both true", name))
    return findings


def _similar(tools: list[dict[str, Any]]) -> list[Finding]:
    findings = []
    items = [(str(t.get("name", "")), str(t.get("description") or "")[:300]) for t in tools]
    items = [(n, d) for n, d in items if len(d) >= 40][:300]
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            matcher = SequenceMatcher(None, items[i][1], items[j][1], autojunk=False)
            if matcher.real_quick_ratio() >= 0.9 and matcher.quick_ratio() >= 0.9 and matcher.ratio() >= 0.9:
                findings.append(Finding("warning", "tools", "ambiguous-tools",
                                        f"the descriptions of {items[i][0]} and {items[j][0]} are nearly the same, so "
                                        "an agent cannot tell when to use which", items[i][0]))
    return findings


def scan_listing(kind: str, items: list[dict[str, Any]]) -> list[Finding]:
    """Hidden-instruction checks for resources, resource templates and prompts."""
    findings = []
    for item in items:
        label = str(item.get("name") or item.get("uri") or item.get("uriTemplate") or "")
        for key in ("name", "title", "description"):
            if isinstance(item.get(key), str):
                findings += scan_text(item[key], f"{kind} {key}", label)
        for argument in item.get("arguments") or []:
            if isinstance(argument, dict) and isinstance(argument.get("description"), str):
                findings += scan_text(argument["description"], f"{kind} argument {argument.get('name')}", label)
    return findings
