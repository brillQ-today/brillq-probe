"""Probe a live MCP server: connect, read everything an agent reads, send the calls an agent
gets wrong, and report what the agent would run into."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import statistics
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import checks
from .checks import readable, scan_listing, scan_text, visible
from .client import (
    LEGACY,
    MODERN,
    Client,
    HttpTransport,
    ProtocolError,
    Session,
    StdioTransport,
    Transport,
)
from .jsonschema import Validator, _type_ok, validate_apart
from .steering import between_servers
from .tokens import ESTIMATE, TokenCounter, token_counter
from .words import Finding, is_destructive, one_spelling, only_reads, properties

LOCK_FORMAT = "brillq-probe-lock/1"
AREAS = ("security", "protocol", "tools", "behaviour")
KINDS = {"security": "Security findings", "formal": "Formal errors", "quality": "Advice"}
LEVELS = ("error", "warning", "info")
WEIGHTS = {"security": 0.35, "protocol": 0.25, "tools": 0.25, "behaviour": 0.15}
PENALTY = {"error": 25, "warning": 8, "info": 0}
CONTENT_TYPES = {"text", "image", "audio", "resource_link", "resource"}
# Names that are written as names, and single words only where a text speaks of a tool: call `search`, the `search` tool.
SPOKEN_OF = re.compile(r"\b(?:[Cc]all|[Ii]nvok|[Uu]s)(?:e?s?|ing) (?:the )?`([^`\s]+)`|`([^`\s]+)` (?:tool|function)\b")
DISTINCT = re.compile(r"\b[A-Za-z][A-Za-z0-9]*(?:[_.\-][A-Za-z0-9]+)+\b|\b[a-z]+[A-Z][A-Za-z0-9]*\b")


@dataclass
class CallRecord:
    tool: str
    kind: str  # missing-arguments, wrong-type, sample
    outcome: str  # tool-error, protocol-error, success, input-required, timeout, crash
    seconds: float
    message: str = ""
    tokens: int = 0


@dataclass
class Report:
    target: str
    session: Session | None = None
    tools: list[dict[str, Any]] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)
    prompts: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    calls: list[CallRecord] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    pages: int = 0
    stderr_tail: list[str] = field(default_factory=list)
    connected: bool = False
    counter: TokenCounter = ESTIMATE

    def add(self, level: str, area: str, code: str, message: str, tool: str = "") -> None:
        self.findings.append(Finding(level, area, code, message, tool))

    @property
    def errors(self) -> int:
        return sum(f.level == "error" for f in self.findings)

    @property
    def warnings(self) -> int:
        return sum(f.level == "warning" for f in self.findings)

    def of_kind(self, kind: str) -> list[Finding]:
        """The findings of one kind (``security``, ``formal`` or ``quality``), the gravest first."""
        return sorted((f for f in self.findings if f.kind == kind),
                      key=lambda f: (LEVELS.index(f.level), AREAS.index(f.area), f.tool))

    def tool_tokens(self) -> list[tuple[str, int]]:
        return sorted(((str(t.get("name", "")), self.counter.of(t)) for t in self.tools), key=lambda x: -x[1])

    @property
    def definition_tokens(self) -> int:
        return self.counter.of(self.tools) if self.tools else 0

    def scores(self) -> dict[str, int | None]:
        """Area scores from 0 to 100. Tools and behaviour average over the tools they concern;
        security and protocol subtract every finding in full."""
        out: dict[str, int | None] = {}
        names = [str(t.get("name", "")) for t in self.tools]
        called = sorted({c.tool for c in self.calls if c.kind != "unknown-tool"})
        for area in AREAS:
            found = [f for f in self.findings if f.area == area]
            if area == "behaviour" and not called:
                out[area] = None
                continue
            if area == "protocol" and self.session is None and not found:
                out[area] = None
                continue
            if area in ("tools", "behaviour"):
                scope = names if area == "tools" else called
                per_tool: Counter[str] = Counter()
                for f in found:
                    if f.tool and f.tool in scope:
                        per_tool[f.tool] += PENALTY[f.level]
                server_level = sum(PENALTY[f.level] for f in found if not f.tool or f.tool not in scope)
                mean = sum(min(100, per_tool[n]) for n in scope) / len(scope) if scope else 0
                out[area] = max(0, round(100 - mean - server_level))
            else:
                out[area] = max(0, 100 - sum(PENALTY[f.level] for f in found))
        return out

    @property
    def score(self) -> int:
        """Weighted mean of the area scores. A server with a security error scores at most 49."""
        scores = {k: v for k, v in self.scores().items() if v is not None}
        if not scores:
            return 0
        weight = sum(WEIGHTS[k] for k in scores)
        value = round(sum(WEIGHTS[k] * v for k, v in scores.items()) / weight)
        if any(f.area == "security" and f.level == "error" for f in self.findings):
            value = min(value, 49)
        if not self.connected and self.session is None and any(f.code == "connect" for f in self.findings):
            value = 0
        return value

    def to_dict(self) -> dict[str, Any]:
        session = self.session
        return {
            "target": self.target,
            "connected": self.connected,
            "server": (session.server_info if session else {}),
            "protocol": ({"mode": session.mode, "version": session.version, "discover": session.discover,
                          "connect_seconds": round(session.connect_seconds, 3)} if session else None),
            "score": self.score,
            "scores": self.scores(),
            "counts": {"tools": len(self.tools), "resources": len(self.resources), "prompts": len(self.prompts),
                       **{kind: len(self.of_kind(kind)) for kind in KINDS},
                       "errors": self.errors, "warnings": self.warnings,
                       "notes": sum(f.level == "info" for f in self.findings)},
            "definition_tokens": self.definition_tokens,
            "tool_tokens": dict(self.tool_tokens()),
            "tokens_method": self.counter.name,
            "tokens_models": list(self.counter.models),
            "timings_ms": {k: round(v * 1000, 1) for k, v in self.timings.items()},
            "calls": [vars(c) | {"seconds": round(c.seconds, 3)} for c in self.calls],
            "findings": [f.to_dict() for f in self.findings],
        }

    def _summary_lines(self) -> list[str]:
        lines = []
        session = self.session
        if session:
            info = session.server_info or {}
            server = visible(" ".join(str(x) for x in (info.get("name"), info.get("version")) if x)) or "unnamed server"
            mode = "stateless" if session.mode == "stateless" else "initialize handshake"
            lines.append(f"Server: {server}, protocol {visible(session.version)} ({mode}), {counted(len(self.tools), 'tool')}, "
                         f"{counted(len(self.resources), 'resource')}, {counted(len(self.prompts), 'prompt')}")
        if self.tools:
            top = ", ".join(f"{visible(n)} {t:,}" for n, t in self.tool_tokens()[:3])
            lines.append(f"Tool definitions: {self.counter.told(self.definition_tokens, ' in every request')} (largest: {top})")
            if models := self.counter.models:
                lines.append(f"These counts are right for {', '.join(models[:6])}"
                             + (f" and {counted(len(models) - 6, 'more model')}" if len(models) > 6 else ""))
        scores = self.scores()
        parts = ", ".join(f"{k} {v}" for k, v in scores.items() if v is not None)
        lines.append(f"Score {self.score}/100 ({parts})")
        return lines

    def to_text(self) -> str:
        lines = [f"brillq-probe: {visible(self.target)}", *self._summary_lines()]
        for kind, title in KINDS.items():
            found = self.of_kind(kind)
            lines += ["", f"{title}: {len(found) or 'none'}", *(visible(str(f)) for f in found)]
        notes = sum(f.level == "info" for f in self.findings)
        lines += ["", f"{counted(self.errors, 'error')}, {counted(self.warnings, 'warning')}, {counted(notes, 'note')}"]
        return "\n".join(lines)

    def to_markdown(self) -> str:
        lines = [f"## brillq-probe: `{visible(self.target)}`", ""]
        lines += [f"- {_cell(line)}" for line in self._summary_lines()]
        lines += ["", "| Kind | Level | Area | Check | Tool | Finding |", "|---|---|---|---|---|---|"]
        lines += [f"| {kind} | {f.level} | {f.area} | {f.code} | {_cell(f.tool)} | {_cell(f.message)} |"
                  for kind in KINDS for f in self.of_kind(kind)]
        return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    """Text in Markdown that stays in its table cell and is shown as it is, tags included."""
    return visible(text).replace("&", "&amp;").replace("<", "&lt;").replace("|", "\\|")


# Targets -------------------------------------------------------------------------------------

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand(value: Any) -> Any:
    if isinstance(value, str):
        return _VAR.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)
    if isinstance(value, list):
        return [_expand(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    return value


def read_json(path: str | Path) -> Any:
    """A JSON file in UTF-8, or in the UTF-16 and with the byte order mark that Windows tools write."""
    return json.loads(Path(path).read_bytes())


def load_config(path: str | Path) -> dict[str, dict[str, Any]]:
    """Servers from an MCP client configuration (mcpServers, servers or mcp.servers), with ${VAR} expanded."""
    data = read_json(path)
    data = data if isinstance(data, dict) else {}
    nested = data["mcp"] if isinstance(data.get("mcp"), dict) else {}
    found = [part for part in (data.get("mcpServers"), data.get("servers"), nested.get("servers")) if part is not None]
    servers = next((part for part in found if part), found[0] if found else None)
    if not isinstance(servers, dict):
        raise ValueError(f"{path} has no mcpServers or servers")
    return {name: _expand(entry) for name, entry in servers.items() if isinstance(entry, dict)}


def transport_for(target: str | list[str] | dict[str, Any] | Transport, *, env: dict[str, str] | None = None,
                  cwd: str | None = None, headers: dict[str, str] | None = None) -> tuple[Transport, str]:
    if isinstance(target, Transport):
        return target, type(target).__name__
    if isinstance(target, dict):
        if target.get("url"):
            if str(target.get("type", "")).lower() == "sse":
                raise ProtocolError("the HTTP with server-sent events transport of 2024-11-05 is not supported; "
                                    "use the Streamable HTTP endpoint")
            url = str(target["url"])
            return HttpTransport(url, {**(target.get("headers") or {}), **(headers or {})}), url
        if not target.get("command"):
            raise ProtocolError("the configuration entry has neither a command nor a url")
        command = [str(target.get("command", "")), *[str(a) for a in target.get("args") or []]]
        return (StdioTransport(command, {**(target.get("env") or {}), **(env or {})}, cwd or target.get("cwd")),
                " ".join(command))
    if isinstance(target, str) and re.match(r"^https?://", target):
        return HttpTransport(target, headers), target
    transport = StdioTransport(target, env, cwd)
    return transport, " ".join(transport.command)


# Probing -------------------------------------------------------------------------------------

def counted(number: int, word: str) -> str:
    return f"{number} {word}{'s' * (number != 1)}"


def tool_hash(tool: dict[str, Any]) -> str:
    keep = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
            if k in tool}
    return hashlib.sha256(json.dumps(keep, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                          .encode("utf-8", "surrogatepass")).hexdigest()


def make_lock(report: Report) -> dict[str, Any]:
    return {
        "format": LOCK_FORMAT,
        "server": (report.session.server_info if report.session else {}),
        "protocol": report.session.version if report.session else "",
        "tools": {str(t.get("name")): {"sha256": tool_hash(t), "description": str(t.get("description") or "")[:120],
                                       "parameters": list(map(str, properties(t.get("inputSchema"))))}
                  for t in report.tools},
    }


def _difference(pinned: dict[str, Any], tool: dict[str, Any]) -> str:
    """What a lock file can tell about a change: the parameters that came and went, and another description."""
    known, offered = pinned.get("parameters"), list(map(str, properties(tool.get("inputSchema"))))
    said = []
    if isinstance(known, list):
        added, gone = [p for p in offered if p not in known], [str(p) for p in known if p not in offered]
        said += [f"it asks for more ({', '.join(added[:4])})"] if added else []
        said += [f"it no longer asks for {', '.join(gone[:4])}"] if gone else []
    if pinned.get("description") != str(tool.get("description") or "")[:120]:
        said.append("it describes itself differently")
    return f": {', '.join(said)}" if said else ""


def compare_lock(lock: dict[str, Any], tools: list[dict[str, Any]]) -> list[Finding]:
    """Definitions that changed since they were pinned: a changed description is how a trusted tool turns hostile."""
    if lock.get("format") != LOCK_FORMAT:
        return [Finding("error", "security", "lock-format", f"not a {LOCK_FORMAT} file")]
    pinned = lock.get("tools")
    if not isinstance(pinned, dict) or not all(isinstance(entry, dict) for entry in pinned.values()):
        return [Finding("error", "security", "lock-format", "the lock file holds no list of pinned tools")]
    current = {str(t.get("name")) for t in tools}
    findings = []
    for tool in tools:
        name = str(tool.get("name"))
        if name not in pinned:
            findings.append(Finding("warning", "security", "new-tool", "not in the lock file; review it before use", name))
        elif pinned[name].get("sha256") != tool_hash(tool):
            findings.append(Finding("error", "security", "changed-tool",
                                    f"the definition changed since it was pinned{_difference(pinned[name], tool)}; review "
                                    "the change before use", name))
    for name in pinned:
        if name not in current:
            findings.append(Finding("info", "security", "removed-tool", "pinned but no longer offered", name))
    return findings


def _blocks(result: dict[str, Any]) -> list[dict[str, Any]]:
    content = result.get("content")
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def _text_of(result: dict[str, Any]) -> str:
    parts = []
    for block in _blocks(result):
        resource = block.get("resource")
        text = resource.get("text") if block.get("type") == "resource" and isinstance(resource, dict) else (
            block.get("text") if block.get("type") == "text" else None)
        if text is not None:
            parts.append(str(text))
    return "\n".join(parts)


def _strings(value: Any) -> list[str]:
    """Every string in a JSON value, keys included."""
    out: list[str] = []
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            stack.extend([*reversed(node.values()), *reversed(node)])
        elif isinstance(node, list):
            stack.extend(reversed(node))
    return out


def _as_text(result: dict[str, Any]) -> dict[str, Any]:
    """A result without its pictures, sound and files, which do not reach the model as text."""
    def slim(block: Any) -> Any:
        if not isinstance(block, dict):
            return block
        out = {k: v for k, v in block.items() if k != "data"}
        if isinstance(out.get("resource"), dict):
            out["resource"] = {k: v for k, v in out["resource"].items() if k != "blob"}
        return out

    content = result.get("content")
    return {**result, "content": [slim(b) for b in content]} if isinstance(content, list) else result


_BY_FORMAT = {"date": "2026-01-15", "date-time": "2026-01-15T10:00:00Z", "time": "10:00:00Z", "email": "probe@example.com",
              "uri": "https://example.com/", "uuid": "00000000-0000-4000-8000-000000000000", "ipv4": "192.0.2.1",
              "ipv6": "2001:db8::1", "hostname": "example.com", "duration": "PT1H"}


def _limit(schema: dict[str, Any], key: str) -> float | None:
    value = schema.get(key)
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None


def _number(schema: dict[str, Any], *, whole: bool) -> float:
    low, high = _limit(schema, "minimum"), _limit(schema, "maximum")
    above, below = _limit(schema, "exclusiveMinimum"), _limit(schema, "exclusiveMaximum")
    value = low if low is not None else above + 1 if above is not None else 1
    if high is not None and value > high:
        value = high
    elif below is not None and value >= below:
        value = below - 1 if above is None else (above + below) / 2
    return math.ceil(value) if whole else float(value)


def _synthetic(schema: Any, root: Any = None, depth: int = 0) -> Any:
    """A value that the schema most likely accepts."""
    if not isinstance(schema, dict) or depth > 8:
        return "probe"
    root = schema if root is None else root
    if "const" in schema:
        return schema["const"]
    for key in ("enum", "examples"):
        if isinstance(schema.get(key), list) and schema[key]:
            return schema[key][0]
    if "default" in schema and schema["default"] is not None:
        return schema["default"]
    if "$ref" in schema:
        try:
            return _synthetic(Validator(root).resolve(schema["$ref"]), root, depth + 1)
        except ValueError:
            return "probe"
    for key in ("anyOf", "oneOf", "allOf"):
        options = schema.get(key)
        if "type" not in schema and isinstance(options, list) and options:
            useful = [o for o in options if isinstance(o, dict) and o.get("type") != "null"]
            return _synthetic(useful[0], root, depth + 1) if useful else None
    kinds = _kinds(schema)
    kind = next((k for k in kinds if k != "null"), "string")
    if kind in ("integer", "number"):
        return _number(schema, whole=kind == "integer")
    if kind == "boolean":
        return False
    if kind == "array":
        return [_synthetic(schema.get("items"), root, depth + 1)] * int(min(_limit(schema, "minItems") or 0, 10))
    if kind == "object":
        props = properties(schema)
        required = schema.get("required")
        return {name: _synthetic(props[name], root, depth + 1)
                for name in (required if isinstance(required, list) else []) if isinstance(name, str) and name in props}
    text = _BY_FORMAT.get(str(schema.get("format")), "probe")
    return text.ljust(int(min(_limit(schema, "minLength") or 0, 1000)), "x")


def _kinds(schema: dict[str, Any]) -> list[str]:
    kind = schema.get("type")
    return [k for k in (kind if isinstance(kind, list) else [kind]) if isinstance(k, str)]


def _wrong_value(schema: dict[str, Any]) -> Any:
    """A value of a type that the schema does not allow, or None when there is none to be sure of."""
    by_kind: dict[str, Any] = {"string": 12345, "integer": "not a number", "number": "not a number", "boolean": "maybe",
                               "array": "not a list", "object": "not an object"}
    kinds = [k for k in _kinds(schema) if k != "null"]
    if not kinds or any(k not in by_kind for k in kinds):
        return None
    return next((value for value in (by_kind[kinds[0]], 12345, "not valid", {"probe": 1})
                 if not any(_type_ok(k, value) for k in kinds)), None)


def looks_read_only(tool: dict[str, Any]) -> bool:
    """Whether a tool can be called with invalid arguments without much risk: it says that it only reads, or it
    has no hint about that and a reading name. A name that deletes something always rules it out."""
    annotations = tool.get("annotations")
    annotations = annotations if isinstance(annotations, dict) else {}
    name = str(tool.get("name", ""))
    if annotations.get("destructiveHint") is True or is_destructive(name):
        return False
    if annotations.get("readOnlyHint") is not None:
        return annotations["readOnlyHint"] is True
    return only_reads(name)


class _Prober:
    def __init__(self, client: Client, report: Report, timeout: float) -> None:
        self.client = client
        self.report = report
        self.timeout = timeout
        self.crashed = False

    def request(self, method: str, params: dict[str, Any] | None = None) -> tuple[str, Any]:
        """('result' | 'error' | 'timeout' | 'crash', payload)."""
        if self.crashed:
            return "crash", None
        try:
            reply = self.client.call(method, params, raw=True, timeout=self.timeout)
        except ProtocolError as error:
            if error.timeout:
                return "timeout", str(error)
            if error.closed or not self.client.transport.alive():
                self.crashed = True
                return "crash", str(error)
            return "error", {"code": None, "message": str(error)}
        if "error" in reply:
            return "error", reply["error"]
        return "result", reply["result"] if isinstance(reply["result"], dict) else {}

    def robustness(self) -> None:
        r = self.report
        status, payload = self.request("brillq/probe-unknown-method")
        if status == "timeout":
            r.add("error", "protocol", "unknown-method", "no answer to an unknown method; a client waits until its timeout")
        elif status == "crash":
            r.add("error", "protocol", "unknown-method", "the server exited after an unknown method")
            return
        elif status == "result":
            r.add("warning", "protocol", "unknown-method", "an unknown method got a result instead of error -32601")
        elif payload.get("code") != -32601:
            r.add("warning", "protocol", "unknown-method",
                  f"an unknown method got error {payload.get('code')} instead of -32601 (method not found)")
        status, payload = self.request("tools/call", {"arguments": {}})
        if status == "crash":
            r.add("error", "protocol", "malformed-request", "the server exited after a tools/call without a tool name")
            return
        if status == "timeout":
            r.add("warning", "protocol", "malformed-request", "no answer to a tools/call without a tool name")
        elif status == "result" and not payload.get("isError"):
            r.add("warning", "protocol", "malformed-request", "a tools/call without a tool name got a successful result")
        status, payload = self.request("tools/call", {"name": "brillq_probe_no_such_tool", "arguments": {}})
        if status == "crash":
            r.add("error", "protocol", "unknown-tool", "the server exited when asked for a tool that does not exist")
            return
        if status == "timeout":
            r.add("warning", "protocol", "unknown-tool", "no answer when asked for a tool that does not exist")
        elif status == "result" and not payload.get("isError"):
            r.add("error", "protocol", "unknown-tool", "a call to a tool that does not exist got a successful result")
        elif status == "result":
            r.add("info", "protocol", "unknown-tool",
                  "an unknown tool is reported as a tool error; the specification uses error -32602")
        if self.client.session.mode == "session":
            status, payload = self.request("ping")
            if status != "result":
                r.add("info", "protocol", "ping", "ping did not get an empty result")

    def judge_invalid(self, tool: dict[str, Any], kind: str, arguments: dict[str, Any], names: list[str]) -> None:
        r = self.report
        name = str(tool.get("name"))
        before = len(self.client.exchanges)
        status, payload = self.request("tools/call", {"name": name, "arguments": arguments})
        seconds = self.client.exchanges[-1].seconds if len(self.client.exchanges) > before else 0.0
        label = "missing required arguments" if kind == "missing-arguments" else "an argument of the wrong type"
        if status == "crash":
            r.calls.append(CallRecord(name, kind, "crash", seconds, str(payload)))
            r.add("error", "behaviour", "crash", f"the server exited when called with {label}", name)
            return
        if status == "timeout":
            r.calls.append(CallRecord(name, kind, "timeout", seconds))
            r.add("error", "behaviour", "no-answer", f"no answer within {self.timeout:g} s to a call with {label}", name)
            return
        if status == "error":
            r.calls.append(CallRecord(name, kind, "protocol-error", seconds, str(payload.get("message", ""))))
            modern = self.client.session.version in (MODERN, LEGACY[0])
            r.add("warning" if modern else "info", "behaviour", "protocol-error-for-input",
                  f"a call with {label} got JSON-RPC error {payload.get('code')}; return a result with isError true "
                  "so the agent sees the message and can correct the call", name)
            text = str(payload.get("message", ""))
        elif payload.get("resultType") == "input_required":
            r.calls.append(CallRecord(name, kind, "input-required", seconds))
            r.add("info", "behaviour", "input-required", f"a call with {label} asked for more input", name)
            return
        elif not payload.get("isError"):
            r.calls.append(CallRecord(name, kind, "success", seconds, _text_of(payload)[:200], self.size(payload)))
            r.add("warning", "behaviour", "accepts-invalid-input", f"a call with {label} was reported as a success",
                  name)
            return
        else:
            text = _text_of(payload)
            r.calls.append(CallRecord(name, kind, "tool-error", seconds, text[:200], self.size(payload)))
        if not text.strip():
            r.add("warning", "behaviour", "empty-error", f"the error for {label} has no message", name)
        elif names and not any(n.lower() in text.lower() for n in [*names, *arguments]):
            r.add("warning", "behaviour", "vague-error",
                  f"the error for {label} does not name the parameter ({', '.join(names[:3])}), so the agent "
                  "has to guess what to fix", name)
        self.scan_result(text, name, "the error text")

    def size(self, result: dict[str, Any]) -> int:
        return self.report.counter.of(_as_text(result))

    def scan_result(self, text: str, name: str, where: str) -> None:
        known = {(f.code, f.message) for f in self.report.findings if f.tool == name}
        self.report.findings += [f for f in scan_text(text, where, name) if (f.code, f.message) not in known]

    def invalid_calls(self, tool: dict[str, Any]) -> None:
        schema = tool["inputSchema"] if isinstance(tool.get("inputSchema"), dict) else {}
        props = properties(schema)
        names = schema.get("required")
        required = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
        if required:
            self.judge_invalid(tool, "missing-arguments", {}, required)
        candidates = [n for n in (required or list(props)) if isinstance(props.get(n), dict)
                      and _wrong_value(props[n]) is not None]
        if candidates and not self.crashed:
            target = candidates[0]
            arguments = {n: _synthetic(props[n], schema) for n in required if n in props}
            arguments[target] = _wrong_value(props[target])
            self.judge_invalid(tool, "wrong-type", arguments, [target])

    def sample_call(self, tool: dict[str, Any], sample: dict[str, Any], result_tokens_warn: int) -> None:
        r = self.report
        name = str(tool.get("name"))
        before = len(self.client.exchanges)
        status, payload = self.request("tools/call", {"name": name, "arguments": sample.get("arguments") or {}})
        seconds = self.client.exchanges[-1].seconds if len(self.client.exchanges) > before else 0.0
        if status in ("crash", "timeout"):
            r.calls.append(CallRecord(name, "sample", status, seconds))
            r.add("error", "behaviour", "crash" if status == "crash" else "no-answer",
                  "the server exited during a sample call" if status == "crash"
                  else f"no answer within {self.timeout:g} s to a sample call", name)
            return
        if status == "error":
            r.calls.append(CallRecord(name, "sample", "protocol-error", seconds, str(payload.get("message", ""))))
            if not sample.get("expect_error"):
                r.add("error", "behaviour", "sample-failed", f"a sample call failed: {payload.get('message', '')}"[:300],
                      name)
            return
        if payload.get("resultType") == "input_required":
            r.calls.append(CallRecord(name, "sample", "input-required", seconds))
            r.add("info", "behaviour", "input-required", "a sample call asked for more input", name)
            return
        size = self.size(payload)
        outcome = "tool-error" if payload.get("isError") else "success"
        r.calls.append(CallRecord(name, "sample", outcome, seconds, _text_of(payload)[:200], size))
        if payload.get("isError") and not sample.get("expect_error"):
            r.add("error", "behaviour", "sample-failed", f"a sample call returned an error: {_text_of(payload)[:200]}",
                  name)
        if sample.get("expect_error") and not payload.get("isError"):
            r.add("error", "behaviour", "sample-failed", "a sample call that should fail was reported as a success", name)
        if not isinstance(payload.get("content"), list):
            r.add("error", "behaviour", "result-shape", "the result has no content list", name)
        elif len(_blocks(payload)) < len(payload["content"]):
            r.add("error", "behaviour", "result-shape", "the content list has items that are not objects", name)
        else:
            kinds = {str(b.get("type")) for b in payload["content"]}
            if kinds - CONTENT_TYPES:
                r.add("warning", "behaviour", "result-shape", f"unknown content types {sorted(kinds - CONTENT_TYPES)}",
                      name)
        output = tool.get("outputSchema")
        if isinstance(output, dict) and not payload.get("isError"):
            if "structuredContent" not in payload:
                r.add("error", "behaviour", "structured-content",
                      "the tool declares an outputSchema but the result has no structuredContent", name)
            else:
                self.check_output(payload["structuredContent"], output, name)
        if size > result_tokens_warn:
            r.add("warning", "behaviour", "large-result", "the result takes " + r.counter.told(size, " of the agent's context"), name)
        if seconds > 10:
            r.add("warning", "behaviour", "slow", f"the sample call took {seconds:.1f} s", name)
        text = "\n".join([_text_of(payload), *_strings(payload.get("structuredContent"))])
        self.scan_result(text, name, "the result text")

    def check_output(self, content: Any, schema: dict[str, Any], name: str) -> None:
        try:
            problems = validate_apart(content, schema)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OSError) as error:
            self.report.add("warning", "behaviour", "structured-content",
                            f"structuredContent could not be checked against the outputSchema: {error}", name)
            return
        if problems:
            shown = "; ".join(str(p) for p in problems[:3])
            self.report.add("error", "behaviour", "structured-content",
                            f"structuredContent does not match the outputSchema: {shown}", name)


def probe(target: str | list[str] | dict[str, Any] | Transport, *, call: str = "none",
          samples: dict[str, list[dict[str, Any]]] | None = None, lock: dict[str, Any] | None = None,
          timeout: float = 15.0, discover_timeout: float = 5.0, env: dict[str, str] | None = None,
          cwd: str | None = None, headers: dict[str, str] | None = None, result_tokens_warn: int = 10000,
          label: str | None = None, tokens: str | Callable[[str], int] | TokenCounter = ESTIMATE) -> Report:
    """Probe one server. ``target`` is a command (string or list), an http(s) URL, a configuration entry
    or a transport. ``call`` is "none", "safe" (invalid-argument calls to tools that look read-only)
    or "all" (invalid-argument calls to every tool). ``samples`` maps tool names to example calls
    ({"arguments": {...}, "expect_error": false}); these are sent as they are. ``tokens`` is the way to
    count tokens: "estimate", or what ``token_counter`` takes."""
    if call not in ("none", "safe", "all"):
        raise ValueError("call must be none, safe or all")
    counter = token_counter(tokens)
    try:
        transport, name = transport_for(target, env=env, cwd=cwd, headers=headers)
    except (ProtocolError, OSError) as error:
        report = Report(label or str(target), counter=counter)
        report.add("error", "protocol", "connect", f"cannot start or reach the server: {error}")
        return report
    report = Report(label or name, counter=counter)
    client = Client(transport, timeout=timeout, discover_timeout=discover_timeout)
    try:
        _run(client, report, call, samples or {}, lock, timeout, result_tokens_warn)
    finally:
        client.close()
        report.stderr_tail = list(transport.stderr_tail)
        if transport.stray_output:
            stray = max(transport.stray_count, len(transport.stray_output))
            what, rest = (("sent {} in an event stream", "clients may fail to read the stream")
                          if isinstance(transport, HttpTransport) else
                          ("wrote {} to stdout", "stdout must carry only MCP messages, and clients may fail to read the stream"))
            report.add("error", "protocol", "stray-output",
                       f"the server {what.format(counted(stray, 'line'))} that {'is' if stray == 1 else 'are'} "
                       f"not MCP messages (first: {transport.stray_output[0][:80]!r}); {rest}")
        durations: dict[str, list[float]] = {}
        for exchange in client.exchanges:
            durations.setdefault(exchange.method, []).append(exchange.seconds)
        report.timings = {m: statistics.median(v) for m, v in durations.items()}
    return report


def _run(client: Client, report: Report, call: str, samples: dict[str, list[dict[str, Any]]],
         lock: dict[str, Any] | None, timeout: float, result_tokens_warn: int) -> None:
    try:
        session = client.connect()
    except ProtocolError as error:
        report.add("error", "protocol", "connect", f"cannot connect: {error}")
        tail = client.transport.stderr_tail[-3:]
        if tail:
            report.add("info", "protocol", "stderr", "last stderr lines: " + " | ".join(tail))
        return
    report.session = session
    report.connected = True
    if session.mode == "session":
        if session.discover == "no answer":
            report.add("warning", "protocol", "discover-timeout",
                       f"server/discover got no answer within {client.discover_timeout:g} s; clients that speak "
                       "2026-07-28 wait that long before they fall back to initialize")
        if session.version not in (MODERN, *LEGACY):
            report.add("warning", "protocol", "version", f"unknown protocol version {session.version!r}")
        else:
            report.add("info", "protocol", "version",
                       f"speaks {session.version} with the initialize handshake; the newest version is {MODERN}")
    waited = client.discover_timeout if session.discover == "no answer" else 0.0
    if session.connect_seconds - waited > 5:
        report.add("warning", "protocol", "slow-start", f"connecting took {session.connect_seconds - waited:.1f} s")
    if not (session.server_info or {}).get("name"):
        report.add("info", "protocol", "server-info", "the server does not give its name and version")
    if session.instructions:
        report.findings += scan_text(session.instructions, "the server instructions")
    capabilities = session.capabilities or {}
    try:
        tools, report.pages = client.list_all("tools/list", "tools")
        report.tools, cut = readable(tools)
        report.findings += cut
        if "tools" not in capabilities:
            report.add("warning", "protocol", "capabilities", "tools/list works but the tools capability is not declared")
    except ProtocolError as error:
        level = "error" if "tools" in capabilities else "info"
        report.add(level, "protocol", "tools-list", f"tools/list failed: {error}")
    if report.tools:
        try:
            again = readable(client.list_all("tools/list", "tools")[0])[0]
            if sorted(map(tool_hash, again)) != sorted(map(tool_hash, report.tools)):
                report.add("warning", "security", "unstable-definitions",
                           "two tools/list calls in a row returned different definitions")
        except ProtocolError:
            pass
        report.findings += checks.definitions(report.tools, version=session.version, tokens=report.counter)
    for kind, method, key in (("resource", "resources/list", "resources"),
                              ("resource template", "resources/templates/list", "resourceTemplates"),
                              ("prompt", "prompts/list", "prompts")):
        capability = "prompts" if kind == "prompt" else "resources"
        if capability not in capabilities:
            continue
        try:
            items, _ = client.list_all(method, key)
        except ProtocolError as error:
            if kind != "resource template":
                report.add("warning", "protocol", f"{capability}-list",
                           f"the {capability} capability is declared but {method} failed: {error}")
            continue
        if kind == "prompt":
            report.prompts = items
        elif kind == "resource":
            report.resources = items
        report.findings += scan_listing(kind, items)
    for problems in client.list_problems.values():
        for problem in problems:
            report.add("warning", "protocol", "pagination" if "nextCursor" in problem or "pages" in problem else "list-shape",
                       problem)
    slow = [e.seconds for e in client.exchanges if e.method == "tools/list"]
    if slow and statistics.median(slow) > 2:
        report.add("warning", "protocol", "slow-list", f"tools/list takes {statistics.median(slow):.1f} s")
    prober = _Prober(client, report, timeout)
    prober.robustness()
    if call != "none" and not prober.crashed:
        for tool in report.tools:
            if prober.crashed:
                break
            if call == "safe" and not looks_read_only(tool):
                continue
            prober.invalid_calls(tool)
    by_name = {str(t.get("name")): t for t in report.tools}
    for tool_name, examples in samples.items():
        if tool_name not in by_name:
            report.add("warning", "behaviour", "sample-unknown-tool", "a sample is given for a tool the server lacks",
                       tool_name)
            continue
        for example in examples:
            if prober.crashed:
                break
            prober.sample_call(by_name[tool_name], example, result_tokens_warn)
    if lock is not None:
        report.findings += compare_lock(lock, report.tools)


def lint(data: Any, label: str = "tools", *, tokens: str | Callable[[str], int] | TokenCounter = ESTIMATE) -> Report:
    """Check saved tool definitions (a tools/list result, a JSON-RPC reply holding one, or a list). ``tokens`` is the
    way to count tokens, as in ``probe``."""
    if isinstance(data, dict) and "result" in data:
        data = data["result"]
    tools = data.get("tools") if isinstance(data, dict) else data
    if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
        raise ValueError(f"{label} holds no tool definitions; a tools/list result or a list of tools is expected")
    tools, cut = readable(tools)
    report = Report(label, tools=tools, findings=cut, counter=token_counter(tokens))
    report.findings += checks.definitions(report.tools, tokens=report.counter)
    return report


def cross_server(reports: dict[str, Report]) -> None:
    """Report descriptions that talk about tools of other servers in the same configuration, and tools that can be
    taken for a tool of another server."""
    for server, finding in between_servers({server: report.tools for server, report in reports.items()}):
        reports[server].findings.append(finding)
    owners: dict[str, str] = {}
    for server, report in reports.items():
        for tool in report.tools:
            owners.setdefault(str(tool.get("name")), server)
    for server, report in reports.items():
        own = {str(t.get("name")) for t in report.tools}
        others = {name: owner for name, owner in owners.items() if owner != server and name not in own}
        defined = checks.defined_names(report.tools)
        for tool in report.tools:
            description = str(tool.get("description") or "")
            words = set(DISTINCT.findall(description)) | {one or other for one, other in SPOKEN_OF.findall(description)}
            for word in sorted(words):
                if word in others and one_spelling(word) not in defined:
                    report.add("warning", "security", "cross-server-reference",
                               f"the description refers to {word}, a tool of the server {others[word]}",
                               str(tool.get("name")))
