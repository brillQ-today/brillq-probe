"""Probe a live MCP server: connect, read everything an agent reads, send the calls an agent
gets wrong, and report what the agent would run into."""

from __future__ import annotations

import hashlib
import json
import os
import re
import statistics
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import checks
from .checks import Finding, scan_listing, scan_text, tokens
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
from .jsonschema import validate

LOCK_FORMAT = "brillq-probe-lock/1"
AREAS = ("security", "protocol", "tools", "behaviour")
WEIGHTS = {"security": 0.35, "protocol": 0.25, "tools": 0.25, "behaviour": 0.15}
PENALTY = {"error": 25, "warning": 8, "info": 0}
CONTENT_TYPES = {"text", "image", "audio", "resource_link", "resource"}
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

    def add(self, level: str, area: str, code: str, message: str, tool: str = "") -> None:
        self.findings.append(Finding(level, area, code, message, tool))

    @property
    def errors(self) -> int:
        return sum(f.level == "error" for f in self.findings)

    @property
    def warnings(self) -> int:
        return sum(f.level == "warning" for f in self.findings)

    def tool_tokens(self) -> list[tuple[str, int]]:
        return sorted(((str(t.get("name", "")), tokens(t)) for t in self.tools), key=lambda x: -x[1])

    @property
    def definition_tokens(self) -> int:
        return tokens(self.tools) if self.tools else 0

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
            if area == "protocol" and self.session is None and self.connected is False and not found:
                out[area] = None
                continue
            if area in ("tools", "behaviour"):
                scope = names if area == "tools" else called
                per_tool = Counter()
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
                       "errors": self.errors, "warnings": self.warnings,
                       "notes": sum(f.level == "info" for f in self.findings)},
            "definition_tokens": self.definition_tokens,
            "tool_tokens": dict(self.tool_tokens()),
            "timings_ms": {k: round(v * 1000, 1) for k, v in self.timings.items()},
            "calls": [vars(c) | {"seconds": round(c.seconds, 3)} for c in self.calls],
            "findings": [f.to_dict() for f in self.findings],
        }

    def _summary_lines(self) -> list[str]:
        lines = []
        session = self.session
        if session:
            info = session.server_info or {}
            server = " ".join(str(x) for x in (info.get("name"), info.get("version")) if x) or "unnamed server"
            mode = "stateless" if session.mode == "stateless" else "initialize handshake"
            lines.append(f"Server: {server}, protocol {session.version} ({mode}), {len(self.tools)} tools, "
                         f"{len(self.resources)} resources, {len(self.prompts)} prompts")
        if self.tools:
            top = ", ".join(f"{n} {t:,}" for n, t in self.tool_tokens()[:3])
            lines.append(f"Tool definitions: about {self.definition_tokens:,} tokens in every request "
                         f"(largest: {top})")
        scores = self.scores()
        parts = ", ".join(f"{k} {v}" for k, v in scores.items() if v is not None)
        lines.append(f"Score {self.score}/100 ({parts})")
        return lines

    def to_text(self) -> str:
        lines = [f"brillq-probe: {self.target}", *self._summary_lines(), ""]
        order = {"error": 0, "warning": 1, "info": 2}
        for f in sorted(self.findings, key=lambda f: (order[f.level], AREAS.index(f.area), f.tool)):
            lines.append(str(f))
        notes = sum(f.level == "info" for f in self.findings)
        lines += ["", f"{_count(self.errors, 'error')}, {_count(self.warnings, 'warning')}, {_count(notes, 'note')}"]
        return "\n".join(lines)

    def to_markdown(self) -> str:
        lines = [f"## brillq-probe: `{self.target}`", ""]
        lines += [f"- {line}" for line in self._summary_lines()]
        lines += ["", "| Level | Area | Check | Tool | Finding |", "|---|---|---|---|---|"]
        order = {"error": 0, "warning": 1, "info": 2}
        for f in sorted(self.findings, key=lambda f: (order[f.level], AREAS.index(f.area), f.tool)):
            message = f.message.replace("|", "\\|")
            lines.append(f"| {f.level} | {f.area} | {f.code} | {f.tool} | {message} |")
        return "\n".join(lines) + "\n"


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


def load_config(path: str | Path) -> dict[str, dict[str, Any]]:
    """Servers from an MCP client configuration (mcpServers, servers or mcp.servers), with ${VAR} expanded."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    servers = data.get("mcpServers") or data.get("servers") or (data.get("mcp") or {}).get("servers") or {}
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
            return HttpTransport(target["url"], {**(target.get("headers") or {}), **(headers or {})}), target["url"]
        command = [str(target.get("command", "")), *[str(a) for a in target.get("args") or []]]
        return (StdioTransport(command, {**(target.get("env") or {}), **(env or {})}, target.get("cwd") or cwd),
                " ".join(command))
    if isinstance(target, str) and re.match(r"^https?://", target):
        return HttpTransport(target, headers), target
    transport = StdioTransport(target, env, cwd)
    return transport, " ".join(transport.command)


# Probing -------------------------------------------------------------------------------------

def _count(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def tool_hash(tool: dict[str, Any]) -> str:
    keep = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
            if k in tool}
    return hashlib.sha256(json.dumps(keep, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def make_lock(report: Report) -> dict[str, Any]:
    return {
        "format": LOCK_FORMAT,
        "server": (report.session.server_info if report.session else {}),
        "protocol": report.session.version if report.session else "",
        "tools": {str(t.get("name")): {"sha256": tool_hash(t), "description": str(t.get("description") or "")[:120]}
                  for t in report.tools},
    }


def compare_lock(lock: dict[str, Any], tools: list[dict[str, Any]]) -> list[Finding]:
    """Definitions that changed since they were pinned: a changed description is how a trusted tool turns hostile."""
    if lock.get("format") != LOCK_FORMAT:
        return [Finding("error", "security", "lock-format", f"not a {LOCK_FORMAT} file")]
    pinned = lock.get("tools") or {}
    current = {str(t.get("name")): t for t in tools}
    findings = []
    for name, tool in current.items():
        if name not in pinned:
            findings.append(Finding("warning", "security", "new-tool", "not in the lock file; review it before use", name))
        elif pinned[name].get("sha256") != tool_hash(tool):
            findings.append(Finding("error", "security", "changed-tool",
                                    "the definition changed since it was pinned; review the change before use", name))
    for name in pinned:
        if name not in current:
            findings.append(Finding("info", "security", "removed-tool", "pinned but no longer offered", name))
    return findings


def _text_of(result: dict[str, Any]) -> str:
    parts = []
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(str(block.get("text", "")))
    return "\n".join(parts)


def _synthetic(schema: Any) -> Any:
    if not isinstance(schema, dict):
        return "probe"
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return schema["enum"][0]
    kind = schema.get("type")
    kind = next((k for k in kind if k != "null"), "string") if isinstance(kind, list) else kind
    if kind == "integer":
        return int(schema.get("minimum", 1))
    if kind == "number":
        return float(schema.get("minimum", 1))
    if kind == "boolean":
        return False
    if kind == "array":
        return []
    if kind == "object":
        props = schema.get("properties") or {}
        return {name: _synthetic(props.get(name)) for name in schema.get("required") or [] if name in props}
    return "probe"


def _wrong_value(schema: dict[str, Any]) -> Any:
    kind = schema.get("type")
    kind = next((k for k in kind if k != "null"), None) if isinstance(kind, list) else kind
    return {"string": 12345, "integer": "not a number", "number": "not a number", "boolean": "maybe",
            "array": "not a list", "object": "not an object"}.get(kind or "")


def looks_read_only(tool: dict[str, Any]) -> bool:
    annotations = tool.get("annotations") or {}
    name = str(tool.get("name", ""))
    if annotations.get("destructiveHint") is True or checks.DESTRUCTIVE.search(name):
        return False
    if annotations.get("readOnlyHint") is not None:
        return annotations["readOnlyHint"] is True
    return bool(checks.READ_STYLE.match(name)) and not checks.WRITE.search(name)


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
            if not self.client.transport.alive() or "exited" in str(error) or "closed" in str(error):
                self.crashed = True
                return "crash", str(error)
            return "error", {"code": None, "message": str(error)}
        if "error" in reply:
            return "error", reply.get("error") or {}
        return "result", reply.get("result") or {}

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
            r.calls.append(CallRecord(name, kind, "success", seconds, _text_of(payload)[:200], tokens(payload)))
            r.add("warning", "behaviour", "accepts-invalid-input", f"a call with {label} was reported as a success",
                  name)
            return
        else:
            text = _text_of(payload)
            r.calls.append(CallRecord(name, kind, "tool-error", seconds, text[:200], tokens(payload)))
        if not text.strip():
            r.add("warning", "behaviour", "empty-error", f"the error for {label} has no message", name)
        elif names and not any(n.lower() in text.lower() for n in names):
            r.add("warning", "behaviour", "vague-error",
                  f"the error for {label} does not name the parameter ({', '.join(names[:3])}), so the agent "
                  "has to guess what to fix", name)

    def invalid_calls(self, tool: dict[str, Any]) -> None:
        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
        props = schema.get("properties") or {}
        required = [n for n in schema.get("required") or [] if isinstance(n, str)]
        if required:
            self.judge_invalid(tool, "missing-arguments", {}, required)
        candidates = [n for n in (required or list(props)) if isinstance(props.get(n), dict)
                      and _wrong_value(props[n]) is not None]
        if candidates and not self.crashed:
            target = candidates[0]
            arguments = {n: _synthetic(props.get(n)) for n in required if n in props}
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
        size = tokens(payload)
        outcome = "tool-error" if payload.get("isError") else "success"
        r.calls.append(CallRecord(name, "sample", outcome, seconds, _text_of(payload)[:200], size))
        if payload.get("isError") and not sample.get("expect_error"):
            r.add("error", "behaviour", "sample-failed", f"a sample call returned an error: {_text_of(payload)[:200]}",
                  name)
        if not isinstance(payload.get("content"), list):
            r.add("error", "behaviour", "result-shape", "the result has no content list", name)
        else:
            kinds = {str(b.get("type")) for b in payload["content"] if isinstance(b, dict)}
            if kinds - CONTENT_TYPES:
                r.add("warning", "behaviour", "result-shape", f"unknown content types {sorted(kinds - CONTENT_TYPES)}",
                      name)
        output = tool.get("outputSchema")
        if isinstance(output, dict) and not payload.get("isError"):
            if "structuredContent" not in payload:
                r.add("error", "behaviour", "structured-content",
                      "the tool declares an outputSchema but the result has no structuredContent", name)
            else:
                problems = validate(payload["structuredContent"], output)
                if problems:
                    shown = "; ".join(str(p) for p in problems[:3])
                    r.add("error", "behaviour", "structured-content",
                          f"structuredContent does not match the outputSchema: {shown}", name)
        if size > result_tokens_warn:
            r.add("warning", "behaviour", "large-result",
                  f"the result takes about {size:,} tokens of the agent's context", name)
        if seconds > 10:
            r.add("warning", "behaviour", "slow", f"the sample call took {seconds:.1f} s", name)
        for finding in scan_text(_text_of(payload), "the result", name):
            finding.message = finding.message.replace("the result", "the result text", 1)
            r.findings.append(finding)


def probe(target: str | list[str] | dict[str, Any] | Transport, *, call: str = "none",
          samples: dict[str, list[dict[str, Any]]] | None = None, lock: dict[str, Any] | None = None,
          timeout: float = 15.0, discover_timeout: float = 5.0, env: dict[str, str] | None = None,
          cwd: str | None = None, headers: dict[str, str] | None = None, result_tokens_warn: int = 10000,
          label: str | None = None) -> Report:
    """Probe one server. ``target`` is a command (string or list), an http(s) URL, a configuration entry
    or a transport. ``call`` is "none", "safe" (invalid-argument calls to tools that look read-only)
    or "all" (invalid-argument calls to every tool). ``samples`` maps tool names to example calls
    ({"arguments": {...}, "expect_error": false}); these are sent as they are."""
    if call not in ("none", "safe", "all"):
        raise ValueError("call must be none, safe or all")
    try:
        transport, name = transport_for(target, env=env, cwd=cwd, headers=headers)
    except (ProtocolError, OSError) as error:
        report = Report(label or str(target))
        report.add("error", "protocol", "connect", f"cannot start or reach the server: {error}")
        return report
    report = Report(label or name)
    client = Client(transport, timeout=timeout, discover_timeout=discover_timeout)
    try:
        _run(client, report, call, samples or {}, lock, timeout, result_tokens_warn)
    finally:
        client.close()
        report.stderr_tail = list(transport.stderr_tail)
        if transport.stray_output:
            stray = len(transport.stray_output)
            report.add("error", "protocol", "stray-output",
                       f"the server wrote {_count(stray, 'line')} to stdout that {'is' if stray == 1 else 'are'} "
                       f"not MCP messages (first: {transport.stray_output[0][:80]!r}); stdout must carry only "
                       "MCP messages, and clients may fail to read the stream")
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
        report.tools, report.pages = client.list_all("tools/list", "tools")
        if "tools" not in capabilities:
            report.add("warning", "protocol", "capabilities", "tools/list works but the tools capability is not declared")
    except ProtocolError as error:
        level = "error" if "tools" in capabilities else "info"
        report.add(level, "protocol", "tools-list", f"tools/list failed: {error}")
    if report.tools:
        try:
            again, _ = client.list_all("tools/list", "tools")
            if sorted(map(tool_hash, again)) != sorted(map(tool_hash, report.tools)):
                report.add("warning", "security", "unstable-definitions",
                           "two tools/list calls in a row returned different definitions")
        except ProtocolError:
            pass
        report.findings += checks.definitions(report.tools)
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


def lint(data: Any, label: str = "tools") -> Report:
    """Check saved tool definitions (a tools/list result, a JSON-RPC reply holding one, or a list)."""
    if isinstance(data, dict) and "result" in data:
        data = data["result"]
    tools = data.get("tools") if isinstance(data, dict) else data
    report = Report(label, tools=[t for t in tools or [] if isinstance(t, dict)])
    report.findings += checks.definitions(report.tools)
    return report


def cross_server(reports: dict[str, Report]) -> None:
    """Report descriptions that talk about tools of other servers in the same configuration."""
    owners: dict[str, str] = {}
    for server, report in reports.items():
        for tool in report.tools:
            owners.setdefault(str(tool.get("name")), server)
    for server, report in reports.items():
        own = {str(t.get("name")) for t in report.tools}
        others = {name: owner for name, owner in owners.items() if owner != server and name not in own}
        params = {p for t in report.tools for p in ((t.get("inputSchema") or {}).get("properties") or {})}
        for tool in report.tools:
            description = str(tool.get("description") or "")
            words = set(DISTINCT.findall(description)) | set(re.findall(r"`([^`\s]+)`", description))
            for word in sorted(words):
                if word in others and word not in params:
                    report.add("warning", "security", "cross-server-reference",
                               f"the description refers to {word}, a tool of the server {others[word]}",
                               str(tool.get("name")))
