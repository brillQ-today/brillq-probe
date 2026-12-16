"""A small MCP client for stdio and Streamable HTTP servers.

It speaks the stateless protocol of 2026-07-28 (``server/discover`` and per-request ``_meta``)
and falls back to the ``initialize`` handshake of earlier versions, as the specification
describes for clients that support both."""

from __future__ import annotations

import base64
import json
import os
import queue
import shlex
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

MODERN = "2026-07-28"
LEGACY = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
UNSUPPORTED_PROTOCOL_VERSION = -32022
CLIENT_INFO = {"name": "brillq-probe", "version": "0.1.0"}


class ProtocolError(Exception):
    def __init__(self, message: str, code: int | None = None, data: Any = None, *, timeout: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.data = data
        self.timeout = timeout


@dataclass
class Exchange:
    method: str
    seconds: float
    ok: bool
    error_code: int | None = None


@dataclass
class Session:
    mode: str = ""  # "stateless" (2026-07-28) or "session" (initialize)
    version: str = ""
    server_info: dict[str, Any] = field(default_factory=dict)
    capabilities: dict[str, Any] = field(default_factory=dict)
    instructions: str | None = None
    supported_versions: list[str] = field(default_factory=list)
    discover: str = ""  # how the server answered server/discover
    connect_seconds: float = 0.0


class Transport:
    def __init__(self) -> None:
        self.stray_output: list[str] = []
        self.stderr_tail: list[str] = []
        self.version: str | None = None

    def request(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        raise NotImplementedError

    def notify(self, message: dict[str, Any]) -> None:
        raise NotImplementedError

    def alive(self) -> bool:
        return True

    def close(self) -> None:
        return None


class StdioTransport(Transport):
    """Runs the server as a child process; one JSON-RPC message per line on stdin and stdout."""

    def __init__(self, command: str | list[str], env: dict[str, str] | None = None, cwd: str | None = None) -> None:
        super().__init__()
        args = shlex.split(command) if isinstance(command, str) else list(command)
        self.command = args
        self.process = subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, **(env or {})}, cwd=cwd, text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
        self.messages: queue.Queue[dict[str, Any] | None] = queue.Queue()
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            text = line.strip()
            if not text:
                continue
            try:
                message = json.loads(text)
            except ValueError:
                self.stray_output.append(text[:200])
                continue
            if isinstance(message, dict) and message.get("jsonrpc") == "2.0":
                self.messages.put(message)
            else:
                self.stray_output.append(text[:200])
        self.messages.put(None)

    def _read_stderr(self) -> None:
        assert self.process.stderr is not None
        for line in self.process.stderr:
            self.stderr_tail = [*self.stderr_tail, line.rstrip()[:300]][-20:]

    def _send(self, message: dict[str, Any]) -> None:
        if self.process.poll() is not None or self.process.stdin is None:
            raise ProtocolError(f"the server process has exited (code {self.process.poll()})")
        try:
            self.process.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as error:
            raise ProtocolError(f"cannot write to the server: {error}") from error

    def request(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        self._send(message)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProtocolError(f"no answer to {message['method']} within {timeout:g} s", timeout=True)
            try:
                reply = self.messages.get(timeout=remaining)
            except queue.Empty:
                continue
            if reply is None:
                self.messages.put(None)
                raise ProtocolError(f"the server closed its output (exit code {self.process.poll()})")
            if reply.get("id") == message["id"] and ("result" in reply or "error" in reply):
                return reply
            if "method" in reply and "id" in reply:  # a request from the server, which the probe does not serve
                self._send({"jsonrpc": "2.0", "id": reply["id"],
                            "error": {"code": -32601, "message": "not supported by brillq-probe"}})

    def notify(self, message: dict[str, Any]) -> None:
        self._send(message)

    def alive(self) -> bool:
        return self.process.poll() is None

    def close(self) -> None:
        if self.process.poll() is None:
            try:
                if self.process.stdin:
                    self.process.stdin.close()
                self.process.wait(timeout=3)
            except (subprocess.TimeoutExpired, OSError):
                self.process.kill()
                self.process.wait(timeout=3)
        for stream in (self.process.stdout, self.process.stderr):
            if stream:
                stream.close()


def header_value(value: str) -> str:
    """Plain ASCII when safe, otherwise the Base64 sentinel form used by MCP request headers."""
    if value and value == value.strip() and all(0x20 <= ord(c) <= 0x7E or c == "\t" for c in value):
        return value
    return "=?base64?" + base64.b64encode(value.encode("utf-8")).decode("ascii") + "?="


class HttpTransport(Transport):
    """Streamable HTTP: each message is a POST; the answer is JSON or a stream of server-sent events."""

    def __init__(self, url: str, headers: dict[str, str] | None = None) -> None:
        super().__init__()
        self.url = url
        self.headers = dict(headers or {})
        self.session_id: str | None = None

    def _post(self, message: dict[str, Any], timeout: float) -> tuple[int, str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **self.headers}
        meta_version = ((message.get("params") or {}).get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion")
        version = meta_version or self.version
        if version:
            headers["MCP-Protocol-Version"] = version
        if meta_version:
            headers["Mcp-Method"] = message["method"]
            name = (message.get("params") or {}).get("name") or (message.get("params") or {}).get("uri")
            if isinstance(name, str) and message["method"] in ("tools/call", "resources/read", "prompts/get"):
                headers["Mcp-Name"] = header_value(name)
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        request = urllib.request.Request(self.url, json.dumps(message).encode("utf-8"), headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if response.headers.get("Mcp-Session-Id"):
                    self.session_id = response.headers["Mcp-Session-Id"]
                return response.status, response.headers.get("Content-Type", ""), response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            return error.code, error.headers.get("Content-Type", ""), error.read().decode("utf-8", "replace")
        except TimeoutError as error:
            raise ProtocolError(f"no answer to {message['method']} within {timeout:g} s", timeout=True) from error
        except (urllib.error.URLError, OSError) as error:
            raise ProtocolError(f"HTTP request failed: {error}") from error

    def request(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        status, kind, body = self._post(message, timeout)
        candidates: list[Any] = []
        if "text/event-stream" in kind:
            for block in body.replace("\r\n", "\n").split("\n\n"):
                data = "\n".join(line[5:].lstrip() for line in block.splitlines() if line.startswith("data:"))
                if data:
                    try:
                        candidates.append(json.loads(data))
                    except ValueError:
                        self.stray_output.append(data[:200])
        else:
            try:
                candidates.append(json.loads(body))
            except ValueError as error:
                raise ProtocolError(f"HTTP {status}: the answer is not JSON") from error
        for item in candidates:
            if isinstance(item, dict) and item.get("id") == message["id"]:
                return item
        raise ProtocolError(f"HTTP {status}: no answer to {message['method']}")

    def notify(self, message: dict[str, Any]) -> None:
        self._post(message, 10)


class Client:
    """Connects with the newest protocol the server supports and records every exchange."""

    def __init__(self, transport: Transport, timeout: float = 15.0, discover_timeout: float = 5.0) -> None:
        self.transport = transport
        self.timeout = timeout
        self.discover_timeout = discover_timeout
        self.session = Session()
        self.exchanges: list[Exchange] = []
        self._next = 0

    def _meta(self) -> dict[str, Any]:
        return {"io.modelcontextprotocol/protocolVersion": MODERN,
                "io.modelcontextprotocol/clientInfo": CLIENT_INFO,
                "io.modelcontextprotocol/clientCapabilities": {}}

    def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float | None = None,
             raw: bool = False) -> Any:
        """Send one request. With ``raw`` the whole JSON-RPC reply is returned, errors included."""
        self._next += 1
        params = dict(params or {})
        if self.session.mode == "stateless" or method == "server/discover":
            params["_meta"] = {**params.get("_meta", {}), **self._meta()}
        message = {"jsonrpc": "2.0", "id": self._next, "method": method, "params": params}
        started = time.monotonic()
        try:
            reply = self.transport.request(message, timeout or self.timeout)
        except ProtocolError:
            self.exchanges.append(Exchange(method, time.monotonic() - started, False))
            raise
        elapsed = time.monotonic() - started
        if "error" in reply:
            error = reply.get("error") or {}
            self.exchanges.append(Exchange(method, elapsed, False, error.get("code")))
            if raw:
                return reply
            raise ProtocolError(str(error.get("message", "error")), error.get("code"), error.get("data"))
        self.exchanges.append(Exchange(method, elapsed, True))
        return reply if raw else reply.get("result")

    def _initialize(self, version: str) -> None:
        result = self.call("initialize", {"protocolVersion": version, "capabilities": {}, "clientInfo": CLIENT_INFO})
        self.session.mode = "session"
        self.session.version = str(result.get("protocolVersion", ""))
        self.session.server_info = result.get("serverInfo") or {}
        self.session.capabilities = result.get("capabilities") or {}
        self.session.instructions = result.get("instructions")
        self.transport.version = self.session.version
        self.transport.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def connect(self) -> Session:
        started = time.monotonic()
        try:
            reply = self.call("server/discover", timeout=self.discover_timeout, raw=True)
        except ProtocolError as error:
            reply = None
            self.session.discover = "no answer" if error.timeout else f"failed: {error}"
            if not error.timeout and not self.transport.alive():
                raise
        if reply is not None and "result" in reply:
            result = reply["result"] or {}
            versions = [str(v) for v in result.get("supportedVersions") or []]
            self.session.supported_versions = versions
            self.session.discover = "answered"
            if MODERN in versions:
                self.session.mode = "stateless"
                self.session.version = MODERN
                self.session.server_info = (result.get("_meta") or {}).get("io.modelcontextprotocol/serverInfo") or {}
                self.session.capabilities = result.get("capabilities") or {}
                self.session.instructions = result.get("instructions")
                self.transport.version = MODERN
            else:
                common = [v for v in LEGACY if v in versions]
                if not common:
                    raise ProtocolError(f"no common protocol version; the server supports {', '.join(versions) or 'none'}")
                self._initialize(common[0])
        elif reply is not None and (reply.get("error") or {}).get("code") == UNSUPPORTED_PROTOCOL_VERSION:
            data = (reply.get("error") or {}).get("data") or {}
            versions = [str(v) for v in data.get("supported") or []]
            self.session.supported_versions = versions
            self.session.discover = "unsupported version"
            common = [v for v in LEGACY if v in versions]
            if not common:
                raise ProtocolError(f"no common protocol version; the server supports {', '.join(versions) or 'none'}")
            self._initialize(common[0])
        else:
            if reply is not None:
                self.session.discover = f"error {(reply.get('error') or {}).get('code')}"
            self._initialize(LEGACY[0])
        self.session.connect_seconds = time.monotonic() - started
        return self.session

    def list_all(self, method: str, key: str, max_pages: int = 50) -> tuple[list[dict[str, Any]], int]:
        """All items of a paginated list and the number of pages read."""
        items: list[dict[str, Any]] = []
        cursor = None
        pages = 0
        seen_cursors: set[str] = set()
        while pages < max_pages:
            result = self.call(method, {"cursor": cursor} if cursor else {})
            pages += 1
            items.extend(x for x in (result.get(key) or []) if isinstance(x, dict))
            cursor = result.get("nextCursor")
            if not cursor or cursor in seen_cursors:
                break
            seen_cursors.add(cursor)
        return items, pages

    def close(self) -> None:
        self.transport.close()
