"""A small MCP client for stdio and Streamable HTTP servers.

It speaks the stateless protocol of 2026-07-28 (``server/discover`` and per-request ``_meta``)
and falls back to the ``initialize`` handshake of earlier versions, as the specification
describes for clients that support both."""

from __future__ import annotations

import base64
import contextlib
import json
import os
import queue
import shlex
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import IO, Any

MODERN = "2026-07-28"
LEGACY = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
UNSUPPORTED_PROTOCOL_VERSION = -32022
CLIENT_INFO = {"name": "brillq-probe", "version": "0.1.0"}
MAX_MESSAGE = 64 * 1024 * 1024  # bytes of one message
MAX_STRAY = 100


class ProtocolError(Exception):
    def __init__(self, message: str, code: int | None = None, data: Any = None, *, timeout: bool = False,
                 closed: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.data = data
        self.timeout = timeout
        self.closed = closed  # the server ended or closed the connection, so no further request can work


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
        self.stray_output: list[str] = []  # the first MAX_STRAY pieces of output that are not MCP messages
        self.stray_count = 0
        self.stderr_tail: list[str] = []
        self.version: str | None = None

    def stray(self, text: str) -> None:
        self.stray_count += 1
        if len(self.stray_output) < MAX_STRAY:
            self.stray_output.append(text[:200])

    def request(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        raise NotImplementedError

    def notify(self, message: dict[str, Any]) -> None:
        raise NotImplementedError

    def alive(self) -> bool:
        return True

    def close(self) -> None:
        return None


def _is_answer(item: Any, rid: Any) -> bool:
    return isinstance(item, dict) and item.get("id") == rid and ("result" in item or "error" in item)


def _is_request(item: Any) -> bool:
    return isinstance(item, dict) and "method" in item and item.get("id") is not None


def _answer_server(item: dict[str, Any]) -> dict[str, Any]:
    """The reply to a request from the server: a ping is answered, everything else is refused."""
    if item["method"] == "ping":
        return {"jsonrpc": "2.0", "id": item["id"], "result": {}}
    return {"jsonrpc": "2.0", "id": item["id"],
            "error": {"code": -32601, "message": "not supported by brillq-probe"}}


def _lines(stream: IO[bytes]) -> Iterator[tuple[bytes, bool]]:
    """Lines of an unbuffered stream as (line, complete). A line above MAX_MESSAGE bytes comes back
    as its beginning, with False, so that endless output cannot fill the memory."""
    pieces: list[bytes] = []
    size = 0
    while chunk := stream.read(65536):
        *ended, rest = chunk.split(b"\n")
        for part in ended:
            whole = size + len(part) <= MAX_MESSAGE
            yield b"".join([*pieces, part]) if whole else pieces[0], whole
            pieces, size = [], 0
        size += len(rest)
        if size <= MAX_MESSAGE:
            pieces.append(rest)
        else:
            pieces = [(pieces[0] if pieces else rest)[:300]]
    if size:
        yield b"".join(pieces), size <= MAX_MESSAGE


def _find_program(command: list[str], path: str | None) -> list[str]:
    """On Windows, programs such as npx are .cmd files, which only a PATH lookup finds."""
    return [shutil.which(command[0], path=path) or command[0], *command[1:]]


class StdioTransport(Transport):
    """Runs the server as a child process; one JSON-RPC message per line on stdin and stdout.

    ``close`` ends the server the way the specification asks: close its input, wait ``grace``
    seconds, then terminate it, then kill it, together with the processes it started."""

    grace = 3.0

    def __init__(self, command: str | list[str], env: dict[str, str] | None = None, cwd: str | None = None) -> None:
        super().__init__()
        windows = os.name == "nt"
        args = shlex.split(command, posix=not windows) if isinstance(command, str) else list(command)
        if windows and isinstance(command, str):
            args = [a[1:-1] if len(a) > 1 and a[0] == a[-1] == '"' else a for a in args]
        if not args or not args[0]:
            raise ProtocolError("no command to start the server is given")
        self.command = args
        environment = {**os.environ, **{str(k): _env_text(v) for k, v in (env or {}).items()}}
        self.process = subprocess.Popen(
            _find_program(args, environment.get("PATH")) if windows else args,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=environment, cwd=cwd, bufsize=0, start_new_session=not windows,
        )
        self.messages: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._outgoing: queue.Queue[bytes | None] = queue.Queue()
        self._write_error = ""
        self._closed = False
        self._threads = [threading.Thread(target=run, daemon=True)
                         for run in (self._read_stdout, self._read_stderr, self._write_stdin)]
        for thread in self._threads:
            thread.start()

    def _read_stdout(self) -> None:
        assert self.process.stdout is not None
        with self.process.stdout as stream, contextlib.suppress(OSError, ValueError):
            for line, complete in _lines(stream):
                text = line.decode("utf-8", "replace").strip()
                if not text:
                    continue
                try:
                    message = json.loads(text) if complete else None
                except (ValueError, RecursionError):
                    message = None
                if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                    self.stray(text)
                elif "id" in message:  # notifications are of no use to the probe
                    self.messages.put(message)
        self.messages.put(None)

    def _read_stderr(self) -> None:
        assert self.process.stderr is not None
        with self.process.stderr as stream, contextlib.suppress(OSError, ValueError):
            for line, _ in _lines(stream):
                self.stderr_tail = [*self.stderr_tail, line[:1200].decode("utf-8", "replace").rstrip()[:300]][-20:]

    def _write_stdin(self) -> None:
        """Writing in a thread of its own keeps the time limit when the server does not read its input."""
        assert self.process.stdin is not None
        try:
            with self.process.stdin as stream:
                while (data := self._outgoing.get()) is not None:
                    view = memoryview(data)
                    while view:
                        view = view[stream.write(view):]
        except (OSError, ValueError) as error:
            self._write_error = str(error)
            self.messages.put(None)

    def _send(self, message: dict[str, Any]) -> None:
        if self.process.poll() is not None:
            self._threads[1].join(timeout=0.5)  # the last lines of stderr, which say why
            raise ProtocolError(f"the server process has exited (code {self.process.poll()})", closed=True)
        try:
            data = json.dumps(message, ensure_ascii=False).encode("utf-8")
        except UnicodeEncodeError:  # half of a surrogate pair, which only an escape can carry
            data = json.dumps(message).encode("ascii")
        self._outgoing.put(data + b"\n")

    def _ended(self) -> ProtocolError:
        """Why there are no more messages. The last lines of stderr are read before this returns."""
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.process.wait(timeout=0.5)
            self._threads[1].join(timeout=0.5)
        code = self.process.poll()
        if code is None and self._write_error:
            return ProtocolError(f"cannot write to the server: {self._write_error}", closed=True)
        return ProtocolError("the server closed its output " +
                             (f"(exit code {code})" if code is not None else "but is still running"), closed=True)

    def request(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        self._send(message)
        deadline = time.monotonic() + timeout
        while True:
            try:
                reply = self.messages.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise ProtocolError(f"no answer to {message['method']} within {timeout:g} s", timeout=True) from None
            if reply is None:
                self.messages.put(None)
                raise self._ended()
            if _is_answer(reply, message["id"]):
                return reply
            if _is_request(reply):
                self._send(_answer_server(reply))
            if time.monotonic() > deadline:
                raise ProtocolError(f"no answer to {message['method']} within {timeout:g} s", timeout=True)

    def notify(self, message: dict[str, Any]) -> None:
        self._send(message)

    def alive(self) -> bool:
        return self.process.poll() is None

    def _stop(self, *, force: bool) -> None:
        """Signal the server and everything it started that is still in its process group."""
        if os.name == "nt":
            if self.process.poll() is None:
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.process.pid)],
                                   capture_output=True, timeout=10, check=False)
                self.process.kill()
        else:
            with contextlib.suppress(OSError):
                os.killpg(self.process.pid, signal.SIGKILL if force else signal.SIGTERM)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._outgoing.put(None)
        for force in (False, True):
            try:
                self.process.wait(timeout=self.grace)
                break
            except subprocess.TimeoutExpired:
                self._stop(force=force)
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.process.wait(timeout=self.grace)
        self._stop(force=True)
        for thread in self._threads:
            thread.join(timeout=1)


def _env_text(value: Any) -> str:
    """Configuration files also hold numbers and booleans where a process environment has only text."""
    return value if isinstance(value, str) else json.dumps(value)


def header_value(value: str) -> str:
    """Plain ASCII when safe, otherwise the Base64 sentinel form used by MCP request headers."""
    if value and value == value.strip() and all(0x20 <= ord(c) <= 0x7E or c == "\t" for c in value):
        return value
    return "=?base64?" + base64.b64encode(value.encode("utf-8", "replace")).decode("ascii") + "?="


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would repeat the request as a GET and hand the Authorization header to any host."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or {"http": 80, "https": 443}.get(parts.scheme)


def _chunks(response: Any) -> Iterator[bytes]:
    while chunk := response.read1(65536):
        yield chunk


def _events(chunks: Iterable[bytes]) -> Iterator[str]:
    """The data of each server-sent event, as soon as the event is complete."""
    pieces: list[bytes] = []
    data: list[bytes] = []
    size = 0
    after_cr = False
    for chunk in chunks:
        if after_cr and chunk.startswith(b"\n"):
            chunk = chunk[1:]
        after_cr = chunk.endswith(b"\r") or (after_cr and not chunk)
        *ended, rest = chunk.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
        for part in ended:
            line = b"".join([*pieces, part])
            pieces = []
            if line.startswith(b"data:"):
                data.append(line[5:].removeprefix(b" "))
            elif not line:
                if data:
                    yield b"\n".join(data).decode("utf-8", "replace")
                data, size = [], 0
        pieces.append(rest)
        size += len(chunk)
        if size > MAX_MESSAGE:
            raise ProtocolError(f"a message is larger than {MAX_MESSAGE >> 20} MB")
    last = b"".join(pieces)
    if last.startswith(b"data:"):
        data.append(last[5:].removeprefix(b" "))
    if data:
        yield b"\n".join(data).decode("utf-8", "replace")


class HttpTransport(Transport):
    """Streamable HTTP: each message is a POST; the answer is JSON or a stream of server-sent events."""

    def __init__(self, url: str, headers: dict[str, str] | None = None) -> None:
        super().__init__()
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            raise ProtocolError(f"not an http or https address: {url}")
        self.url = url
        self.headers = dict(headers or {})
        self.session_id: str | None = None
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _request(self, message: dict[str, Any] | None) -> urllib.request.Request:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **self.headers}
        params = (message or {}).get("params") or {}
        meta_version = (params.get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion")
        version = meta_version or self.version
        if version:
            headers["MCP-Protocol-Version"] = version
        if message and meta_version:
            headers["Mcp-Method"] = message["method"]
            name = params.get("name") or params.get("uri")
            if isinstance(name, str) and message["method"] in ("tools/call", "resources/read", "prompts/get"):
                headers["Mcp-Name"] = header_value(name)
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if message is None:
            return urllib.request.Request(self.url, None, headers, method="DELETE")
        return urllib.request.Request(self.url, json.dumps(message).encode("utf-8"), headers, method="POST")

    def _open(self, message: dict[str, Any] | None, timeout: float) -> Any:
        """The response, whatever its status. A redirect is followed only within the same origin and
        only when it keeps the method, so that no other host receives the headers."""
        for _ in range(4):
            try:
                return self._opener.open(self._request(message), timeout=timeout)
            except urllib.error.HTTPError as error:
                target = error.headers.get("Location")
                if error.code not in (301, 302, 303, 307, 308) or not target:
                    return error
                error.close()
                target = urllib.parse.urljoin(self.url, target)
                if error.code not in (307, 308) or _origin(target) != _origin(self.url):
                    raise ProtocolError(f"HTTP {error.code}: the server redirects to {target}; "
                                        "give the final address") from None
                self.url = target
        raise ProtocolError("the server keeps redirecting")

    def _exchange(self, message: dict[str, Any] | None, timeout: float, out: queue.Queue[tuple[str, Any]],
                  done: threading.Event) -> None:
        """Send one message and put what comes back on ``out``: ("message", ...) for each JSON value,
        then ("end", status) or ("failed", error)."""
        try:
            with self._open(message, timeout) as response:
                status = response.status
                if response.headers.get("Mcp-Session-Id"):
                    self.session_id = response.headers["Mcp-Session-Id"]
                if message is None or "method" not in message or "id" not in message:
                    out.put(("end", status))
                    return
                if "text/event-stream" in response.headers.get("Content-Type", ""):
                    for data in _events(_chunks(response)):
                        try:
                            out.put(("message", json.loads(data)))
                        except (ValueError, RecursionError):
                            self.stray(data)
                        if done.is_set():
                            return
                else:
                    body = bytearray()
                    for chunk in _chunks(response):
                        body += chunk
                        if len(body) > MAX_MESSAGE:
                            raise ProtocolError(f"the answer is larger than {MAX_MESSAGE >> 20} MB")
                        if done.is_set():
                            return
                    try:
                        out.put(("message", json.loads(body.decode("utf-8", "replace"))))
                    except (ValueError, RecursionError):
                        raise ProtocolError(f"HTTP {status}: the answer is not JSON") from None
                out.put(("end", status))
        except Exception as error:  # everything the network, the HTTP library or the server can cause
            out.put(("failed", error))

    def _start(self, message: dict[str, Any] | None,
               timeout: float) -> tuple[queue.Queue[tuple[str, Any]], threading.Event]:
        out: queue.Queue[tuple[str, Any]] = queue.Queue()
        done = threading.Event()
        threading.Thread(target=self._exchange, args=(message, timeout, out, done), daemon=True).start()
        return out, done

    def _next(self, out: queue.Queue[tuple[str, Any]], method: str, timeout: float, deadline: float) -> tuple[str, Any]:
        late = f"no answer to {method} within {timeout:g} s"
        try:
            kind, value = out.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty:
            raise ProtocolError(late, timeout=True) from None
        if kind == "failed":
            if isinstance(value, ProtocolError):
                raise value
            if isinstance(value, TimeoutError) or isinstance(getattr(value, "reason", None), TimeoutError):
                raise ProtocolError(late, timeout=True) from value
            raise ProtocolError(f"HTTP request failed: {value}") from value
        return kind, value

    def request(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        out, done = self._start(message, timeout)
        deadline = time.monotonic() + timeout
        method = message["method"]
        unaddressed: dict[str, Any] | None = None
        try:
            while True:
                kind, value = self._next(out, method, timeout, deadline)
                if kind == "end":
                    if unaddressed is not None:
                        return {**unaddressed, "id": message["id"]}
                    raise ProtocolError(f"HTTP {value}: no answer to {method}")
                for item in value if isinstance(value, list) else [value]:
                    if _is_answer(item, message["id"]):
                        return dict(item)
                    if _is_request(item):
                        self._start(_answer_server(item), timeout)
                    elif isinstance(item, dict) and item.get("error") and item.get("id") is None:
                        unaddressed = item  # servers refuse a whole HTTP request with an error without an id
        finally:
            done.set()

    def notify(self, message: dict[str, Any]) -> None:
        out, _ = self._start(message, 10)
        self._next(out, message["method"], 10, time.monotonic() + 10)

    def close(self) -> None:
        """End the session on the server, as the specification asks of clients that are done with it."""
        if self.session_id:
            with contextlib.suppress(ProtocolError):
                out, _ = self._start(None, 2)
                self._next(out, "DELETE", 2, time.monotonic() + 2)
            self.session_id = None


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


class Client:
    """Connects with the newest protocol the server supports and records every exchange."""

    def __init__(self, transport: Transport, timeout: float = 15.0, discover_timeout: float = 5.0) -> None:
        self.transport = transport
        self.timeout = timeout
        self.discover_timeout = discover_timeout
        self.session = Session()
        self.exchanges: list[Exchange] = []
        self.list_problems: dict[str, list[str]] = {}  # what was wrong with the answers to each list method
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
        if reply.get("error") is not None or "result" not in reply:
            error = reply.get("error")
            error = error if isinstance(error, dict) else {"code": None, "message": str(error or "an empty error")}
            code = error.get("code") if isinstance(error.get("code"), int) else None
            self.exchanges.append(Exchange(method, elapsed, False, code))
            if raw:
                return {**reply, "error": error}
            raise ProtocolError(str(error.get("message", "error")), code, error.get("data"))
        self.exchanges.append(Exchange(method, elapsed, True))
        if raw:
            return {key: value for key, value in reply.items() if key != "error"}
        if not isinstance(reply["result"], dict):
            raise ProtocolError(f"the result of {method} is not an object")
        return reply["result"]

    def _initialize(self, version: str) -> None:
        result = self.call("initialize", {"protocolVersion": version, "capabilities": {}, "clientInfo": CLIENT_INFO})
        self.session.mode = "session"
        self.session.version = str(result.get("protocolVersion", ""))
        self.session.server_info = _object(result.get("serverInfo"))
        self._describe(result)
        self.transport.version = self.session.version
        self.transport.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _describe(self, result: dict[str, Any]) -> None:
        self.session.capabilities = _object(result.get("capabilities"))
        instructions = result.get("instructions")
        self.session.instructions = instructions if isinstance(instructions, str) else None

    def _initialize_common(self, versions: Any) -> None:
        """Initialize with the newest earlier version that the server lists."""
        versions = [str(v) for v in versions] if isinstance(versions, list) else []
        self.session.supported_versions = versions
        common = [v for v in LEGACY if v in versions]
        if not common:
            raise ProtocolError(f"no common protocol version; the server supports {', '.join(versions) or 'none'}")
        self._initialize(common[0])

    def connect(self) -> Session:
        started = time.monotonic()
        try:
            reply = self.call("server/discover", timeout=self.discover_timeout, raw=True)
        except ProtocolError as failure:
            reply = None
            self.session.discover = "no answer" if failure.timeout else f"failed: {failure}"
            if failure.closed:
                raise
        result = _object(reply.get("result")) if reply is not None else {}
        error = reply.get("error") if reply is not None else None
        if isinstance(result.get("supportedVersions"), list):
            self.session.discover = "answered"
            if MODERN in result["supportedVersions"]:
                self.session.supported_versions = [str(v) for v in result["supportedVersions"]]
                self.session.mode = "stateless"
                self.session.version = MODERN
                meta = _object(result.get("_meta"))
                self.session.server_info = _object(meta.get("io.modelcontextprotocol/serverInfo"))
                self._describe(result)
                self.transport.version = MODERN
            else:
                self._initialize_common(result["supportedVersions"])
        elif error is not None and error.get("code") == UNSUPPORTED_PROTOCOL_VERSION:
            self.session.discover = "unsupported version"
            self._initialize_common(_object(error.get("data")).get("supported"))
        else:
            if error is not None:
                self.session.discover = f"error {error.get('code')}"
            elif reply is not None:
                self.session.discover = "answered without supportedVersions"
            self._initialize(LEGACY[0])
        self.session.connect_seconds = time.monotonic() - started
        return self.session

    def list_all(self, method: str, key: str, max_pages: int = 50) -> tuple[list[dict[str, Any]], int]:
        """All items of a paginated list and the number of pages read. What is wrong with the answers
        (a cursor that never ends, items that are not objects) is noted in ``list_problems``."""
        items: list[dict[str, Any]] = []
        cursor = None
        pages = 0
        seen_cursors: set[str] = set()
        problems: list[str] = []
        self.list_problems[method] = problems
        while True:
            result = self.call(method, {"cursor": cursor} if cursor else {})
            pages += 1
            page = result.get(key)
            if not isinstance(page, list):
                problems.append(f"the result of {method} has no {key} list")
                page = []
            good = [x for x in page if isinstance(x, dict)]
            if len(good) < len(page):
                problems.append(f"{len(page) - len(good)} of the items in {method} are not objects")
            items.extend(good)
            cursor = result.get("nextCursor")
            if not cursor:
                break
            if not isinstance(cursor, str):
                problems.append(f"nextCursor of {method} is not a string, so the next page cannot be read")
                break
            if cursor in seen_cursors:
                problems.append(f"{method} returns the same nextCursor again, so a client never reaches the end")
                break
            if pages >= max_pages:
                problems.append(f"{method} has more than {max_pages} pages; only the first {max_pages} were read")
                break
            seen_cursors.add(cursor)
        return items, pages

    def close(self) -> None:
        self.transport.close()
