"""The transports against servers that hang, die, talk too much or answer in unusual ways."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from brillq_probe import (
    Client,
    HttpTransport,
    ProtocolError,
    StdioTransport,
    Transport,
    client,
    probe,
)
from brillq_probe.client import _events, _find_program

posix_only = pytest.mark.skipif(os.name == "nt", reason="uses POSIX processes")

# A small server; the code in its first argument runs before the loop and can replace `answer`.
SERVER = r'''
import json, subprocess, sys, time

def send(message):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    sys.stdout.flush()

def answer(message):
    method = message["method"]
    if method == "initialize":
        return {"result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "s"}}}
    if method == "tools/list":
        return {"result": {"tools": [{"name": "get_it"}]}}
    return {"error": {"code": -32601, "message": "no"}}

sys.stdin.reconfigure(encoding="utf-8")
exec(sys.argv[1])
for line in sys.stdin:
    message = json.loads(line)
    if "method" in message and "id" in message:
        send({"id": message["id"], **answer(message)})
'''


def server(setup="pass"):
    return [sys.executable, "-I", "-S", "-c", SERVER, setup]


def codes(report):
    return {f.code for f in report.findings}


def request(rid=1, method="ping", **params):
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


@pytest.fixture(autouse=True)
def short_grace(monkeypatch):
    monkeypatch.setattr(StdioTransport, "grace", 0.3)


def gone(pid):
    """Whether a process has ended (a zombie that nobody has collected yet counts as ended)."""
    for _ in range(100):
        try:
            state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
        except OSError:
            pytest.skip("no ps here")
        if not state or state.startswith("Z"):
            return True
        time.sleep(0.02)
    return False


# stdio ---------------------------------------------------------------------------------------

@posix_only
def test_close_ends_the_processes_that_the_server_started():
    child = "import subprocess as s; c = s.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); " \
            "print(c.pid, file=sys.stderr, flush=True)"
    started = time.monotonic()
    report = probe(server(child))
    assert report.connected and len(report.tools) == 1
    assert time.monotonic() - started < 5
    assert gone(int(report.stderr_tail[0]))


@posix_only
def test_close_kills_a_server_that_ignores_its_input_and_sigterm():
    transport = StdioTransport(server("import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                                      "print('up', flush=True); time.sleep(60)"))
    while not transport.stray_output:
        time.sleep(0.01)
    transport.close()
    assert not transport.alive() and transport.process.returncode == -9
    transport.close()  # a second call does nothing


def test_a_server_that_does_not_read_its_input_runs_into_the_time_limit():
    transport = StdioTransport([sys.executable, "-I", "-S", "-c", "import time; time.sleep(60)"])
    started = time.monotonic()
    with pytest.raises(ProtocolError, match=r"no answer to ping within 0\.2 s") as caught:
        transport.request(request(text="x" * 1_000_000), 0.2)  # more than a pipe holds
    assert caught.value.timeout
    transport.close()
    assert time.monotonic() - started < 5


def test_a_server_that_dies_is_reported_with_its_exit_code_and_stderr():
    report = probe([sys.executable, "-I", "-S", "-c", "import sys; print('no config', file=sys.stderr); sys.exit(7)"])
    messages = [f.message for f in report.findings]
    assert not report.connected and report.score == 0
    assert any("7" in m and "cannot connect" in m for m in messages)
    assert "last stderr lines: no config" in messages
    transport = StdioTransport([sys.executable, "-I", "-S", "-c", "pass"])
    transport.process.wait(timeout=10)
    with pytest.raises(ProtocolError, match="has exited") as caught:
        transport.request(request(), 1)
    assert caught.value.closed
    transport.close()


def test_the_last_words_of_a_server_that_is_gone_are_read_before_the_error(monkeypatch):
    read = StdioTransport._read_stderr

    def late(transport):  # a busy computer lets the thread wait
        transport.process.wait()
        time.sleep(0.1)
        read(transport)

    monkeypatch.setattr(StdioTransport, "_read_stderr", late)
    transport = StdioTransport([sys.executable, "-I", "-S", "-c", "import sys; sys.exit('no config')"])
    transport.process.wait(timeout=10)
    with pytest.raises(ProtocolError, match=r"has exited \(code 1\)"):
        transport.request(request(), 1)
    assert transport.stderr_tail == ["no config"]
    transport.close()


@posix_only
def test_a_server_that_closes_a_stream_but_lives_on():
    for stream, message in (("1", "closed its output but is still running"), ("0", "cannot write to the server")):
        transport = StdioTransport([sys.executable, "-I", "-S", "-c",
                                    f"import os, time; os.close({stream}); print('x', file=__import__('sys').stderr, flush=True); "
                                    "time.sleep(60)"])
        while not transport.stderr_tail:
            time.sleep(0.01)
        with pytest.raises(ProtocolError, match=message) as caught:
            transport.request(request(), 5)
        assert caught.value.closed
        transport.close()


def test_noise_on_stdout_does_not_stop_the_probe():
    noise = ("print('[' * 200000); print('[1, 2]'); print('{\"id\": 1, \"result\": {}}'); print(); "
             "sys.stdout.flush(); sys.stdout.buffer.write(b'\\xff\\xfe\\n'); [print('log', i) for i in range(500)]")
    report = probe(server(noise))
    assert report.connected and len(report.tools) == 1
    stray = next(f for f in report.findings if f.code == "stray-output")
    assert "504 lines to stdout" in stray.message
    assert codes(probe(server("print('ready')"))) >= {"stray-output"}


def test_output_without_an_end_is_cut_off(monkeypatch):
    monkeypatch.setattr(client, "MAX_MESSAGE", 100_000)
    transport = StdioTransport(server("[sys.stdout.write('y' * 65536) for _ in range(40)]; print(); "
                                      "sys.stderr.write('e' * 500000)"))
    assert transport.request(request(), 10)["error"]["code"] == -32601
    transport.close()
    assert transport.stray_output == ["y" * 200] and transport.stray_count == 1
    assert transport.stderr_tail == ["e" * 300]


def test_requests_from_the_server_are_answered():
    ask = ("def answer(message):\n"
           "    send({'id': 'a', 'method': 'ping'}); send({'method': 'notifications/message'})\n"
           "    first = json.loads(sys.stdin.readline())\n"
           "    send({'id': 'b', 'method': 'roots/list'})\n"
           "    send({'id': 99, 'result': 'late answer to something else'})\n"
           "    return {'result': [first, json.loads(sys.stdin.readline())]}")
    transport = StdioTransport(server(ask))
    ping, roots = transport.request(request(), 10)["result"]
    transport.close()
    assert ping == {"jsonrpc": "2.0", "id": "a", "result": {}}
    assert roots["id"] == "b" and roots["error"]["code"] == -32601


def test_text_that_is_not_valid_unicode_can_be_sent():
    transport = StdioTransport(server("def answer(message): return {'result': message['params']}"))
    try:
        for text in ("za\u017c\u00f3\u0142\u0107", "\ud800", "\u2028"):
            assert transport.request(request(text=text), 10)["result"] == {"text": text}
    finally:
        transport.close()


def test_environment_values_that_are_not_text():
    show = ("import os\ndef answer(message): "
            "return {'result': [os.environ[k] for k in ('PORT', 'DEBUG', 'NAME')]}")
    transport = StdioTransport(server(show), env={"PORT": 8080, "DEBUG": True, "NAME": "x"})
    assert transport.request(request(), 10)["result"] == ["8080", "true", "x"]
    transport.close()


def test_commands_that_cannot_start():
    for target in ("", [], {"args": ["x"]}, {"command": ""}, ["/no/such/program"], {"url": "file:///etc/hostname"}):
        report = probe(target, label="t")
        assert codes(report) == {"connect"} and not report.connected and report.score == 0


def test_windows_programs_are_looked_up_on_the_path(monkeypatch):
    monkeypatch.setattr(client.shutil, "which", lambda name, path: {"npx": f"{path}\\npx.CMD"}.get(name))
    assert _find_program(["npx", "-y", "x"], "C:\\node") == ["C:\\node\\npx.CMD", "-y", "x"]
    assert _find_program(["other"], None) == ["other"]


# HTTP ----------------------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return None

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append((self.path, body, dict(self.headers)))
        if "method" in body and "id" in body:
            self.server.reply(self, body)
        else:
            self.send(202, b"")

    def do_GET(self):
        self.server.seen.append((self.path, "GET", dict(self.headers)))
        self.send(200, b"{}")

    def do_DELETE(self):
        self.server.seen.append((self.path, "DELETE", dict(self.headers)))
        self.send(200, b"")

    def send(self, status, body, kind="application/json", **headers):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        if kind == "application/json":
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()


@pytest.fixture
def http():
    """A function that starts a server with the given reply function and returns (transport, server)."""
    servers = []

    def start(reply, **headers):
        running = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        running.daemon_threads, running.block_on_close = True, False
        running.reply, running.seen = reply, []
        threading.Thread(target=running.serve_forever, args=(0.01,), daemon=True).start()
        servers.append(running)
        return HttpTransport(f"http://127.0.0.1:{running.server_address[1]}/mcp", headers), running

    yield start
    for running in servers:
        running.shutdown()
        running.server_close()


def message(body, **content):
    return json.dumps({"jsonrpc": "2.0", "id": body["id"], **content}, ensure_ascii=False).encode()


def event(data, end=b"\n"):
    return b"event: message" + end + b"data: " + data + end + end


def test_a_stream_that_stays_open_after_the_answer(http):
    released = threading.Event()

    def reply(handler, body):
        handler.send(200, b": hello\n\n" + event(message(body, result={})), "text/event-stream")
        released.wait(10)

    transport, _ = http(reply)
    started = time.monotonic()
    assert transport.request(request(), 5)["result"] == {}
    assert time.monotonic() - started < 3
    released.set()


def test_a_stream_of_comments_runs_into_the_time_limit(http):
    def reply(handler, body):
        handler.send(200, b"", "text/event-stream")
        for _ in range(200):
            try:
                handler.wfile.write(b": still here\n\n")
            except OSError:
                return
            time.sleep(0.02)

    transport, _ = http(reply)
    started = time.monotonic()
    with pytest.raises(ProtocolError, match="no answer to ping") as caught:
        transport.request(request(), 0.3)
    assert caught.value.timeout and time.monotonic() - started < 2


def test_a_silent_server_runs_into_the_time_limit(http):
    released = threading.Event()
    transport, _ = http(lambda handler, body: released.wait(10))
    with pytest.raises(ProtocolError, match=r"within 0\.2 s") as caught:
        transport.request(request(), 0.2)
    assert caught.value.timeout
    released.set()


def test_a_request_from_the_server_with_the_same_id_is_not_the_answer(http):
    def reply(handler, body):
        handler.send(200, event(message(body, method="ping")) + event(b"[broken") +
                     event(message(body, result={"ok": 1})), "text/event-stream")

    transport, running = http(reply)
    assert transport.request(request(), 5)["result"] == {"ok": 1}
    assert transport.stray_output == ["[broken"]
    for _ in range(200):
        if len(running.seen) > 1:
            break
        time.sleep(0.01)
    assert running.seen[1][1] == {"jsonrpc": "2.0", "id": 1, "result": {}}


@pytest.mark.parametrize("end", [b"\n", b"\r\n", b"\r"])
def test_events_in_any_chunks(end):
    first, second = '{"text": "a\u2028b\u0085c"}', '{"x":\n1}'
    stream = (b": comment" + end + end + event(first.encode(), end) + b"id: 1" + end + end +
              b"data:" + second.split("\n")[0].encode() + end + b"data:1}" + end + end + b"data: last")
    for size in (1, 2, 3, 7, 1000):
        chunks = [stream[i:i + size] for i in range(0, len(stream), size)]
        assert list(_events(chunks)) == [first, second, "last"]


def test_answers_that_are_not_usable(http, monkeypatch):
    replies = {
        "not JSON": lambda handler, body: handler.send(500, b"<html>oops</html>"),
        "HTTP 200: no answer to ping": lambda handler, body: handler.send(200, b'{"jsonrpc": "2.0", "id": 77, "result": {}}'),
        "HTTP request failed": lambda handler, body: handler.connection.close(),
        "larger than": lambda handler, body: handler.send(200, b" " * 5000),
        "message is larger than": lambda handler, body: handler.send(200, b"data: " + b"x" * 5000, "text/event-stream"),
    }
    monkeypatch.setattr(client, "MAX_MESSAGE", 2000)
    for text, reply in replies.items():
        transport, _ = http(reply)
        with pytest.raises(ProtocolError, match=text):
            transport.request(request(), 5)


def test_a_cut_off_answer_is_an_error_not_a_crash(http):
    transport, _ = http(lambda handler, body: handler.send(200, message(body, result={})[:20], Content_Length="99"))
    report = probe(transport)
    assert not report.connected and codes(report) == {"connect"}


def test_an_error_without_an_id_answers_the_http_request(http):
    body = b'{"jsonrpc": "2.0", "id": null, "error": {"code": -32000, "message": "No valid session"}}'
    transport, _ = http(lambda handler, request: handler.send(400, body))
    assert transport.request(request(), 5)["error"]["code"] == -32000
    assert any("No valid session" in f.message for f in probe(transport).findings)


def test_batched_answers(http):
    transport, _ = http(lambda handler, body: handler.send(200, b"[" + message(body, result={"a": 1}) + b"]"))
    assert transport.request(request(), 5)["result"] == {"a": 1}


def test_redirects_never_carry_the_token_to_another_address(http):
    other, target = http(lambda handler, body: handler.send(200, message(body, result={})))

    def moved(status, location):
        return lambda handler, body: handler.send(status, b"", Location=location)

    for status in (302, 307):
        transport, _ = http(moved(status, other.url), Authorization="Bearer secret")
        with pytest.raises(ProtocolError, match="redirects to " + other.url):
            transport.request(request(), 5)
    assert target.seen == []

    def slash(handler, body):
        if handler.path == "/mcp":
            handler.send(307, b"", Location="/mcp/")
        else:
            handler.send(200, message(body, result={"path": handler.path}))

    transport, _ = http(slash)
    assert transport.request(request(), 5)["result"] == {"path": "/mcp/"}
    transport, _ = http(moved(308, "/mcp"))
    with pytest.raises(ProtocolError, match="keeps redirecting"):
        transport.request(request(), 5)


def test_a_session_is_kept_and_ended(http):
    def reply(handler, body):
        if body["method"] == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "h", "version": "1"}}
            handler.send(200, message(body, result=result), Mcp_Session_Id="s-1")
        else:
            handler.send(200, message(body, error={"code": -32601, "message": "no"}))

    transport, running = http(reply)
    assert probe(transport).session.mode == "session"
    initialized = next(i for i, (_, body, _) in enumerate(running.seen) if body.get("method") == "notifications/initialized")
    for _, _, headers in running.seen[initialized:]:
        lower = {k.lower(): v for k, v in headers.items()}
        assert lower["mcp-session-id"] == "s-1" and lower["mcp-protocol-version"] == "2025-06-18"
    assert running.seen[-1][1] == "DELETE" and transport.session_id is None


def test_only_http_addresses():
    for url in ("file:///etc/passwd", "ftp://a/b"):
        with pytest.raises(ProtocolError, match="not an http or https address"):
            HttpTransport(url)


# The client on top of a transport ------------------------------------------------------------

class Scripted(Transport):
    """Answers from a dictionary of method to JSON-RPC reply, or a function that makes one."""

    def __init__(self, **replies):
        super().__init__()
        self.replies = {k.replace("_", "/"): v for k, v in replies.items()}

    def request(self, message, timeout):
        reply = self.replies.get(message["method"], {"error": {"code": -32601, "message": "no"}})
        return {"jsonrpc": "2.0", "id": message["id"], **(reply(message) if callable(reply) else reply)}

    def notify(self, message):
        return None


INITIALIZE = {"result": {"protocolVersion": "2025-03-26", "capabilities": {}, "serverInfo": {"name": "s"}}}


@pytest.mark.parametrize(("discover", "how"), [
    ({"error": {"code": -32601, "message": "no"}}, "error -32601"),
    ({"error": "text"}, "error None"),
    ({"result": None}, "answered without supportedVersions"),
    ({"result": "x"}, "answered without supportedVersions"),
    ({"result": {"supportedVersions": 5}}, "answered without supportedVersions"),
    ({"result": {"supportedVersions": ["2025-03-26", 1]}}, "answered"),
    ({"error": {"code": -32022, "message": "v", "data": {"supported": ["2025-03-26"]}}}, "unsupported version"),
])
def test_every_kind_of_discover_answer_leads_to_the_handshake(discover, how):
    session = Client(Scripted(server_discover=discover, initialize=INITIALIZE)).connect()
    assert (session.mode, session.version, session.discover) == ("session", "2025-03-26", how)


@pytest.mark.parametrize("discover", [
    {"result": {"supportedVersions": ["1999-01-01"]}},
    {"error": {"code": -32022, "message": "v", "data": {"supported": ["1999-01-01"]}}}])
def test_no_common_version(discover):
    with pytest.raises(ProtocolError, match="no common protocol version; the server supports 1999-01-01"):
        Client(Scripted(server_discover=discover)).connect()


def test_an_empty_error_next_to_a_result_is_a_result():
    transport = Scripted(ping={"error": None, "result": {"a": 1}}, other={"error": None}, text={"result": "x"})
    connection = Client(transport)
    assert connection.call("ping") == {"a": 1}
    assert "error" not in connection.call("ping", raw=True)
    with pytest.raises(ProtocolError, match="an empty error"):
        connection.call("other")
    with pytest.raises(ProtocolError, match="is not an object"):
        connection.call("text")
    assert [e.ok for e in connection.exchanges] == [True, True, False, True]


@pytest.mark.parametrize(("pages", "problem", "count"), [
    (lambda n: {"tools": [{"name": "a"}], "nextCursor": f"c{n}"}, "more than 4 pages; only the first 4", 4),
    (lambda n: {"tools": [{"name": "a"}], "nextCursor": "same"}, "the same nextCursor again", 2),
    (lambda n: {"tools": [{"name": "a"}], "nextCursor": {"at": 1}}, "nextCursor of tools/list is not a string", 1),
    (lambda n: {"tools": [{"name": "a"}, "b", None]}, "2 of the items in tools/list are not objects", 1),
    (lambda n: {"tools": 5}, "has no tools list", 0),
])
def test_lists_that_cannot_be_read_completely(pages, problem, count):
    numbers = iter(range(100))
    connection = Client(Scripted(tools_list=lambda message: {"result": pages(next(numbers))}))
    items, _ = connection.list_all("tools/list", "tools", max_pages=4)
    assert len(items) == count
    assert len(connection.list_problems["tools/list"]) == 1 and problem in connection.list_problems["tools/list"][0]


def test_the_base_transport_is_an_interface():
    transport = Transport()
    assert transport.alive() and transport.close() is None
    with pytest.raises(NotImplementedError):
        transport.request({}, 1)
    with pytest.raises(NotImplementedError):
        transport.notify({})
