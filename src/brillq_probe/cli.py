"""Command line: brillq-probe check | view | pin | lint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from ._console import echo, report_option, run_cli, save_report
from .badge import badge_svg
from .checks import visible
from .probe import (
    LOCK_FORMAT,
    Report,
    counted,
    cross_server,
    lint,
    load_config,
    make_lock,
    probe,
    read_json,
)
from .tokens import ESTIMATE, TokenCounter, token_counter
from .words import properties

HELP = """Test an MCP server the way an agent experiences it.

Start a stdio server by giving its command after --, or reach an HTTP server with --url,
or pick servers from a client configuration with --config.

examples:
  brillq-probe check -- python server.py
  brillq-probe check --call safe --url http://localhost:8000/mcp
  brillq-probe check --config .mcp.json --all --markdown
  brillq-probe view -- npx -y @scope/some-server
  brillq-probe pin --out probe.lock -- python server.py
  brillq-probe check --lock probe.lock -- python server.py
  brillq-probe lint tools.json
"""


def _target_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", help="Streamable HTTP endpoint of the server")
    parser.add_argument("--config", help="MCP client configuration (.mcp.json, claude_desktop_config.json, ...)")
    parser.add_argument("--server", help="server name in --config")
    parser.add_argument("--all", action="store_true", help="every server in --config")
    parser.add_argument("--env", action="append", default=[], metavar="KEY=VALUE", help="environment for the server")
    parser.add_argument("--header", action="append", default=[], metavar="NAME:VALUE", help="HTTP header")
    parser.add_argument("--cwd", help="working directory for the server process")
    parser.add_argument("--timeout", type=float, default=15.0, help="seconds to wait for an answer (default 15)")
    parser.add_argument("--discover-timeout", type=float, default=5.0,
                        help="seconds to wait for server/discover before falling back to initialize (default 5)")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="server command, after --")


def _tokens_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tokens", metavar="METHOD", default=ESTIMATE.name,
                        help="how to count tokens: estimate (default), an encoding or a model that the package tiktoken knows, "
                             "such as o200k_base or gpt-4o, or the path of a tokenizer.json")


def _targets(args: argparse.Namespace) -> list[tuple[str, Any]]:
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if args.config:
        servers = load_config(args.config)
        if not servers:
            raise ValueError(f"{args.config} lists no servers")
        if args.server:
            if args.server not in servers:
                raise ValueError(f"no server {args.server!r} in {args.config}; found: {', '.join(servers) or 'none'}")
            return [(args.server, servers[args.server])]
        if args.all or len(servers) == 1:
            return list(servers.items())
        raise ValueError(f"{args.config} has {len(servers)} servers; choose one with --server or use --all "
                         f"({', '.join(servers)})")
    if args.url:
        return [(args.url, args.url)]
    if command:
        return [(" ".join(command), command)]
    raise ValueError("give a server command after --, or --url, or --config")


def _pairs(items: list[str], option: str, separator: str) -> dict[str, str]:
    pairs = [item.partition(separator) for item in items]
    for name, found, _ in pairs:
        if not found or not name.strip():  # the value may be a secret, so the message leaves it out
            raise ValueError(f"{option} expects NAME{separator}VALUE")
    return {name.strip(): value for name, _, value in pairs}


def _common(args: argparse.Namespace) -> dict[str, Any]:
    env = _pairs(args.env, "--env", "=")
    headers = {name: value.strip() for name, value in _pairs(args.header, "--header", ":").items()}
    return {"env": env, "headers": headers, "cwd": args.cwd, "timeout": args.timeout,
            "discover_timeout": args.discover_timeout}


def _json(value: Any) -> str:
    text = json.dumps(value, indent=2, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:  # half of a surrogate pair can be written only as an escape
        return json.dumps(value, indent=2)
    return text


def _samples(path: str | None) -> dict[str, list[dict[str, Any]]]:
    if not path:
        return {}
    data = read_json(path)
    out: dict[str, list[dict[str, Any]]] = {}
    if isinstance(data, list):
        for item in data:
            out.setdefault(str(item.get("tool")) if isinstance(item, dict) else "", []).append(item)
    elif isinstance(data, dict):
        for name, value in data.items():
            out[name] = value if isinstance(value, list) else [value]
    if not out or "" in out or not all(isinstance(call, dict) for calls in out.values() for call in calls):
        raise ValueError(f'{path} is not a file of sample calls ({{"tool": [{{"arguments": {{...}}}}]}})')
    return out


def _lock_for(lock: Any, name: str) -> dict[str, Any] | None:
    """The lock of one server: a single lock applies to any server, a combined one is looked up by name."""
    if not isinstance(lock, dict):
        return None
    if "servers" in lock:
        return (lock.get("servers") or {}).get(name) or {"format": LOCK_FORMAT, "tools": {}}
    return lock


def _emit(reports: list[Report], fmt: str) -> None:
    if fmt == "json":
        payload: Any = [r.to_dict() for r in reports]
        echo(_json(payload[0] if len(payload) == 1 else payload))
    elif fmt == "markdown":
        echo("\n".join(r.to_markdown() for r in reports))
    else:
        echo("\n\n".join(r.to_text() for r in reports))


def _save(target: str | None, reports: list[Report]) -> None:
    if target and reports:
        from . import visual

        worst = min(reports, key=lambda r: (r.connected, r.score))
        save_report(target, visual.draw(worst), visual.html([worst, *(r for r in reports if r is not worst)]))


def _exit_code(reports: list[Report], fail_on: str, min_score: int | None) -> int:
    if any(not r.connected for r in reports):
        return 2
    failed = False
    for r in reports:
        if (fail_on in ("error", "warning") and r.errors) or (fail_on == "warning" and r.warnings):
            failed = True
        if min_score is not None and r.score < min_score:
            failed = True
    return 1 if failed else 0


def render_tool(tool: dict[str, Any], counter: TokenCounter = ESTIMATE) -> str:
    """A tool as a model reads it: name, description, parameters and hints."""
    annotations = tool["annotations"] if isinstance(tool.get("annotations"), dict) else {}
    hints = [label for key, label in (("readOnlyHint", "read-only"), ("destructiveHint", "destructive"),
                                       ("idempotentHint", "idempotent"), ("openWorldHint", "open world"))
             if annotations.get(key) is True]
    head = f"{visible(str(tool.get('name')))}  ({counter.told(counter.of(tool))}{'; ' + ', '.join(hints) if hints else ''})"
    lines = [head]
    description = " ".join(str(tool.get("description") or "(no description)").split())
    lines.append(f"  {visible(description)}")
    schema = tool.get("inputSchema")
    names = schema.get("required") if isinstance(schema, dict) else None
    required = names if isinstance(names, list) else []
    for name, spec in properties(schema).items():
        spec = spec if isinstance(spec, dict) else {}
        kind = spec.get("type") or ("enum" if spec.get("enum") else "any")
        kind = "|".join(map(str, kind)) if isinstance(kind, list) else kind
        extra = []
        if isinstance(spec.get("enum"), list) and spec["enum"]:
            extra.append("one of " + ", ".join(map(str, spec["enum"][:8])))
        if "minimum" in spec or "maximum" in spec:
            extra.append(f"{spec.get('minimum', '')}..{spec.get('maximum', '')}")
        if name in required:
            extra.append("required")
        text = " ".join(str(spec.get("description") or "").split()) or "(no description)"
        lines.append(visible(f"  - {name}: {kind}{', ' + ', '.join(extra) if extra else ''}. {text}"))
    output = tool.get("outputSchema")
    if isinstance(output, dict):
        fields = ", ".join(list(properties(output))[:8])
        lines.append(visible(f"  returns: {output.get('type', 'object')} ({fields})"))
    return "\n".join(lines)


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="brillq-probe", description=HELP,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"brillq-probe {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)
    report_option(sub.add_parser("demo", help="a short tour on built-in sample data, no setup needed"))

    check = sub.add_parser("check", help="probe a server and report findings with a score")
    check.add_argument("--call", choices=["none", "safe", "all"], default="none",
                       help="send invalid arguments to tools: safe = tools that look read-only, all = every tool")
    check.add_argument("--samples", help="JSON file with example calls to send as they are")
    check.add_argument("--lock", help="lock file from brillq-probe pin; report changed definitions")
    check.add_argument("--max-result-tokens", type=int, default=10000, help="warn above this result size")
    _tokens_option(check)
    fmt = check.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="print JSON")
    fmt.add_argument("--markdown", action="store_true", help="print Markdown, for a pull request or an issue")
    check.add_argument("--fail-on", choices=["error", "warning", "never"], default="error",
                       help="exit code 1 on errors (default), also on warnings, or never")
    check.add_argument("--min-score", type=int, help="exit with 1 below this score")
    check.add_argument("--badge", metavar="FILE", help="write an SVG badge with the score, for the server's README")
    report_option(check)
    _target_options(check)

    view = sub.add_parser("view", help="print the tools as a model reads them, with token counts")
    _tokens_option(view)
    _target_options(view)

    pin = sub.add_parser("pin", help="write a lock file with a hash of every tool definition")
    pin.add_argument("--out", help="lock file to write (default: print)")
    _target_options(pin)

    lint_parser = sub.add_parser("lint", help="check saved tool definitions without running a server")
    lint_parser.add_argument("file", help="JSON with a tools/list result, a JSON-RPC reply or a list of tools")
    lfmt = lint_parser.add_mutually_exclusive_group()
    lfmt.add_argument("--json", action="store_true", help="print JSON")
    lfmt.add_argument("--markdown", action="store_true", help="print Markdown, for a pull request or an issue")
    report_option(lint_parser)
    _tokens_option(lint_parser)
    lint_parser.add_argument("--fail-on", choices=["error", "warning", "never"], default="error",
                             help="exit code 1 on errors (default), also on warnings, or never")

    args = parser.parse_args(argv)

    if args.cmd == "lint":
        report = lint(read_json(args.file), args.file, tokens=args.tokens)
        report.connected = True
        _emit([report], "json" if args.json else "markdown" if args.markdown else "text")
        _save(args.report, [report])
        return _exit_code([report], args.fail_on, None)

    targets = _targets(args)
    counter = ESTIMATE if args.cmd == "pin" else token_counter(args.tokens)
    common = {**_common(args), "tokens": counter}
    if args.cmd == "check":
        samples = _samples(args.samples)
        lock = read_json(args.lock) if args.lock else None
        if args.lock and not isinstance(lock, dict):
            raise ValueError(f"{args.lock} does not come from brillq-probe pin")
        reports = {name: probe(target, call=args.call, samples=samples, lock=_lock_for(lock, name),
                               result_tokens_warn=args.max_result_tokens, label=name, **common)
                   for name, target in targets}
        if len(reports) > 1:
            cross_server(reports)
        listed = list(reports.values())
        _emit(listed, "json" if args.json else "markdown" if args.markdown else "text")
        _save(args.report, listed)
        if args.badge and all(r.connected for r in listed):
            Path(args.badge).write_text(badge_svg(min(r.score for r in listed)), encoding="utf-8")
        return _exit_code(listed, args.fail_on, args.min_score)

    code = 0
    locks: dict[str, Any] = {}
    for name, target in targets:
        report = probe(target, label=name, **common)
        if not report.connected:
            echo(report.to_text(), file=sys.stderr)
            code = 2
            continue
        if args.cmd == "view":
            echo(f"# {visible(name)}: {counted(len(report.tools), 'tool')}, {counter.told(report.definition_tokens, ' in every request')}")
            if report.session and report.session.instructions:
                echo(f"\nServer instructions:\n  {visible(' '.join(report.session.instructions.split()))}")
            for tool in report.tools:
                echo()
                echo(render_tool(tool, counter))
        else:
            locks[name] = make_lock(report)
    if args.cmd == "pin" and locks:
        document = next(iter(locks.values())) if len(targets) == 1 else {"format": LOCK_FORMAT, "servers": locks}
        text = _json(document) + "\n"
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            count = sum(len(lock["tools"]) for lock in locks.values())
            echo(f"pinned {counted(count, 'tool')} of {', '.join(locks)} in {args.out}")
        else:
            echo(text, end="")
    return code


def main(argv: list[str] | None = None) -> int:
    """Entry point: welcome screen without arguments, the demo, and messages instead of tracebacks."""
    from . import demo

    return run_cli(_main, "brillq-probe", argv, intro=demo.intro, demo=demo.run)
