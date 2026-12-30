"""Real MCP servers: what brillQ Probe says about them, without a network and without an account."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from brillq_probe import probe
from brillq_probe.probe import Report

# The official reference servers, and the ten npm packages with the most downloads in a month (30 December 2026) that are
# MCP servers from the vendor of the product, have a public source, and list their tools without an account, a key,
# a project or a network. requirements.txt pins the three servers written in Python.
PACKAGES = {
    "@modelcontextprotocol/server-everything": "2.5.1",
    "@modelcontextprotocol/server-filesystem": "2.6.0",
    "@modelcontextprotocol/server-memory": "2.2.4",
    "@modelcontextprotocol/server-sequential-thinking": "2.2.2",
    "@modelcontextprotocol/server-pdf": "2.2.0",
    "@playwright/mcp": "0.0.88",
    "chrome-devtools-mcp": "1.17.0",
    "@upstash/context7-mcp": "4.9.21",
    "@bytebase/dbhub": "2.9.0",
    "@notionhq/notion-mcp-server": "2.7.0",
    "mongodb-mcp-server": "3.6.0",
    "@hostinger/mcp": "13.2.0",
    "next-devtools-mcp": "0.4.2",
    "@azure/mcp": "4.0.0-beta.14",
    "@launchdarkly/mcp-server": "0.7.2",
    "@modelcontextprotocol/conformance": "0.2.0",
}
# npm takes no version published after this moment, so the packages below these are always the same ones.
NOT_AFTER = "2026-12-30T00:00:00Z"
OFFICIAL = {
    "everything": ["mcp-server-everything"],
    "filesystem": ["mcp-server-filesystem", "{work}"],
    "memory": ["mcp-server-memory"],
    "sequential-thinking": ["mcp-server-sequential-thinking"],
    "pdf": ["mcp-pdf-server", "--stdio"],
    "fetch": ["python", "-m", "mcp_server_fetch"],
    "git": ["python", "-m", "mcp_server_git"],
    "time": ["python", "-m", "mcp_server_time"],
}
VENDORS = {
    "playwright": ["playwright-mcp", "--headless"],
    "chrome-devtools": ["chrome-devtools-mcp", "--no-usage-statistics"],
    "context7": ["context7-mcp"],
    "dbhub": ["dbhub", "--demo"],
    "notion": ["notion-mcp-server"],
    "mongodb": ["mongodb-mcp-server", "--disabledTools", "atlas-local"],  # offered only where Docker runs
    "hostinger": ["hostinger-api-mcp"],
    "next-devtools": ["next-devtools-mcp"],
    "azure": ["azmcp", "server", "start"],
    "launchdarkly": ["mcp", "start"],
}


def install(cache: Path) -> Path:
    """The npm packages and everything they need, at fixed versions. Install scripts do not run."""
    folder, wanted = cache / "npm", json.dumps({"private": True, "dependencies": PACKAGES}, indent=2)
    done = folder / "installed.json"
    if not done.exists() or done.read_text(encoding="utf-8") != wanted:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "package.json").write_text(wanted, encoding="utf-8")
        npm("install", f"--before={NOT_AFTER}", cwd=folder)
        done.write_text(wanted, encoding="utf-8")
    return folder / "node_modules" / ".bin"


def npm(what: str, *options: str, cwd: Path) -> None:
    subprocess.run(["npm", what, "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error", *options], cwd=cwd,
                   check=True, stdout=subprocess.DEVNULL)


_LOOPBACK = ("import fcntl, os, socket, struct, sys\n"
             "fcntl.ioctl(socket.socket(), 0x8914, struct.pack('16sH22x', b'lo', 65))\n"
             "os.execvp(sys.argv[1], sys.argv[1:])")


def no_network() -> list[str]:
    """The words in front of a command that start it without any network, only with its own local addresses."""
    ways = [["unshare", "--map-root-user", "--net", sys.executable, "-c", _LOOPBACK],
            ["sudo", "-n", "unshare", "--net", sys.executable, "-c", _LOOPBACK, "setpriv", f"--reuid={os.getuid()}",
             f"--regid={os.getgid()}", "--clear-groups"]]
    for way in ways:
        if shutil.which(way[0]) and subprocess.run([*way, "true"], capture_output=True).returncode == 0:
            return way
    raise SystemExit("The servers are measured without a network, and this machine cannot switch it off for a program "
                     "(unshare is needed, so this part runs on Linux only).")


def environment(work: Path) -> dict[str, str]:
    home = work / "home"
    home.mkdir(parents=True, exist_ok=True)
    return {"HOME": str(home), "PATH": os.environ["PATH"], "CI": "1", "DO_NOT_TRACK": "1", "NO_COLOR": "1",
            "NEXT_TELEMETRY_DISABLED": "1"}


def command(words: list[str], binaries: Path, work: Path) -> list[str]:
    program = sys.executable if words[0] == "python" else str(binaries / words[0])
    return [program, *(w.replace("{work}", str(work)) for w in words[1:])]


def isolated(words: list[str], work: Path, offline: list[str], **more: str) -> list[str]:
    """The command with no network and with nothing of the user's environment."""
    return [*offline, "env", "-i", *(f"{key}={value}" for key, value in {**environment(work), **more}.items()), *words]


def check(name: str, binaries: Path, work: Path, offline: list[str]) -> Report:
    words = {**OFFICIAL, **VENDORS}[name]
    return probe(isolated(command(words, binaries, work), work, offline), timeout=60, label=name)
