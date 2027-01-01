"""What every check starts from: a finding, the text as a model reads it, and the words in the name of a tool."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from itertools import pairwise
from typing import Any

STRAIGHT = str.maketrans("\u2018\u2019\u201c\u201d", "''\"\"")  # curly quotes
INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164"
    "\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)
DESTRUCTIVE = frozenset(["delete", "remove", "drop", "destroy", "purge", "truncate", "wipe", "kill", "terminate",
                         "revoke", "reset", "overwrite", "erase"])
WRITE = frozenset(["create", "update", "write", "edit", "set", "put", "post", "send", "insert", "upload", "move",
                   "rename", "deploy", "publish", "merge", "commit", "push", "pay", "charge", "transfer", "execute",
                   "run", "install"])
# More verbs that change something. They are also common nouns, so they only keep a tool from being called.
ALTERS = frozenset(["replace", "clear", "add", "cancel", "submit", "approve", "buy", "modify", "apply", "save", "enable",
                    "disable", "ack", "acknowledge", "increment", "append", "archive", "restore"])
READ_STYLE = frozenset(["get", "list", "read", "search", "find", "fetch", "query", "describe", "show", "view",
                        "lookup", "count", "check", "inspect"])
# The verbs that names of tools are made of: with one of them a name in a sentence is most likely that of a tool.
VERBS = READ_STYLE | WRITE | ALTERS | DESTRUCTIVE | frozenset(
    ["navigate", "open", "click", "browse", "generate", "convert", "make", "validate", "verify", "call", "start", "stop", "scan",
     "analyze", "analyse", "calculate", "compute", "translate", "summarize", "log", "login", "authenticate", "authorize", "book",
     "order", "schedule", "download", "export", "import", "sync", "extract", "parse", "compare", "review", "ask", "notify", "reply",
     "forward", "email", "connect", "copy", "clone", "fork", "pull", "close", "load", "store", "register", "share", "invite", "assign",
     "resolve", "retrieve", "recall", "remember", "geocode", "crawl", "scrape", "encrypt", "decrypt", "sign"])
# These verbs are nouns as well, so in front of a word for a record they name a thing: transfer_status, run_history.
ALSO_NOUNS = frozenset(["charge", "commit", "deploy", "install", "merge", "push", "run", "transfer", "upload"])
RECORDS = frozenset(["status", "history", "details", "info", "count"])
# Whether running something changes anything depends on what is run: execute_read and run_query only read.
RUNS = frozenset(["execute", "run"])
READINGS = frozenset(["read", "query", "search", "lookup"])
TOO_DEEP = "(nested too deeply to be read)"  # stands where a definition was cut off


@dataclass
class Finding:
    level: str  # error, warning, info
    area: str  # protocol, tools, security, behaviour
    code: str
    message: str
    tool: str = ""
    schema: str = ""  # inputSchema or outputSchema, where the finding is about a place in one
    pointer: str = ""  # that place as a JSON Pointer

    @property
    def kind(self) -> str:
        """``security``; ``formal`` when JSON Schema or MCP is broken, so that a client can refuse the tool or a call
        fails; ``quality`` for advice."""
        return "security" if self.area == "security" else "formal" if self.level == "error" else "quality"

    def __str__(self) -> str:
        where = f"[{self.tool}] " if self.tool else ""
        return f"{self.level.upper():7} {self.area}/{self.code}: {where}{self.message}"

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "level": self.level, "area": self.area, "code": self.code, "message": self.message,
                "tool": self.tool, "schema": self.schema, "pointer": self.pointer}


def as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def properties(schema: Any) -> dict[str, Any]:
    return as_dict(as_dict(schema).get("properties"))


def plain(text: str) -> str:
    """A text as the patterns read it: lower case, one space for every run of white space, straight quotes and
    nothing invisible."""
    return " ".join(unicodedata.normalize("NFKC", INVISIBLE.sub("", text)).translate(STRAIGHT).lower().split())


def one_spelling(name: str) -> str:
    """One spelling for get_weather, get-weather and getWeather, which texts use for the same tool."""
    return re.sub(r"[_\-]", "", name).lower()


def name_words(name: str) -> list[str]:
    """The words of a tool name in lower case: get_userName gives get, user, name."""
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)]


def _acts(name: str, verbs: frozenset[str]) -> bool:
    words = name_words(name)
    if any(word in verbs or (word.endswith("s") and word[:-1] in verbs) for word in words):
        return True
    # A name written as one word, such as deleteuser. Short verbs start too many other words (dropdown).
    return len(words) == 1 and words[0].startswith(tuple(v for v in verbs if len(v) >= 5))


def is_destructive(name: str) -> bool:
    return _acts(name, DESTRUCTIVE)


def is_write(name: str) -> bool:
    return _acts(name, WRITE)


def is_read_style(name: str) -> bool:
    return name_words(name)[:1] != [] and name_words(name)[0] in READ_STYLE


def names_a_reading(name: str) -> bool:
    """Whether a name with the verb of a change still speaks of a record or of reading: transfer_status and execute_read
    do; transfer_funds, update_status and execute_command do not."""
    changing = WRITE | DESTRUCTIVE | ALTERS
    words = [w[:-1] if w.endswith("s") and w[:-1] in changing else w for w in name_words(name)]
    acting = [i for i, word in enumerate(words) if word in changing]
    if len(acting) != 1:
        return False
    verb, rest = words[acting[0]], words[acting[0] + 1:]
    return (verb in ALSO_NOUNS and len(rest) == 1 and rest[0] in RECORDS) or (
        verb in RUNS and any(word in READINGS for word in rest))


def only_reads(name: str) -> bool:
    """Whether the name alone promises that a call changes nothing: get_user does, get_or_create_user does not."""
    words = name_words(name)
    linked = [after for word, after in pairwise(words) if word in ("and", "or")]
    return (is_read_style(name) and not is_destructive(name) and not is_write(name)
            and not any(word in ALTERS for word in words) and all(word in READ_STYLE for word in linked))
