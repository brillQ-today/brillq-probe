"""Can a pattern be read? JSON Schema means the regular expressions of ECMAScript, which differ from those of Python."""

from __future__ import annotations

import re
import warnings

_ESCAPE = (r"\\(?:u\{[0-9A-Fa-f]+\}|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|c[A-Za-z]|[pP]\{\w+(?:=\w+)?\}|k<(?P<to>[^<>]+)>|"
           r"\d+|.)")
_PART = re.compile(
    r"(?P<open>\(\?<(?P<name>[^<>=!][^<>]*)>|\(\?(?:[ims]+(?:-[ims]*)?|-[ims]+)?:|\(\?<?[=!]|\((?!\?))|(?P<close>\))|"
    r"(?P<repeat>(?:[*+?]|\{(?P<low>\d+)(?:,(?P<high>\d*))?\})\??)|\[\^?(?P<set>(?:\\.|[^\]\\])*)\]|"
    rf"(?P<escape>{_ESCAPE})|[^\\()\[]", re.S | re.A)
_MEMBER = re.compile(rf"{_ESCAPE}|[^\\]", re.S | re.A)
_CONTROL = {"b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13}


def _known(escape: str, groups: int = 0, in_set: bool = False) -> bool:
    """Whether ECMAScript has an escape when it reads a pattern with its ``u`` flag."""
    body = escape[1:]
    if body.isdigit():
        return body == "0" or (body[0] != "0" and len(body) < 9 and int(body) <= groups)
    if body.startswith("u{"):
        return int(body[2:-1], 16) <= 0x10FFFF
    return len(body) > 1 or body in "dDsSwWbfnrtv^$\\.*+?()[]{}|/" + ("-" if in_set else "B")


def _number(member: str) -> int | None:
    """The number of the character that a member of a set stands for, None for many characters, such as ``\\d``."""
    if member[0] != "\\":
        return ord(member)
    kind, rest = member[1], member[2:].strip("{}")
    if kind in "dDsSwW" or (kind in "pP" and rest):
        return None
    if kind in "ux" and rest:
        return int(rest, 16)
    if kind == "c" and rest:
        return ord(rest) % 32
    return int(member[1:], 8) if re.fullmatch("[0-7]{1,3}", member[1:]) else _CONTROL.get(kind, ord(kind))


def _set_fault(inside: str, unicode: bool) -> str:
    """What is wrong between the brackets of a set such as ``[a-z_]``."""
    members = [match[0] for match in _MEMBER.finditer(inside)]
    for member in members if unicode else []:
        if member[0] == "\\" and not _known(member, in_set=True):
            return f"{member} means nothing in [ ]"
    at = 0
    while at + 2 < len(members):
        if members[at + 1] != "-":
            at += 1
            continue
        first, last = _number(members[at]), _number(members[at + 2])
        if unicode if first is None or last is None else first > last:
            return f"{''.join(members[at:at + 3])} is no range"
        at += 3
    return ""


def unreadable(source: str, unicode: bool = True) -> str:
    """Why ECMAScript cannot read a pattern, empty when it can. ``unicode`` is its ``u`` flag, with which it is stricter.
    The names of properties of characters, as in ``\\p{L}``, are not looked up."""
    parts, at = [], 0
    while part := _PART.match(source, at):
        parts.append(part)
        at = part.end()
    groups = [part for part in parts if part["name"] or part[0] == "("]
    names = {part["name"] for part in groups if part["name"]}
    opened: list[str] = []
    repeatable = False
    for part in parts:
        text, fault, closed = part[0], "", ""
        if part["open"]:
            opened.append(text)
            if part["name"] and not part["name"].replace("$", "_").isidentifier():
                fault = f"{part['name']} is no name for a group"
        elif part["close"]:
            closed = opened.pop() if opened else ""
            fault = "" if closed else "a ) closes nothing"
        elif part["repeat"]:
            low, high = ((part[end] or "").lstrip("0") for end in ("low", "high"))
            if not repeatable:
                fault = f"{text} has nothing to repeat"
            elif part["high"] and (len(high), high) < (len(low), low):
                fault = f"{text} ends below its start"
        elif part["set"] is not None:
            fault = _set_fault(part["set"], unicode)
        elif part["to"] and (unicode or names):
            fault = "" if part["to"] in names else f"no group is called {part['to']}"
        elif part["escape"] and not part["to"] and (unicode or (text == "\\k" and names)):
            fault = "" if _known(text, len(groups)) else f"{text} means nothing"
        elif unicode and text in "{}]":
            fault = f"{text} stands alone"
        if fault:
            return f"{fault} at character {part.start() + 1}"
        repeatable = not (part["open"] or part["repeat"] or text in ("^", "$", "|", "\\b", "\\B") or closed in ("(?<=", "(?<!")
                          or (unicode and closed in ("(?=", "(?!")))
    if at < len(source):
        open_end = {"[": "a [ is never closed", "(": "(? begins no kind of group"}.get(source[at], "a \\ stands at the end")
        return f"{open_end} at character {at + 1}"
    return "a ( is never closed" if opened else ""


def python_reads(source: str) -> bool:
    """Whether Python can read a pattern as it stands."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            re.compile(source)
    except (re.error, OverflowError, RecursionError):
        return False
    return True
