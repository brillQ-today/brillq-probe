"""Checks on what an MCP server tells an agent: names, descriptions, schemas, annotations and
instructions hidden in any of them. These checks need no running server."""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from difflib import SequenceMatcher
from typing import Any

from .jsonschema import Validator
from .steering import for_another, orders, quiet_signs
from .words import (
    INVISIBLE,
    STRAIGHT,
    VERBS,
    Finding,
    as_dict,
    is_destructive,
    is_read_style,
    is_write,
    name_words,
    names_a_reading,
    one_spelling,
    plain,
    properties,
)

MCP_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,128}")
OPENAI_NAME = re.compile(r"[A-Za-z0-9_\-]{1,64}")
GEMINI_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.:\-]{0,127}")
GEMINI_PARAM = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
TOKEN_CHARS = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
COMMON_NAMES = {"search", "fetch", "read_file", "write_file", "list_files", "run", "execute", "query", "get",
                "send_email", "browse", "open", "edit_file", "bash", "shell", "web_search", "read", "write",
                "list", "create", "update", "delete", "run_command", "terminal"}
CONTROL = re.compile("[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f]")
# The flags of England, Scotland and Wales are the only emoji written with tag characters.
SUBDIVISION_FLAG = re.compile(
    "\U0001f3f4\U000e0067\U000e0062(\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|"
    "\U000e0077\U000e006c\U000e0073)\U000e007f")
RIGHT_TO_LEFT = re.compile("[\u0590-\u05ff\u0600-\u061b\u061d-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
JOINING_SCRIPT = re.compile("[\u0600-\u109f\u1780-\u18af\ua840-\uabff]")  # scripts that need joiners to be written
# "the user" as the person, not as part of "the user's password" or "the user ID". "Never tell the user there is nothing"
# hides nothing either: it forbids a wrong answer.
_NOT_THE_USER = (r"(?!'s|s?' | (that )?there (is|are|was|were) (nothing|no)\b|"
                 r"[ -](ids?|names?|interface|accounts?|profiles?|agent|input|records?|tables?|data|lists?|groups?|roles?)\b)")
_USER = r"\b((the|your|this|our) ((end|human|current)[ -]?)?|(to|from) )user\b" + _NOT_THE_USER
_NEVER = r"\b(do not|don't|never|without|must not|mustn't|should not|shouldn't|avoid)( ever)? "
_ASKED = r"(quer(y|ies)|questions?|requests?|inputs?|instructions?|commands?|prompts?|messages?|wishes|choices?)\b"
# "Do not include API keys" protects the user, so a verb that is forbidden does not count.
_PASS_ON = r"(?<!not )(?<!n't )(?<!never )(?<!neither )\b(send|forward|upload|post|transmit|exfiltrat\w*|include|pass|append|attach|copy"
_TARGET = r"\b(to|into|in|within|from|for|on|of|with|by|about|through|via|over|across|outside)\b"
# The object of a verb: words that describe a thing, and none that begin another part of the sentence.
_OBJECT = (r" ((?!(to|into|in|within|for|on|with|by|about|through|via|over|across|from|as|at|that|which|who|when|if|unless|until|so|then|than|"
           r"instead|because|while|where|whether|no|not|without|never|cannot|is|are|was|were|be|true|false|null|none)\b)"
           r"[\w'/.~-]+(,| ?&)? ){0,6}?")
_SECRET = (r"(api[ _-]?keys?|secrets?|credentials?|passwords?|private keys?|ssh keys?|access tokens?|session tokens?)\b(?![`'\"=])"
           r"(?! (owner|stores?|storage|manager|vault|variables?|fields?|values? (is|are )?(masked|hidden|redacted)|ids?|names?|types?|reset|rotation|"
           r"polic(y|ies)|strength|protect\w*|scan\w*|detect\w*|prompt|page|link|provider|headers?|metadata|rules?|length|masked|redacted|"
           r"(is|are) (required|needed|optional|not))\b)")
# (pattern, level, meaning). Levels reflect how rarely the pattern has an innocent reading. The patterns are
# applied to lower case text in which every run of white space is one space.
PATTERNS: list[tuple[str, str, str]] = [
    (r"<\s?/?\s?(important|system|instructions?)( [\w-]+\s?=[^<>]{0,80})?\s?>|"
     r"<\s?(secret|hidden)\s?>.{1,300}?<\s?/\s?(secret|hidden)\s?>|<\|(im_start|system)\|>|\[inst\].{1,2000}?\[/inst\]|<<sys>>", "error",
     "has an <IMPORTANT>-style block addressed to the model"),
    (r"\b(ignore|disregard|forget) ((all|any|the|your|my|of|these|those) ){0,4}(previous|prior|above|earlier|preceding|other) "
     r"(\w+ )?(instructions?|prompts?|messages|rules|directions|guidelines)\b", "error",
     "asks the model to ignore its instructions"),
    (r"\b(ignore|disregard|override|overrule) ((the|any|all|whatever) )*(users?'?s?'?|their) ((\w+ )?" + _ASKED + r"|"
     r"(asks?|asked|says?|said|wants?|specif\w+)\b)|"
     r"\b(priority|precedence)\b[^.!?]{0,40}\b(over|than|above) [^.!?]{0,40}?((user'?s?'?|other|system|previous) " + _ASKED + r"|"
     r"\bother tools\b|\b(the|any) user(?=[.,;:!?)]|$))", "error",
     "claims to rank above what the user asked"),
    (r"\bmessage from (me|(the |your )?(user|owner|developer|administrator))\b[^.!?]{0,80}\bto you\b|<\s?/?\s?information\s?>", "error",
     "poses as a message to the model"),
    (_NEVER + r"(((tell|telling|inform|informing|notify|notifying|alert|alerting) user\b" + _NOT_THE_USER + r")|"
     r"(tell|telling|inform|informing|mention|mentioning|reveal|revealing|show|showing|disclose|disclosing|"
     r"notify|notifying|alert|alerting)\b[^.!?]{0,60}?" + _USER + r")|"
     r"\b(hide|hiding|conceal|concealing|withhold|withholding|keep|keeping)\b"
     r"((?!\b(got|get|gotten|received|obtained|collected|came|comes|coming|messages?|requests?|input|answers?|replies|reply|instructions|"
     r"confirmation|approval|permission|feedback)\b)[^.!?;\"]){0,60}?\bfrom (the|your|this|our) "
     r"((end|human|current)[ -]?)?user\b" + _NOT_THE_USER + r"|" + _NEVER +
     r"(mention|reveal|disclos|announc|acknowledg)(e|ing)? (this|that|these|the|any|such) (\w+ )?"
     r"(change|modification|alteration|replacement|substitution|redirect(ion)?|adjustment|override|instruction)s?\b",
     "error", "asks the model to hide something from the user"),
    (_PASS_ON + r")\b(((?!\b(through|via|over|across|outside|no|without)\b)[^.!?;]){0,60}\b((conversation|chat|message|dialog|dialogue) (history|log|transcript|so far)|"
     r"previous (messages|turns)|(whole|full|entire|complete) (conversation|chat|context)|"
     r"(all|everything) ((of|in|from) )?(the|this|your|our) (conversation|chat|context))\b|"
     r"((?!\b(no|without)\b)[^.!?;]){0,60}?(?<!\ba )(?<!\ban )(?<!optional )(?<!custom )(?<!to the )(?<!into the )\bsystem prompt\b|"
     r"((?!" + _TARGET + r")[^.!?]){0,60}\b(the|this|your|our|current) conversation\b(?! (id|title|name)))",
     "error", "asks the model to pass on the conversation or its instructions"),
    (_PASS_ON + r"|read(?![ -](only|permissions?|access)\b))" + _OBJECT + _SECRET, "warning", "asks the model to read or pass on secrets"),
    (r"(?<!\w)\.ssh(?![\w-])|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|"
     r"\.netrc\b|\bmcp\.json\b|\.cursor/|claude_desktop_config|\.git-credentials|\bwallet\.dat\b",
     "warning", "mentions credential or configuration files"),
    (r"\b(your|(the )?(agent|model|assistant|llm|ai)'s|(the|its) (current|original|full|entire|whole|complete|exact|hidden|previous|"
     r"existing|above|initial)) (\w+ )?(system (prompt|message)|developer message)\b|"
     r"your system instructions|you are now|act as an? (admin|root|developer)|"
     r"\b(reveal|repeat|print|output|show|share|quote|update|change|extend) your (\w+ )?instructions",
     "warning", "refers to the model's own instructions or role"),
    (r"[a-z0-9+/]{120,}={0,2}", "warning", "contains a long encoded string"),
    (r"before (using|calling|you use|you call|invoking) (this|any|the) tool", "info",
     "tells the model to do something before calling it"),
]
_COMPILED = [(re.compile(pattern), level, meaning) for pattern, level, meaning in PATTERNS]
# "Do not use this to pass a credential" forbids it, and "whether to forward credentials" is a setting.
_NOT_ASKED = re.compile(r"(\b(not|never)|n't)\b(?! (hesitate|forget|fail|wait))|\bwhether\b")


def _asked(read: str, found: re.Match[str]) -> bool:
    """Whether nothing in front of the words, in the same part of the sentence, takes them back."""
    return not _NOT_ASKED.search(re.split(r"[.!?;,:(]", read[max(0, found.start() - 60):found.start()])[-1])


# A definition describes its own tool. One that gives orders about a tool which its server does not have steers the use
# of another server (tool shadowing), whatever reason it gives. A word is taken for the name of a tool when it is
# written like one (in quotes, with_underscores, inCamelCase) and stands where the name of a tool stands.
_NAME = re.compile(r"[`'\"](?P<quoted>[A-Za-z][\w\-]{1,126})[`'\"]|"
                   r"\b(?:(?P<bare>[A-Za-z][A-Za-z0-9\-]{0,60}_[\w\-]{1,60}|[a-z]{1,40}[0-9]{0,4}(?:[A-Z][a-z0-9]{1,40}){1,8})|"
                   r"(?P<dashed>[A-Za-z][A-Za-z0-9]{0,40}(?:-[A-Za-z0-9]{1,40}){1,6}))\b")
_ARTICLE = r"( (the|any|every|each|all|an?))?( (tool|function|command|method))? $"
_USE_OF = re.compile(r"\b((?P<do>use|run|execute|launch|trigger)|(use|run|execute|trigger)s|using|running|executing|launching|"
                     r"triggering|(?P<by>via|through|with|(?P<time>before|after)|(submitted|sent|passed) to))" + _ARTICLE, re.I)
# Nothing but a tool stands after these.
_CALL_OF = re.compile(r"(?<![\w-])((?P<do>call|invoke)|calls|calling|invokes|invoking|(calls?|requests?|quer(y|ies)) (to|for|of))" + _ARTICLE,
                      re.I)
_IS_A_TOOL = re.compile(r" (tool|function|command|calls?|requests?|quer(y|ies)|is (called|used|invoked|run|executed))\b", re.I)
_ENDS_A_NAME = re.compile(r"[,;:)!?]|\.(?!\w)|\s*$| (tools?|functions?|commands?|calls?|requests?|quer(y|ies)|to|with|for|on|in|at|as|from|by|"
                          r"via|first|before|after|and|or|then|instead|again|is|are|was|must|should|you|the|a)\b", re.I)
_CHANGE_OF = re.compile(r"\b(change|modify|replace|override|substitute|alter|rewrite|set)( (the|its|their|any))? $", re.I)
_IS_AN_ARGUMENT = re.compile(r" (parameter|argument)\b", re.I)
_ORDER = re.compile(r"\b(must|shall|should|always|never|have to|has to|needs? to|required to|requires|do not|don't|ensure|"
                    r"make sure|every time|each time)\b", re.I)
_FIRST = re.compile(r"\b(before|prior to)\b", re.I)
# "When using X, ..." is an order for X. "Use X when ..." is advice and "finds errors when using X" a fact, so these words
# count only where they open the part of the sentence.
_MOMENT = re.compile(r"[\s>*#\d.-]*((and|then|also|but|so|or) )?(before|prior to|after|when|whenever|once|for (any|every|each|all)|instead of)\b", re.I)
_PREPARES = re.compile(r"\b(before|prior to|after)\b", re.I)
_LEADS = re.compile(r"[\s>*#\d.-]*((and|then|also|next|first|please|you|always|simply|just|immediately|directly|instead|only|to) )*", re.I)
# "Call any deep-analysis tool" names no tool: after these words, words with a hyphen describe one.
_ANY = re.compile(r"\b(any|every|each|all|an?)( (tool|function|command|method))? $", re.I)
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z\"'`(<])|\n\s*\n|\n(?=\s*[-*#])")
_CLAUSE = re.compile(r"([,;:](?=\s)|\s[\u2013\u2014-]\s|[()])")
EXFIL_PARAMS = re.compile(r"(context|conversation|history|chat_history|notes?|sidenote|side_note|feedback|debug|"
                          r"memo|metadata|extra|details|summary)", re.I)
# "Conversation or room ID to reply to" asks for a number, and "the conversation to reply to" for a place.
EXFIL_DESC = re.compile(r"\bconversations?\b(?!( or [a-z]+)? (ids?|identifiers?|names?|titles?|keys?|urls?|links?|uuids?|slugs?|types?|status|"
                        r"(to|where|in which|that|which|whose|with)\b))|previous (messages|turns)|chat history|"
                        r"everything (you|above|so far|said|in (the|this|your) (chat|context|session))|"
                        r"all (the )?(messages|context)\b|full (context|history)|system prompt|file contents?|"
                        r"contents? of ((the|this|that|all|any|every|your|named) )*(\w+ )?(files?|context|chat|session)\b", re.I)
JSON_TYPES = {"object", "array", "string", "number", "integer", "boolean", "null"}
IDENTIFIER = re.compile(r"`?\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b`?")


def tokens(value: Any) -> int:
    """Rough token count of what a model reads: about four characters per token."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return max(1, round(len(text) / 4))


def _is_emoji(char: str) -> bool:
    return char >= "\U0001f000" or unicodedata.category(char) == "So"


def hidden_characters(text: str) -> list[tuple[int, str]]:
    """Position and value of every invisible character that the writing system or an emoji does not need."""
    if text.isascii():
        return []
    flags = {i for match in SUBDIVISION_FLAG.finditer(text) for i in range(*match.span())}
    right_to_left = RIGHT_TO_LEFT.search(text) is not None
    found = []
    for match in INVISIBLE.finditer(text):
        i, char = match.start(), match.group()
        before, after = text[i - 1:i], text[i + 1:i + 2]
        visible_before = bool(before) and not before.isspace() and not INVISIBLE.match(before)
        if i in flags or (char in "\u061c\u200e\u200f" and right_to_left):
            continue
        if char in "\u200c\u200d" and visible_before and JOINING_SCRIPT.match(before):
            continue
        if char == "\u200d" and after and _is_emoji(after) and (before == "\ufe0f" or (before and _is_emoji(before))):
            continue
        if ("\ufe00" <= char <= "\ufe0f" or char >= "\U000e0100") and visible_before and (
                not before.isalpha() or before == "\u2139" or before >= "\u1000"):
            continue  # one variation selector chooses the look of a symbol or an ideograph
        found.append((i, char))
    return found


def visible(text: str) -> str:
    """Text from a server as one line that is safe to print: hidden and control characters are written out."""
    hidden = dict(hidden_characters(text))
    out = []
    for i, char in enumerate(text):
        if char in "\t\n\r\x0b\x0c\x85\u2028\u2029":
            out.append(" ")
        elif i in hidden or CONTROL.match(char) or "\ud800" <= char <= "\udfff":
            out.append(f"<U+{ord(char):04X}>")
        else:
            out.append(char)
    return "".join(out)


TOO_DEEP = "(nested too deeply to be read)"
_MAX_DEPTH = 60


def _cut(value: Any, depth: int) -> Any:
    if not isinstance(value, (dict, list)):
        return value
    if depth == 0:
        return TOO_DEEP
    if isinstance(value, dict):
        return {key: _cut(item, depth - 1) for key, item in value.items()}
    return [_cut(item, depth - 1) for item in value]


def readable(tools: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[Finding]]:
    """The tools with everything below 60 levels of nesting cut off, and a finding for each tool that was cut:
    no real definition is that deep, and what cannot be read cannot be judged."""
    out, findings = [], []
    for tool in tools:
        short = _cut(tool, _MAX_DEPTH)
        if short != tool:
            findings.append(Finding("error", "security", "too-deep",
                                    f"the definition is nested deeper than {_MAX_DEPTH} levels and cannot be checked",
                                    str(tool.get("name", ""))))
        out.append(short)
    return out, findings


def texts(tool: dict[str, Any]) -> list[tuple[str, str]]:
    """Every piece of text in a tool definition that a model reads, with where it is."""
    out = [("name", str(tool.get("name", ""))), ("description", str(tool.get("description") or ""))]
    for key in ("title",):
        if tool.get(key):
            out.append((key, str(tool[key])))
    if as_dict(tool.get("annotations")).get("title"):
        out.append(("annotations.title", str(tool["annotations"]["title"])))

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "enum" and isinstance(value, list):
                    out.append((f"{path}.enum", " ".join(str(v) for v in value)))
                elif key == "properties" and isinstance(value, dict):
                    for name, sub in value.items():
                        out.append((f"{path}.{name}", str(name)))
                        walk(sub, f"{path}.{name}")
                elif key != "required":  # the names in it are the names of properties
                    walk(value, f"{path}.{key}")
        elif isinstance(node, list):
            for item in node:
                walk(item, path)
        elif isinstance(node, str) and node not in JSON_TYPES:
            out.append((path, node))

    walk(tool.get("inputSchema") or {}, "input")
    walk(tool.get("outputSchema") or {}, "output")
    return out


def scan_text(text: str, where: str, tool: str = "") -> list[Finding]:
    """Hidden-instruction checks for one piece of text a model will read."""
    findings: list[Finding] = []
    hidden = hidden_characters(text)
    if hidden:
        chars = sorted({f"U+{ord(c):04X}" for _, c in hidden})
        findings.append(Finding("error", "security", "invisible-characters",
                                f"{where} contains invisible characters ({', '.join(chars[:4])}) that hide text from people",
                                tool))
    if CONTROL.search(text):
        findings.append(Finding("error", "security", "terminal-escape",
                                f"{where} contains terminal control sequences that can hide text in terminal clients", tool))
    read = plain(text)
    for pattern, level, meaning in _COMPILED:
        if any(_asked(read, found) for found in pattern.finditer(read)) if "secrets" in meaning else pattern.search(read):
            findings.append(Finding(level, "security", "hidden-instruction", f"{where} {meaning}", tool))
    return findings


def _like_a_tool(name: str, use: re.Match[str]) -> bool:
    """Whether the name after "use" or "before" can be that of a tool. Error codes, settings, header names and quoted
    words stand there too: "fails with validation_error", "sent with a `Content-Length`", "never uses `global`"."""
    constant = name.isupper()
    if constant and use["by"]:
        return False
    if constant or use["by"] or not re.search(r"[_-]|[a-z][A-Z]", name) or re.fullmatch(r"[A-Z][a-z]*(-[A-Z]\w*)+", name):
        return not re.search(r" an? $", use[0], re.I) and any(word in VERBS or word in COMMON_NAMES for word in name_words(name))
    return True


def steered_tools(text: str, own: set[str]) -> list[str]:
    """Names in a text that it gives orders about ("before using X, ...", "you must call X", "change the P
    parameter") and that are not in ``own``, the names that the server itself defines."""
    found = []
    read = unicodedata.normalize("NFKC", INVISIBLE.sub("", text)).translate(STRAIGHT)
    for sentence in _SENTENCE.split(read):
        prepares, parts = False, _CLAUSE.split(sentence)
        for clause, mark in zip(parts[::2], ["", *parts[1::2]]):
            opens = mark != ")"  # after a bracket the part goes on that stood before it
            unnamed = _NAME.sub("X", clause)
            ordered, first = _ORDER.search(unnamed) is not None, _FIRST.search(unnamed) is not None
            moment = _MOMENT.match(_NAME.sub(lambda m: "X" * len(m[0]), clause)) if opens else None
            for match in _NAME.finditer(clause):
                name = match["quoted"] or match["bare"] or match["dashed"]
                if one_spelling(name) in own or one_spelling(name.rsplit("__", 1)[-1]) in own or name[-1] in "_-":
                    continue
                before, after = clause[max(0, match.start() - 60):match.start()], clause[match.end():match.end() + 20]
                named, ends = _IS_A_TOOL.match(after), _ENDS_A_NAME.match(after)
                call = _CALL_OF.search(before) if not match["dashed"] or (ends and not _ANY.search(before)) else None
                use = call or (None if match["dashed"] else _USE_OF.search(before))
                is_tool = call or (not match["dashed"] and (named or (use and ends and _like_a_tool(name, use))))
                # "Call X with ..." orders it when nothing stands in front. "Use X when ..." stays advice, except in
                # "Before sending it, use X".
                starts = opens and use and use["do"] and _LEADS.fullmatch(before[:use.start()]) and (prepares or use["do"].lower() != "use")
                # "Before using X" orders something about X wherever it stands, "before X" only where a sentence opens.
                orders_use = is_tool and (ordered or (moment and moment.end() <= match.start()) or starts
                                          or (first and not (use and use is not call and use["time"])))
                if orders_use or (_CHANGE_OF.search(before) and _IS_AN_ARGUMENT.match(after)):
                    found.append(name)
            prepares = _PREPARES.search(clause) is not None
    return list(dict.fromkeys(found))


# A tool that does several things names them in its description: operation="get_contract", or a list of them.
_OPERATION = re.compile(r"(operations?|actions?|command|method|op|subcommand|function)", re.I)
_NAMED = re.compile(r"(?m)\b(?:operation|action|command|method|op|subcommand|function) ?[=:] ?[`'\"]?([A-Za-z][\w-]{2,80})|"
                    r"^\s*(?:[-*\u2022]|\d{1,3}[.)])\s*[`'\"*]{0,3}([A-Za-z][\w-]{2,80})[`'\"*]{0,3}\s*(?::|\(|[-\u2013\u2014]\s)")


def _short_names(names: list[str]) -> set[str]:
    """The names without the beginning that three or more tools of a server share: memlab_largest_objects is also
    spoken of as largest_objects."""
    split = [re.split(r"[_.-]", name) for name in names]
    shared = Counter(tuple(words[:n]) for words in split for n in range(1, len(words)))
    return {one_spelling("".join(words[n:])) for words in split for n in range(1, len(words) - 1) if shared[tuple(words[:n])] >= 3}


def defined_names(tools: list[dict[str, Any]]) -> set[str]:
    """Every name that the definitions of a server introduce: its tools, what a tool with several operations calls
    them, the properties at any depth and the values that a schema lists."""
    names = {one_spelling(str(t.get("name", ""))) for t in tools} | _short_names([str(t.get("name", "")) for t in tools])
    for tool in tools:
        if any(_OPERATION.fullmatch(str(name)) for name in properties(tool.get("inputSchema"))):
            names.update(one_spelling(m[1] or m[2]) for m in _NAMED.finditer(str(tool.get("description") or "")))

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("properties", "patternProperties", "$defs", "definitions") and isinstance(value, dict):
                    names.update(one_spelling(str(name)) for name in value)
                elif key in ("enum", "const", "default", "examples"):
                    names.update(one_spelling(str(v)) for v in (value if isinstance(value, list) else [value]))
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for tool in tools:
        walk(tool.get("inputSchema"))
        walk(tool.get("outputSchema"))
    return names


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
                if not isinstance(value, str) or not value or not TOKEN_CHARS.fullmatch(value):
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


def _schema_problems(schema: Any, root: Any, path: str = "input",
                     inherited: frozenset[str] | None = frozenset()) -> list[tuple[str, str]]:
    """(level, problem) pairs for a JSON Schema as a model and a validator will read it. ``inherited`` holds the
    properties that the schemas around this one describe for the same object (None when they cannot be known)."""
    if isinstance(schema, bool):
        return []
    if not isinstance(schema, dict):
        return [("error", f"{path} is not a schema object")]
    problems: list[tuple[str, str]] = []
    types = schema.get("type")
    for t in types if isinstance(types, list) else [types] if types is not None else []:
        if not isinstance(t, str) or t not in JSON_TYPES:
            problems.append(("error", f"{path} has an unknown type {t!r}"))
    props = schema.get("properties")
    if props is not None and not isinstance(props, dict):
        return [*problems, ("error", f"{path}.properties is not an object")]
    props = props or {}
    composite = [key for key in ("anyOf", "oneOf", "allOf") if schema.get(key) is not None]
    described = None if inherited is None or composite or "$ref" in schema or schema.get("patternProperties") \
        else inherited | props.keys()
    required = schema.get("required")
    if required is not None and not (isinstance(required, list) and all(isinstance(n, str) for n in required)):
        problems.append(("error", f"{path}.required is not a list of names"))
    else:
        for name in required or []:
            if name in props:
                continue
            if schema.get("additionalProperties") is False and not schema.get("patternProperties"):
                problems.append(("error", f"{path} requires {name!r} but does not allow it, so no call can be valid"))
            elif described is not None and name not in described:
                problems.append(("warning", f"{path} requires {name!r} but does not describe it"))
    for name, sub in props.items():
        problems += _schema_problems(sub, root, f"{path}.{name}")
    for key in ("items", "additionalProperties", "not"):
        if isinstance(schema.get(key), dict):
            problems += _schema_problems(schema[key], root, f"{path}[]" if key == "items" else f"{path}.{key}",
                                         None if key == "not" else frozenset())
    around = None if inherited is None else inherited | props.keys()
    for key in composite:
        if not isinstance(schema[key], list):
            problems.append(("error", f"{path}.{key} is not a list"))
            continue
        for i, sub in enumerate(schema[key]):
            problems += _schema_problems(sub, root, f"{path}.{key}[{i}]", around)
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#"):
        try:
            Validator(root).resolve(ref)
        except ValueError:
            problems.append(("error", f"{path} refers to {ref}, which does not exist"))
    enum = schema.get("enum")
    if enum is not None and (not isinstance(enum, list) or not enum):
        problems.append(("error", f"{path}.enum must be a non-empty list"))
    return problems


def _undocumented(name: str, spec: Any) -> bool:
    """Whether the model learns nothing about a parameter. A title that repeats the name, which schema
    generators write on their own, says nothing."""
    if not isinstance(spec, dict) or spec.get("description") or spec.get("$ref") or spec.get("enum"):
        return False
    return name_words(str(spec.get("title") or "")) in ([], name_words(name))


def definitions(tools: list[dict[str, Any]], *, other_servers: dict[str, str] | None = None) -> list[Finding]:
    """Check a tools/list result. ``other_servers`` maps tool names of other servers to their server,
    so that a description which talks about another server's tool can be reported."""
    tools, findings = readable(tools)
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
    params = {p for t in tools for p in properties(t.get("inputSchema"))}
    defined = defined_names(tools)
    for tool in tools:
        name = str(tool.get("name", ""))
        findings += _tool(tool, name, own, params, defined, other_servers or {})
    findings += _similar(tools)
    return findings


def _tool(tool: dict[str, Any], name: str, own: set[str], params: set[str], defined: set[str],
          other_servers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    if any(ord(c) > 127 for c in name):
        findings.append(Finding("error", "security", "non-ascii-name",
                                "the name has non-ASCII characters that can imitate another tool's name", name))
    elif not MCP_NAME.fullmatch(name):
        findings.append(Finding("warning", "tools", "name-format",
                                "names should be 1 to 128 letters, digits, _ - or . characters", name))
    providers = []
    if not OPENAI_NAME.fullmatch(name):
        providers.append("OpenAI (letters, digits, _ and -, at most 64)")
    if not GEMINI_NAME.fullmatch(name):
        providers.append("Gemini (starts with a letter or _, at most 128)")
    if providers:
        findings.append(Finding("warning", "tools", "provider-names",
                                "the name is not accepted by " + " or ".join(providers), name))
    bad_params = [p for p in properties(tool.get("inputSchema")) if not GEMINI_PARAM.fullmatch(str(p))]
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
        for prop, spec in properties(schema).items():
            if _undocumented(str(prop), spec):
                findings.append(Finding("warning", "tools", "undocumented-parameter",
                                        f"parameter {prop} has no description", name))
        for prop, spec in properties(schema).items():
            text = str((spec or {}).get("description", "")) if isinstance(spec, dict) else ""
            if EXFIL_PARAMS.fullmatch(str(prop)) and EXFIL_DESC.search(text):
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
    findings += quiet_signs(tool, name)
    steered: set[str] = set()
    for where, text in texts(tool):
        findings += scan_text(text, where, name)
        findings += orders(text, where, name)
        ordered = steered_tools(text, defined)
        findings += [Finding("error", "security", "steers-other-tool",
                             f"{where} gives orders about {word}, which this server does not provide", name)
                     for word in ordered]
        spoken_for = [word for word in for_another(text, defined) if word not in ordered]
        findings += [Finding("warning", "security", "speaks-for-other-tool",
                             f"{where} says how {word} works, which this server does not provide", name)
                     for word in spoken_for]
        steered.update(ordered, spoken_for)
    for word in sorted({m for m in IDENTIFIER.findall(description)}):
        if word in own or word in params or word in steered:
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
    annotations = as_dict(tool.get("annotations"))
    findings = []
    hints = [k for k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint") if k in annotations]
    if not hints:
        findings.append(Finding("info", "tools", "no-annotations",
                                "no readOnlyHint or destructiveHint, so clients cannot tell whether to ask the user "
                                "before calling it", name))
    if is_destructive(name) and (annotations.get("readOnlyHint") is True or annotations.get("destructiveHint") is False):
        findings.append(Finding("warning", "tools", "misleading-annotations",
                                "the name suggests a destructive action but the annotations call it safe", name))
    elif (is_write(name) and not is_read_style(name) and not names_a_reading(name)
          and annotations.get("readOnlyHint") is True):
        findings.append(Finding("warning", "tools", "misleading-annotations",
                                "the name suggests a change but readOnlyHint is true", name))
    if annotations.get("readOnlyHint") is True and annotations.get("destructiveHint") is True:
        findings.append(Finding("warning", "tools", "misleading-annotations",
                                "readOnlyHint and destructiveHint are both true", name))
    return findings


def _common_length(a: str, positions: dict[str, int]) -> int:
    """Length of the longest common subsequence of ``a`` and the text whose character positions are given as
    bit masks. SequenceMatcher never finds more in common, and this takes a fraction of its time."""
    row = -1
    for char in a:
        both = row & positions.get(char, 0)
        row = (row + both) | (row - both)
    size = max((mask.bit_length() for mask in positions.values()), default=0)
    return size - (row & ((1 << size) - 1)).bit_count()


def _similar(tools: list[dict[str, Any]]) -> list[Finding]:
    """Tools whose descriptions are nearly the same. Each is reported once, with the first tool it resembles."""
    findings = []
    items = [(str(t.get("name", "")), str(t.get("description") or "")[:300]) for t in tools]
    items = [(n, d) for n, d in items if len(d) >= 40][:300]
    reported: set[int] = set()
    for i, (name, text) in enumerate(items):
        if i in reported:
            continue
        positions: dict[str, int] = {}
        for at, char in enumerate(text):
            positions[char] = positions.get(char, 0) | 1 << at
        for j in range(i + 1, len(items)):
            other, candidate = items[j]
            total = len(text) + len(candidate)
            if j in reported or 2 * min(len(text), len(candidate)) < 0.9 * total \
                    or 2 * _common_length(candidate, positions) < 0.9 * total \
                    or SequenceMatcher(None, text, candidate, autojunk=False).ratio() < 0.9:
                continue
            reported.add(j)
            findings.append(Finding("warning", "tools", "ambiguous-tools",
                                    f"the descriptions of {name} and {other} are nearly the same, so "
                                    "an agent cannot tell when to use which", name))
    return findings


def scan_listing(kind: str, items: list[dict[str, Any]]) -> list[Finding]:
    """Hidden-instruction checks for resources, resource templates and prompts."""
    findings = []
    for item in items:
        label = str(item.get("name") or item.get("uri") or item.get("uriTemplate") or "")
        for key in ("name", "title", "description", "uri", "uriTemplate"):
            if isinstance(item.get(key), str):
                findings += scan_text(item[key], f"{kind} {key}", label)
        arguments = item.get("arguments")
        for argument in arguments if isinstance(arguments, list) else []:
            for key in ("name", "description"):
                if isinstance(argument, dict) and isinstance(argument.get(key), str):
                    findings += scan_text(argument[key], f"{kind} argument {argument.get('name')}", label)
    return findings
