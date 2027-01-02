"""A JSON Schema validator, standard library only.

It covers the core, applicator and validation vocabularies of draft 2020-12, and the draft-07 forms that
schema generators still write (``items`` as a list, ``additionalItems``, ``dependencies``). ``format`` is checked.
Not checked: ``unevaluatedProperties``, ``unevaluatedItems``, ``$dynamicRef``, references to other documents
(these raise ValueError) and patterns that Python cannot express, such as ``\\p{L}``."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import date
from fractions import Fraction
from functools import lru_cache
from typing import Any
from urllib.parse import unquote

_EMAIL = re.compile(r"[^@\s]+@[^@\s.]+(\.[^@\s.]+)+")
_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:[^\s]*")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HOSTNAME = re.compile(r"(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}", re.A)
_TIME = re.compile(r"([01]\d|2[0-3]):[0-5]\d:([0-5]\d|60)(\.\d+)?(?P<zone>[Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)?", re.A)
_DURATION = re.compile(r"P(?=[\dT])(\d+Y)?(\d+M)?(\d+W)?(\d+D)?(T(?=\d)(\d+H)?(\d+M)?(\d+(\.\d+)?S)?)?", re.A)


@dataclass(frozen=True)
class Error:
    path: str
    message: str
    keyword: str

    def __str__(self) -> str:
        return f"{self.path or '$'}: {self.message}"


def _is_date(value: str) -> bool:
    if not _DATE.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _is_date_time(value: str) -> bool:
    if len(value) < 11 or value[10] not in "Tt " or not _is_date(value[:10]):
        return False
    time = _TIME.fullmatch(value[11:])
    return time is not None and time["zone"] is not None


def _is_address(value: str, kind: type[ipaddress.IPv4Address] | type[ipaddress.IPv6Address]) -> bool:
    try:
        kind(value)
    except ValueError:
        return False
    return True


def _is_hostname(value: str) -> bool:
    return bool(_HOSTNAME.fullmatch(value))


def _is_idn_hostname(value: str) -> bool:
    try:
        return _is_hostname(value.encode("idna").decode("ascii"))
    except UnicodeError:
        return False


_FORMATS: dict[str, Callable[[str], bool]] = {
    "date": _is_date,
    "date-time": _is_date_time,
    "time": lambda value: bool(_TIME.fullmatch(value)),
    "email": lambda value: bool(_EMAIL.fullmatch(value)),
    "uri": lambda value: bool(_URI.fullmatch(value)),
    "iri": lambda value: bool(_URI.fullmatch(value)),
    "uri-reference": lambda value: not re.search(r"\s", value),
    "uuid": lambda value: bool(_UUID.fullmatch(value)),
    "ipv4": lambda value: _is_address(value, ipaddress.IPv4Address),
    "ipv6": lambda value: _is_address(value, ipaddress.IPv6Address),
    "hostname": _is_hostname,
    "idn-hostname": _is_idn_hostname,
    "duration": lambda value: bool(_DURATION.fullmatch(value)),
}


def _check_format(fmt: Any, value: str) -> bool:
    check = _FORMATS.get(fmt) if isinstance(fmt, str) else None
    return check is None or check(value)


@lru_cache(maxsize=512)
def _pattern(source: str) -> re.Pattern[str] | None:
    """An ECMAScript pattern as a Python one, or None when Python cannot express it. In ECMAScript ``$``
    does not match before a final line break, and ``\\d`` and ``\\w`` are ASCII only."""
    out: list[str] = []
    in_class = False
    i = 0
    while i < len(source):
        char = source[i]
        if char == "\\":
            out.append(source[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = char != "]"
            out.append("\\[" if char == "[" else char)
        elif char == "$":
            out.append(r"\Z")
        elif source.startswith("(?<", i) and source[i + 3:i + 4] not in ("=", "!"):
            out.append("(?P<")
            i += 3
            continue
        else:
            in_class = char == "["
            out.append(char)
        i += 1
    try:
        return re.compile("".join(out), re.ASCII)
    except (re.error, OverflowError, RecursionError):
        return None


def _matches(source: str, value: str) -> bool:
    pattern = _pattern(source)
    return pattern is None or pattern.search(value) is not None


def _type_ok(expected: str, value: Any) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return (isinstance(value, int) and not isinstance(value, bool)) or (
            isinstance(value, float) and value.is_integer()
        )
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return True


def _kind(value: Any) -> str:
    """The name that JSON Schema has for the type of a value."""
    return next((name for name in ("null", "boolean", "integer", "number", "string", "array", "object") if _type_ok(name, value)),
                type(value).__name__)


def _identity(value: Any) -> Any:
    """A hashable stand-in: two JSON values are equal when theirs are (1 and 1.0 are, 1 and true are not)."""
    if isinstance(value, bool) or value is None:
        return (value,)
    if isinstance(value, list):
        return ("list", tuple(_identity(item) for item in value))
    if isinstance(value, dict):
        return ("dict", frozenset((key, _identity(item)) for key, item in value.items()))
    return value


def _equal(a: Any, b: Any) -> bool:
    return bool(_identity(a) == _identity(b))


def _is_multiple(value: float, step: float) -> bool:
    if not math.isfinite(value) or not math.isfinite(step) or step <= 0:
        return True  # nothing sensible can be said
    return Fraction(str(value)) % Fraction(str(step)) == 0


_MISSING: Any = object()


def counted(number: object, one: str, more: str) -> str:
    """``1 property`` or ``2 properties``."""
    return f"{number} {one if str(number) == '1' else more}"


class Validator:
    """Checks values against one schema. With an ``effort`` it is safe to use on the schema of a stranger: it raises
    ValueError after that many steps, and where a pattern would have to be tried, which can take for ever."""

    def __init__(self, schema: Mapping[str, Any], effort: int | None = None) -> None:
        self.root = schema
        self.effort = effort
        self._following: set[tuple[str, int]] = set()

    def _matches(self, pattern: str, value: str) -> bool:
        if self.effort is not None:
            raise ValueError("a pattern decides here")
        return _matches(pattern, value)

    def _anchor(self, name: str) -> Any:
        stack: list[Any] = [self.root]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                if node.get("$anchor") == name or node.get("$id") == f"#{name}":
                    return node
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
        raise ValueError(f"#{name} does not exist in the schema")

    def resolve(self, ref: str) -> Any:
        if not isinstance(ref, str) or not ref.startswith("#"):
            raise ValueError(f"only local references are supported, got {ref!r}")
        pointer = unquote(ref[1:])
        if pointer and not pointer.startswith("/"):
            return self._anchor(pointer)
        node: Any = self.root
        for part in pointer.split("/")[1:]:
            part = part.replace("~1", "/").replace("~0", "~")
            try:
                node = node[int(part)] if isinstance(node, list) else node[part]
            except (KeyError, IndexError, TypeError, ValueError):
                raise ValueError(f"{ref} does not exist in the schema") from None
        return node

    def _reference(self, value: Any, ref: str, path: str) -> Iterator[Error]:
        target, step = self.resolve(ref), (ref, id(value))
        if step in self._following:
            raise ValueError(f"{ref} refers to itself without end")
        self._following.add(step)
        try:
            yield from self.errors(value, target, path)
        finally:
            self._following.discard(step)

    def errors(self, value: Any, schema: Any = _MISSING, path: str = "") -> Iterator[Error]:
        schema = self.root if schema is _MISSING else schema
        if self.effort is not None:
            self.effort -= 1
            if self.effort < 0:
                raise ValueError("this takes too many steps")
        if schema is True or schema == {}:
            return
        if schema is False:
            yield Error(path, "no value is allowed here", "false")
            return
        if not isinstance(schema, Mapping):
            raise ValueError(f"{schema!r} is not a schema")
        if "$ref" in schema:
            yield from self._reference(value, schema["$ref"], path)
        if "type" in schema:
            types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(_type_ok(t, value) for t in types):
                yield Error(path, f"expected {' or '.join(map(str, types))}, got {_kind(value)}", "type")
                return
        if "enum" in schema and not any(_equal(value, option) for option in schema["enum"]):
            yield Error(path, f"must be one of {schema['enum']}", "enum")
        if "const" in schema and not _equal(value, schema["const"]):
            yield Error(path, f"must be {schema['const']!r}", "const")
        if isinstance(value, str):
            yield from self._string(value, schema, path)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            yield from self._number(value, schema, path)
        if isinstance(value, list):
            yield from self._array(value, schema, path)
        if isinstance(value, dict):
            yield from self._object(value, schema, path)
        for index, sub in enumerate(schema.get("allOf", [])):
            for error in self.errors(value, sub, path):
                yield Error(error.path, f"{error.message} (allOf #{index})", error.keyword)
        if "anyOf" in schema and not any(self.ok(value, sub) for sub in schema["anyOf"]):
            yield Error(path, "matches none of the anyOf options", "anyOf")
        if "oneOf" in schema:
            matches = sum(1 for sub in schema["oneOf"] if self.ok(value, sub))
            if matches != 1:
                yield Error(path, f"matches {matches} of the oneOf options instead of exactly one", "oneOf")
        if "not" in schema and self.ok(value, schema["not"]):
            yield Error(path, "matches a schema it must not match", "not")
        if "if" in schema:
            branch = "then" if self.ok(value, schema["if"]) else "else"
            if branch in schema:
                yield from self.errors(value, schema[branch], path)

    def ok(self, value: Any, schema: Any) -> bool:
        return next(iter(self.errors(value, schema)), None) is None

    def _string(self, value: str, schema: Mapping[str, Any], path: str) -> Iterator[Error]:
        length = len(value)
        if "minLength" in schema and length < schema["minLength"]:
            yield Error(path, f"must have at least {counted(schema['minLength'], 'character', 'characters')}", "minLength")
        if "maxLength" in schema and length > schema["maxLength"]:
            yield Error(path, f"must have at most {counted(schema['maxLength'], 'character', 'characters')}", "maxLength")
        if "pattern" in schema and not self._matches(schema["pattern"], value):
            yield Error(path, f"must match the pattern {schema['pattern']}", "pattern")
        if "format" in schema and not _check_format(schema["format"], value):
            yield Error(path, f"is not a valid {schema['format']}", "format")

    def _number(self, value: float, schema: Mapping[str, Any], path: str) -> Iterator[Error]:
        low, high = schema.get("minimum"), schema.get("maximum")
        above, below = schema.get("exclusiveMinimum"), schema.get("exclusiveMaximum")
        if isinstance(above, bool):  # in draft-04 a flag that turns minimum into an exclusive limit
            low, above = (None, low) if above else (low, None)
        if isinstance(below, bool):
            high, below = (None, high) if below else (high, None)
        if low is not None and value < low:
            yield Error(path, f"must be at least {low}", "minimum")
        if high is not None and value > high:
            yield Error(path, f"must be at most {high}", "maximum")
        if above is not None and value <= above:
            yield Error(path, f"must be greater than {above}", "exclusiveMinimum")
        if below is not None and value >= below:
            yield Error(path, f"must be less than {below}", "exclusiveMaximum")
        if "multipleOf" in schema and not _is_multiple(value, schema["multipleOf"]):
            yield Error(path, f"must be a multiple of {schema['multipleOf']}", "multipleOf")

    def _array(self, value: list[Any], schema: Mapping[str, Any], path: str) -> Iterator[Error]:
        if "minItems" in schema and len(value) < schema["minItems"]:
            yield Error(path, f"must have at least {counted(schema['minItems'], 'item', 'items')}", "minItems")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            yield Error(path, f"must have at most {counted(schema['maxItems'], 'item', 'items')}", "maxItems")
        if schema.get("uniqueItems"):
            seen: set[Any] = set()
            for index, item in enumerate(value):
                identity = _identity(item)
                if identity in seen:
                    yield Error(f"{path}[{index}]", "repeats an earlier item", "uniqueItems")
                    break
                seen.add(identity)
        prefix, items = schema.get("prefixItems", []), schema.get("items")
        if isinstance(items, list):  # draft-07
            prefix, items = items, schema.get("additionalItems")
        for index, sub in enumerate(prefix[: len(value)]):
            yield from self.errors(value[index], sub, f"{path}[{index}]")
        if items is not None:
            for index in range(len(prefix), len(value)):
                yield from self.errors(value[index], items, f"{path}[{index}]")
        if "contains" in schema:
            found = sum(1 for item in value if self.ok(item, schema["contains"]))
            low, high = schema.get("minContains", 1), schema.get("maxContains")
            if found < low:
                yield Error(path, f"{counted(found, 'item matches', 'items match')} contains, expected at least {low}", "contains")
            elif high is not None and found > high:
                yield Error(path, f"{counted(found, 'item matches', 'items match')} contains, expected at most {high}", "contains")

    def _object(self, value: dict[str, Any], schema: Mapping[str, Any], path: str) -> Iterator[Error]:
        for name in schema.get("required", []):
            if name not in value:
                yield Error(f"{path}.{name}", "is required", "required")
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            yield Error(path, f"must have at least {counted(schema['minProperties'], 'property', 'properties')}", "minProperties")
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            yield Error(path, f"must have at most {counted(schema['maxProperties'], 'property', 'properties')}", "maxProperties")
        dependencies = [*schema.get("dependentRequired", {}).items(), *schema.get("dependentSchemas", {}).items(),
                        *schema.get("dependencies", {}).items()]
        for name, needed in dependencies:
            if name not in value:
                continue
            if isinstance(needed, list):
                for other in needed:
                    if other not in value:
                        yield Error(f"{path}.{other}", f"is required when {name} is present", "dependentRequired")
            else:
                yield from self.errors(value, needed, path)
        properties = schema.get("properties", {})
        patterns = schema.get("patternProperties", {})
        names = schema.get("propertyNames")
        for name, item in value.items():
            child = f"{path}.{name}"
            if names is not None:
                for error in self.errors(name, names, child):
                    yield Error(child, f"property name {error.message}", "propertyNames")
            matched = False
            if name in properties:
                matched = True
                yield from self.errors(item, properties[name], child)
            for pattern, sub in patterns.items():
                if self._matches(pattern, name):
                    matched = True
                    yield from self.errors(item, sub, child)
            if not matched and "additionalProperties" in schema:
                extra = schema["additionalProperties"]
                if extra is False:
                    yield Error(child, "is not an allowed property", "additionalProperties")
                elif isinstance(extra, dict):
                    yield from self.errors(item, extra, child)


def validate(instance: Any, schema: Mapping[str, Any]) -> list[Error]:
    """Every way ``instance`` breaks ``schema`` (an empty list when it is valid). A schema that cannot be used,
    for example with a reference to something that does not exist, raises ValueError."""
    return list(Validator(schema).errors(instance))


def validate_apart(instance: Any, schema: Mapping[str, Any], seconds: float = 5.0) -> list[Error]:
    """``validate`` for a schema made by a stranger. When it holds patterns, the work is done in a process of its
    own that is ended after some seconds: Python cannot interrupt a pattern that was written to search for ever."""
    if '"pattern' not in json.dumps(schema):
        return validate(instance, schema)
    try:
        done = subprocess.run([sys.executable, "-I", __file__], input=json.dumps([instance, schema]), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, encoding="utf-8", timeout=seconds, check=False)
    except subprocess.TimeoutExpired:
        raise ValueError(f"checking its patterns takes longer than {seconds:g} s") from None
    found = json.loads(done.stdout or '"the check ended without a result"')
    if isinstance(found, str):
        raise ValueError(found)
    return [Error(*error) for error in found]


def _other_side() -> None:
    """The work of validate_apart: a value and a schema on standard input, the errors or the reason on standard output."""
    try:
        print(json.dumps([[e.path, e.message, e.keyword] for e in validate(*json.load(sys.stdin))]))
    except Exception as error:
        print(json.dumps(str(error)))


if __name__ == "__main__":  # pragma: no cover (only in the process that validate_apart starts)
    _other_side()
