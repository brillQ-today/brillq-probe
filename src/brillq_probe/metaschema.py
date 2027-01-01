"""Is a schema itself right? What the meta-schemas of JSON Schema (drafts 4, 6, 7, 2019-09 and 2020-12) demand of every
keyword at every depth, and what they cannot say: references that lead nowhere, patterns that nothing can read,
constraints that contradict each other."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from difflib import get_close_matches
from typing import Any, NamedTuple
from urllib.parse import unquote, urljoin

from .jsonschema import Validator, _identity, _type_ok
from .patterns import python_reads, unreadable
from .words import TOO_DEEP, as_dict


class Problem(NamedTuple):
    """``pointer`` is a JSON Pointer to the place. An error makes the schema invalid or unusable, a warning is advice."""

    level: str
    code: str
    pointer: str
    message: str


class _Place(NamedTuple):
    """Where the walk is, the draft that counts there, the address that references start from, whether this is the only
    schema for its value, and the properties that the schemas around it describe (None when they cannot be known)."""

    pointer: str
    draft: int
    base: str
    alone: bool = True
    described: frozenset[str] | None = frozenset()

    def to(self, step: object) -> _Place:
        return self._replace(pointer=f"{self.pointer}/{str(step).replace('~', '~0').replace('/', '~1')}")


_DIALECT = re.compile(r"https?://json-schema\.org/draft(?:-0([467])|/(2019)-09|/(2020)-12)/schema#?")
_LATEST = 2020  # the draft that MCP prescribes where a schema names none
_TYPES = ("array", "boolean", "integer", "null", "number", "object", "string")
# The form of a value, the first and the last draft with it, and its keywords. The meta-schemas of 2019-09 and 2020-12
# still describe ``definitions`` and ``dependencies``.
_KEYWORDS = [
    ("anything", 4, 2020, "default"),
    ("anything", 6, 2020, "const"),
    ("schema", 4, 2020, "not"),
    ("schema", 6, 2020, "additionalProperties contains propertyNames"),
    ("schema", 6, 2019, "additionalItems"),
    ("schema", 7, 2020, "else if then"),
    ("schema", 2019, 2020, "contentSchema unevaluatedItems unevaluatedProperties"),
    ("schema", 2020, 2020, "items"),
    ("schema or boolean", 4, 4, "additionalItems additionalProperties"),
    ("schema or schemas", 4, 2019, "items"),
    ("schemas", 4, 2020, "allOf anyOf oneOf"),
    ("schemas", 2020, 2020, "prefixItems"),
    ("named schemas", 4, 2020, "definitions patternProperties properties"),
    ("named schemas", 2019, 2020, "$defs dependentSchemas"),
    ("dependencies", 4, 2020, "dependencies"),
    ("names", 4, 2020, "required"),
    ("named names", 2019, 2020, "dependentRequired"),
    ("type", 4, 2020, "type"),
    ("list", 4, 2020, "enum"),
    ("list", 6, 2020, "examples"),
    ("string", 4, 2020, "$schema description format pattern title"),
    ("string", 4, 4, "id"),
    ("string", 6, 7, "$id"),
    ("string", 6, 2020, "$ref"),
    ("string", 7, 2020, "$comment contentEncoding contentMediaType"),
    ("string", 2019, 2020, "$recursiveRef"),
    ("string", 2020, 2020, "$dynamicRef"),
    ("address", 2019, 2020, "$id"),
    ("name", 2019, 2019, "$anchor"),
    ("name or _", 2020, 2020, "$anchor $dynamicAnchor $recursiveAnchor"),
    ("number", 4, 2020, "maximum minimum"),
    ("number", 6, 2020, "exclusiveMaximum exclusiveMinimum"),
    ("positive", 4, 2020, "multipleOf"),
    ("count", 4, 2020, "maxItems maxLength maxProperties minItems minLength minProperties"),
    ("count", 2019, 2020, "maxContains minContains"),
    ("boolean", 4, 4, "exclusiveMaximum exclusiveMinimum"),
    ("boolean", 4, 2020, "uniqueItems"),
    ("boolean", 7, 2020, "readOnly"),
    ("boolean", 2019, 2019, "$recursiveAnchor"),
    ("boolean", 2019, 2020, "deprecated writeOnly"),
    ("named booleans", 2019, 2020, "$vocabulary"),
]
_FORM_OF = {draft: {name: form for form, first, last, names in _KEYWORDS if first <= draft <= last for name in names.split()}
            for draft in (4, 6, 7, 2019, 2020)}


def _is(*kinds: type) -> Callable[[Any], bool]:
    return lambda value: isinstance(value, kinds)


def _written(pattern: str) -> Callable[[Any], bool]:
    return lambda value: isinstance(value, str) and re.fullmatch(pattern, value, re.A) is not None


def _filled(value: Any) -> bool:
    return isinstance(value, list) and value != []


# What a form allows, in words, and a test.
_FORMS: dict[str, tuple[str, Callable[[Any], bool]]] = {
    "anything": ("anything", lambda value: True),
    "schema": ("a schema (an object, true or false)", _is(dict, bool)),
    "schema or boolean": ("a schema (an object) or true or false", _is(dict, bool)),
    "schema or schemas": ("a schema or a list of schemas", _is(dict, bool)),
    "schema or names": ("a schema or a list of names", _is(dict, bool)),
    "schemas": ("a list of at least one schema", _filled),
    "named schemas": ("an object that holds schemas", _is(dict)),
    "dependencies": ("an object that holds schemas or lists of names", _is(dict)),
    "names": ("a list of names", _is(list)),
    "named names": ("an object that holds lists of names", _is(dict)),
    "type": (", ".join(_TYPES[:-1]) + " or " + _TYPES[-1], lambda value: isinstance(value, str) and value in _TYPES),
    "types": ("a list of at least one type", _filled),
    "list": ("a list", _is(list)),
    "string": ("a string", _is(str)),
    "address": ("an address without a part after #", _written(r"[^#]*#?")),
    "name": ("a name that begins with a letter and has no space", _written(r"[A-Za-z][\w.:-]*")),
    "name or _": ("a name that begins with a letter or _ and has no space", _written(r"[A-Za-z_][\w.-]*")),
    "number": ("a number", lambda value: _type_ok("number", value)),
    "positive": ("a number above 0", lambda value: _type_ok("number", value) and value > 0),
    "count": ("a whole number, 0 or more", lambda value: _type_ok("integer", value) and value >= 0),
    "boolean": ("true or false", _is(bool)),
    "named booleans": ("an object that holds true or false", _is(dict)),
}
_FORMS_IN_4 = {  # where draft 4 is stricter
    "schema": ("a schema, in draft 4 an object", _is(dict)),
    "schema or schemas": ("a schema, in draft 4 an object, or a list of schemas", _is(dict)),
    "schema or names": ("a schema, in draft 4 an object, or a list of names", _is(dict)),
    "names": ("a list of at least one name", _filled),
    "list": ("a list of at least one value", _filled),
    "count": ("a whole number, 0 or more, without a decimal point", lambda value: type(value) is int and value >= 0),
}
_AS_LIST = {"schema or schemas": "schemas", "schema or names": "names", "type": "types"}
_HELD = {"schemas": "schema", "named schemas": "schema", "dependencies": "schema or names", "names": "string",
         "named names": "names", "types": "type", "named booleans": "boolean"}
# Names of types in other languages, and what is meant by other values that are often seen.
_TYPE_MEANT = {"int": "integer", "long": "integer", "float": "number", "double": "number", "decimal": "number", "str": "string",
               "text": "string", "char": "string", "bool": "boolean", "list": "array", "tuple": "array", "set": "array",
               "dict": "object", "map": "object", "struct": "object", "none": "null", "nil": "null", "undefined": "null"}
_MEANT = {("required", bool): "; the object that holds this property lists its name",
          ("items", list): "; in draft 2020-12 a list belongs to prefixItems",
          ("exclusiveMinimum", bool): "; since draft 6 it holds the limit itself",
          ("exclusiveMaximum", bool): "; since draft 6 it holds the limit itself"}
_LIMITS = [("minimum", "maximum"), ("exclusiveMinimum", "maximum"), ("minimum", "exclusiveMaximum"),
           ("exclusiveMinimum", "exclusiveMaximum"), ("minLength", "maxLength"), ("minItems", "maxItems"),
           ("minContains", "maxContains"), ("minProperties", "maxProperties")]
_REFERENCES = ("$ref", "$dynamicRef", "$recursiveRef")
# The schemas in these describe the same value as the schema around them. Those in "if" and "not" are questions about it.
_SAME_VALUE = ("allOf", "anyOf", "oneOf", "then", "else", "dependentSchemas", "dependencies")


def _draft(address: Any) -> int | None:
    """The draft that an address of a meta-schema stands for."""
    named = _DIALECT.fullmatch(address) if isinstance(address, str) else None
    return int(named[1] or named[2] or named[3]) if named else None


def _join(base: str, address: str) -> str:
    """What an address means in a part of a document that has the address ``base``."""
    try:
        return base + address if address.startswith("#") else urljoin(base, address)
    except ValueError:
        return address


def _step(node: Any, step: str) -> Any:
    """What stands one step further on a JSON Pointer. Raises LookupError when nothing does."""
    if isinstance(node, dict):
        return node[step]
    if isinstance(node, list) and step.isdecimal() and len(step) < 9:
        return node[int(step)]
    raise LookupError(step)


def _shown(value: Any) -> str:
    """A value as it stands in the schema. A long text is cut, and of a list or an object only the kind is told."""
    if value and isinstance(value, (dict, list)):
        return "an object" if isinstance(value, dict) else "a list"
    return json.dumps(value[:60] + "..." if isinstance(value, str) and len(value) > 60 else value, ensure_ascii=False)


def _near(word: str, name: str) -> bool:
    """Whether a word is a name with one letter more, less or another, or with two letters swapped. An s at the end makes
    another word: ``example`` is not meant as ``examples``, nor ``requires`` as ``required``."""
    at = next((i for i, (a, b) in enumerate(zip(word, name)) if a != b), min(len(word), len(name)))
    a, b = word[at:], name[at:]
    return "s" not in (a, b) and (a[1:] == b[1:] or a[1:] == b or a == b[1:] or (a[:2] == b[:2][::-1] and a[2:] == b[2:]))


class _Reader:
    """One walk through a schema. It collects the problems, the parts that have an address, and the references to them."""

    def __init__(self, root: Any) -> None:
        self.root = root
        self.problems: list[Problem] = []
        self.parts: dict[str, tuple[Any, _Place]] = {}
        self.references: list[tuple[str, _Place]] = []
        self.values: list[tuple[Any, dict[str, Any], _Place]] = []
        self.read: dict[int, _Place] = {}

    def error(self, code: str, place: _Place, message: str) -> None:
        self.problems.append(Problem("error", code, place.pointer, message))

    def advise(self, code: str, place: _Place, message: str) -> None:
        self.problems.append(Problem("warning", code, place.pointer, message))

    def value(self, form: str, value: Any, place: _Place, meant: str = "") -> None:
        """Check the value of a keyword and everything that it holds."""
        if value == TOO_DEEP:
            return
        if isinstance(value, list):
            form = _AS_LIST.get(form, form)
        allowed, fits = (_FORMS_IN_4.get(form) if place.draft == 4 else None) or _FORMS[form]
        if not fits(value):
            if form == "type" and isinstance(value, str):
                word = value.lower()
                close = [_TYPE_MEANT[word]] if word in _TYPE_MEANT else get_close_matches(word, _TYPES, 1)
                meant = f"; is {close[0]} meant?" if close else ""
            self.error("invalid-schema", place, f"{_shown(value)} stands here, allowed is {allowed}{meant}")
        elif form in _HELD:
            for step, item in value.items() if isinstance(value, dict) else enumerate(value):
                self.value(_HELD[form], item, place.to(step))
        elif form.startswith("schema") and isinstance(value, dict):
            self.schema(value, place)
        if isinstance(value, list) and (form in ("names", "types") or (form == "list" and place.draft == 4)):
            seen = set()
            for index, item in enumerate(value):
                if (identity := _identity(item)) in seen:
                    self.error("invalid-schema", place.to(index), f"{_shown(item)} stands here again, allowed is each only once")
                seen.add(identity)

    def schema(self, node: dict[str, Any], place: _Place) -> None:
        place = self.read[id(node)] = self.address(node, place)
        described = self.described(node, place)
        alone = place.alone and not any(key in node for key in (*_SAME_VALUE, "$ref"))
        for keyword, value in node.items():
            form = _FORM_OF[place.draft].get(keyword)
            below = place.to(keyword)
            if keyword in _SAME_VALUE:
                below = below._replace(alone=False, described=described)
            elif keyword in ("if", "not", "$defs", "definitions"):
                below = below._replace(alone=keyword in ("$defs", "definitions"), described=None)
            else:
                below = below._replace(alone=alone, described=frozenset() if alone else None)
            if form is None:
                self.unknown(keyword, value, below)
            else:
                self.value(form, value, below, _MEANT.get((keyword, type(value)), ""))
            if keyword in _REFERENCES and isinstance(value, str) and (form or keyword == "$ref"):
                self.references.append((value, below))
            elif keyword == "pattern" and isinstance(value, str):
                self.pattern(value, below)
            elif keyword == "patternProperties" and isinstance(value, dict):
                for name in value:
                    self.pattern(name, below.to(name))
        for limit in ("minimum", "maximum") if place.draft == 4 else ():
            exclusive = f"exclusive{limit.title()}"
            if exclusive in node and limit not in node:
                self.error("invalid-schema", place.to(exclusive), f"stands here alone, draft 4 allows it only beside {limit}")
        self.contradictions(node, place, described)

    def address(self, node: dict[str, Any], place: _Place) -> _Place:
        """The place with the address and the draft that count inside a schema, which is put down under its names."""
        own = node.get("id" if place.draft == 4 else "$id")
        if isinstance(own, str) and not ("$ref" in node and place.draft < 2019):
            address, _, name = _join(place.base, own).partition("#")
            place = place._replace(base=address, draft=_draft(node.get("$schema")) or place.draft)
            self.parts.setdefault(address, (node, place))
            self.parts.setdefault(f"{address}#{name}", (node, place))
        for key in ("$anchor", "$dynamicAnchor"):
            if isinstance(node.get(key), str):
                self.parts.setdefault(f"{place.base}#{node[key]}", (node, place))
        return place

    def described(self, node: dict[str, Any], place: _Place) -> frozenset[str] | None:
        """The properties that a schema describes together with those around it and in its ``allOf``."""
        several = node.get("allOf")
        parts = [node, *(part for part in (several if isinstance(several, list) else []) if isinstance(part, dict))]
        if place.described is None or any(key in part for part in parts for key in ("$ref", "$dynamicRef", "patternProperties")):
            return None
        return place.described.union(*(as_dict(part.get("properties")) for part in parts))

    def unknown(self, keyword: str, value: Any, place: _Place) -> None:
        """A word that is no keyword is passed over in silence. One that is a letter away from a keyword, with a value
        that the keyword takes, is a slip of the pen."""
        for name, form in _FORM_OF[place.draft].items():
            if (-2 < len(name) - len(keyword) < 2 and len(name) > 3 and name.isalpha() and keyword[0].isalpha()
                    and _near(keyword.lower(), name.lower()) and _FORMS[form][1](value)):
                self.advise("unknown-keyword", place, f"{_shown(keyword)} is no keyword and has no effect; is {name} meant?")
                return

    def pattern(self, source: str, place: _Place) -> None:
        strict = unreadable(source)
        plain = unreadable(source, unicode=False) if strict else ""
        if plain and not python_reads(source):
            self.error("unreadable-pattern", place, f"{_shown(source)} is no regular expression: {plain}")
        elif plain:
            self.advise("narrow-pattern", place, f"{_shown(source)} is Python, not the ECMAScript that JSON Schema means: {plain}")
        elif strict:
            self.advise("narrow-pattern", place, f"{_shown(source)} cannot be read with the u flag, which the validator ajv sets: {strict}")

    def follow(self, reference: str, place: _Place) -> None:
        """Look for what a reference leads to. A schema that stands where no keyword expects one is read as well."""
        address, _, fragment = _join(place.base, reference).partition("#")
        if address not in self.parts:
            if not re.match(r"https?://json-schema\.org/draft", address):  # validators bring the meta-schemas along
                self.error("external-reference", place,
                           f"{_shown(reference)} leads to another document, and MCP clients must not fetch one on their own")
            return
        fragment = unquote(fragment)
        target, at = self.parts.get(address if fragment[:1] in ("", "/") else f"{address}#{fragment}", (None, place))
        for step in fragment.split("/")[1:] if fragment[:1] == "/" else []:
            step = step.replace("~1", "/").replace("~0", "~")
            try:
                target = _step(target, step)
            except LookupError:
                few = isinstance(target, dict) and len(target) * len(self.problems) < 10_000  # a guess takes its time
                close = get_close_matches(step, list(target), 1) if few else []
                self.error("dead-reference", place,
                           f"{_shown(reference)} leads nowhere" + (f"; is {close[0]} meant?" if close else ""))
                return
            at = self.read.get(id(target), at.to(step))
        if not isinstance(target, (dict, bool)):
            self.error("dead-reference", place, f"{_shown(reference)} leads " + (
                "nowhere" if target is None else f"to {_shown(target)}, which is no schema"))
        elif isinstance(target, dict) and id(target) not in self.read:
            self.schema(target, at._replace(described=None))

    def contradictions(self, node: dict[str, Any], place: _Place, described: frozenset[str] | None) -> None:
        """Constraints that are right one by one, but leave no value or refuse a value that the schema itself names."""
        for low, high in _LIMITS:
            ends: list[Any] = [node.get(low), node.get(high)]
            if all(_type_ok("number", end) for end in ends) and (
                    ends[0] > ends[1] or (ends[0] == ends[1] and "exclusive" in low + high)):
                self.advise("contradiction", place.to(low), f"{low} {ends[0]} and {high} {ends[1]} leave no value")
        types = node.get("type")
        types = types if isinstance(types, list) else [types]
        options = [(node["const"], place.to("const"))] if "const" in node else []
        if isinstance(node.get("enum"), list):
            options += [(value, place.to("enum").to(index)) for index, value in enumerate(node["enum"])]
            if not node["enum"] and place.draft > 4:
                self.advise("contradiction", place.to("enum"), "an empty list leaves no value")
        known = all(isinstance(kind, str) and kind in _TYPES for kind in types)
        refused = [(value, at) for value, at in options if known and not any(_type_ok(kind, value) for kind in types)]
        if len(refused) == len(options) > 1:
            self.advise("contradiction", place.to("enum"), f"none of these values can be given, type allows only {' or '.join(types)}")
            refused = []
        for value, at in refused:
            self.advise("contradiction", at, f"{_shown(value)} can never be given, type allows only {' or '.join(types)}")
        properties, required = as_dict(node.get("properties")), node.get("required")
        rest = node.get("additionalProperties")
        closed = rest is False and not node.get("patternProperties")
        names = None if (rest and isinstance(rest, dict)) or any(key in node for key in _SAME_VALUE) else described
        for index, name in enumerate(required if isinstance(required, list) else []):
            if not isinstance(name, str) or name in properties:
                continue
            if closed:
                self.advise("contradiction", place.to("required").to(index),
                            f"{_shown(name)} is required, but it is not in properties and additionalProperties is false")
            elif names is not None and name not in names:
                self.advise("undescribed-name", place.to("required").to(index), f"{_shown(name)} is required, but nothing describes it")
        self.values += [(node[key], node, place.to(key)) for key in ("default", "example") if key in node]
        if isinstance(node.get("examples"), list):
            self.values += [(value, node, place.to("examples").to(index)) for index, value in enumerate(node["examples"])]

    def judge_values(self) -> None:
        """Hold every default and example against the schema that it stands in, unless references start from several
        addresses. What a pattern decides stays open: one made by a stranger can keep Python busy for ever."""
        if any(at.pointer and "#" not in address for address, (_, at) in self.parts.items()):
            return
        validator = Validator(self.root, effort=100_000)
        for value, node, place in self.values:
            try:
                fault = next(validator.errors(value, node), None)
            except Exception:  # a pattern, a reference that only a full validator follows, or a keyword of another draft
                continue
            if fault:
                self.advise("contradiction", place, f"{_shown(value)} breaks its own schema: {fault.message[:200]}")


def problems(schema: dict[str, Any]) -> list[Problem]:
    """Everything that is wrong with a schema, and where. A schema that names a dialect of its own is not judged."""
    named = schema.get("$schema")
    if isinstance(named, str) and _draft(named) is None:
        return [Problem("warning", "unknown-dialect", "/$schema",
                        f"{_shown(named)} is not read here, and clients only have to know draft 2020-12")]
    reader = _Reader(schema)
    place = _Place("", _draft(named) or _LATEST, "")
    reader.parts[""] = (schema, place)
    reader.value("schema", schema, place)
    for reference, at in reader.references:  # a schema that is found on the way can add some
        reader.follow(reference, at)
    if not any(problem.level == "error" for problem in reader.problems):
        reader.judge_values()
    return reader.problems
