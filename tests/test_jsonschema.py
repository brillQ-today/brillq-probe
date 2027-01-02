from __future__ import annotations

import io
import json
import os
import random
import sys
import time

import pytest

from brillq_probe.jsonschema import Validator, _other_side, validate, validate_apart

RANDOM = random.Random(7)


def some_json(depth=2):
    kind = RANDOM.randrange(8 if depth else 6)
    if kind == 6:
        return [some_json(depth - 1) for _ in range(RANDOM.randrange(3))]
    if kind == 7:
        return {name: some_json(depth - 1) for name in "ab" if RANDOM.random() < 0.5}
    return [None, True, False, RANDOM.choice([0, 1, 2]), RANDOM.choice([0.0, 1.0, 1.5]), RANDOM.choice(["", "a", "1"])][kind]


def problems(value, schema):
    return [str(error) for error in validate(value, schema)]


def same(a, b):
    """JSON equality written out, to compare the hashed form with."""
    if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
        return a is b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(map(same, a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    return a == b


def test_const_enum_and_unique_items_agree_with_json_equality():
    pairs = [(some_json(), some_json()) for _ in range(4000)]
    assert 100 < sum(same(a, b) for a, b in pairs) < 3900
    for a, b in pairs:
        assert (problems(a, {"const": b}) == []) == same(a, b)
        assert (problems(a, {"enum": [b]}) == []) == same(a, b)
        assert (problems([a, b], {"uniqueItems": True}) == []) == (not same(a, b))


def test_multiple_of_is_exact_for_integers():
    for _ in range(500):
        step = RANDOM.randint(1, 10**6)
        value = RANDOM.randint(-10**19, 10**19) * step
        assert problems(value, {"multipleOf": step}) == []
        assert (problems(value + 1, {"multipleOf": step}) == []) == (step == 1)


@pytest.mark.parametrize(("value", "step", "good"), [
    (0.3, 0.1, True), (19.99, 0.01, True), (1e-10, 1, False), (0.35, 0.1, False), (3, 0, True), (float("inf"), 2, True)])
def test_multiple_of_with_fractions(value, step, good):
    assert (problems(value, {"multipleOf": step}) == []) == good


@pytest.mark.parametrize(("fmt", "good", "bad"), [
    ("date", ["2024-02-29"], ["2023-02-29", "2024-02-29\n", "20240229", "٢٠٢٤-٠١-٠١"]),
    ("date-time", ["2024-01-01T10:00:00Z", "2024-01-01t10:00:00.1z", "2024-01-01T10:00:00.123456789+02:00",
                   "2016-12-31T23:59:60Z"],
     ["2024-01-01", "2024-01-01T10:00:00", "2024-01-01T25:00:00Z", "2024-01-01T10:00:00Z\n", "2024-13-01T10:00:00Z"]),
    ("time", ["10:00:00", "23:59:59.5Z", "10:00:00+01:00"], ["24:00:00", "10:60:00", "10:00", "10:00:00\n"]),
    ("email", ["a@b.co", "a.b+c@d.e.org"], ["a@b", "a b@c.de", "a@b..de", "a@b.de\n"]),
    ("uri", ["https://a.b/c?d", "urn:x:y"], ["/relative", "https://a b", "x"]),
    ("uri-reference", ["/relative", "#x"], ["a b"]),
    ("uuid", ["123e4567-e89b-12d3-a456-426614174000"], ["123e4567", "123e4567-e89b-12d3-a456-426614174000\n"]),
    ("ipv4", ["192.0.2.1"], ["256.1.1.1", "1.2.3"]),
    ("ipv6", ["::1"], ["1.2.3.4", ":::"]),
    ("hostname", ["example.com", "a"], ["-a.com", "a..b", "a_b"]),
    ("idn-hostname", ["żółw.pl", "例え.jp", "example.com"], ["a b", "a..b"]),
    ("duration", ["P1D", "PT1H30M", "P2W", "PT0.5S"], ["P", "PT", "1D", "P1D\n"]),
    ("made-up", ["anything"], []),
])
def test_formats(fmt, good, bad):
    for value in good:
        assert problems(value, {"format": fmt}) == [], value
    for value in bad:
        assert problems(value, {"format": fmt}) == [f"$: is not a valid {fmt}"], value


def test_patterns_follow_ecmascript():
    assert problems("abc\n", {"pattern": "^abc$"})
    assert problems("٣", {"pattern": r"^\d$"})
    assert problems("$5", {"pattern": r"^[$]\d$"}) == []
    assert problems("a$", {"pattern": r"a\$"}) == []
    assert problems("2024", {"pattern": r"^(?<year>\d{4})$"}) == []
    assert problems("b", {"pattern": r"(?<!a)b"}) == []
    assert problems("x", {"pattern": r"^\p{L}+$"}) == []  # Python cannot express it, so nothing is claimed
    assert problems({"ab": 1}, {"patternProperties": {"^a": {"type": "string"}}}) == [".ab: expected string, got integer"]


def test_references():
    schema = {"$ref": "#/$defs/a%20b", "$defs": {"a b": {"type": "string"}, "x~y/z": {"type": "integer"},
                                                 "n": {"$anchor": "named", "type": "null"}}}
    assert problems(1, schema) == ["$: expected string, got integer"]
    resolver = Validator(schema)
    assert resolver.resolve("#/$defs/x~0y~1z") == {"type": "integer"}
    assert resolver.resolve("#named")["type"] == "null"
    assert resolver.resolve("#") is schema
    assert Validator({"anyOf": [{"type": "null"}]}).resolve("#/anyOf/0") == {"type": "null"}
    for ref in ("#/$defs/missing", "#nowhere", "other.json#/a", "#/$defs/n/type/x"):
        with pytest.raises(ValueError):
            resolver.resolve(ref)


def test_recursive_schemas_end():
    tree = {"type": "object", "properties": {"children": {"type": "array", "items": {"$ref": "#"}}}, "required": ["name"]}
    assert problems({"name": "a", "children": [{"name": "b"}, {}]}, tree) == [".children[1].name: is required"]
    for loop in ({"$ref": "#"}, {"$ref": "#/$defs/a", "$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"$ref": "#/$defs/a"}}}):
        with pytest.raises(ValueError, match="without end"):
            validate(1, loop)


def test_draft_07_forms():
    pair = {"items": [{"type": "integer"}, {"type": "string"}], "additionalItems": False}
    assert problems([1, "a"], pair) == []
    assert problems([1, 2, 3], pair) == ["[1]: expected string, got integer", "[2]: no value is allowed here"]
    needs = {"dependencies": {"a": ["b"], "b": {"required": ["c"]}}}
    assert problems({"a": 1}, needs) == [".b: is required when a is present"]
    assert problems({"b": 1}, needs) == [".c: is required"]
    assert problems({"b": 1}, {"dependentSchemas": {"b": {"required": ["c"]}}}) == [".c: is required"]
    assert problems(5, {"minimum": 5, "exclusiveMinimum": True}) == ["$: must be greater than 5"]
    assert problems(5, {"maximum": 5, "exclusiveMaximum": True}) == ["$: must be less than 5"]
    assert problems(5, {"minimum": 5, "exclusiveMinimum": False}) == []


def test_numbers_strings_and_sizes():
    limits = {"minimum": 1, "maximum": 3}
    assert [bool(problems(n, limits)) for n in (0, 1, 3, 4)] == [True, False, False, True]
    limits = {"exclusiveMinimum": 1, "exclusiveMaximum": 3}
    assert [bool(problems(n, limits)) for n in (1, 2, 3)] == [True, False, True]
    assert [bool(problems(s, {"minLength": 1, "maxLength": 2})) for s in ("", "a", "abc")] == [True, False, True]
    assert [bool(problems([0] * n, {"minItems": 1, "maxItems": 2})) for n in (0, 1, 3)] == [True, False, True]
    sizes = {"minProperties": 1, "maxProperties": 1}
    assert [bool(problems(d, sizes)) for d in ({}, {"a": 1}, {"a": 1, "b": 2})] == [True, False, True]


def test_types():
    values = {"null": None, "boolean": True, "integer": 1, "string": "", "array": [], "object": {}}
    for kind in values:
        for other, value in values.items():
            assert (problems(value, {"type": kind}) == []) == (kind == other), (kind, other)
    assert problems(1.0, {"type": "integer"}) == [] and problems(1.5, {"type": "integer"})
    assert problems(1.5, {"type": "number"}) == [] and problems(True, {"type": "number"})
    assert problems(1, {"type": ["string", "null"]}) == ["$: expected string or null, got integer"]


def test_combinations():
    number, text = {"type": "integer"}, {"type": "string"}
    assert problems(1, {"allOf": [number, text]}) == ["$: expected string, got integer (allOf #1)"]
    assert problems(None, {"anyOf": [number, text]}) == ["$: matches none of the anyOf options"]
    assert problems(1, {"oneOf": [number, {"minimum": 0}]}) == ["$: matches 2 of the oneOf options instead of exactly one"]
    assert problems(1, {"not": number}) == ["$: matches a schema it must not match"]
    branch = {"if": number, "then": {"minimum": 5}, "else": {"minLength": 2}}
    assert problems(1, branch) and problems("a", branch) and not problems(7, branch) and not problems("ab", branch)
    assert problems([1, 1], {"contains": number, "maxContains": 1}) == ["$: 2 items match contains, expected at most 1"]
    assert problems([], {"contains": number}) == ["$: 0 items match contains, expected at least 1"]
    assert problems([1, "a"], {"contains": number, "minContains": 2}) == ["$: 1 item matches contains, expected at least 2"]


def test_objects():
    schema = {"properties": {"a": {}}, "propertyNames": {"maxLength": 2}, "additionalProperties": {"type": "integer"}}
    assert problems({"a": "x", "b": 1}, schema) == []
    assert problems({"abc": 1}, schema) == [".abc: property name must have at most 2 characters"]
    assert problems({"b": "x"}, schema) == [".b: expected integer, got string"]
    assert problems({"b": 1}, {"additionalProperties": False}) == [".b: is not an allowed property"]
    assert problems({"a": 1}, {"dependentRequired": {"a": ["b"]}}) == [".b: is required when a is present"]


def test_a_broken_schema_is_an_error_of_its_own():
    with pytest.raises(ValueError, match="not a schema"):
        validate({"a": 1}, {"properties": {"a": None}})


def test_unique_items_on_a_long_list():
    started = time.perf_counter()
    assert problems([*range(20000), 5], {"uniqueItems": True}) == ["[20000]: repeats an earlier item"]
    assert time.perf_counter() - started < 2


def test_a_schema_made_by_a_stranger_is_checked_within_a_time_limit(monkeypatch):
    schema = {"type": "object", "properties": {"id": {"pattern": "^[a-z]+(-[a-z0-9]+)*$"}, "ż": {"maxLength": 1}}}
    for value in ({"id": "order-17"}, {"id": "Order 17", "ż": "\u202e\ud800"}, [float("nan")]):
        assert validate_apart(value, schema) == validate(value, schema)
    slow = {"properties": {"id": {"pattern": "^(a+)+$"}}}
    with pytest.raises(ValueError, match=r"takes longer than 0\.5 s"):
        validate_apart({"id": "a" * 60 + "!"}, slow, seconds=0.5)
    with pytest.raises(ValueError, match=r"^#/\$defs/żaden does not exist"):
        validate_apart(1, {"$ref": "#/$defs/żaden", "$defs": {"a": {"pattern": "a"}}})
    monkeypatch.setattr(sys, "executable", os.devnull)
    with pytest.raises((ValueError, OSError)):
        validate_apart("a", {"pattern": "a"})


@pytest.mark.parametrize(("schema", "answer"), [
    ({"pattern": "^b"}, [["", "must match the pattern ^b", "pattern"]]), ({"$ref": "#/none"}, "#/none does not exist in the schema")])
def test_the_other_process_answers_in_json(monkeypatch, capsys, schema, answer):
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(["a", schema])))
    _other_side()
    assert json.loads(capsys.readouterr().out) == answer
