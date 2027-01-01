"""Is a schema itself valid JSON Schema: every keyword, every depth, every draft, with the exact place."""

import copy
import json

import pytest

from brillq_probe.metaschema import problems
from brillq_probe.patterns import python_reads, unreadable

DRAFTS = {4: "http://json-schema.org/draft-04/schema#", 6: "http://json-schema.org/draft-06/schema#", 7: "http://json-schema.org/draft-07/schema#",
          2019: "https://json-schema.org/draft/2019-09/schema", 2020: "https://json-schema.org/draft/2020-12/schema"}
RIGHT = {  # every keyword of draft 2020-12 once, with a value that it allows
    "$schema": DRAFTS[2020], "$id": "https://a.example/b", "$anchor": "top", "$dynamicAnchor": "node", "$comment": "c", "$vocabulary": {"https://a.example/v": True},
    "title": "T", "description": "D", "default": None, "examples": [None], "deprecated": False, "readOnly": False, "writeOnly": True, "type": ["object", "null"],
    "properties": {"a": {"type": "number", "minimum": 0, "maximum": 9.5, "exclusiveMinimum": -1, "exclusiveMaximum": 10, "multipleOf": 0.5},
                   "b": {"type": "string", "minLength": 0, "maxLength": 5.0, "pattern": "^a+$", "format": "date", "contentEncoding": "base64",
                         "contentMediaType": "application/json", "contentSchema": {"type": "object"}},
                   "c": {"type": "array", "prefixItems": [{"const": 1}, True], "items": {"enum": [1, 2]}, "contains": {"minimum": 1}, "minContains": 0,
                         "maxContains": 5, "minItems": 0, "maxItems": 9, "uniqueItems": True, "unevaluatedItems": False},
                   "d": {"$ref": "#/$defs/x~1y"}, "e": {"$dynamicRef": "#node"}, "f": False},
    "patternProperties": {"^x-": {"type": "string"}}, "additionalProperties": {"not": {"type": "null"}}, "propertyNames": {"maxLength": 9},
    "unevaluatedProperties": True, "required": ["a"], "minProperties": 1, "maxProperties": 20, "dependentRequired": {"a": ["b"]},
    "dependentSchemas": {"a": {"required": ["c"]}}, "dependencies": {"a": ["b"], "b": {"type": "object"}}, "definitions": {"old": {"type": "string"}},
    "$defs": {"x/y": {"type": "integer"}}, "if": {"required": ["b"]}, "then": {"minProperties": 2}, "else": {}, "allOf": [{"minProperties": 1}],
    "anyOf": [{"required": ["a"]}, {"required": ["b"]}], "oneOf": [True], "x-made-up": 5}


def found(schema, code="invalid-schema"):
    return [(p.pointer, p.message) for p in problems(schema) if p.code == code]


def put(schema, place, value):
    """A copy of a schema with another value at one place."""
    schema = copy.deepcopy(schema)
    *way, last = place
    node = schema
    for step in way:
        node = node[step]
    node[last] = value
    return schema


def test_a_schema_with_every_keyword_is_right():
    assert problems(RIGHT) == []


@pytest.mark.parametrize(("keyword", "value", "message"), [
    ("type", "int", '"int" stands here, allowed is array, boolean, integer, null, number, object or string; is integer meant?'),
    ("type", "strng", '"strng" stands here, allowed is array, boolean, integer, null, number, object or string; is string meant?'),
    ("type", "any", '"any" stands here, allowed is array, boolean, integer, null, number, object or string'),
    ("type", {}, "{} stands here, allowed is array, boolean, integer, null, number, object or string"),
    ("type", None, "null stands here, allowed is array, boolean, integer, null, number, object or string"),
    ("type", [], "[] stands here, allowed is a list of at least one type"),
    ("properties", [{"a": 1}], "a list stands here, allowed is an object that holds schemas"),
    ("required", True, "true stands here, allowed is a list of names; the object that holds this property lists its name"),
    ("required", "a", '"a" stands here, allowed is a list of names'),
    ("enum", "a", '"a" stands here, allowed is a list'),
    ("minimum", "1", '"1" stands here, allowed is a number'),
    ("maximum", True, "true stands here, allowed is a number"),
    ("exclusiveMinimum", True, "true stands here, allowed is a number; since draft 6 it holds the limit itself"),
    ("multipleOf", 0, "0 stands here, allowed is a number above 0"),
    ("minLength", -1, "-1 stands here, allowed is a whole number, 0 or more"),
    ("maxItems", 1.5, "1.5 stands here, allowed is a whole number, 0 or more"),
    ("uniqueItems", "yes", '"yes" stands here, allowed is true or false'),
    ("pattern", 5, "5 stands here, allowed is a string"),
    ("items", [{}], "a list stands here, allowed is a schema (an object, true or false); in draft 2020-12 a list belongs to prefixItems"),
    ("additionalProperties", "false", '"false" stands here, allowed is a schema (an object, true or false)'),
    ("anyOf", [], "[] stands here, allowed is a list of at least one schema"),
    ("oneOf", {"type": "null"}, "an object stands here, allowed is a list of at least one schema"),
    ("$id", "a#b", '"a#b" stands here, allowed is an address without a part after #'),
    ("$anchor", "1a", '"1a" stands here, allowed is a name that begins with a letter or _ and has no space'),
    ("dependentRequired", [], "[] stands here, allowed is an object that holds lists of names"),
    ("$vocabulary", "x", '"x" stands here, allowed is an object that holds true or false'),
    ("description", ["a"], "a list stands here, allowed is a string"),
    ("title", {}, "{} stands here, allowed is a string"),
    ("format", 70, "70 stands here, allowed is a string"),
])
def test_a_wrong_value_is_told_with_its_place(keyword, value, message):
    ways = [(), ("properties", "a/b~c"), ("properties", "a", "items"), ("$defs", "x"), ("anyOf", 1), ("not",), ("patternProperties", "^x"), ("if",),
            ("properties", "a", "additionalProperties", "prefixItems", 0), ("dependentSchemas", "k"), ("contentSchema",), ("propertyNames",)]
    for way in ways:
        part, schema = {keyword: value}, None
        for step in reversed(way):
            part = [*[{}] * step, part] if isinstance(step, int) else {step: part}
        schema = part
        pointer = "".join("/" + str(step).replace("~", "~0").replace("/", "~1") for step in (*way, keyword))
        assert found(schema) == [(pointer, message)], way
        assert all(problem.level == "error" for problem in problems(schema) if problem.code == "invalid-schema")


def test_the_members_of_a_value_have_places_of_their_own():
    assert found({"required": ["a", 1, "a"], "type": ["string", "nul", "string"]}) == [
        ("/required/1", "1 stands here, allowed is a string"), ("/required/2", '"a" stands here again, allowed is each only once'),
        ("/type/1", '"nul" stands here, allowed is array, boolean, integer, null, number, object or string; is null meant?'),
        ("/type/2", '"string" stands here again, allowed is each only once')]
    assert found({"properties": {"a": None, "b": "string"}, "allOf": [5]}) == [
        ("/properties/a", "null stands here, allowed is a schema (an object, true or false)"),
        ("/properties/b", '"string" stands here, allowed is a schema (an object, true or false)'), ("/allOf/0", "5 stands here, allowed is a schema (an object, true or false)")]
    assert found({"dependentRequired": {"a": ["b", "b"]}, "$vocabulary": {"u": 1}, "dependencies": {"a": 5}}) == [
        ("/dependentRequired/a/1", '"b" stands here again, allowed is each only once'), ("/$vocabulary/u", "1 stands here, allowed is true or false"),
        ("/dependencies/a", "5 stands here, allowed is a schema or a list of names")]
    long = found({"type": "x" * 70})[0][1]
    assert long.startswith(f'"{"x" * 60}..." stands here')


def test_every_keyword_is_looked_at():
    """A value of a wrong kind in place of each value of a right schema is found, unless the keyword allows anything."""
    def places(node, way):
        for key, value in node.items():
            yield (*way, key)
            for step, item in value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ():
                if isinstance(item, dict) and key not in ("default", "examples", "$vocabulary"):
                    yield from places(item, (*way, key, step))
            if isinstance(value, dict) and key in ("not", "if", "items", "contains", "contentSchema", "additionalProperties", "propertyNames"):
                yield from places(value, (*way, key))

    tried = 0
    for place in set(places(RIGHT, ())):
        if place[-1] in ("default", "const", "x-made-up"):
            continue
        for wrong in (None, 3.5, ["a", {}]):
            if wrong == 3.5 and place[-1] in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"):
                continue
            if isinstance(wrong, list) and place[-1] in ("enum", "examples"):
                continue
            pointer = "".join("/" + str(step).replace("~", "~0").replace("/", "~1") for step in place)
            assert any(at == pointer or at.startswith(pointer + "/") for at, _ in found(put(RIGHT, place, wrong))), (place, wrong)
            tried += 1
    assert tried > 150


@pytest.mark.parametrize(("part", "valid"), [
    ({"items": [{"type": "string"}]}, {4, 6, 7, 2019}), ({"items": True}, {6, 7, 2019, 2020}), ({"items": [{"type": "x"}]}, set()), ({"items": []}, set()),
    ({"minimum": 1, "exclusiveMinimum": True}, {4}), ({"exclusiveMinimum": True}, set()), ({"exclusiveMinimum": 1}, {6, 7, 2019, 2020}), ({"maximum": 1, "exclusiveMaximum": 5}, {6, 7, 2019, 2020}),
    ({"required": []}, {6, 7, 2019, 2020}), ({"enum": []}, {6, 7, 2019, 2020}), ({"enum": [1, 1.0]}, {6, 7, 2019, 2020}), ({"enum": [1, True]}, {4, 6, 7, 2019, 2020}), ({"minLength": 2.0}, {6, 7, 2019, 2020}),
    ({"additionalProperties": False}, {4, 6, 7, 2019, 2020}), ({"additionalItems": 5}, {2020}), ({"properties": {"a": True}}, {6, 7, 2019, 2020}), ({"not": True}, {6, 7, 2019, 2020}),
    ({"const": None}, {4, 6, 7, 2019, 2020}), ({"contains": 5}, {4}), ({"if": 5}, {4, 6}), ({"$defs": 5}, {4, 6, 7}), ({"prefixItems": 5}, {4, 6, 7, 2019}), ({"definitions": 5}, set()),
    ({"dependencies": {"a": ["b"]}}, {4, 6, 7, 2019, 2020}), ({"dependencies": {"a": []}}, {6, 7, 2019, 2020}), ({"dependencies": {"a": True}}, {6, 7, 2019, 2020}), ({"examples": {}}, {4}), ({"readOnly": 1}, {4, 6}),
    ({"deprecated": 1}, {4, 6, 7}), ({"$comment": 1}, {4, 6}), ({"id": 5}, {6, 7, 2019, 2020}), ({"$id": "a#b"}, {4, 6, 7}), ({"$anchor": "_a"}, {4, 6, 7, 2020}), ({"$recursiveAnchor": True}, {4, 6, 7, 2019}),
    ({"$recursiveAnchor": "a"}, {4, 6, 7, 2020}), ({"$dynamicRef": 5}, {4, 6, 7, 2019}), ({"$recursiveRef": 5}, {4, 6, 7}), ({"dependentRequired": 5}, {4, 6, 7}), ({"minContains": -1}, {4, 6, 7})])
def test_each_draft_has_its_own_rules(part, valid):
    assert {draft for draft, address in DRAFTS.items() if not found({"$schema": address, "properties": {"p": part}})} == valid
    assert bool(found({"properties": {"p": part}})) == (2020 not in valid)  # MCP: without $schema it is draft 2020-12
    if 7 in valid:
        assert not found({"$schema": "https://json-schema.org/draft-07/schema", "properties": {"p": part}})


def test_the_judge_of_the_drafts_agrees():
    """The package jsonschema on the same schemas. The large comparison is in validation/."""
    jsonschema = pytest.importorskip("jsonschema")
    from jsonschema.validators import validator_for
    table = next(mark for mark in test_each_draft_has_its_own_rules.pytestmark if mark.name == "parametrize").args[1]
    for part, valid in table:
        for draft, address in DRAFTS.items():
            schema = {"$schema": address, "properties": {"p": part}}
            try:
                validator_for(schema).check_schema(schema)
            except jsonschema.SchemaError:
                assert draft not in valid, (draft, part)
            else:
                assert draft in valid, (draft, part)


def test_a_dialect_of_its_own_is_not_judged():
    schema = {"$schema": "https://a.example/dialect", "type": "int"}
    assert [(p.level, p.code, p.pointer) for p in problems(schema)] == [("warning", "unknown-dialect", "/$schema")]
    assert [p.pointer for p in problems({"$schema": 5, "type": "int"})] == ["/$schema", "/type"]


def test_references():
    inner = {"$id": "https://a.example/inner", "$defs": {"n": {"type": "null"}}, "properties": {"q": {"$ref": "#/$defs/n"}, "r": {"$ref": "#here"}}, "$anchor": "here"}
    good = {"$defs": {"a b": {"type": "string"}, "named": {"$anchor": "here"}, "dyn": {"$dynamicAnchor": "node"}, "in": inner}, "properties": {
        "a": {"$ref": "#/$defs/a%20b"}, "b": {"$ref": "#here"}, "c": {"$ref": "#"}, "d": {"$dynamicRef": "#node"}, "e": {"$ref": "https://a.example/inner"},
        "f": {"$ref": "https://a.example/inner#/$defs/n"}, "g": {"$ref": "https://json-schema.org/draft/2020-12/schema"}, "h": {"$ref": "#/properties/a"}}}
    assert problems(good) == []
    for reference, message in [
        ("#/$defs/missing", '"#/$defs/missing" leads nowhere'), ("#/$defs/Adress", '"#/$defs/Adress" leads nowhere; is Address meant?'), ("#nowhere", '"#nowhere" leads nowhere'),
        ("#/$defs/Address/type", '"#/$defs/Address/type" leads to "object", which is no schema'), ("#/required/5", '"#/required/5" leads nowhere'), ("#/required/0/x", '"#/required/0/x" leads nowhere'),
        ("#/required", '"#/required" leads to a list, which is no schema')]:
        schema = {"required": ["a"], "$defs": {"Address": {"type": "object"}}, "properties": {"a": {"items": {"$ref": reference}}}}
        assert [(p.level, *p[1:]) for p in problems(schema)] == [("error", "dead-reference", "/properties/a/items/$ref", message)]
    for reference in ("https://a.example/other.json", "other.json#/a", "http://[broken"):
        assert found({"properties": {"a": {"$ref": reference}}}, "external-reference") == [
            ("/properties/a/$ref", f'"{reference}" leads to another document, and MCP clients must not fetch one on their own')]
        assert [p.code for p in problems({"$id": "https://a.example/", "properties": {"a": {"$ref": reference}}})] == ["external-reference"]


def test_what_a_reference_leads_to_is_read_too():
    schema = {"components": {"Size": {"minimum": "1", "items": {"$ref": "#/components/Other"}}, "Other": {"type": "int"}}, "properties": {"a": {"$ref": "#/components/Size"}}}
    assert [at for at, _ in found(schema)] == ["/components/Size/minimum", "/components/Other/type"]
    assert found({"components": {"Size": {"type": "int"}}}) == []  # a place that nothing leads to is no schema


def test_an_older_id_gives_an_address():
    schema = {"$schema": DRAFTS[4], "id": "http://a.example/root", "definitions": {"x": {"id": "#x", "type": "string"}}, "properties": {"a": {"$ref": "#x"}, "b": {"$ref": "root#/definitions/x"}}}
    assert problems(schema) == []
    beside = {"$schema": DRAFTS[7], "properties": {"a": {"$ref": "#/definitions/x", "$id": "http://b.example/"}}, "definitions": {"x": {"type": "string"}}}
    assert problems(beside) == []  # up to draft 7 nothing counts beside $ref


def test_words_that_are_nearly_keywords():
    for word, value, meant in [("requierd", ["a"], "required"), ("propeties", {}, "properties"), ("propertis", {}, None), ("minlength", 1, "minLength"), ("patern", "a", "pattern"), ("additionalPropertys", False, None),
                               ("example", 1, None), ("requires", ["a"], None), ("items_", {}, "items"), ("nullable", True, None), ("x-enum", ["a"], None), ("types", "string", None), ("tpye", "string", "type"),
                               ("minmum", "1", None), ("_enum", [1], None)]:
        expected = [(f"/properties/p/{word}", f'"{word}" is no keyword and has no effect; is {meant} meant?')] if meant else []
        assert found({"properties": {"p": {word: value}}}, "unknown-keyword") == expected, word


# Contradictions ------------------------------------------------------------------------------

@pytest.mark.parametrize(("schema", "pointer", "message"), [
    ({"minimum": 5, "maximum": 1}, "/minimum", "minimum 5 and maximum 1 leave no value"),
    ({"exclusiveMinimum": 5, "maximum": 5}, "/exclusiveMinimum", "exclusiveMinimum 5 and maximum 5 leave no value"),
    ({"minLength": 9, "maxLength": 3}, "/minLength", "minLength 9 and maxLength 3 leave no value"),
    ({"type": "string", "enum": ["a", 1]}, "/enum/1", "1 can never be given, type allows only string"),
    ({"type": ["string", "null"], "enum": [1, 2]}, "/enum", "none of these values can be given, type allows only string or null"),
    ({"type": "string", "const": 5}, "/const", "5 can never be given, type allows only string"),
    ({"enum": []}, "/enum", "an empty list leaves no value"),
    ({"type": "object", "properties": {"a": {}}, "required": ["a", "b"], "additionalProperties": False}, "/required/1",
     '"b" is required, but it is not in properties and additionalProperties is false'),
    ({"type": "integer", "minimum": 1, "default": 0}, "/default", "0 breaks its own schema: must be at least 1"),
    ({"type": "integer", "default": "5"}, "/default", '"5" breaks its own schema: expected integer, got string'),
    ({"$ref": "#/$defs/n", "example": "x", "$defs": {"n": {"type": "integer"}}}, "/example", '"x" breaks its own schema: expected integer, got string'),
    ({"type": "string", "examples": ["a", 5]}, "/examples/1", "5 breaks its own schema: expected string, got integer"),
])
def test_contradictions_are_advice(schema, pointer, message):
    assert [tuple(p) for p in problems(schema)] == [("warning", "contradiction", pointer, message)]
    nested = problems({"properties": {"p": {"items": schema}}, "$defs": schema.get("$defs", {})})
    assert [(p.level, p.pointer) for p in nested] == [("warning", "/properties/p/items" + pointer)]


def test_what_is_no_contradiction():
    for schema in ({"minimum": 1, "maximum": 1}, {"type": "number", "enum": [1, 2.5]}, {"type": "integer", "const": 1.0}, {"type": "string", "default": "a", "pattern": "^(a+)+$"}, {"type": "string", "default": "b", "pattern": "a"},
                   {"properties": {"a": {}}, "required": ["x-b"], "additionalProperties": False, "patternProperties": {"^x-": {}}}, {"default": 1, "$ref": "#/$defs/n", "$defs": {"n": {"type": "integer"}}},
                   {"$schema": DRAFTS[4], "minimum": 1, "maximum": 1}, {"$id": "https://a.example/", "$defs": {"x": {"$id": "y", "type": "string", "default": 5}}}):
        assert problems(schema) == [], schema


def test_a_default_that_takes_too_long_to_judge_is_left_open():
    """Each schema asks the one below twice, which makes millions of steps."""
    steps = {f"d{i}": {"oneOf": [{"$ref": f"#/$defs/d{i + 1}"}] * 2} for i in range(24)}
    assert problems({"$ref": "#/$defs/d0", "default": 1, "$defs": {**steps, "d24": {"type": "string"}}}) == []


def test_required_names_that_nothing_describes():
    def names(schema):
        return [at for at, _ in found(schema, "undescribed-name")]

    properties = {"a": {"type": "string"}}
    assert found({"type": "object", "properties": properties, "required": ["a", "b"]}, "undescribed-name") == [("/required/1", '"b" is required, but nothing describes it')]
    for schema in ({"properties": properties, "anyOf": [{"required": ["a"]}]}, {"allOf": [{"properties": properties}], "required": ["a"]}, {"properties": properties, "not": {"required": ["c"]}},
                   {"required": ["b"], "additionalProperties": {"type": "string"}}, {"required": ["b"], "$ref": "#/$defs/x", "$defs": {"x": {"properties": {"b": {}}}}},
                   {"required": ["b"], "patternProperties": {"b": {}}}, {"if": {"required": ["c"]}}, {"anyOf": [{"properties": {"b": {}}}], "required": ["b"]}):
        assert names(schema) == [], schema
    assert names({"properties": properties, "anyOf": [{"required": ["c"]}]}) == ["/anyOf/0/required/0"]
    assert names({"properties": {"o": {"type": "object", "required": ["z"]}}}) == ["/properties/o/required/0"]


# Patterns ------------------------------------------------------------------------------------

@pytest.mark.parametrize("pattern", [
    "", "^a$", r"^\d{4}-\d{2}$", r"[^\]a-z]+?", r"(?:a|b)*(?=c)(?!d)(?<=e)(?<!f)", r"(?<year>\d+)\k<year>", r"(a)\1", r"\p{L}\P{Script=Greek}", r"\u{1F600}\u00e9\x41\cA\0", r"[\w-]", r"a{2,}b{1,3}", r"\/\.\$", r"[\b\-]", r"[\u0041-\u{5a}\x61-\x7a\cA-\cZ\t-\r\--\/]",
    "[^]", "[]", r"(?i:a)", "\U0001f600+", r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"])
def test_patterns_that_ecmascript_reads(pattern):
    assert unreadable(pattern) == "" and problems({"pattern": pattern}) == []


@pytest.mark.parametrize(("pattern", "why"), [
    ("[a-z", "a [ is never closed at character 1"), ("(a", "a ( is never closed"), ("a)", "a ) closes nothing at character 2"), ("*a", "* has nothing to repeat at character 1"), ("a\\", "a \\ stands at the end at character 2"),
    ("[z-a]", "z-a is no range at character 1"), ("a{3,1}", "{3,1} ends below its start at character 2"), (r"[\u{5a}-\x41]", r"\u{5a}-\x41 is no range at character 1"), (r"[\r-\t]", r"\r-\t is no range at character 1"), ("(?<1a>b)", "1a is no name for a group at character 1"), ("(?'a'b)", "(? begins no kind of group at character 1"), ("a**", "* has nothing to repeat at character 3")])
def test_patterns_that_nothing_reads(pattern, why):
    assert unreadable(pattern) == why and not python_reads(pattern)
    for schema, at in (({"properties": {"p": {"pattern": pattern}}}, "/properties/p/pattern"), ({"patternProperties": {pattern: {}}}, "/patternProperties/" + pattern)):
        assert [(p.level, p.code, p.pointer) for p in problems(schema)] == [("error", "unreadable-pattern", at)]
        assert problems(schema)[0].message == f"{json.dumps(pattern)} is no regular expression: {why}"


@pytest.mark.parametrize(("pattern", "message"), [
    ("(?i)abc", '"(?i)abc" is Python, not the ECMAScript that JSON Schema means: (? begins no kind of group at character 1'),
    ("(?P<a>b)", '"(?P<a>b)" is Python, not the ECMAScript that JSON Schema means: (? begins no kind of group at character 1'),
    (r"a\-b", r'"a\\-b" cannot be read with the u flag, which the validator ajv sets: \- means nothing at character 2'),
    (r"[\_]", r'"[\\_]" cannot be read with the u flag, which the validator ajv sets: \_ means nothing in [ ] at character 1'),
    ("a{", '"a{" cannot be read with the u flag, which the validator ajv sets: { stands alone at character 2'),
    (r"[\w-z]", r'"[\\w-z]" cannot be read with the u flag, which the validator ajv sets: \w-z is no range at character 1'),
    (r"[\101-\132]", r'"[\\101-\\132]" cannot be read with the u flag, which the validator ajv sets: \101 means nothing in [ ] at character 1'),
    (r"\2(a)", r'"\\2(a)" cannot be read with the u flag, which the validator ajv sets: \2 means nothing at character 1'),
    (r"\k<a>", r'"\\k<a>" cannot be read with the u flag, which the validator ajv sets: no group is called a at character 1')])
def test_patterns_that_only_some_read_are_advice(pattern, message):
    assert [tuple(p) for p in problems({"pattern": pattern})] == [("warning", "narrow-pattern", "/pattern", message)]
