"""Very long names and descriptions: what is found is what stands there, and it comes soon."""

from __future__ import annotations

import time

from brillq_probe import lint
from brillq_probe.checks import _NAMED, _short_names, defined_names


def soon(work):
    """What ``work`` returns. Where the time grew with the square of the length or faster, this would take minutes."""
    began = time.perf_counter()
    result = work()
    assert time.perf_counter() - began < 30
    return result


def tool(name, description="Returns the largest objects.", properties=None):
    return {"name": name, "description": description, "inputSchema": {"type": "object", "properties": properties or {}}}


def test_a_beginning_that_three_tools_share_can_be_left_out():
    names = ["memlab_largest_objects", "memlab_class_histogram", "memlab.find_leaks", "other_largest_things", "other_things"]
    assert _short_names(names) == {"largestobjects", "classhistogram", "findleaks"}
    assert _short_names(names[:2] + names[3:]) == set()


def test_a_name_far_over_the_limit_of_the_protocol_has_no_short_form():
    longest = "a_" * 99 + "bb"  # 200 characters
    assert len(_short_names([longest] * 3)) == 98
    assert _short_names([longest + "b"] * 3) == set()
    tools = [tool("a_" * 30_000 + str(number)) for number in range(3)]
    found = soon(lambda: defined_names(tools))
    assert len(found) == 3  # the names themselves
    report = soon(lambda: lint({"tools": tools}))
    assert sum(finding.level == "error" or "name" in finding.code for finding in report.findings) >= 3


def test_operations_are_found_wherever_their_list_stands():
    text = "Does several things:\n\n\n   - find_points: lists them\n\t* `close_point` (by number)\n\n12) **merge_points** - joins them\n\u2022 \"count_points\": how many\noperation='drop_point', op: list_points"
    assert [found[1] or found[2] for found in _NAMED.finditer(text)] == ["find_points", "close_point", "merge_points", "count_points", "drop_point", "list_points"]
    assert _NAMED.search("one - two: three\n\n\n no_item : x, the actions: many") is None


def test_thousands_of_blank_lines_are_passed_over():
    text = "What it does.\n" + "\n" * 60_000 + "- find_points: lists them" + "\n \t" * 30_000 + "x"
    several = tool("points", text, {"operation": {"type": "string", "description": "What to do."}})
    assert "findpoints" in soon(lambda: defined_names([several]))
    assert soon(lambda: lint({"tools": [several]})).findings is not None
