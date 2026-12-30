"""The picture and the report of this library, drawn from ordinary, empty, large and hostile data."""

import json

import pytest
from test_report import EVIL, check

from brillq_probe import visual
from brillq_probe.cli import main
from brillq_probe.demo import SERVER
from brillq_probe.probe import Report, lint, probe


def both(*reports):
    stage, html = visual.draw(reports[0]), visual.html(reports)
    check(stage, html)
    return stage.svg("light"), html


@pytest.fixture(scope="module")
def good():
    return probe(SERVER, call="safe", timeout=20)


def test_a_good_server_gets_ticks_and_its_grade(good):
    picture, html = both(good)
    assert "ready for agents" in picture and f">{good.score}<" in picture and "get_forecast" in picture
    assert "Calls that were tried" in html


def test_a_poisoned_tool_comes_first(good):
    bad = probe([*SERVER, "--poison"], timeout=20)
    picture, html = both(bad, good)
    assert "poisoned tool" in picture and "do not connect" in picture
    assert html.count("<svg") == 2


def test_a_server_that_does_not_answer_has_no_grade():
    picture, _ = both(Report(EVIL))
    assert "did not answer" in picture and "no grade without an answer" in picture


def test_many_tools_with_hostile_descriptions():
    text = EVIL.replace("\ud800", "")
    picture, _ = both(lint([{"name": f"t{i}", "description": text * (i % 3), "inputSchema": {}} for i in range(20)]))
    assert "14 more tools" in picture


def test_lint_saves_the_report(tmp_path, capsys):
    (tmp_path / "t.json").write_text(json.dumps({"tools": [{"name": "search", "description": "Search the web.", "inputSchema": {"type": "object"}}]}), encoding="utf-8")
    main(["lint", str(tmp_path / "t.json"), "--json", "--report", str(tmp_path / "r.html")])
    json.loads(capsys.readouterr().out)
    assert "search" in (tmp_path / "r.html").read_text(encoding="utf-8")
