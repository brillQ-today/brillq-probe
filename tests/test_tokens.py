"""The estimate of tokens, the ways to count them, and that every output says which of the two it shows."""

import json
import sys
from types import ModuleType

import pytest

from brillq_probe import TokenCounter, definitions, lint, probe, token_counter
from brillq_probe.cli import main, render_tool
from brillq_probe.demo import SERVER
from brillq_probe.tokens import estimate
from brillq_probe.visual import html

TOOL = {"name": "get_note", "description": "Read one note by its title and return the whole text of it.",
        "inputSchema": {"type": "object", "properties": {"title": {"type": "string", "description": "Title of the note."}}, "required": ["title"]}}


# The estimate --------------------------------------------------------------------------------

@pytest.mark.parametrize(("text", "real"), [  # as counted by tiktoken 0.14.0 with o200k_base
    ("The right to be on the bench", 7), ("Hello, world!", 4), ("get_forecast", 3), ("za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144", 11),
    ("2026-01-15T10:00:00Z", 13), ("0.1, 0.25, 1000.75", 14), ("x\t12\t3.5\n", 8), ("\U0001f600\U0001f600\U0001f600", 3),
    ('{"type":"object","properties":{"city":{"type":"string"}}}', 14),
    ("https://example.com/api/v1/users/12345?expand=orders&limit=50\n" * 20, 400),
    ("+----------------------+----------+\n| alpha                |       17 |\n" * 20, 260),
    ("-" * 80, 1), ("*" * 900, 15), ("x" * 900, 113), ("a b " * 500, 1001)])
def test_the_estimate_is_near_what_a_tokenizer_counts(text, real):
    assert abs(estimate(text) - real) <= max(3, 0.35 * real)


def test_every_kind_of_character_has_a_weight():
    assert estimate("") == 0 and estimate(" ") == 1 and estimate("\ud800") == 1
    for word in ("\u043f\u0440\u0430\u0432\u043e", "\u03b4\u03b9\u03ba\u03b1\u03af\u03c9\u03bc\u03b1", "\u05d6\u05db\u05d5\u05ea", "\u062d\u0642", "\u0905\u0927\u093f\u0915\u093e\u0930", "\u0e2a\u0e34\u0e17\u0e18\u0e34",
                 "\u6a29\u5229", "\u3051\u3093\u308a", "\uad8c\ub9ac", "\u10e3\u10e4\u10da\u10d4\u10d1\u10d0", "\u056b\u0580\u0561\u057e", "praw\u00f3", "\u2014", "12", "AB", "x\n\n", "a  b"):
        assert estimate(f"{word} " * 200) >= 100, word


def test_a_very_long_text_is_judged_by_its_first_part():
    assert estimate("one two " * 1_000_000) == pytest.approx(2_000_000, rel=0.001)


# Ways to count -------------------------------------------------------------------------------

class Encoding:
    """Stands in for an encoding of tiktoken: a token is a character. It notes how long the texts were."""

    def __init__(self, name):
        self.name, self.seen = name, []

    def encode_ordinary(self, text):
        text.encode("utf-8")
        self.seen.append(len(text))
        return list(text)


@pytest.fixture
def tiktoken(monkeypatch):
    package, models, made = ModuleType("tiktoken"), ModuleType("tiktoken.model"), {}
    models.MODEL_TO_ENCODING = {"o1": "o200k_base", "gpt-4o": "o200k_base", "gpt-4": "cl100k_base", **{f"m{i}": "cl100k_base" for i in range(8)}}
    package.list_encoding_names = lambda: ["cl100k_base", "o200k_base", "offline"]
    package.encoding_name_for_model = {**models.MODEL_TO_ENCODING, "gpt-4o-mini": "o200k_base"}.__getitem__

    def get_encoding(name):
        if name == "offline":
            raise OSError("no route to host")
        return made.setdefault(name, Encoding(name))

    package.get_encoding, package.made = get_encoding, made
    monkeypatch.setitem(sys.modules, "tiktoken", package)
    monkeypatch.setitem(sys.modules, "tiktoken.model", models)
    return package


def test_an_encoding_or_a_model_names_the_way_to_count(tiktoken):
    counter = token_counter("o200k_base")
    assert (counter.name, counter.models, counter.of("abc"), counter.told(81)) == (
        "o200k_base", ("o1", "gpt-4o"), 3, "81 tokens, counted by o200k_base")
    assert counter.of({"\u0105": [1, 2]}) == len('{"\u0105":[1,2]}')
    by_model = token_counter("gpt-4o-mini")  # the model that was asked for comes first
    assert (by_model.name, by_model.models) == ("o200k_base", ("gpt-4o-mini", "o1", "gpt-4o"))
    assert token_counter(counter) is counter
    with pytest.raises(ValueError, match="no encoding and no model called another-model; its encodings are cl100k_base, o200k_base, offline"):
        token_counter("another-model")
    with pytest.raises(ValueError, match="could not download its table for offline, which it keeps in TIKTOKEN_CACHE_DIR: no route to host"):
        token_counter("offline")


def test_a_long_text_goes_to_the_tokenizer_in_parts_and_once(tiktoken):
    counter = token_counter("o200k_base")
    assert [counter.of(" " * 1_200_000) for _ in range(2)] == [1_200_000] * 2
    assert tiktoken.made["o200k_base"].seen == [500_000, 500_000, 200_000]
    assert counter.of("a\ud800") == 2


def test_a_function_can_count():
    asked = []

    def by_words(text):
        asked.append(text)
        return len(text.split())

    counter = token_counter(by_words)
    assert [counter.of("one two"), counter.of("one two")] == [2, 2] and asked == ["one two"]
    assert counter.told(1200) == "1,200 tokens, counted by by_words"
    report = lint([TOOL], tokens=by_words)
    assert report.to_dict()["tokens_method"] == "by_words" and report.definition_tokens == by_words(json.dumps([TOOL], separators=(",", ":")))
    assert token_counter(type("Ask", (), {"__call__": lambda self, text: 5})()).name == "Ask"


def test_a_missing_package_is_named(monkeypatch, tmp_path, capsys):
    for package in ("tiktoken", "tokenizers"):
        monkeypatch.setitem(sys.modules, package, None)
    with pytest.raises(ValueError, match=r"to count with o200k_base, install the package tiktoken: pip install tiktoken; estimate needs no package"):
        token_counter("o200k_base")
    with pytest.raises(ValueError, match="install the package tokenizers: pip install tokenizers"):
        token_counter("tokenizer.json")
    (tmp_path / "t.json").write_text(json.dumps([TOOL]), encoding="utf-8")
    assert main(["lint", str(tmp_path / "t.json"), "--tokens", "gpt-4o"]) == 2
    assert "pip install tiktoken" in capsys.readouterr().err


def test_a_tokenizer_file(monkeypatch, tmp_path):
    class Tokenizer:
        @classmethod
        def from_str(cls, text):
            if not json.loads(text):
                raise Exception("expected a model")
            return cls()

        def encode(self, text, add_special_tokens):
            assert not add_special_tokens
            return type("Encoded", (), {"ids": text.split()})

    package = ModuleType("tokenizers")
    package.Tokenizer = Tokenizer
    monkeypatch.setitem(sys.modules, "tokenizers", package)
    path = tmp_path / "tokenizer.json"
    path.write_text('{"model": {}}', encoding="utf-8")
    counter = token_counter(str(path))
    assert (counter.name, counter.models, counter.of("one two three")) == (str(path), (), 3)
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match=r"is no tokenizer\.json: expected a model"):
        token_counter(str(path))


def test_the_real_packages_have_what_is_used(tmp_path):
    """Everything but the tables, which tiktoken downloads."""
    tiktoken, tokenizers = pytest.importorskip("tiktoken"), pytest.importorskip("tokenizers")
    assert "o200k_base" in tiktoken.list_encoding_names() and tiktoken.encoding_name_for_model("gpt-4o-mini") == "o200k_base"
    from tiktoken.model import MODEL_TO_ENCODING
    assert MODEL_TO_ENCODING["gpt-4o"] == "o200k_base"
    with pytest.raises(ValueError, match="no encoding and no model"):
        token_counter("another-model")
    words = tokenizers.Tokenizer(tokenizers.models.WordLevel({"[UNK]": 0, "one": 1}, unk_token="[UNK]"))
    words.pre_tokenizer = tokenizers.pre_tokenizers.WhitespaceSplit()
    words.save(str(tmp_path / "tokenizer.json"))
    assert token_counter(str(tmp_path / "tokenizer.json")).of("one two\ud800 one") == 3
    (tmp_path / "other.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match=r"is no tokenizer\.json"):
        token_counter(str(tmp_path / "other.json"))


# Every output says how ------------------------------------------------------------------------

def test_an_estimate_is_called_one_everywhere(capsys):
    report = probe(SERVER, timeout=20)
    told = f"about {report.definition_tokens} tokens in every request, estimated"
    data = report.to_dict()
    assert data["tokens_method"] == "estimate" and data["tokens_models"] == [] and sum(data["tool_tokens"].values()) <= data["definition_tokens"] + 4
    assert f"Tool definitions: {told} (largest: get_forecast" in report.to_text() and told in report.to_markdown()
    page = html([report])
    assert told in page and "Tokens, estimated" in page and "Tokens per request, estimated" in page
    assert main(["view", "--", *SERVER]) == 0
    shown = capsys.readouterr().out
    assert f"4 tools, {told}" in shown and "tokens, estimated; read-only, open world)" in shown and "tokens, estimated)" in shown


def test_a_count_names_its_tokenizer_and_the_models(tiktoken, tmp_path, capsys):
    path = tmp_path / "t.json"
    path.write_text(json.dumps([TOOL]), encoding="utf-8")
    number = len(json.dumps([TOOL], separators=(",", ":")))
    assert main(["lint", str(path), "--tokens", "o200k_base"]) == 0
    shown = capsys.readouterr().out
    assert f"Tool definitions: {number} tokens in every request, counted by o200k_base (largest: get_note {number - 2})" in shown
    assert "These counts are right for o1, gpt-4o\n" in shown and "about" not in shown
    assert main(["lint", str(path), "--tokens", "cl100k_base", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["tokens_method"], len(data["tokens_models"]), data["definition_tokens"]) == ("cl100k_base", 9, number)
    assert "right for gpt-4, m0, m1, m2, m3, m4 and 3 more models" in lint([TOOL], tokens="cl100k_base").to_text()
    assert main(["view", "--tokens", "gpt-4o", "--", *SERVER]) == 0
    assert "tokens in every request, counted by o200k_base" in capsys.readouterr().out
    assert main(["check", "--tokens", "gpt-4o", "--json", "--", *SERVER]) == 0
    assert json.loads(capsys.readouterr().out)["tokens_models"] == ["gpt-4o", "o1"]
    assert "counted by o200k_base" in render_tool(TOOL, token_counter("o200k_base"))


def test_the_size_warnings_say_how_it_was_counted(tiktoken):
    many = [{**TOOL, "name": f"get_note_{i}", "description": f"Read note {i}. " + "It returns the whole text. " * 60} for i in range(30)]
    estimated, counted = ([f.message for f in definitions(many, tokens=way) if f.code == "large-definitions"] for way in ("estimate", "o200k_base"))
    assert estimated[0].startswith("tool definitions take about ") and estimated[0].endswith(" tokens of every request, estimated")
    assert counted[0].endswith(" tokens of every request, counted by o200k_base") and "about" not in counted[0]
    few = TokenCounter("nothing", lambda text: 1)
    assert not [f for f in definitions(many, tokens=few) if f.code == "large-definitions"]
