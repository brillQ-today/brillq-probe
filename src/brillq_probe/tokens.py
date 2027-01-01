"""How many tokens a text takes: estimated without a tokenizer, or counted with one."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from typing import Any

# What the parts of a text cost in tokens. The costs are fitted to o200k_base, the tokenizer of GPT-4o and GPT-5, on texts in
# 46 languages, README files, tool definitions and tables. The errors on other texts of these kinds are in
# https://github.com/brillQ-today/brillq-probe/tree/main/validation
_COSTS = [(re.compile(part), cost) for part, cost in (
    (r"[A-Z](?![a-z\u00c0-\u024f])", 0.51),  # a capital in a row of them
    (r"[\u0400-\u052f]+", 1.86),  # a word in Cyrillic
    (r"[\u0370-\u03ff\u0590-\u05ff\u0e00-\u0e7f]", 0.42),  # Greek, Hebrew, Thai
    (r"[\u0600-\u06ff\u0900-\u0dff\u1000-\u109f\u1780-\u17ff]", 0.37),  # Arabic, the scripts of India, Burmese, Khmer
    (r"[\u0530-\u058f\u10a0-\u10ff]", 0.30),  # Armenian, Georgian
    (r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]", 0.79),  # kana, Chinese characters, Hangul
    (r"[0-9]{1,3}", 1.32),
    (r"[^\S\n](?=[0-9])", 0.85),  # the space before a number
    (r"[^\S\n]{2,}", 0.86),  # spaces that make an indent or a column
    (r"\n\s*", 1.06),
    (r"[!-/:-@\[-`{-~]+", 0.32),  # a group of punctuation, quotes and brackets
    (r"([!-/:-@\[-`{-~])\1{0,15}", 0.24),  # each of them, where a line such as ------ counts once
    (r"[^\x00-\x7f\u00c0-\u024f\u0370-\u06ff\u0900-\u0dff\u0e00-\u0e7f\u1000-\u10ff\u1780-\u17ff\u1e00-\u1eff\u3040-\u30ff"
     r"\u3400-\u9fff\uac00-\ud7af]", 1.29),  # everything else, such as dashes and emoji
)]
_WORD = re.compile(r"[A-Z]?[a-z\u00c0-\u024f\u1e00-\u1eff]+")
_LETTERS = {**dict.fromkeys("jkvwz", 0.94), **dict.fromkeys("afghilmpsuy", 0.41)}
_LONG = 500_000  # characters read at once; tiktoken breaks down on a million spaces


def _word(word: str) -> float:
    """A word is at least one token, as most English words are, and more when it has many letters that other languages prefer."""
    letters = sum(_LETTERS.get(letter, 1.29 if "\x7f" < letter < "\u0250" else 0.0) for letter in word.lower())
    return max(1.0, letters - 0.56, len(word) / 12)


def estimate(text: str) -> int:
    """About as many tokens as ``o200k_base`` makes of a text, told from its kinds of characters."""
    if len(text) > _LONG:  # its first part stands for the rest
        return round(estimate(text[:_LONG]) * len(text) / _LONG)
    words = sum(number * _word(word) for word, number in Counter(_WORD.findall(text)).items())
    return max(round(words + sum(cost * len(part.findall(text)) for part, cost in _COSTS)), 1 if text else 0)


@dataclass(frozen=True)
class TokenCounter:
    """A way to count tokens: its name, its function, and the models that read a text in just these tokens."""

    name: str
    count: Callable[[str], int]
    models: tuple[str, ...] = ()

    def of(self, value: Any) -> int:
        """The tokens of a text, or of any other value written as JSON without spaces."""
        return self.count(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":")))

    @property
    def how(self) -> str:
        return "estimated" if self.count is estimate else f"counted by {self.name}"

    def told(self, number: int, where: str = "") -> str:
        """A number of tokens in words: ``about 95 tokens, estimated`` or ``81 tokens, counted by o200k_base``."""
        return f"{'about ' if self.count is estimate else ''}{number:,} tokens{where}, {self.how}"


ESTIMATE = TokenCounter("estimate", estimate)


def token_counter(method: str | Callable[[str], int] | TokenCounter = ESTIMATE) -> TokenCounter:
    """The way to count that ``method`` names: ``estimate``, an encoding or a model that the package tiktoken knows
    (``o200k_base``, ``gpt-4o``), or the path of a ``tokenizer.json``, which the package tokenizers reads. A function from
    a text to a number can stand for it, for example one that asks the API of a provider; it is asked once for each text."""
    if isinstance(method, TokenCounter):
        return method
    if not isinstance(method, str):
        return TokenCounter(getattr(method, "__name__", type(method).__name__), lru_cache(None)(method))
    if method == ESTIMATE.name:
        return ESTIMATE
    if method.endswith(".json"):
        reader = _package("tokenizers", method).Tokenizer
        source = Path(method).read_text(encoding="utf-8")
        try:
            tokenizer = reader.from_str(source)
        except Exception as error:  # the package raises nothing more precise
            raise ValueError(f"{method} is no tokenizer.json: {error}") from None
        return _in_parts(method, lambda text: len(tokenizer.encode(text, add_special_tokens=False).ids))
    tiktoken = _package("tiktoken", method)
    known = tiktoken.list_encoding_names()
    try:
        name = method if method in known else tiktoken.encoding_name_for_model(method)
    except KeyError:
        raise ValueError(f"tiktoken knows no encoding and no model called {method}; its encodings are {', '.join(known)}") from None
    try:
        encoding = tiktoken.get_encoding(name)
    except Exception as error:  # of the package that fetches the table
        raise ValueError(f"tiktoken could not download its table for {name}, which it keeps in TIKTOKEN_CACHE_DIR: {str(error)[:200]}") from None
    models = [model for model, used in import_module("tiktoken.model").MODEL_TO_ENCODING.items() if used == name]
    return _in_parts(name, lambda text: len(encoding.encode_ordinary(text)), dict.fromkeys([method, *models] if method != name else models))


def _package(name: str, method: str) -> Any:
    try:
        return import_module(name)
    except ImportError:
        raise ValueError(f"to count with {method}, install the package {name}: pip install {name}; {ESTIMATE.name} needs no package") from None


def _in_parts(name: str, count: Callable[[str], int], models: dict[str, None] | None = None) -> TokenCounter:
    """A counter that hands a very long text on in parts, and half of a surrogate pair as a question mark."""
    def whole(text: str) -> int:
        text = text.encode("utf-8", "replace").decode("utf-8")
        return sum(count(text[at:at + _LONG]) for at in range(0, len(text), _LONG))

    return TokenCounter(name, lru_cache(None)(whole), tuple(models or ()))
