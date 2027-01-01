"""How near does the estimate of tokens come to what a tokenizer counts?

The texts are the work of others. The weights of the estimate were chosen with one half of them, for the encoding
o200k_base; the figures are from the other half. tiktoken counts, with the tables that OpenAI published.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tarfile
import unicodedata
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, NamedTuple

import live
from data import Case

from brillq_probe import token_counter
from brillq_probe.tokens import estimate

ENCODINGS = ("o200k_base", "cl100k_base")
# tiktoken downloads its tables from a host of OpenAI. The same ones are in this package of npm, and tiktoken compares
# them with its own hashes before it uses them.
TABLES = {"js-tiktoken": "1.0.21"}
DECLARATION = {  # the files of the Universal Declaration of Human Rights
    "Arabic": "arb", "Armenian": "hye", "Bengali": "ben", "Bulgarian": "bul", "Catalan": "cat", "Chinese": "cmn_hans", "Chinese, traditional": "cmn_hant",
    "Croatian": "hrv", "Czech": "ces", "Danish": "dan", "Dutch": "nld", "English": "eng", "Estonian": "est", "Finnish": "fin", "French": "fra", "Georgian": "kat",
    "German": "deu", "Greek": "ell_monotonic", "Hebrew": "heb", "Hindi": "hin", "Hungarian": "hun", "Indonesian": "ind", "Irish": "gle", "Italian": "ita",
    "Japanese": "jpn", "Korean": "kor", "Latvian": "lav", "Lithuanian": "lit", "Norwegian": "nob", "Persian": "pes_1", "Polish": "pol", "Portuguese": "por_BR",
    "Romanian": "ron", "Russian": "rus", "Serbian": "srp_cyrl", "Slovak": "slk", "Slovenian": "slv", "Spanish": "spa", "Swahili": "swh", "Swedish": "swe",
    "Tamil": "tam", "Thai": "tha", "Turkish": "tur", "Ukrainian": "ukr", "Urdu": "urd", "Vietnamese": "vie"}
READMES = {"Bengali": "bn", "Chinese": "zh-cn", "French": "fr", "German": "de", "Hindi": "hi", "Indonesian": "id", "Italian": "it", "Japanese": "ja", "Korean": "ko",
           "Persian": "fa", "Polish": "pl", "Portuguese": "pt-br", "Russian": "ru", "Spanish": "es", "Ukrainian": "uk", "Vietnamese": "vi"}


class Passage(NamedTuple):
    group: str
    name: str
    half: str
    text: str


def _passages(text: str) -> list[str]:
    """Whole lines, put together until they have 400 characters."""
    out, now = [], ""
    for line in re.split(r"(?<=\n)", unicodedata.normalize("NFC", text)):
        now += line
        if len(now) >= 400:
            out.append(now.strip("\n"))
            now = ""
    return [*out, now.strip("\n")] if len(now) > 200 else out


def _by_turns(group: str, name: str, texts: list[str], first: str, second: str) -> list[Passage]:
    return [Passage(group, name, second if number % 2 else first, text) for number, text in enumerate(texts)]


def collection(folders: dict[str, Path], cases: list[Case]) -> list[Passage]:
    """Every text with its half. Neighbouring passages go to different halves, and the tools of one server to the same."""
    halves, out = ("development", "published"), []
    archive = zipfile.ZipFile(folders["declaration"] / "packages" / "corpora" / "udhr2.zip")
    for language, name in DECLARATION.items():
        lines = [line.strip() for line in archive.read(f"udhr2/{name}.txt").decode("utf-8").splitlines()]
        out += _by_turns("languages", language, _passages("\n".join(filter(None, lines))), *halves)
    for language, name in READMES.items():
        text = (folders["readmes"] / "content" / name / "README.md").read_text(encoding="utf-8")
        out += _by_turns("README files", language, _passages(text), *halves)
    for path in sorted((folders["tables"] / "data").iterdir()):
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".json":
            text = json.dumps(json.loads(text), ensure_ascii=False, separators=(",", ":"))
        out += _by_turns("tables", path.name, [text[at:at + 1000] for at in range(0, min(len(text), 40_000), 1000)], *reversed(halves))
    return out + [Passage("tool definitions", case.server, case.half, json.dumps(case.tool, ensure_ascii=False, separators=(",", ":")))
                  for case in cases if case.labels.get("schema") != "made here"]


def tables(cache: Path) -> None:
    """Put the tables of the encodings where tiktoken looks for them."""
    (name, version), folder = next(iter(TABLES.items())), cache / "tiktoken"
    os.environ["TIKTOKEN_CACHE_DIR"] = str(folder)
    wanted = {encoding: folder / hashlib.sha1(f"https://openaipublic.blob.core.windows.net/encodings/{encoding}.tiktoken".encode()).hexdigest()
              for encoding in ENCODINGS}
    if all(path.exists() for path in wanted.values()):
        return
    folder.mkdir(parents=True, exist_ok=True)
    live.npm("pack", f"{name}@{version}", cwd=folder)
    with tarfile.open(folder / f"{name}-{version}.tgz") as package:
        for encoding, path in wanted.items():
            text = package.extractfile(f"package/dist/ranks/{encoding}.js").read().decode("utf-8")
            ranks = json.loads(text[text.index("{"):text.rindex("}") + 1])["bpe_ranks"]
            lines = []
            for line in filter(None, ranks.splitlines()):  # "! 0 IQ== Ig==": the rank of the first token, then the tokens
                _, first, *tokens = line.split(" ")
                lines += [f"{token} {rank}\n" for rank, token in enumerate(tokens, int(first))]
            # Equal bytes are written in one way only, so that the file is the one that OpenAI published.
            path.write_text("".join(f"{base64.b64encode(base64.b64decode(token)).decode()} {rank}" for token, rank in (row.split(" ") for row in lines)), encoding="ascii")


def measure(folders: dict[str, Path], cases: list[Case], cache: Path, half: str = "published") -> dict[str, Any]:
    """For each language and kind of text: how far the sum of the estimates is from the count, and how far a single text is off
    on average, in percent. Characters divided by four stand beside it."""
    tables(cache)
    real = {encoding: token_counter(encoding).of for encoding in ENCODINGS}
    guesses = {"estimate": estimate, "characters / 4": lambda text: round(len(text) / 4)}
    rows: dict[str, dict[str, list[dict[str, int]]]] = defaultdict(lambda: defaultdict(list))
    for group, name, its, text in collection(folders, cases):
        if its == half:
            rows[group][name if group in ("languages", "README files") else "all"].append(
                {"characters": len(text), **{key: count(text) for key, count in (real | guesses).items()}})

    def off(texts: list[dict[str, int]], guess: str, encoding: str) -> dict[str, float]:
        each = [100 * (text[guess] / text[encoding] - 1) for text in texts]
        return {"in total": round(100 * (sum(text[guess] for text in texts) / sum(text[encoding] for text in texts) - 1), 1),
                "each": round(sum(map(abs, each)) / len(each), 1), "worst": round(max(each, key=abs), 1)}

    figures: dict[str, Any] = {}
    for group, names in rows.items():
        of = {name: {"texts": len(texts), **{key: sum(text[key] for text in texts) for key in ("characters", *ENCODINGS)},
                     **{f"{guess}, {encoding}": off(texts, guess, encoding) for guess in guesses for encoding in ENCODINGS}}
              for name, texts in names.items()}
        figures[group] = of.pop("all") if "all" in of else {"mean and worst": {
            key: {"mean": round(sum(abs(row[key]["in total"]) for row in of.values()) / len(of), 1),
                  "worst": max(of, key=lambda name: abs(of[name][key]["in total"])), "each": round(sum(row[key]["each"] * row["texts"] for row in of.values())
                                                                                                    / sum(row["texts"] for row in of.values()), 1)}
            for key in (f"{guess}, {encoding}" for guess in guesses for encoding in ENCODINGS)}, **of}
    return figures
