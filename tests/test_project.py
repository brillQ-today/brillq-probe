"""The documents of the repository: one version everywhere, and links that lead somewhere."""

import json
import re
import runpy
import sys
from html import unescape
from pathlib import Path
from urllib.parse import unquote

import pytest

import brillq_probe
from brillq_probe.cli import main

ROOT = Path(__file__).resolve().parent.parent


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_the_version_is_the_same_everywhere():
    stated = re.search(r'^version = "([^"]+)"', read("pyproject.toml"), re.M)[1]
    assert brillq_probe.__version__ == stated
    assert f"\nversion: {stated}\n" in read("CITATION.cff")
    assert f"\n## {stated}" in read("CHANGELOG.md")


@pytest.mark.skipif(not (ROOT / ".github").is_dir(), reason="the source archive has no pictures")
@pytest.mark.parametrize("name", ["README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md"])
def test_links_lead_somewhere(name):
    text = re.sub(r"(?ms)^```.*?^```", "", read(name))
    targets = [*re.findall(r"\]\(([^)\s]+)\)", text), *re.findall(r'(?:href|src|srcset)="([^"]+)"', text)]
    files = {unquote(target.split("#")[0]) for target in targets if not re.match(r"(https?|mailto):|#", target)}
    assert sorted(file for file in files if not (ROOT / file).exists()) == []
    headings = {re.sub(r"[^\w\- ]", "", line.lower()).replace(" ", "-") for line in re.findall(r"^#+ (.+)$", text, re.M)}
    assert {target[1:] for target in targets if target.startswith("#")} <= headings


@pytest.mark.skipif(not (ROOT / "validation").is_dir(), reason="the source archive has the texts as they are on PyPI")
def test_the_release_can_put_names_in_the_place_of_addresses():
    """for_pypi.py makes ``pip install brillq-probe`` of ``pip install git+https://…/brillq-probe``; ``name[extra] @ git+…`` would break there."""
    texts = read("README.md") + read("skills/brillq-probe/SKILL.md")
    assert "git+https://github.com/brillQ-today/brillq-probe" in texts and "@ git+" not in texts


def test_the_readme_shows_what_lint_prints(monkeypatch, capsys):
    monkeypatch.chdir(ROOT)
    command, shown = re.search(r"```bash\nbrillq-probe (lint \S+)\n```\n\n```text\n(.*?)\n```", read("README.md"), re.S).groups()
    assert main(command.split()) == 1
    assert capsys.readouterr().out.strip() == shown


@pytest.mark.parametrize("options", [["--call", "safe", "--", "python", "-m", "brillq_probe.demo_server"], ["--", "python", "-m", "brillq_probe.demo_server", "--legacy", "--poison"]])
def test_the_readme_shows_what_check_prints(options, capsys):
    main(["check", *(sys.executable if option == "python" else option for option in options)])
    said = capsys.readouterr().out.split("\n", 1)[1].strip()  # the first line names the command
    server = " ".join(options[options.index("--") + 1:])
    assert f"```bash\nbrillq-probe check {' '.join(options)}\n```\n\n```text\nbrillq-probe: {server}\n{said}\n```" in read("README.md")


@pytest.mark.skipif(not (ROOT / "validation").is_dir(), reason="the source archive has no measurement")
def test_the_measured_figures_are_shown_as_they_are():
    picture = runpy.run_path(str(ROOT / "validation" / "picture.py"))
    for theme in ("light", "dark"):
        for name, phone in (("measured", False), ("measured-phone", True)):
            assert read(f"docs/{name}-{theme}.svg") == picture["draw"](phone).svg(theme), "python validation/picture.py draws it again"
    section = unescape(re.search(r"(?s)## 📏 Measured on data made by others\n.*?(?=\n## )", read("README.md"))[0]).replace('width="100%"', "")
    assert f"{picture['VERDICT']} {picture['describe']()}" in section
    percentages = re.compile(r"\d+(?:\.\d+)?%")
    assert set(percentages.findall(section)) <= set(percentages.findall(picture["describe"]() + read("validation/README.md")))


@pytest.mark.skipif(not (ROOT / "validation").is_dir(), reason="the source archive has no measurement")
def test_the_figures_about_schemas_and_tokens_are_the_measured_ones():
    figures = json.loads(read("validation/results.json"))["figures"]
    real, damaged, valid = (figures["schemas"][part] for part in ("real", "damaged", "valid"))
    readme, page = read("README.md"), read("validation/README.md")
    for label, name in (("**brillQ Probe**", "brillQ Probe"), ("[MCP Tool Card Linter]", "mcp-tool-card-linter"), ("[mcp-tool-lint]", "mcp-tool-lint")):
        row = next(line for line in readme.splitlines() if line.startswith(f"| {label}") and line.count("|") == 5)
        shown = [int(number.replace(",", "")) for number in re.findall(r"[\d,]+", row.split("|", 2)[2])]
        found = [damaged[name]["found"], damaged[name]["as an error, with the place"], valid[name]["refused"]]
        assert shown == ([found[0], damaged["n"], *found[1:], valid["n"]] if name == "brillQ Probe" else found), row
    kinds = damaged["by kind"].values()
    assert {kind["n"] for kind in kinds} == {50} and f"in {len(kinds)} ways and 50 times each" in readme
    schemas = sum(group["schemas"] for group in real.values())
    assert schemas == sum(group["same verdict and places"] for group in real.values()) and f"On {schemas:,} schemas of the official test suite" in readme
    tokens, each = figures["tokens"], lambda row: f"{row['estimate, o200k_base']['each']:.1f}%"
    assert (f"off by {each(tokens['tool definitions'])} for a tool definition and by {each(tokens['languages']['mean and worst'])} for a text in one of "
            f"{len(tokens['languages']) - 1} languages") in readme
    for language, row in tokens["languages"].items():
        if language != "mean and worst":
            total = f"{row['estimate, o200k_base']['in total']:+.1f}%".replace("-", "−")
            assert f"| {language} | {row['o200k_base']:,} | {total} |" in page
