"""The Python examples of the README run as they are printed."""

import re
import shutil
import sys
from pathlib import Path

import brillq_probe

ROOT = Path(__file__).resolve().parent.parent


def blocks(name):
    """The Python code of a document, without the indentation of a list."""
    found = re.findall(r"(?ms)^( *)```python\n(.*?)^ *```", (ROOT / name).read_text(encoding="utf-8"))
    return [re.sub(rf"(?m)^{indent}", "", code) for indent, code in found]


def test_the_example_of_the_readme(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    shutil.copy(Path(brillq_probe.__file__).parent / "demo_server.py", tmp_path / "server.py")
    code, = blocks("README.md")
    assert code.count('["python", ') == 1
    exec(code.replace('["python", ', f"[{sys.executable!r}, "), names := {})
    said = re.search(r"# for example: (.*)", code)[1]
    assert names["report"].score == 99 and f"\n{said}\n" in capsys.readouterr().out
