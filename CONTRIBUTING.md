# Contributing to brillQ Probe

Problems, ideas, measurements and pull requests are welcome, in English or Polish.

## Tell us something

- **Something is wrong?** [Open an issue](https://github.com/brillQ-today/brillq-probe/issues/new/choose) with the smallest example that shows it. A list of tool definitions that `brillq-probe lint` can read is enough for most problems.
- **A security problem?** Not in an issue, please: [SECURITY.md](SECURITY.md) says how.
- **You measured it on your own data?** There is a form for that. Results that make us look bad are as useful as good ones.
- **A larger change?** Open an issue first, so that we agree on the direction before you spend time on it.

## Good places to start

- **Hidden instructions that the checks miss**, and innocent texts that they report (`checks.py`).
- **A server that gets a worse mark than it deserves**, or a better one.
- **Mistakes that agents make with real servers** and that a probe could show before.

## Set up

You need Python 3.10 or newer and git.

```bash
git clone https://github.com/brillQ-today/brillq-probe
cd brillq-probe
python -m venv .venv
source .venv/bin/activate                    # on Windows: .venv\Scripts\activate
python -m pip install --upgrade pip          # dependency groups need pip 25.1 or newer
python -m pip install -e . --group dev
```

## Check your change

```bash
python -m pytest                             # about 20 seconds
ruff check .                                 # style
mypy --strict src                            # types
```

```bash
python -m coverage run -m pytest             # lines and branches that no test reaches
python -m coverage combine
python -m coverage report
```

GitHub runs the same checks for every pull request, on Linux with Python 3.10 to 3.15 and on Windows and macOS with Python 3.13, and runs the library [together with the nine others](https://github.com/brillQ-today/brillQ-today/tree/main/integration). The share of lines and branches that the tests run has to stay at 99% or more; the [coverage page](https://github.com/brillQ-today/brillq-probe/tree/coverage) shows every file.

## What we look for

- **A test that fails without your change**, with data that you made up or that may be published.
- **No dependencies.** The library uses the standard library only; `tiktoken` and `tokenizers` are imported when somebody asks for them with `--tokens`. Tools for tests and style belong in the `dev` group of `pyproject.toml`.
- **Messages that a person can act on.** Wrong input gets one line that says what to do and exit code 2, not a traceback.
- **Honest figures.** A number in the README comes from a run that others can repeat, and it says on which data.
- **Plain words** in names, messages and documents.

## Where things are

| | |
|---|---|
| [`badge.py`](src/brillq_probe/badge.py) | A small SVG badge with the probe score, for the README of an MCP server |
| [`checks.py`](src/brillq_probe/checks.py) | Checks on what an MCP server tells an agent: names, descriptions, schemas, annotations and instructions hidden in any of them |
| [`cli.py`](src/brillq_probe/cli.py) | Command line: brillq-probe check, view, pin and lint |
| [`client.py`](src/brillq_probe/client.py) | A small MCP client for stdio and Streamable HTTP servers |
| [`demo_server.py`](src/brillq_probe/demo_server.py) | A small MCP weather server over stdio, used in the examples and tests of brillq-probe |
| [`jsonschema.py`](src/brillq_probe/jsonschema.py) | A JSON Schema validator, standard library only |
| [`metaschema.py`](src/brillq_probe/metaschema.py) | Is a schema itself right? Every mistake with its place, by the rules of its draft |
| [`patterns.py`](src/brillq_probe/patterns.py) | Can a pattern be read? JSON Schema means the regular expressions of ECMAScript |
| [`probe.py`](src/brillq_probe/probe.py) | Probe a live MCP server: connect, read everything an agent reads, send the calls an agent gets wrong, and report what the agent would run into |
| [`steering.py`](src/brillq_probe/steering.py) | How a definition steers an agent apart from the known forms of hidden instructions |
| [`tokens.py`](src/brillq_probe/tokens.py) | How many tokens a text takes: estimated without a tokenizer, or counted with one |
| [`visual.py`](src/brillq_probe/visual.py) | The picture and the report of a probed MCP server, marked like a school paper: a grade, ticks and red pen |
| [`words.py`](src/brillq_probe/words.py) | What every check starts from: a finding, the text as a model reads it, and the words in the name of a tool |
| [`examples/`](examples) | files that the README and the tests use |
| [`validation/`](validation) | measurements on data made by others |
| [`skills/`](skills) | the skill that teaches coding agents to use the library |
| [`tests/`](tests) | the tests; `test_console.py` and `test_report.py` are the same in every brillQ library |
| `_console.py`, `_stage.py` | terminal output and drawing, the same files in all ten brillQ libraries: please open an issue before you change them |

## Licence of contributions

What you contribute is published under the [Apache License 2.0](LICENSE), like the rest of the project (section 5 of the licence). Please send only work that you may give under it.
