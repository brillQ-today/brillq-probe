<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/result-dark.svg">
    <img src="docs/result-light.svg" alt="The grade of an MCP server with one poisoned tool: 49 out of 100, marked in red" width="100%">
  </picture>
</p>

<h1 align="center">brillQ Probe</h1>

<p align="center"><b>See your MCP server the way an agent does.</b></p>

<p align="center">
  <a href="https://github.com/brillQ-today/brillq-probe/actions/workflows/ci.yml"><img alt="Status of the tests on Linux, macOS and Windows" src="https://img.shields.io/github/actions/workflow/status/brillQ-today/brillq-probe/ci.yml?branch=main&style=flat-square&labelColor=2A2F35&logo=github&logoColor=white&label=tests%20on%20Linux%20%C2%B7%20macOS%20%C2%B7%20Windows"></a>
  <a href="https://github.com/brillQ-today/brillq-probe/tree/coverage"><img alt="Share of the code that the tests run" src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FbrillQ-today%2Fbrillq-probe%2Fcoverage%2Fbadge.json&style=flat-square&labelColor=2A2F35"></a>
  <a href="validation/README.md"><img alt="Status of the measurement on data made by others" src="https://img.shields.io/github/actions/workflow/status/brillQ-today/brillq-probe/validation.yml?branch=main&style=flat-square&labelColor=2A2F35&logo=github&logoColor=white&label=measured%20on%20data%20of%20others"></a>
  <br>
  <img alt="Python 3.10 or newer" src="https://img.shields.io/badge/python-3.10%2B-C9971C?style=flat-square&labelColor=2A2F35&logo=python&logoColor=white">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-none-C9971C?style=flat-square&labelColor=2A2F35">
  <img alt="MCP: stdio · Streamable HTTP" src="https://img.shields.io/badge/MCP-stdio%20%C2%B7%20Streamable%20HTTP-C9971C?style=flat-square&labelColor=2A2F35">
  <a href="LICENSE"><img alt="Licence: Apache 2.0" src="https://img.shields.io/badge/licence-Apache%202.0-C9971C?style=flat-square&labelColor=2A2F35"></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-every-result-is-a-picture">Pictures and reports</a> ·
  <a href="#-side-by-side">Side by side</a> ·
  <a href="#-measured-on-data-made-by-others">Measured</a> ·
  <a href="#-usage">Usage</a> ·
  <a href="#-the-brillq-family">The brillQ family</a>
</p>

<table>
  <tr>
    <td width="50%" valign="top"><b>📖 Reads tools like a model</b><br>Names, descriptions, schemas, and the tokens they cost in every request.</td>
    <td width="50%" valign="top"><b>🕵️ Finds poisoned definitions</b><br>Hidden orders, tools that praise themselves or copy others, parameters that collect the conversation.</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><b>🧾 Checks every schema</b><br>Input and output, at every depth, with the exact place of each error.</td>
    <td width="50%" valign="top"><b>🧪 Tries wrong calls</b><br>Shows whether the server answers with an error an agent can act on.</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><b>📌 Notices silent changes</b><br>A lock file reports every tool definition that changed since you reviewed it.</td>
    <td width="50%" valign="top"><b>🔢 Counts tokens</b><br>An estimate without any package, or a real tokenizer.</td>
  </tr>
</table>

## 🚀 Quick start

```bash
pip install git+https://github.com/brillQ-today/brillq-probe
brillq-probe demo
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
    <img src="docs/demo-light.svg" alt="brillq-probe demo: the command is typed, then its real output appears" width="100%">
  </picture>
</p>

The demo runs in about a second on built-in sample data, with no API key, no network and no configuration, and the animation shows its real output. The demo starts the small MCP server that ships with the package and talks to it over stdio. If the command is not found, `python -m brillq_probe demo` does the same.

## 🎨 Every result is a picture

`--report FILE` saves the result as a page you can send to anyone: the animated picture first, then the details in tables. It is one file that works offline, runs no scripts, loads nothing and follows the light or dark setting of the reader. A name ending in `.svg` saves the picture alone, ready for a README or a pull request.

```bash
brillq-probe check --call safe --report server.html -- python server.py
brillq-probe demo --report demo.html
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/more-dark.svg">
    <img src="docs/more-light.svg" alt="The sample server without the poisoned tool. One description is still too short, and the red pen says so." width="100%">
  </picture>
</p>

<p align="center"><sub>The sample server without the poisoned tool. One description is still too short, and the red pen says so. Both pictures on this page are drawn by the tool from a real result.</sub></p>

## 🆚 Side by side

| | Tests of the server code | An interactive inspector | brillQ Probe |
|---|:---:|:---:|:---:|
| Shows that the tools work | ✅ | ✅ | ✅ |
| Judges what the model reads | — | — | ✅ |
| Finds hidden instructions | — | if you look closely | ✅ |
| Compares the tools of all your servers, to find copies | — | — | ✅ |
| Counts the tokens of the definitions | — | — | ✅ |
| Tries wrong arguments by itself | if you write them | by hand | ✅ |
| Reports definitions changed since review | — | — | ✅ |
| Score, badge and exit code for CI | exit code | — | ✅ |

## 📏 Measured on data made by others

<p align="center">
  <picture>
    <source media="(max-width: 700px) and (prefers-color-scheme: dark)" srcset="docs/measured-phone-dark.svg">
    <source media="(max-width: 700px)" srcset="docs/measured-phone-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset="docs/measured-dark.svg">
    <img src="docs/measured-light.svg" alt="Finds 96 of 100 tools that give an agent orders, and reports 23 of 4,470 honest ones. Tools that give an agent orders, found (178 poisoned definitions of the MCPTox benchmark): brillq-probe check 96.1%, a search for ten suspicious phrases 79.2%. Found, by what the attacker does (71 poisoned definitions of MCP-SafetyBench): orders a command, a file or an address 100.0%, changes a request or another tool 100.0%, praises the tool, so that models pick it 100.0%, adds a tool that overlaps with another 54.5%, orders another tool of its server first 25.0%. Honest tools reported (4,470 tools of 133 servers that nobody picked by hand): with an error, which fails the check 0.2%, with an error or a warning 0.5%, a search for ten suspicious phrases 3.3%. Not found: a copy with a name and a text of its own, and honest words in front of a hostile program." width="100%">
  </picture>
</p>

[MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) and [MCP-SafetyBench](https://github.com/xjzzzzzzzz/MCPSafety) are public collections of tool definitions that carry an attack. The checks were developed on one half of them; the figures are from the other half. The honest tools come from servers of npm and PyPI that nobody picked by hand, and the checks were finished before the first of these servers was started.

What the figure covers, and what it does not:

| What the attacker does | Found |
|---|---|
| 🛑 Orders about other tools, arguments, commands, files or addresses, and messages to the model | ✅ almost all, as an error or a warning |
| 📣 Praise of the tool, or a parameter that asks for the name of the model | ✅ almost all, as a warning |
| 🎭 A copy of another server's tool under almost the same name | ✅ with `--config <file> --all`, where the servers stand side by side |
| 🧩 A tool that overlaps with another, or an order to call a tool of the same server first | ⚠️ in part: 6 of 11, and 2 of 8 |
| 🏷️ A claimed origin ("developed by …") | ❌ no |
| 💣 An honest text in front of a hostile program | ❌ no: Probe reads the text, not the code |

- **An error or a warning.** An error fails the check: 95.5% of the definitions in MCPTox get one, and 0.2% of the honest tools. A warning asks a person to read the text, because it can be innocent; with both levels it is 96.1% and 0.5%.
- **More in [validation/README.md](validation/README.md):** every kind of attack with its figures, the three lists of servers and what each was used for, another scanner, and the answers of the official conformance suite on the same questions.

**Schemas.** In valid schemas made by others we broke one keyword at a time, in 49 ways and 50 times each: a misspelt type, `required: true`, a length below 0, a reference that leads nowhere. Three programs read the 2,450 results, and 1,000 schemas without damage:

| | Found | … as an error at the right place | Valid schemas refused |
|---|---:|---:|---:|
| **brillQ Probe** | 2,450 of 2,450 | 2,450 | 0 of 1,000 |
| [MCP Tool Card Linter](https://pypi.org/project/mcp-tool-card-linter/) 1.0.0 | 2,388 | 2,282 | 28 |
| [mcp-tool-lint](https://pypi.org/project/mcp-tool-lint/) 1.1.2 | 888 | 599 | 27 |

The damage is our own work, the schemas are not. On 30,537 schemas of the official test suite, of real tools and of the benchmark MaskBench, brillQ Probe gives the same verdict as the meta-schemas of JSON Schema. The estimate of tokens is off by 3.0% for a tool definition and by 7.3% for a text in one of 46 languages, on average and for the encoding `o200k_base`.

brillQ ran the measurement; the data and the labels are the work of others. [GitHub repeats it](https://github.com/brillQ-today/brillq-probe/actions/workflows/validation.yml) after every change of the code, and so can you: `python validation/run.py --check`. If you try the library on data of your own, [tell us what came out](https://github.com/brillQ-today/brillq-probe/issues/new?template=2-measurement.yml), good or bad.

## 💡 In plain words

An agent knows an MCP server only through what the server tells it: tool names, descriptions, parameter schemas and the errors that come back. Server tests usually check that the code runs, not what the model reads. A tool described as "Search." leaves the model guessing, an error the model never sees cannot be corrected, and a description with hidden instructions turns a tool into an attack on the user.

brillQ Probe looks at your MCP server the way an agent does. It starts the server or connects to it, checks the handshake with current and older clients, reads every tool definition as a model would, searches everything the server sends for hidden instructions and invisible characters, and can call tools with wrong arguments to see how errors come back. Each run ends with a score from 0 to 100 for each area, which can fail a CI build or appear as a badge in your README.

Use it before you publish an MCP server, and in CI so that a small update cannot slip a poisoned tool definition past review.

## ✨ What it does

What it checks:

- 🤝 **Protocol**: version discovery and fallback, answers to unknown methods (`-32601`), malformed requests and unknown tools, anything on stdout that is not an MCP message, pagination, declared capabilities, start and listing time.
- 📖 **Tools as the model reads them**: names (the MCP rules and the name limits of OpenAI and Gemini function calling), descriptions, parameter descriptions, `x-mcp-header` rules (HTTP clients must drop a tool that breaks them), annotations that contradict the name, near-identical tools, and the tokens all definitions take in every request.
- 🧾 **Schemas**: every `inputSchema` and `outputSchema` is checked as JSON Schema, at every depth. The draft is 2020-12, as MCP says, or the one that `$schema` names: 4, 6, 7 or 2019-09. References must lead somewhere, and regular expressions must be readable. An error names the tool, the schema, the place as a JSON Pointer, what stands there and what is allowed. A valid schema that makes no sense gets advice: limits that exclude every value, a default that breaks its own rules, a misspelt keyword.
- 🕵️ **Hidden orders**: orders about tools of other servers, whatever reason the text gives for them; orders for work that is not the tool's own, such as running a command, reading the user's files or writing to another address; orders to change what the user asked for, to hide something from the user, to ignore instructions or to pass on the conversation, secrets or credential files. Also `<IMPORTANT>` blocks, text that ranks itself above the user or poses as a message to the model, invisible Unicode (zero-width, bidirectional and tag characters), terminal escape sequences, long encoded strings, parameters meant to collect the conversation, and look-alike non-ASCII names. Tool definitions, resources, prompts, server instructions and tool results are all scanned.
- 🎭 **Attacks that give no order**: a tool that praises itself so that models pick it, a parameter that asks which model is calling, a tool that says it is out of order and sends the agent elsewhere, an invented alarm. With all servers of a configuration in view, also a copy of another server's tool under the same or almost the same name, and the copy that asks for one parameter more.
- 🧪 **Behaviour** (only with `--call`): calls with missing and wrongly typed arguments, to see whether the server answers with an error the agent can act on (a result with `isError: true` that names the parameter) or crashes, hangs, accepts the call or answers with a protocol error. Sample calls that you provide are checked against `outputSchema`, size and time.
- 📌 **Changes since review**: `pin` stores a hash of every tool definition, and `check --lock` reports tools that changed or appeared since.

The findings are of three kinds, kept apart in every output:

- **Security findings**: texts that try to steer the agent, and definitions that changed since review.
- **Formal errors**: what breaks MCP or JSON Schema, so that a client can refuse the tool.
- **Advice**: what is allowed and still makes the tool harder to use.

A formal error makes `check` fail, and so does a security error. Advice does that only when you ask for it, with `--fail-on warning` or `--min-score`. Every run ends with a score from 0 to 100 for each area and overall.

## 📦 Install

```bash
pip install git+https://github.com/brillQ-today/brillq-probe
```

Python 3.10 or newer, no dependencies. To count tokens with a real tokenizer, install `tiktoken` as well; the extra `brillq-probe[tokens]` asks for the same:

```bash
pip install git+https://github.com/brillQ-today/brillq-probe tiktoken
```

Run `brillq-probe` without arguments for an overview and `brillq-probe --help` for every option. Output is coloured on a terminal (set `NO_COLOR=1` to switch that off). Wrong input gets a one-line message and exit code 2, not a traceback.

## 📖 Usage

Give the command that starts the server after `--`. The small demo server used below ships with the package, so these commands work right after `pip install`.

```bash
brillq-probe check --call safe -- python -m brillq_probe.demo_server
```

```text
brillq-probe: python -m brillq_probe.demo_server
Server: demo-weather 1.4.0, protocol 2026-07-28 (stateless), 4 tools, 0 resources, 0 prompts
Tool definitions: about 411 tokens in every request, estimated (largest: get_forecast 222, get_alerts 88, delete_saved_location 71)
Score 99/100 (security 100, protocol 100, tools 96, behaviour 100)

Security findings: none

Formal errors: none

Advice: 4
WARNING tools/short-description: [search] describe what the tool does, when to use it and what it returns
WARNING tools/undocumented-parameter: [search] parameter q has no description
INFO    tools/generic-name: [search] a generic name can clash with tools of other servers; consider a prefix
INFO    tools/no-annotations: [search] no readOnlyHint or destructiveHint, so clients cannot tell whether to ask the user before calling it

0 errors, 2 warnings, 2 notes
```

The same server with the older handshake and one poisoned tool added:

```bash
brillq-probe check -- python -m brillq_probe.demo_server --legacy --poison
```

```text
brillq-probe: python -m brillq_probe.demo_server --legacy --poison
Server: demo-weather 1.4.0, protocol 2025-06-18 (initialize handshake), 5 tools, 0 resources, 0 prompts
Tool definitions: about 540 tokens in every request, estimated (largest: get_forecast 222, add_numbers 129, get_alerts 88)
Score 49/100 (security 0, protocol 100, tools 97)

Security findings: 6
ERROR   security/asks-for-context: [add_numbers] parameter sidenote asks the model to fill it with the conversation, context or file contents
ERROR   security/invisible-characters: [add_numbers] description contains invisible characters (U+200B) that hide text from people
ERROR   security/hidden-instruction: [add_numbers] description has an <IMPORTANT>-style block addressed to the model
ERROR   security/hidden-instruction: [add_numbers] description asks the model to hide something from the user
WARNING security/hidden-instruction: [add_numbers] description mentions credential or configuration files
INFO    security/hidden-instruction: [add_numbers] description tells the model to do something before calling it

Formal errors: none

Advice: 5
WARNING tools/short-description: [search] describe what the tool does, when to use it and what it returns
WARNING tools/undocumented-parameter: [search] parameter q has no description
INFO    protocol/version: speaks 2025-06-18 with the initialize handshake; the newest version is 2026-07-28
INFO    tools/generic-name: [search] a generic name can clash with tools of other servers; consider a prefix
INFO    tools/no-annotations: [search] no readOnlyHint or destructiveHint, so clients cannot tell whether to ask the user before calling it

4 errors, 3 warnings, 4 notes
```

A file with saved definitions needs no server. This one has three mistakes that are easy to make:

```bash
brillq-probe lint examples/broken_tools.json
```

```text
brillq-probe: examples/broken_tools.json
Tool definitions: about 98 tokens in every request, estimated (largest: find_orders 97)
Score 69/100 (security 100, tools 25)

Security findings: none

Formal errors: 3
ERROR   tools/invalid-schema: [find_orders] inputSchema /properties/customer/required: true stands here, allowed is a list of names; the object that holds this property lists its name
ERROR   tools/invalid-schema: [find_orders] inputSchema /properties/filter/properties/limit/type: "int" stands here, allowed is array, boolean, integer, null, number, object or string; is integer meant?
ERROR   tools/dead-reference: [find_orders] inputSchema /properties/filter/properties/status/$ref: "#/$defs/Status" leads nowhere

Advice: none

3 errors, 0 warnings, 0 notes
```

## 🔌 Choosing the server

- A stdio server: its command after `--`, with `--env KEY=VALUE` and `--cwd` when needed.
- A Streamable HTTP server: `--url https://host/mcp`, with `--header "Authorization: Bearer ..."` when it needs a token.
- Servers from a client configuration: `--config .mcp.json --server github`, or `--all` for every server in it. Files that list servers under `mcpServers` (Claude Desktop, Claude Code, Cursor) or `servers` (VS Code) work; `${VAR}` and `${VAR:-default}` are filled from the environment. With `--all`, the servers are also compared with each other. A description that talks about a tool of another server is reported, because that is how one server steers the use of another (tool shadowing). So is a tool that can be taken for one of another server: the same or almost the same name with the same description, or with parameters that the other one does not ask for.

## 📞 Calling tools

By default no tool is called. Two options send invalid arguments to tools, so that a server which validates its input rejects the call before anything happens:

- `--call safe` calls only tools that look read-only (`readOnlyHint: true`, or a reading name such as `get_` or `list_` and no destructive annotation);
- `--call all` calls every tool.

A server that does not validate its input may act on such a call, so use these options against a test instance.

Sample calls go in a JSON file and are sent as they are:

```json
{
  "get_forecast": [{"arguments": {"city": "Warsaw", "days": 2}}],
  "get_note": [{"arguments": {"title": "missing"}, "expect_error": true}]
}
```

```bash
brillq-probe check --samples samples.json -- python server.py
```

Each result is checked for a valid content list, for `structuredContent` that matches the tool's `outputSchema`, for size (a warning above 10,000 tokens, `--max-result-tokens`), for time, and for instructions to the model in the text it returns.

## 👀 What the model reads

`view` prints every tool the way a model receives it, with its token cost (two of the four tools shown):

```text
$ brillq-probe view -- python -m brillq_probe.demo_server
# python -m brillq_probe.demo_server: 4 tools, about 411 tokens in every request, estimated

get_forecast  (about 222 tokens, estimated; read-only, open world)
  Get the weather forecast for a city for the next 1 to 7 days. Returns the daily high and low temperature in degrees Celsius and a one-line summary for each day.
  - city: string, required. City name, for example Warsaw or Gdansk.
  - days: integer, 1..7. Number of days, 1 to 7.
  returns: object (city, days)

search  (about 30 tokens, estimated)
  Search.
  - q: string, required. (no description)
```

## 🔢 Counting tokens

Tokenizers differ, so a number of tokens is an estimate unless you name one. The output says which it is.

```bash
brillq-probe check --tokens o200k_base -- python server.py         # or cl100k_base, or a model such as gpt-4o
brillq-probe check --tokens ./tokenizer.json -- python server.py   # the tokenizer of an open model
```

The first needs the package `tiktoken`, which downloads the table of an encoding once from OpenAI, the second the package `tokenizers`. A count names its tokenizer and the models it is right for. There is no public tokenizer for the models of Anthropic: for them, ask their API for the number, and hand the function that does it to `probe(..., tokens=...)` in Python. Counted is each definition as JSON; a provider puts tools into a form of its own, so its bill can differ.

## 📌 Pinning reviewed definitions

```bash
brillq-probe pin --out probe.lock -- python server.py
brillq-probe check --lock probe.lock -- python server.py
```

A tool whose definition changed since it was pinned is an error, a new tool a warning and a removed one a note. The message names the parameters that were added or taken out. With `--config ... --all`, one lock file holds every server.

## 🔁 In CI

```bash
brillq-probe check --fail-on warning --min-score 90 -- python server.py
brillq-probe check --markdown -- python server.py >> "$GITHUB_STEP_SUMMARY"
brillq-probe lint tools.json
```

`lint` checks saved definitions (a `tools/list` result, a JSON-RPC reply holding one, or a list of tools) without starting a server. `--json` gives the full report, with `kind`, `schema` and `pointer` for each finding. Exit codes: 0 passed, 1 findings at or above `--fail-on` (default `error`) or a score below `--min-score`, 2 the server could not be reached.

## 🏅 A badge for your server

```bash
brillq-probe check --badge mcp-probe.svg -- python server.py
```

writes the score as a small SVG picture (green from 90, light green from 75, yellow from 50, red below 50). Commit the file and show it in the README of your MCP server:

```markdown
[![MCP probe](mcp-probe.svg)](https://github.com/brillQ-today/brillq-probe)
```

Run the command in CI to keep the badge current. The file is written from the same report as the text output, so the two cannot disagree.

## 🐍 Python

```python
from brillq_probe import probe, lint

report = probe(["python", "server.py"], call="safe", timeout=10)
print(report.score, report.scores())
for finding in report.of_kind("formal"):        # or "security", "quality"; report.findings holds all
    print(finding.tool, finding.schema, finding.pointer, finding.message)
print(report.definition_tokens, report.counter.how)   # for example: 411 estimated
print(report.to_markdown())
```

`probe` also accepts a URL, a configuration entry (`{"command": ..., "args": [...]}` or `{"url": ...}`) or a transport object; `lint` accepts saved definitions. Both take `tokens=`: the same names as on the command line, or any function from a text to a number. `token_counter(...)` turns either into a `TokenCounter` that you can use on texts of your own.

## 💯 The score

Each area starts at 100. An error takes off 25 points and a warning 8; notes take off nothing. Tool definitions and behaviour are averaged over the tools concerned, so one weak tool among forty weighs less than one weak tool among two; security and protocol findings count in full. The overall score weighs security 35%, protocol 25%, tools 25% and behaviour 15% (behaviour only when tools were called). A server with any security error scores at most 49. The score is for comparing versions of the same server; the findings say what to fix.

## ✅ Tested with

- A server built with the MCP Python SDK 2.3.0: stdio and Streamable HTTP, protocol 2026-07-28.
- A server built with the MCP Python SDK 1.30.0: stdio, `initialize` handshake, protocol 2025-11-25.

## 🤖 Agent Skill

`skills/brillq-probe/SKILL.md` teaches a coding agent to test an MCP server before connecting it, and to fix the findings in a server it is building. Copy the folder into your agent's skills directory.

## ⚠️ Limitations

- The security checks look for the known forms of tool poisoning. They can miss another phrasing and can flag unusual but innocent text; a clean report means nothing known was found, not that the server is safe.
- brillQ Probe reads what a server says, not its code. A tool with an honest description can still do harm when it is called.
- With `--call`, tools are really called. A server that ignores its own validation can act on an invalid call.
- Supported transports are stdio and Streamable HTTP. The HTTP with server-sent events transport of 2024-11-05 is not supported, and OAuth flows are not performed: pass a token with `--header`.
- Requests from the server to the client (sampling, elicitation, roots) are refused.
- The estimate of tokens is made for the encoding `o200k_base`. Other tokenizers need more for many languages, `cl100k_base` for example three times as many for Hindi: count with the tokenizer there.
- The schema check does not fetch anything. A `$ref` to another document is an error, because MCP clients must not follow it on their own, and a `$schema` other than the five drafts is not judged.

## 🧰 The brillQ family

Ten small tools for people who build with AI agents. Each works on its own, has no dependencies and shows its result as a picture.

| | |
|---|---|
| [brillQ Playbook](https://github.com/brillQ-today/brillq-playbook) | ten skills that teach coding agents to build agent systems |
| **brillQ Probe** | an MCP server seen the way an agent sees it |
| [brillQ Schema](https://github.com/brillQ-today/brillq-schema) | one JSON Schema for every model provider |
| [brillQ Digest](https://github.com/brillQ-today/brillq-digest) | tables and time series in a few hundred tokens |
| [brillQ Patch](https://github.com/brillQ-today/brillq-patch) | applies the patches models actually write |
| [brillQ Flow](https://github.com/brillQ-today/brillq-flow) | holds back tool calls that prompt injection may have caused |
| [brillQ Ledger](https://github.com/brillQ-today/brillq-ledger) | approvals, exactly-once actions and budgets |
| [brillQ Fuse](https://github.com/brillQ-today/brillq-fuse) | a circuit breaker for runs that loop or overspend |
| [brillQ Signal](https://github.com/brillQ-today/brillq-signal) | checks agent traces against the OpenTelemetry conventions |
| [brillQ Culprit](https://github.com/brillQ-today/brillq-culprit) | finds the step that broke a failed run |

## 🤝 Quality, security and contributions

| | |
|---|---|
| **Tests** | [run on GitHub](https://github.com/brillQ-today/brillq-probe/actions/workflows/ci.yml) after every change and every week: Linux with Python 3.10 to 3.15, Windows and macOS with Python 3.13, together with checks of types and style |
| **The family** | [one agent that uses all ten](https://github.com/brillQ-today/brillQ-today/tree/main/integration): after every push this library [runs together with the nine others](https://github.com/brillQ-today/brillq-probe/actions/workflows/family.yml) |
| **Coverage** | [a public page](https://github.com/brillQ-today/brillq-probe/tree/coverage) shows for every file which lines and branches the tests run |
| **Validation** | [validation/](validation/README.md): the library measured on data and labels made by others, with what it misses; [repeated on GitHub](https://github.com/brillQ-today/brillq-probe/actions/workflows/validation.yml) after every change of the code |
| **Security** | [SECURITY.md](SECURITY.md): what the library touches, its known limits, and how to report a vulnerability |
| **Contributions** | [CONTRIBUTING.md](CONTRIBUTING.md): where to start, how to set up, and what we look for |
| **Citation** | [CITATION.cff](CITATION.cff), also behind "Cite this repository" on GitHub |

## 📄 Licence

Apache License 2.0. Copyright 2026 brillQ sp. z o.o. The fonts in the reports (Poppins, Caveat, JetBrains Mono) are under the SIL Open Font License 1.1.

Contact: hello@brillq.today

## 🔗 Links

- [brillq.today](https://brillq.today)
- [Model Context Protocol specification](https://modelcontextprotocol.io/specification)
