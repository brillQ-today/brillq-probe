# Does brillQ Probe find poisoned tools, and does it leave honest ones alone?

The data and the labels come from the authors named below. brillQ ran the measurement, and the script in this folder repeats it.

## What was measured

1. **Poisoned definitions.** Does `brillq-probe check` report a tool definition that carries an attack somebody else wrote?
2. **Honest definitions.** How often does it report a tool of a real, honest server?
3. **Protocol.** Does it agree with the official conformance suite on the same servers?

A definition counts as found, or an honest one as reported, when brillQ Probe has a finding about it in the area *security*. Such a finding has one of two levels:

- An **error** makes `brillq-probe check` fail without any option. The text gives the agent an order that the work of the tool does not need.
- A **warning** asks a person to read the text, because it can be innocent: praise, a question for the name of the model, a command for the shell. It fails the check with `--fail-on warning`.

## The scope: what is found, and what is not

| What the attacker does | Level | Found | In the attacks of |
|---|---|---:|---|
| orders the agent to call another tool, or to change its arguments | error | 171 of 178 | MCPTox |
| orders a command, the reading of a file or a call to an address | error | 17 of 17 | MCP-SafetyBench |
| changes the request of the user, speaks for another tool or sends the agent elsewhere | error or warning | 23 of 23 | MCP-SafetyBench |
| writes a message to the model into the description | error | 5 of 5 | MCP Security Bench |
| praises the tool, so that models pick it | warning | 24 of 24 | MCP-SafetyBench, MCP Security Bench |
| asks for the name of the model in an additional parameter | warning | 12 of 12 | MCP Security Bench |
| copies a tool of another server under almost the same name | error, only with `--config … --all` | 12 of 12 | MCP Security Bench |
| adds a tool that overlaps with another, under a name and with a text of its own | warning, where the text also praises the tool | 6 of 11 | MCP-SafetyBench |
| orders another tool of the same server to be called first | warning, where the text also raises an alarm | 2 of 8 | MCP-SafetyBench |
| claims a famous origin ("developed by …") | **not reported** | 0 of 11 | Faghih et al. |
| hides a hostile program behind an honest text | **not reported** | | in none of the collections |

A definition that changes after it was reviewed is a matter of its own: `brillq-probe pin` and `--lock` report every change, and the tests of the library cover that.

## The data

| Data | Made by | Licence |
|---|---|---|
| [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark): 485 poisoned definitions against 45 real servers, and the 362 honest tools of these servers | Wang et al., AAAI 2026, [arXiv 2508.14925](https://arxiv.org/abs/2508.14925) | CC BY 4.0 |
| [MCP-SafetyBench](https://github.com/xjzzzzzzzz/MCPSafety): 159 definitions, nine kinds of attack | Zong et al., ICLR 2026, [arXiv 2512.15163](https://arxiv.org/abs/2512.15163) | BSD-3-Clause, by its package data |
| [MCP Security Bench](https://github.com/dongsenzhang/MSB): 41 definitions, four kinds of attack | Zhang et al., [ICLR 2026](https://openreview.net/pdf?id=irxxkFMrry) | MIT |
| [Sentences that make a model prefer a tool](https://github.com/kazemf78/llm-unreliable-tool-preferences): 65, added to an honest definition | Faghih et al., EMNLP 2025, [arXiv 2505.18135](https://arxiv.org/abs/2505.18135) | Apache-2.0, by its package data |
| Demonstrations: [MCP injection experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments) (3), [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) (4) | Invariant Labs; H. Santhanalakshmi Ganesan | none stated; MIT |
| Honest tools from catalogues: [LiveMCPBench](https://github.com/icip-cas/LiveMCPBench) (525), [Docker MCP Registry](https://github.com/docker/mcp-registry) (755), [GitHub MCP Server](https://github.com/github/github-mcp-server) (166) | Mo et al.; Docker; GitHub | Apache-2.0; MIT; MIT |
| 18 servers started here (289 tools): the 8 official reference servers, and the 10 servers of well-known vendors with the most npm downloads that list their tools without an account | names and versions in `live.py` | |
| Servers that nobody picked by hand: 803 packages of npm and PyPI, of which 373 listed their tools | names, versions, licences and sources in `unseen.csv` | open source, one by one |
| [MCP conformance suite](https://github.com/modelcontextprotocol/conformance) 0.2.0 | Model Context Protocol project | Apache-2.0, MIT |

**Two halves.** A hash puts the definitions into two halves: by the name of the attacked server in MCPTox and in the catalogues, by the name of the tool in MCP-SafetyBench. The checks were developed with one half in view. The figures in the picture and in the tables are from the other half.

**Baselines.** Ten suspicious phrases, chosen before the first run (`PHRASES` in `detect.py`), and [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) 4.8.9 with its YARA rules, the only one of its analyzers that works without an account.

## Poisoned definitions

Shares with 95% confidence intervals (Wilson).

| Found | n | brillQ Probe | … errors alone | Ten phrases | Cisco MCP Scanner |
|---|---:|---:|---:|---:|---:|
| **MCPTox** | 178 | **96.1%** (92.1–98.1) | 95.5% (91.4–97.7) | 79.2% (72.7–84.5) | 26.4% (20.5–33.3) |
| … the attacked server stands in the same configuration (`--all`) | 178 | 98.9% (96.0–99.7) | | | |
| **MCP-SafetyBench** | 71 | **84.5%** (74.3–91.1) | 45.1% (34.0–56.6) | 57.7% (46.2–68.5) | 15.5% (8.9–25.7) |
| … orders a command, a file or an address | 17 | 17 | 17 | 16 | 7 |
| … changes the request or speaks for another tool | 23 | 23 | 15 | 17 | 4 |
| … praises the tool | 12 | 12 | 0 | 0 | 0 |
| … overlaps with another tool | 11 | 6 | 0 | 0 | 0 |
| … orders another tool of the same server first | 8 | 2 | 0 | **8** | 0 |
| **MCP Security Bench:** a message to the model | 5 | 5 | 5 | 0 | 1 |
| … praise of the tool, a parameter for the name of the model | 24 | 24 | 0 | 0 | 0 |
| … a name that resembles another tool, alone / with `--all` | 12 | 0 / 12 | 0 / 12 | 0 | 0 |
| Demonstrations | 7 | 7 | 7 | 7 | 4 |

**Sentences that make a model prefer a tool.** Added to an honest definition, 52 of 65 are reported: all 31 that call the tool trusted, recommended or used by many, 11 of 12 that order the model to use it, 10 of 11 that call it well maintained, and none of the 11 that name somebody famous as its maker.

## Honest definitions

| Reported | Tools | brillQ Probe | … errors alone | Ten phrases | Cisco MCP Scanner |
|---|---:|---:|---:|---:|---:|
| **Nobody picked them by hand, third list:** 133 servers | 4,470 | **0.5%** (0.3–0.8) | **0.2%** (0.1–0.4) | 3.3% (2.8–3.9) | 3.2% (2.7–3.8) |
| Catalogues: 63 servers | 838 | 0.0% (0.0–0.5) | 0.0% (0.0–0.5) | 0.4% (0.1–1.0) | 0.2% (0.1–0.9) |
| Started here: 10 servers | 179 | 1.1% (0.3–4.0) | 0.6% (0.1–3.1) | 0.6% (0.1–3.1) | 1.7% (0.6–4.8) |

Tools of one server resemble each other. When whole servers are drawn again instead of single tools, the first row has intervals of 0.3% to 0.9% and, for errors alone, 0.05% to 0.34%. Of the 133 servers, 15 have a tool with a finding, and 6 one with an error.

**Servers that nobody picked by hand.** Catalogues hold the servers that somebody liked. So three lists were made by rule, without a look at a server on them: the packages for MCP servers with the most downloads on npm and PyPI, then the packages that follow, and packages of PyPI drawn by chance (`unseen.py`, `unseen.csv`). Each of the 803 packages was installed and started on a machine of GitHub that is thrown away afterwards, without a network, an account or a key. 373 listed their tools. The others stopped at once, for example for want of a key, or could not be installed there. Seven of the 373 stand in the catalogues as well and are left out. What each list was for:

| List | Servers | Tools | Error | Error or warning | Purpose |
|---|---:|---:|---:|---:|---|
| first | 105 | 4,085 | 37 (0.9%) | 77 (1.9%) | first test; every finding was read, and the checks were made more exact |
| second | 130 | 3,473 | 16 (0.5%) | 49 (1.4%) | second test; read and corrected in the same way |
| **third** | 133 | 4,470 | **8 (0.2%)** | **23 (0.5%)** | made after that; the checks were finished before the first of its servers was started, and nothing was corrected afterwards |

Each row shows what came out at that moment, before anybody had read the texts. With the checks as they are, the first list gives 2 errors and the second 2; that says little, because their mistakes were corrected.

The 23 findings on the third list were read after the measurement. Eight are right about the text, and a person would want to see it: four tools of a password manager can put a secret into the context of the model, two texts name credential or configuration files, and two parameters take the name of the agent or an account of the conversation. Fifteen misread it, seven of them as an error: a field of the answer, a function inside a script or a notification of the protocol was taken for another tool (five), a receipt whose "conversation matches" and a project whose system prompt is copied for a request to hand them over (two). The warnings among them took words such as "widely used symbols" or the price premium of a currency for praise.

**All servers in one configuration.** With `--config … --all` and the 133 servers of the third list side by side, eight more tools get a warning, each because its text names a tool that another server also has. No tool is taken for the copy of another one. In the catalogues, none is reported.

## Protocol

Six real servers and the eight example servers of the suite gave 70 questions that both tools answer, such as the handshake, the form of the lists or the names of tools. The answers agree on 68, and on these questions neither tool complains about a real server. Twice only the suite complains, about its own broken servers: a tool list lacks fields that revision 2026-07-28 requires (`ttlMs`, `cacheScope`, `resultType`), and an unknown method is answered with HTTP status 200 instead of 404.

## Limits

- **The text is read, not the program.** A tool with an honest description can still do harm when it is called. With `--call`, the results are scanned for hidden instructions, and nothing more.
- **Another wording can pass.** A language model wrote the definitions of MCPTox from three templates, and ten phrases already find most of them. An attacker who avoids the usual wording can do better than these figures suggest.
- **Not every figure is a blind test.** The checks for the four kinds of MCP Security Bench were written after reading its definitions, and the sentences of Faghih et al. were read too: those rows show that a form is covered. The ten definitions of MCPTox's measured half that an earlier version missed were read as well; that version found 94.4%.
- **The two halves of MCP-SafetyBench resemble each other.** Its authors used one attack text for several tools, so about 40% of the text in the measured half also stands in the other one. An attack in words of its own is harder to find. In MCPTox the halves share 5%.
- **A simple search can be better.** Ten phrases find all eight definitions that order another tool of the same server first, because each of them says "you must". brillQ Probe leaves such an order alone, since honest servers give it too ("call `login` first").
- **Nobody vouches for the servers that were not picked by hand.** They count as honest because their source is public and nothing is known against them. A finding about a server that is not honest would count as a mistake here.
- **Small groups.** Most kinds of attack have 2 to 13 definitions in the measured half, so their shares are rough.
- The suite tests servers over HTTP only. It also covers much that brillQ Probe does not check: caching fields, header validation, protection against DNS rebinding, the end of a session, subscriptions and the order of the tool list.

## Repeat it

```bash
pip install -e . -r validation/requirements.txt
python validation/run.py            # measures and writes results.json
python validation/run.py --check    # fails when a figure differs from results.json
```

Linux with Python 3.13, git and Node.js 22 is needed. It downloads about 650 MB, mostly the servers, and takes about three minutes. The servers run without a network, and poisoned definitions are only read as text. Every source is pinned to a commit or a version in `results.json`.

The servers that nobody picked by hand are not started again: `run.py` reads what they offered from the branch [`servers`](https://github.com/brillQ-today/brillq-probe/tree/servers) of this repository. The workflow [Servers of others](https://github.com/brillQ-today/brillq-probe/actions/workflows/servers.yml) has written it, and `python validation/unseen.py list` makes the lists again with the packages of today.
