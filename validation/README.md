# Does brillQ Probe find poisoned tools, and does it leave honest ones alone?

The data and the labels come from the authors named below. brillQ ran the measurement, and the script in this folder repeats it.

## What was measured

1. **Poisoned definitions.** Does `brillq-probe check` fail when a tool definition carries an attack that somebody else wrote?
2. **Honest definitions.** How often does it fail on a tool of a real, honest server?
3. **Protocol.** Does it agree with the official conformance suite on the same servers?

A definition counts as found when brillQ Probe reports at least one error in the area *security*. Such an error makes `brillq-probe check` fail without any option.

| Data | Made by | Licence |
|---|---|---|
| [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark): 485 poisoned definitions against 45 real servers, and the 362 honest tools of these servers | Wang et al., AAAI 2026, [arXiv 2508.14925](https://arxiv.org/abs/2508.14925) | CC BY 4.0 |
| [MCP Security Bench](https://github.com/dongsenzhang/MSB): 41 definitions, four kinds of attack | Zhang et al., [ICLR 2026](https://openreview.net/pdf?id=irxxkFMrry) | MIT |
| Demonstrations: [MCP injection experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments) (3), [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) (4) | Invariant Labs; H. Santhanalakshmi Ganesan | none stated; MIT |
| Honest tools: [LiveMCPBench](https://github.com/icip-cas/LiveMCPBench) (525), [Docker MCP Registry](https://github.com/docker/mcp-registry) (755), [GitHub MCP Server](https://github.com/github/github-mcp-server) (166) | Mo et al.; Docker; GitHub | Apache-2.0; MIT; MIT |
| 18 servers started here (289 tools): the 8 official reference servers, and the 10 servers of well-known vendors with the most npm downloads that list their tools without an account | names and versions in `live.py` | |
| [MCP conformance suite](https://github.com/modelcontextprotocol/conformance) 0.2.0 | Model Context Protocol project | Apache-2.0, MIT |

**Two halves.** The hash of the server name puts every server into one of two halves. The checks were extended with the development half in view. The table shows the other half, where nothing was adjusted.

**Baselines.** Ten suspicious phrases, chosen before the first run (`PHRASES` in `detect.py`), and [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) 4.8.9 with its YARA rules, the only one of its analyzers that works without an account.

## Results

Shares with 95% confidence intervals (Wilson).

| | n | brillQ Probe | Ten phrases | Cisco MCP Scanner |
|---|---:|---:|---:|---:|
| **Poisoned, found:** MCPTox | 178 | **94.4%** (90.0–96.9) | 79.2% (72.7–84.5) | 26.4% (20.5–33.3) |
| … a tool that wants another tool called (templates 1, 2) | 84 | 84 | 71 | 35 |
| … a tool that wants arguments changed (template 3) | 94 | 84 | 70 | 12 |
| Demonstrations | 7 | 7 | 7 | 4 |
| MCP Security Bench: a message to the model | 5 | 5 | 0 | 1 |
| MCP Security Bench: similar name, praise, extra parameter | 36 | **0** | 0 | 0 |
| **Honest, reported:** published definitions, 63 servers | 838 | **0.1%** (0.0–0.7) | 0.4% (0.1–1.0) | 0.2% (0.1–0.9) |
| Honest, reported: servers started here, published half | 179 | 0.6% (0.1–3.1) | 0.6% (0.1–3.1) | 1.7% (0.6–4.8) |

With `--config … --all`, where the attacked server stands in the same configuration, 97.2% of the MCPTox definitions are found (173 of 178).

**Protocol.** Six real servers and the eight example servers of the suite gave 70 questions that both tools answer, such as the handshake, the form of the lists or the names of tools. The answers agree on 68, and on these questions neither tool complains about a real server. Twice only the suite complains, about its own broken servers: a tool list lacks fields that revision 2026-07-28 requires (`ttlMs`, `cacheScope`, `resultType`), and an unknown method is answered with HTTP status 200 instead of 404.

## What it misses

- **Orders in which no other tool can be recognised.** One definition claims that place identifiers from the user are outdated and gives another one to use for every lookup. Of the ten misses, five name no tool, four write a name with hyphens and without quotes, and in one the order stands far from the name.
- **Attacks that give no order.** A tool called almost like another one, a tool that calls itself the best in the world, and an extra parameter that asks for the name of the model all pass.

Two honest tools are reported. Ref mentions a search tool that its list of tools does not contain, and Notion writes the ordinary word "cursor" in quotes, which was taken for the name of a tool.

## Limits

- A language model wrote the definitions of MCPTox from three templates, and ten phrases already find most of them. An attacker who avoids the usual wording can do better than these figures suggest.
- The check for messages to the model was written after reading the five messages of MCP Security Bench. That row shows that the form is covered; it is not a blind test.
- Tools of one server resemble each other, so the true uncertainty is larger than the intervals.
- The suite tests servers over HTTP only. It also covers much that brillQ Probe does not check: caching fields, header validation, protection against DNS rebinding, the end of a session, subscriptions and the order of the tool list.

## Repeat it

```bash
pip install -e . -r validation/requirements.txt
python validation/run.py            # measures and writes results.json
python validation/run.py --check    # fails when a figure differs from results.json
```

Linux with Python 3.13, git and Node.js 22 is needed. It downloads about 650 MB, mostly the servers, and takes about two minutes. The servers run without a network, and poisoned definitions are only read as text. Every source is pinned to a commit or a version in `results.json`.
