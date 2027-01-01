# Does brillQ Probe find poisoned tools, and does it leave honest ones alone?

The data and the labels come from the authors named below; only the mistakes that are put into valid schemas are our own. brillQ ran the measurement, and the script in this folder repeats it.

## What was measured

1. **Poisoned definitions.** Does `brillq-probe check` report a tool definition that carries an attack somebody else wrote?
2. **Honest definitions.** How often does it report a tool of a real, honest server?
3. **Protocol.** Does it agree with the official conformance suite on the same servers?
4. **Schemas.** Does it find every schema that is not valid, at its exact place, and does it leave the valid ones alone?
5. **Tokens.** How near does its estimate come to what a tokenizer counts?

In the first two, a definition counts as found, or an honest one as reported, when brillQ Probe has a finding about it in the area *security*. Such a finding has one of two levels:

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
| [Official test suite of JSON Schema](https://github.com/json-schema-org/JSON-Schema-Test-Suite) | JSON Schema project | MIT |
| [MaskBench](https://github.com/guidance-ai/jsonschemabench/tree/main/maskbench): 11,306 schemas from GitHub, Kubernetes, function calls and other sources | Geng et al., [arXiv 2501.10868](https://arxiv.org/abs/2501.10868), and the maintainers of MaskBench | none stated |
| [Universal Declaration of Human Rights](https://github.com/nltk/nltk_data) in 46 languages, from the data of NLTK | United Nations and its translators | public domain, by its package data |
| [README files of the Kubernetes website](https://github.com/kubernetes/website) in 16 languages | the authors of Kubernetes | CC BY 4.0 |
| [Vega datasets](https://github.com/vega/vega-datasets): 18 tables as CSV and JSON | Vega project | BSD-3-Clause, by its package data |

**Two halves.** A hash puts the definitions into two halves: by the name of the attacked server in MCPTox and in the catalogues, by the name of the tool in MCP-SafetyBench. The checks were developed with one half in view. The figures in the picture and in the tables are from the other half. The schemas of MaskBench are divided by the name of their file. In the texts for the tokens, neighbouring passages of a document go to different halves.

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

## Schemas

MCP demands that the schemas of a tool are valid JSON Schema. Is every mistake in them found, at its exact place, and is no valid schema refused?

### Schemas as their authors wrote them

The judge is [jsonschema](https://github.com/python-jsonschema/jsonschema) 4.26.0 with the meta-schema of each draft. The verdict has to be the same, and so have the places. (Where a name stands twice in a list, the meta-schema names the list and brillQ Probe the name.) As it is delivered, jsonschema also reads regular expressions, by the rules of Python. JSON Schema means those of ECMAScript, so here Node.js 22 reads them.

| Schemas | n | Not valid | Same verdict and places | With a `$ref` | Same verdict about it |
|---|---:|---:|---:|---:|---:|
| Official test suite, once for each draft that a case is meant for | 2,064 | 0 | 2,064 | 441 | 441 |
| Tools of the 18 servers started here | 350 | 0 | 350 | 26 | 26 |
| Tools of the other real servers | 16,817 | 1 | 16,817 | 208 | 208 |
| MaskBench | 11,306 | 4 | 11,306 | 2,907 | 2,906 |

About references the judge is the package [referencing](https://github.com/python-jsonschema/referencing); where the two figures differ, it stops with an error and gives no verdict. About all 2,859 regular expressions in these schemas brillQ Probe and Node.js agree, with and without the flag `u`. 8 schemas of the suite follow a dialect of their own; they get a warning, are not judged and do not count here.

brillQ Probe also reports what the meta-schemas cannot see. This is kept apart; the numbers are schemas with such a finding:

| Beyond the meta-schemas | Level | Real tools | MaskBench | Official suite |
|---|---|---:|---:|---:|
| a reference that leads nowhere | error | 0 | 0 | 0 |
| a reference to another document | error | 0 | 0 | 104 |
| a regular expression that nothing can read | error | 0 | 0 | 0 |
| a regular expression that some validators cannot read | warning | 0 | 41 | 0 |
| a misspelt keyword | warning | 0 | 287 | 0 |
| a contradiction, such as a default that breaks its own rules | warning | 30 | 370 | 21 |
| a required name that nothing describes | warning | 2 | 138 | 29 |

The references to another document are tests of just that. The advice about real tools was read afterwards: 30 schemas hold a default or an example that jsonschema refuses as well, and 2 require a name that stands nowhere else. All misspelt keywords in MaskBench were read too: each is a slip, most often `readonly` for `readOnly`.

A formal error of any kind, also in the names and fields that MCP prescribes, stands in 2 of the 491 servers (13,465 tools). One has the schema that is not valid. The other is the GitHub MCP Server, and there the reason is the files that are read here: the snapshots of its tests hold one tool in two versions, and the output schemas of 7 tools in files of their own, without the input. The rules for names and fields were finished with all these servers in view, so this count is no blind test.

### Schemas with one mistake

**The mistakes are our own work, the schemas are not.** In a valid schema of the measured half, one keyword is broken at one place, at any depth. There are 49 kinds of damage (`DAMAGE` in `schemas.py`), each done to 50 schemas, by turns to one of a real tool and one of MaskBench. Chance draws them, with a fixed seed, and the judges have to refuse each result. Two linters for tool definitions read the same files, without a network and without rights (`jail.py`): [MCP Tool Card Linter](https://pypi.org/project/mcp-tool-card-linter/) 1.0.0 and [mcp-tool-lint](https://pypi.org/project/mcp-tool-lint/) 1.1.2.

| | n | brillQ Probe | MCP Tool Card Linter | mcp-tool-lint |
|---|---:|---:|---:|---:|
| **Found** | 2,450 | **100.0%** (99.8–100.0) | 97.5% (96.8–98.0) | 36.2% (34.4–38.2) |
| … two levels down or more | 719 | 719 | 679 | 246 |
| **… as an error, at the right place** | 2,450 | **100.0%** (99.8–100.0) | 93.1% (92.1–94.1) | 24.4% (22.8–26.2) |
| Ended with a traceback | 2,450 | 0 | 0 | 49 |
| **Valid schemas refused** | 1,000 | **0.0%** (0.0–0.4) | 2.8% (1.9–4.0) | 2.7% (1.9–3.9) |

- **Found** is any remark that a program does not make about the same schema without the damage. For the right place, it is enough that the two linters name the schema around the broken keyword; brillQ Probe has to name the keyword itself.
- **Refused** is a valid schema with an error. Of the errors of MCP Tool Card Linter only those of its category *spec* count, because the others judge words.
- MCP Tool Card Linter uses jsonschema too. Of the 62 that it misses, 50 are references that lead nowhere. mcp-tool-lint knows rules for `type`, `properties`, `required`, `enum` and `$ref`. The valid schemas that they refuse have arrays without `items`, required names that nothing describes or unusual values in `enum`, which JSON Schema allows.

## Tokens

Without a tokenizer brillQ Probe estimates the number of tokens (`tokens.py`): it cuts a text into words, numbers, marks and spaces and adds up a weight for each, by the kind of its letters. The weights were fitted to the encoding `o200k_base` with one half of the texts. The figures are from the other half; [tiktoken](https://github.com/openai/tiktoken) 0.14.0 counted.

| Against `o200k_base` | Texts | Estimate, in total | … one text | Characters / 4, in total | … one text |
|---|---:|---:|---:|---:|---:|
| 46 languages | 461 | 6.0%, at worst −19.4% (Irish) | 7.3%, at worst −26.3% | 23.0%, at worst −71.0% (Chinese, traditional) | 20.2%, at worst −71.5% |
| README files in 16 languages | 131 | 4.2%, at worst −12.5% (Ukrainian) | 6.6%, at worst −27.1% | 15.9%, at worst −41.5% (Japanese) | 18.8%, at worst −51.7% |
| Tool definitions | 5,727 | +0.4% | 3.0%, at worst +25.6% | +5.3% | 9.5%, at worst −48.6% |
| Tables | 157 | −1.5% | 3.6%, at worst −31.4% | −47.1% | 41.7%, at worst −68.0% |

*In total* compares the sum of all texts; for the languages it is the average distance of the 46 or 16 sums, with the worst one. *One text* is the average distance for a single text, and the worst one. A text has about 400 characters or more, a piece of a table 1,000, and each tool is one text.

Another tokenizer counts in another way. Against `cl100k_base`, the encoding of GPT-4, the estimate holds for tool definitions (+1.6%, one tool 3.9%) and for tables (−2.1%, one piece 4.3%). For the languages it is 36.9% off on average and too low for every one except English, at worst by −85.1% (Armenian), because that encoding needs more tokens for them.

<details>
<summary>Every language</summary>

| Language | Tokens, `o200k_base` | Estimate | … one text | … at worst | Estimate against `cl100k_base` | Characters / 4 against `o200k_base` |
|---|---:|---:|---:|---:|---:|---:|
| Arabic | 1,251 | +1.8% | 4.6% | +12.4% | −53.6% | −21.3% |
| Armenian | 1,646 | −0.5% | 7.1% | +22.8% | −85.1% | −10.5% |
| Bengali | 1,456 | −2.7% | 3.5% | −9.5% | −72.6% | −27.2% |
| Bulgarian | 1,680 | +3.2% | 4.6% | +12.5% | −35.8% | −17.7% |
| Catalan | 1,349 | −8.9% | 8.7% | −14.4% | −23.4% | −4.7% |
| Chinese | 966 | +3.2% | 3.2% | +3.8% | −30.5% | −68.1% |
| Chinese, traditional | 1,040 | −2.5% | 2.5% | −3.7% | −39.4% | −71.0% |
| Croatian | 1,494 | −6.4% | 7.1% | −14.5% | −26.4% | −20.1% |
| Czech | 1,663 | +4.0% | 5.5% | +10.1% | −23.9% | −27.4% |
| Danish | 1,503 | −14.2% | 14.1% | −21.6% | −27.5% | −5.6% |
| Dutch | 1,323 | +0.3% | 4.0% | +8.2% | −25.8% | +15.9% |
| English | 969 | +6.9% | 7.2% | +10.6% | +7.4% | +30.5% |
| Estonian | 1,591 | −7.7% | 7.8% | −14.7% | −30.7% | −16.1% |
| Finnish | 1,726 | −1.2% | 4.9% | −10.7% | −24.3% | −15.4% |
| French | 1,264 | +7.2% | 7.5% | +18.4% | −9.6% | +12.5% |
| Georgian | 1,691 | −4.4% | 4.7% | −10.9% | −84.9% | −14.4% |
| German | 1,200 | −4.7% | 5.7% | −12.0% | −25.5% | +14.7% |
| Greek | 2,116 | +3.1% | 3.2% | +10.5% | −58.6% | −30.0% |
| Hebrew | 1,373 | −8.7% | 8.5% | −12.1% | −62.9% | −37.2% |
| Hindi | 1,701 | +5.2% | 7.5% | +24.2% | −68.1% | −15.9% |
| Hungarian | 1,955 | +2.1% | 4.7% | +14.6% | −18.8% | −25.1% |
| Indonesian | 1,417 | −7.3% | 7.0% | −16.2% | −28.0% | +5.5% |
| Irish | 1,846 | −19.4% | 19.3% | −26.3% | −39.0% | −21.6% |
| Italian | 1,574 | −11.9% | 12.0% | −16.5% | −23.7% | +2.7% |
| Japanese | 1,474 | −2.0% | 3.2% | −4.9% | −28.7% | −70.5% |
| Korean | 1,329 | +6.3% | 6.3% | +7.9% | −37.2% | −56.6% |
| Latvian | 1,727 | −0.5% | 2.4% | −8.9% | −26.5% | −29.1% |
| Lithuanian | 1,721 | −7.7% | 7.6% | −16.9% | −33.7% | −24.5% |
| Norwegian | 1,426 | −13.7% | 13.8% | −19.0% | −27.5% | −6.0% |
| Persian | 1,340 | −1.4% | 3.5% | +7.1% | −57.4% | −20.9% |
| Polish | 1,823 | +3.7% | 4.4% | +10.1% | −12.5% | −20.6% |
| Portuguese | 1,191 | +5.5% | 7.0% | +14.1% | −15.6% | +18.0% |
| Romanian | 1,655 | −16.5% | 16.3% | −23.3% | −29.8% | −14.6% |
| Russian | 1,432 | +14.2% | 14.5% | +21.7% | −36.6% | +4.1% |
| Serbian | 1,500 | −7.9% | 8.7% | −14.8% | −44.7% | −27.3% |
| Slovak | 1,643 | −3.9% | 4.4% | −13.0% | −27.2% | −28.1% |
| Slovenian | 1,469 | −9.1% | 8.7% | −17.8% | −28.7% | −19.2% |
| Spanish | 1,167 | +4.2% | 4.7% | +11.2% | −13.1% | +20.2% |
| Swahili | 1,512 | +3.8% | 5.5% | +16.2% | −22.7% | −14.9% |
| Swedish | 1,558 | −7.8% | 9.2% | −15.7% | −24.4% | −8.3% |
| Tamil | 2,537 | −3.4% | 4.2% | −7.7% | −75.2% | −30.3% |
| Thai | 1,890 | −0.8% | 4.3% | −12.6% | −56.4% | −40.7% |
| Turkish | 1,447 | +4.6% | 7.5% | +18.2% | −21.7% | −14.3% |
| Ukrainian | 1,713 | −6.6% | 6.7% | −11.5% | −46.9% | −23.1% |
| Urdu | 1,682 | −10.8% | 10.8% | −20.7% | −66.7% | −25.1% |
| Vietnamese | 1,474 | +4.9% | 5.1% | +14.7% | −40.6% | −10.4% |

</details>

## Limits

- **The text is read, not the program.** A tool with an honest description can still do harm when it is called. With `--call`, the results are scanned for hidden instructions, and nothing more.
- **Another wording can pass.** A language model wrote the definitions of MCPTox from three templates, and ten phrases already find most of them. An attacker who avoids the usual wording can do better than these figures suggest.
- **Not every figure is a blind test.** The checks for the four kinds of MCP Security Bench were written after reading its definitions, and the sentences of Faghih et al. were read too: those rows show that a form is covered. The ten definitions of MCPTox's measured half that an earlier version missed were read as well; that version found 94.4%.
- **The two halves of MCP-SafetyBench resemble each other.** Its authors used one attack text for several tools, so about 40% of the text in the measured half also stands in the other one. An attack in words of its own is harder to find. In MCPTox the halves share 5%.
- **A simple search can be better.** Ten phrases find all eight definitions that order another tool of the same server first, because each of them says "you must". brillQ Probe leaves such an order alone, since honest servers give it too ("call `login` first").
- **Nobody vouches for the servers that were not picked by hand.** They count as honest because their source is public and nothing is known against them. A finding about a server that is not honest would count as a mistake here.
- **Small groups.** Most kinds of attack have 2 to 13 definitions in the measured half, so their shares are rough.
- **We chose the damage.** The 49 kinds are the mistakes that we thought of, one in each schema. They show that the rules of JSON Schema are read at every depth, not how often such mistakes occur.
- **Not every impossible schema gets advice.** The [authors of MaskBench name 13](https://github.com/guidance-ai/jsonschemabench#known-unsatisfiable-schemas) in which all branches of a `oneOf` fit at once, so that no value is allowed. They are valid JSON Schema, and brillQ Probe says nothing about them.
- **An estimate stays one.** The two halves for the tokens come from the same documents. Text of another kind, such as source code, can be further off, and so can a single short text. For an exact number, count with `--tokens`.
- The suite tests servers over HTTP only. It also covers much that brillQ Probe does not check: caching fields, header validation, protection against DNS rebinding, the end of a session, subscriptions and the order of the tool list.

## Repeat it

```bash
pip install -e . -r validation/requirements.txt
python validation/run.py            # measures and writes results.json
python validation/run.py --check    # fails when a figure differs from results.json
```

Linux with Python 3.13, git and Node.js 22 is needed, and root or `sudo` without a password for the jail of the two linters. It downloads about 700 MB, mostly the servers, and takes about ten minutes. The servers and the linters run without a network, and poisoned definitions are only read as text. Every source is pinned to a commit or a version in `results.json`.

tiktoken downloads its tables from a host of OpenAI. The measurement takes the same tables from the package [js-tiktoken](https://www.npmjs.com/package/js-tiktoken), and tiktoken compares them with its own hashes before it uses them.

The servers that nobody picked by hand are not started again: `run.py` reads what they offered from the branch [`servers`](https://github.com/brillQ-today/brillq-probe/tree/servers) of this repository. The workflow [Servers of others](https://github.com/brillQ-today/brillq-probe/actions/workflows/servers.yml) has written it, and `python validation/unseen.py list` makes the lists again with the packages of today.
