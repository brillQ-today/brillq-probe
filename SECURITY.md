# Security of brillQ Probe

brillQ Probe reads MCP servers, and some of them are hostile. A security problem here is a server that gets more out of a probe than the messages it sends back.

## Report a vulnerability

Please do not open a public issue for it. Write to [hello@brillq.today](mailto:hello@brillq.today?subject=Security%20of%20brillq-probe), or use **Report a vulnerability** on the [security page](https://github.com/brillQ-today/brillq-probe/security) where GitHub shows that button.

A good report names the commit or version you used, the smallest input that shows the problem (made-up data, please), what happens, and what an attacker gains by it.

We aim to answer within five working days, to say whether we can repeat the problem and what happens next. The correction comes with a test that fails without it, and with your name in the changelog if you want it there. The date of publication is agreed with you.

## Versions we look after

The `main` branch and the latest release.

## What counts as a vulnerability

- a server that makes the probe run a program, read or write a file, or connect to an address that you did not name;
- a header or token given with `--header` that is sent to another host, for example after a redirect;
- text of the server that is active in a report, a badge, the Markdown output or the terminal;
- with `--call safe`, a call to a tool that declares that it changes something;
- a server that keeps the probe busy past its time limits.

In every brillQ library also: a report page that runs a script or loads something, input that reaches the terminal as a control sequence, and a small input that keeps the tool busy without end or fills the memory.

## What it touches

| | |
|---|---|
| Network | only the address that you give for a server over HTTP; nothing is reported to anyone. With `--tokens` and the name of an encoding or a model, the package `tiktoken` downloads the table of the encoding once from OpenAI; it sends no text |
| Files | reads the configuration, sample and lock files you name; writes the report, the badge and the lock file you ask for |
| Programs | the command that starts the server you name, as your user and with your environment variables; `${NAME}` in a configuration file is filled in from them |
| Environment | `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR_FORCE` and `TERM` for the colours, `BRILLQ_DEBUG` to show full errors |
| Data run as code | never: no `eval`, `exec` or `pickle` |
| Other packages | none, unless you ask for a tokenizer with `--tokens`: then `tiktoken` or `tokenizers` |

## Known limits

These follow from how the library works. They are not vulnerabilities, and the [README](README.md) has more of them; ideas for narrowing them are welcome as ordinary [issues](https://github.com/brillQ-today/brillq-probe/issues).

- **The probe is not a sandbox.** A server over stdio is a program that runs on your computer with your rights. Test one that you do not trust in a container or a virtual machine, without your keys in the environment.
- **`--call` really calls tools.** A server that does not check its arguments can act on an invalid call.
- **A clean report means that nothing known was found**, not that the server is safe. The probe reads what a server says, not its code; the [measurement](validation/README.md) lists what it finds and what it does not. An attack in a tool definition that the checks miss is an ordinary issue: please open one with the text, so that it becomes a test.

## Where the code comes from

Install brillQ Probe from [this repository](https://github.com/brillQ-today/brillq-probe). Releases on PyPI are built here, by the [release workflow](.github/workflows/release.yml), and PyPI names this repository as the publisher of each file. A package called `brillq-probe` that does not show this, or that lies in another place, is not ours.
