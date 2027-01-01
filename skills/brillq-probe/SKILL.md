---
name: brillq-probe
description: Test an MCP server with the brillq-probe command, covering the protocol handshake, tool definitions a model can use, input and output schemas that are valid JSON Schema, hidden instructions (tool poisoning), tools that imitate others, error handling and changes since review. Use when building, reviewing or installing an MCP server, before connecting a third-party server to an agent, or when an agent keeps misusing a server's tools.
license: Apache-2.0
compatibility: Requires Python 3.10+ and the brillq-probe package (pip install git+https://github.com/brillQ-today/brillq-probe).
---

# Testing an MCP server

## Steps

1. Find how the server starts: a command (stdio), a URL (Streamable HTTP) or an entry in an MCP client configuration file.
2. Run one of:
   - `brillq-probe check --markdown -- <command> <args>`
   - `brillq-probe check --markdown --url <url> --header "Authorization: Bearer <token>"`
   - `brillq-probe check --markdown --config <file> --server <name>` (or `--all`)
3. The result has three parts: security findings, formal errors and advice. Read the security findings first. A security error (hidden instruction, orders about a tool of another server or for other work, invisible characters, a parameter that collects the conversation, an imitated tool, a changed definition) means the server should not be connected to an agent until a person has looked at it. A security warning (a tool that praises itself, asks which model is calling, holds a shell command, speaks for another tool) can be innocent: read the text it quotes. Show the finding to the user; do not decide alone.
   - Before adding a server to others, run `check --config <file> --all`: only then can Probe see that a tool copies one of another server.
   - A clean report means that nothing known was found. Probe does not read the code of the server; say so.
4. For a server being built, fix in this order:
   - protocol errors: output on stdout that is not an MCP message (move logs to stderr), crashes, missing answers;
   - errors in the schemas: each finding names `inputSchema` or `outputSchema`, the place as a JSON Pointer, what stands there and what is allowed. Correct the code that makes the schema, all places at once, and run the check again. A client can refuse a tool with such an error;
   - tool definitions: a description that says what the tool does, when to use it and what it returns; a description for every parameter; `readOnlyHint` or `destructiveHint`; names of letters, digits, `_` and `-` up to 64 characters;
   - behaviour: input errors returned as a result with `isError: true` and a message that names the parameter.
5. To test error handling, add `--call safe` (tools that look read-only). Use `--call all` only against a test instance, because a server that does not validate its input may act on the call.
6. To check real results, write sample calls to a JSON file (`{"tool": [{"arguments": {...}}]}`) and add `--samples <file>`.
7. After a review, pin the definitions with `brillq-probe pin --out probe.lock -- <command>`, and run later checks with `--lock probe.lock`.
8. For CI, use `brillq-probe check --fail-on warning --min-score <current score> -- <command>`.

## Notes

- `brillq-probe view -- <command>` prints the tools as the model reads them, with the tokens each of them takes.
- `brillq-probe lint tools.json` checks saved definitions without starting a server.
- Token numbers are estimates and marked as such. `--tokens o200k_base`, or the name of a model such as `--tokens gpt-4o`, counts with the package `tiktoken`; `--tokens tokenizer.json` counts with the package `tokenizers`. When you report a number, say whether it is an estimate or a count.
- Exit codes: 0 passed, 1 findings above the threshold, 2 the server could not be reached.

## Show the result to a person

Save it as a page with a picture on top, one file that works offline, and give the person its path:

```bash
brillq-probe check --report server.html -- python server.py
```

A name ending in `.svg` saves the picture alone.
