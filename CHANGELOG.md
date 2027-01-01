# Changelog

## 0.1.0

First public release.

- MCP client for stdio and Streamable HTTP: protocol 2026-07-28 with `server/discover`, fallback to the `initialize` handshake of 2024-11-05 to 2025-11-25, request headers and Base64 header values for HTTP.
- Protocol checks: version discovery, unknown methods, malformed requests, unknown tools, stray stdout output, pagination, capabilities, start and listing time.
- Tool definition checks: names (MCP, OpenAI and Gemini rules), descriptions, parameters, `x-mcp-header` rules, annotations, near-identical tools, token cost.
- Schema checks: every `inputSchema` and `outputSchema` is read as JSON Schema, at every depth and by the rules of draft 2020-12 or of the draft that `$schema` names, with its references and regular expressions. Each error names the tool, the schema, the place as a JSON Pointer, what stands there and what is allowed. Valid schemas that make no sense, such as limits that exclude every value, get advice.
- Three kinds of findings in every output: security findings, formal errors and advice. A formal error makes `check` fail; advice does so only on request.
- Tokens: an estimate without any package, marked as one, or a count with `--tokens`: through `tiktoken` (the extra `tokens`), a `tokenizer.json` or, in Python, a function of your own.
- Hidden-instruction checks in tools, resources, prompts, server instructions and tool results, including orders about tools of other servers, orders for work that is not the tool's own, orders to change what the user asked for, text that ranks itself above the user, invisible Unicode, terminal escapes and parameters that collect the conversation.
- Checks for attacks that give no order: tools that praise themselves, ask which model is calling, say that they are out of order and send the agent elsewhere, or raise an invented alarm.
- With `--config --all`, the servers are compared with each other: references to tools of another server, and tools that imitate one of another server by name and description, also with a parameter more.
- Measured on the poisoned definitions of MCPTox, MCP-SafetyBench and MCP Security Bench, on the tools of more than 300 servers that nobody picked by hand, on about 2,000 honest definitions from catalogues and against the official conformance suite (`validation/`). The schema checks are measured on 30,537 schemas of others and on 2,450 with one mistake in them, the estimate of tokens on texts in 46 languages.
- Opt-in calls with invalid arguments (`--call safe|all`) and sample calls checked against `outputSchema`, size and time.
- `pin` and `--lock` to report changed and new tool definitions, with the parameters that were added.
- Commands `check`, `view`, `pin` and `lint`, text, Markdown and JSON reports, scores per area.
- Demo server in the package (`python -m brillq_probe.demo_server`) and an Agent Skill in `skills/brillq-probe`.
- `check --badge FILE` writes the score as an SVG badge for the README of an MCP server.
- `brillq-probe demo`: a tour on built-in sample data that needs no setup, and an overview when the command is run without arguments.
- Coloured output on terminals (switched off by `NO_COLOR`), one-line messages instead of tracebacks for wrong input, and `python -m brillq_probe` as a second way to start the tool.
- Visual reports: `brillq-probe check --report server.html -- python server.py` saves the result as an animated picture (`.svg`) or a self-contained page (`.html`), in light and dark.
