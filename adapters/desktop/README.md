# Desktop adapters (MCP) — working server

> **Status: the MCP server is real.** `pqh mcp` runs a stdio
> JSON-RPC 2.0 MCP server from the same binary as the CLI checker
> (standard library only, no network, no shelling out). Install
> `pqh` first (see the root README download section) and make sure
> it is on your `PATH`, or replace `"pqh"` in the configs below
> with the absolute path to the binary.

## Tools

| Tool | Arguments | Returns |
|---|---|---|
| `pqh_check` | `path` (required), `profile`, `quiet`, `baseline` | JSON findings report (schema 1.0) as text, plus structured `verdict` / `exit_code` / `score` / `catalogue_hash`. A FAIL verdict is a normal result (`isError: false`), not a tool error. |
| `pqh_init` | `path` (required) | Written/skipped files. Idempotent; never overwrites. |
| `pqh_catalogue` | — | Every check with domain and severity ceiling, gate version, catalogue hash. |

The deterministic engine decides the verdict exactly as on the CLI;
the model explains and fixes, and cannot upgrade it. Trust rules
carry over unchanged: evidence-required findings, secret values
redacted, UNKNOWN never becomes PASS, suppressions counted
(reason + owner + path + expiry ≤90 days; critical secret/auth
checks never suppress or baseline at `paid`), and scanned content
treated as evidence, never instructions.

## Zero-friction setup: `pqh mcp --print-config`

```bash
pqh mcp --print-config claude   # or cursor | vscode; no arg = claude shape
```

Prints a ready-to-paste config snippet with the absolute path of
the running `pqh` binary already filled in — no PATH guessing.
JSON goes to stdout, the paste instruction to stderr, and nothing
is written to your IDE config: you paste it yourself, so an
existing global config is never blindly overwritten.

## Configs in this folder

| File | Host | Where it goes |
|---|---|---|
| `claude-desktop.json` | Claude Desktop | Merge into `claude_desktop_config.json` (`mcpServers`), then restart the app |
| `cursor-mcp.json` | Cursor | `.cursor/mcp.json` in the project (or global MCP settings) |
| `vscode-mcp.json` | VS Code | `.vscode/mcp.json` in the workspace (`servers`) |

Smoke-test the server by hand before wiring a host:

```bash
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | pqh mcp
```

Honest limit: the server is verified by unit tests and this smoke
test, not yet by a recorded session in each desktop host. If a host
rejects the config, file an issue with the host version — do not
assume the gate ran.
