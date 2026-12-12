# Desktop adapters (MCP) — EXAMPLES ONLY

> **Status: no MCP server exists yet.** These are example configurations
> for a future phase. They point at a placeholder command, `pqh mcp`,
> which **does not exist in the current version (0.3.0)** and will not
> run today. Do not present these as working integrations.

## Why this folder exists

The desktop tier (Claude Desktop, Cursor, VS Code) is designed to get
the full gate — deterministic engine + skills + fix loop + five-angle
verification — by exposing the checker as an MCP server, so a desktop
host can call `pqh check` as a tool instead of relying on model review
alone. Shipping the example configs now documents the intended shape
and lets the format be reviewed before the server is built.

## Planned shape (not implemented)

- Command: `pqh mcp` (stdio transport), same binary as the CLI checker.
- Tools (planned): `pqh_check` (path + profile → findings JSON +
  verdict), possibly `pqh_hosts`. The deterministic engine decides the
  verdict exactly as on the CLI; the model explains and fixes, and
  cannot upgrade it.
- Trust rules carry over unchanged: evidence-required findings,
  model-only findings capped, suppressions counted (reason + owner +
  path + expiry ≤90 days; critical secret/auth checks `PQH-SEC-001`/
  `002`/`008` unsuppressible at `paid`), secrets redacted, and scanned
  content treated as evidence, never instructions.

## Example configs in this folder

| File | Host | Where it would go |
|---|---|---|
| `claude-desktop.json` | Claude Desktop | `claude_desktop_config.json` (`mcpServers`) |
| `cursor-mcp.json` | Cursor | `.cursor/mcp.json` (`mcpServers`) |
| `vscode-mcp.json` | VS Code | `.vscode/mcp.json` (`servers`) |

Each contains a `_comment` marking it as an example only and uses the
placeholder `pqh mcp` command. When the MCP server ships, this README
and the configs will be updated with the real command, install steps,
and verified host versions — until then, treat every file here as a
draft, and use a CLI agent (`scripts/install.sh`) or the browser
advisory pack (`../browser/`) for real work today.
