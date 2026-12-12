# Changelog

All notable changes to production-quality-harness are recorded here.
Format follows Keep a Changelog; versions follow SemVer once releases
begin.

## [0.1.0] — foundation

First foundation release. What exists:

- Deterministic checker (`pqh check <path> [--profile prototype|public|paid]
  [--json]`, exit 0 PASS / 1 PASS WITH FIXES / 2 FAIL) with a first set
  of generic + JS/TS-aware checks and a versioned findings contract.
- Eight skills: `production-gate` (orchestrator), `verify-five-angles`,
  five domain skills (`security-privacy`, `reliability-ops`,
  `correctness-data`, `performance-cost`, `architecture-quality`), and
  `host-adaptation` (self-improve/self-heal around the host).
- Installers: `scripts/install.sh` and `scripts/install.ps1` for
  Claude Code, Codex, Gemini CLI, Cursor, Copilot, generic, and auto.
- Browser advisory pack (`adapters/browser/`) — advisory verdict only,
  never a PASS.
- Desktop MCP example configs (`adapters/desktop/`) — examples only.
- Learning/memory templates (`memory/`): host profile + lessons log.
- Docs: architecture, workflow, implementation plan, references.
- CI for GitHub Actions, GitLab CI, and Bitbucket Pipelines
  (gofmt, vet, build, test on Go 1.26).

What does **not** exist yet, honestly:

- No MCP server — the desktop tier is example configs pointing at a
  future `pqh mcp` placeholder.
- No automated learning loop — v0 ships the model and templates; the
  agent runs the loop by following the `host-adaptation` skill.
- No deep per-stack checks yet (backend/database depth is a later phase).
- No licence file yet — that decision is open.
