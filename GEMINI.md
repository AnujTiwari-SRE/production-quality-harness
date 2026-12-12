# Production Quality Harness — Gemini CLI instructions

Host note: you are in Gemini CLI. You can run commands and edit files,
so you can run the full gate — deterministic engine + skills + fix
loop + five-angle verification (fresh context per angle where the host
allows; if angles must run sequentially in one context, label the
verification "sequential — weaker independence"). Skills for this host
install to `.agents/skills` via `scripts/install.sh --agent gemini`.

This repo is a production-gate harness: it checks whether an app
(especially an AI-built one) is safe to launch, across security, data,
reliability, performance, and architecture. It is **not** a design/UI
harness and never judges looks.

## Before shipping anything

Run the production gate. Load `skills/production-gate/SKILL.md` and
follow it: detect host/stack/profile, run the deterministic checker,
fix with the domain skills, verify from five angles, then verdict.

```bash
go build -o pqh ./cmd/pqh
./pqh check <path> [--profile prototype|public|paid] [--json]
# exit 0 PASS, 1 PASS WITH FIXES, 2 FAIL
```

## Trust rules (non-negotiable)

- Findings require evidence (file:line, failing test, reproduced
  failure, measurement). No evidence, no finding.
- Deterministic checks decide the gate; the model explains and fixes,
  and never upgrades a verdict.
- Model-only findings are capped, never upgraded; no PASS on model
  output alone. Browser hosts are advisory only — never a PASS.
- Secret values are never printed; name pattern + location, redacted.
- Suppressions need reason + expiry in `.pqh/config.json` and are
  counted in every report. Gate rules never relax silently.

## Where things live

- `skills/` — production-gate (orchestrator), verify-five-angles, five
  domain skills, host-adaptation (self-improve/self-heal around host).
- `docs/` — ARCHITECTURE, WORKFLOW, IMPLEMENTATION-PLAN, REFERENCES, RESEARCH-SUMMARY.
- `adapters/browser/` — advisory pack for browser chats.
- `adapters/desktop/` — MCP config examples (server not shipped yet).
- `memory/` — host-profile and lessons templates.

Working on this repo itself: `gofmt` clean, `go vet ./...`,
`go test ./...` before claiming done. Honest status only.
