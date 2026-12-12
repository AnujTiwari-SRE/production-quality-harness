# Changelog

All notable changes to production-quality-harness are recorded here.
Format follows Keep a Changelog; versions follow SemVer once releases
begin.

## [Unreleased]

- **Licence: Apache-2.0** (`LICENSE`, Copyright 2026 Anuj Kumar Tiwari
  (Ciago Technologies)); repositories are public on GitHub, GitLab, and
  Bitbucket. Contributions are inbound = outbound under the same
  licence.
- Root README rewritten in detail for public repositories: how
  production quality is measured and against which published references
  (domain-by-domain mapping to Google SRE/SWE, Microsoft SDL/SFI, Meta,
  Amazon ORR, Netflix Kayenta practices, with licence notes), conveyor
  model, trust rules, host self-improvement/self-healing, five-angle
  verification, download routes (`go install`, clone/build, release
  binaries on version tags, skills-only, browser pack), every `pqh`
  command with flags and exit codes, CI usage snippet, check catalogue,
  evidence, honest status, and roadmap.
- Go module renamed to
  `github.com/AnujTiwari-SRE/production-quality-harness` so
  `go install github.com/AnujTiwari-SRE/production-quality-harness/cmd/pqh@latest`
  works.
- Contribution infrastructure: `CONTRIBUTING.md` (check rules,
  seeded-fault requirement, anti-weakening rules), `CODE_OF_CONDUCT.md`,
  `SECURITY.md` (supported versions, private reporting), `SUPPORT.md`,
  GitHub issue templates (bug / false-positive / feature, blank issues
  off), PR template, `CODEOWNERS`, Dependabot (Actions + Go modules),
  GitLab issue/MR templates.
- GitHub workflows: CI job given the stable required-check name
  `test`; new tag-triggered release workflow (Linux/macOS/Windows ×
  amd64/arm64 binaries + SHA-256 checksums, self-gate before release);
  CodeQL analysis for Go.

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
- No licence file in 0.1.0 itself — Apache-2.0 was added afterwards
  (see Unreleased).
