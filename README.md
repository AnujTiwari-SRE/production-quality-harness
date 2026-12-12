# Production Quality Harness

**A production-gate harness that installs into any agent, model, desktop
app, or browser chat, checks the whole product — code, backend, database,
security, DevOps, SRE — against Meta/Google/Microsoft production
practices, and uses harness engineering to self-improve and self-heal
around that specific host, so the host itself gets more production-grade
over time.**

It answers one question for people shipping AI-built ("vibe-coded") apps:
**is this safe to launch, and what exactly must change before it is?**

This is not a design/UI harness. It does not judge looks. It judges
whether a product can survive production: secrets, authorization, data
integrity, failure behaviour, deploy and rollback, observability,
performance, cost, and whether another engineer (or agent) can safely
change the code in six months.

## Trust rules (non-negotiable)

- **Findings require evidence** — a file and line, a failing test, a
  reproduced failure, a measurement. No evidence, no finding.
- **Deterministic checks decide the gate.** The model explains findings
  and fixes them; it cannot upgrade a verdict.
- **Model-only findings are capped, never upgraded**, and there is no
  auto-approve or PASS on model output alone.
- **Secret values are never printed.** Secret findings name the pattern
  and location, redacted.
- **Browser hosts are advisory only.** A browser chat cannot run the
  checks, so it must never claim a real PASS (verdict: `ADVISORY`).

## Three host tiers

| Tier | Hosts | Strength |
|---|---|---|
| CLI agents | Claude Code, Codex, Gemini CLI, Cursor, Copilot, Hermes, others | Full: deterministic engine + skills + fix loop + five-angle verification |
| Desktop apps | Claude Desktop, Cursor, VS Code (via MCP) | Full, once the MCP server ships (later phase; v0 ships example configs only) |
| Browser chats | Muse, ChatGPT, Gemini, Claude web | Advisory: instruction pack, sequential angles, honest limits, never a PASS |

## Quick start

Build the checker (Go, standard library only):

```bash
go build -o pqh ./cmd/pqh
./pqh check /path/to/your/app                 # public profile (default)
./pqh check /path/to/your/app --profile paid  # stricter: medium blocks
./pqh check /path/to/your/app --json          # machine-readable report
./pqh hosts                                   # supported hosts + install targets
./pqh catalogue                               # every check, severity, gate hash
```

Exit codes: `0` PASS, `1` PASS WITH FIXES, `2` FAIL.

Profiles scale strictness to exposure: `prototype` (only critical
blocks), `public` (critical + high block), `paid` (medium also blocks).
A project can set its profile and record suppressions in
`.pqh/config.json` — each suppression needs a reason **and an expiry
date**, stays visible, is counted in the verdict (a suppressed PASS is
never a clean PASS), and the finding returns when it expires. A check
that could not run reports `UNKNOWN`, never PASS: it blocks at the
paid profile and downgrades the verdict elsewhere. Every verdict is
stamped with the gate version and a hash of the check catalogue, so a
PASS always names the exact gate that granted it.

Install the skills into your agent:

```bash
scripts/install.sh --agent claude   # or codex | gemini | cursor | copilot | generic | auto
# Windows: scripts\install.ps1 -Agent claude
```

Then ask the agent to "run the production gate" before shipping. The
`production-gate` skill orchestrates: detect host and stack, run the
engine, fix with the domain skills, verify from five independent angles
(security & privacy, reliability & ops, correctness & data integrity,
performance/scale/cost, architecture & code quality), then verdict.

## Status — honest

**v0.1.0 foundation.** What exists today: architecture, workflow, and
implementation plan (`docs/`); a working deterministic checker with a
first set of generic + JS/TS-aware checks; eight skills; installers for
CLI agents; a browser advisory pack; desktop MCP example configs;
learning/memory templates; CI for GitHub, GitLab, and Bitbucket.

What does **not** exist yet: the MCP server (desktop tier), deep
per-stack checks (backend/database depth), and the automated learning
system (v0 ships the model and templates, not the loop). See
`docs/IMPLEMENTATION-PLAN.md` for phases and exit criteria. No licence
file yet — that decision is open, so treat this as all-rights-reserved
until one lands.

## Repository layout

```
cmd/pqh/            CLI entry point
internal/check/     deterministic checks
internal/finding/   versioned findings contract + verdict logic
skills/             production-gate, verify-five-angles, 5 domain skills,
                    host-adaptation (self-improve/self-heal around the host)
adapters/browser/   single-file advisory pack for browser chats
adapters/desktop/   MCP config examples (server is a later phase)
scripts/            install.sh / install.ps1
memory/             host-profile and lessons templates
docs/               ARCHITECTURE, WORKFLOW, IMPLEMENTATION-PLAN,
                    REFERENCES, RESEARCH-SUMMARY
testdata/           badapp (must FAIL) and goodapp (must PASS) fixtures
```

## References

The standard is distilled — not copied — from how Google, Meta,
Microsoft, Amazon, and Netflix actually run production quality, scaled
down to a solo/small-team product. The deep-research findings, caveats,
and source mapping live in `docs/RESEARCH-SUMMARY.md` and
`docs/REFERENCES.md`. One headline from that research: big tech has no
single launch gate, it has a conveyor with gates at every joint — this
harness transfers the loop, not the org chart.
