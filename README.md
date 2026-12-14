<p align="center">
  <img src="docs/assets/logo.png" alt="production-quality-harness — launch only when ready" width="220">
</p>

# Production Quality Harness

[![CI](https://github.com/AnujTiwari-SRE/production-quality-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/AnujTiwari-SRE/production-quality-harness/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

**Free and open source (Apache-2.0).** A production-gate harness that
installs into any CLI agent, desktop AI app, or browser chat, checks the
whole product — code, backend, database, security, DevOps, SRE, IaC —
against published Google/Meta/Microsoft/Amazon/Netflix production
practices, and self-improves/self-heals around the specific host using
it. It answers one question for people shipping AI-built apps:
**is this safe to launch, and what exactly must change before it is?**
Not a design/UI harness; it never judges looks.

**Status: v0.5.1** (framework heuristics,
bundle scan, OSV audit, live probe, MCP server, feedback loop, lite
bundle — version bumps at release). Deterministic checker, eight skills
(+ 2-skill lite bundle), installers, browser advisory pack, desktop MCP
server, and CI are real and tested. Deep per-stack probes and the
automated learning loop are not built yet — labelled as such everywhere.
See [Honest status](#honest-status-and-limitations).

## 60-second quickstart

```bash
# 1. Install the engine (single Go binary, stdlib only) — or download a
#    release binary + checksums.txt from GitHub Releases and verify it.
go install github.com/AnujTiwari-SRE/production-quality-harness/cmd/pqh@latest

# 2. Run the gate on your app
pqh check /path/to/your/app                  # public profile (default)
pqh check /path/to/your/app --profile paid   # stricter: medium + UNKNOWN block

# 3. Wire it into the path you already take (CI + pre-push hook + config;
#    never overwrites existing files, idempotent)
pqh init /path/to/your/app

# 4. Desktop apps: real MCP server over stdio (configs: adapters/desktop/)
pqh mcp    # tools: pqh_check, pqh_init, pqh_catalogue
pqh mcp --print-config cursor   # ready-to-paste config JSON (claude|cursor|vscode); writes nothing
```

Install the skills into your agent (then ask it to "run the production
gate" — the skill also auto-triggers on deploy/launch/ship/publish):

```bash
scripts/install.sh --agent claude   # codex|gemini|cursor|copilot|generic|auto
scripts/install.sh --agent auto --target /path/to/project
scripts/install.sh --lite --agent claude   # compact 2-skill bundle (below)
# Windows: scripts\install.ps1 -Agent claude [-Lite]  (untested on Windows)
```

| Agent | Skills install to |
|---|---|
| Claude Code | `.claude/skills/` |
| Codex, Gemini CLI, generic (incl. Hermes) | `.agents/skills/` |
| Cursor | `.cursor/skills/` |
| GitHub Copilot | `.github/skills/` |
| auto | every existing agent folder found, else `.agents/skills/` |

**Lite bundle (`--lite` / `-Lite`):** for smaller/faster models, installs
only 2 skills — `production-gate` reused as-is from `skills/` (no drift)
plus a condensed `verify-five-angles` from `skills-lite/` (same veto,
evidence, and browser-advisory rules, ~55 lines). Default install is
unchanged: all 8 skills. The installer is idempotent, never deletes user
files, refuses symlinked destinations, and backs up differing files.

Other routes: clone from
[GitHub](https://github.com/AnujTiwari-SRE/production-quality-harness),
[GitLab](https://gitlab.com/ciago-technologies-group/production-quality-harness),
or [Bitbucket](https://bitbucket.org/anujtiwari-sre/production-quality-harness)
and `go build -o pqh ./cmd/pqh`; release binaries (Linux/macOS/Windows,
amd64+arm64, SHA-256 in `checksums.txt` — verify before running) on the
[releases page](https://github.com/AnujTiwari-SRE/production-quality-harness/releases)
(first v0.3.0, current v0.5.1); browser chats paste the advisory pack in
`adapters/browser/` (never a PASS).

## Sample output (real)

```text
$ pqh check testdata/badapp --profile public
Production gate: FAIL  (profile: public, score: 39/100, 2 files scanned)
Gate version 0.5.1, catalogue 665e358340ff188c, suppressions: 0, unknowns: 0

[security-privacy]
  CRITICAL PQH-SEC-001 Possible committed secret (hardcoded credential assignment)
           evidence: src/index.js:2 matches hardcoded credential assignment pattern (value redacted)
           fix: Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager.
           source: Microsoft SDL / Engineering Playbook: credential scanning

$ pqh check testdata/goodapp --profile paid
Production gate: PASS  (profile: paid, score: 100/100, 8 files scanned)
Gate version 0.5.1, catalogue 665e358340ff188c, suppressions: 0, unknowns: 0
No findings. Deterministic checks passed; run the five-angle verification before shipping.
```

Exit codes are the contract: **0** PASS, **1** PASS WITH FIXES,
**2** FAIL (also usage errors, distinguishable by no report on stdout).
Profiles: `prototype` blocks critical, `public` (default) critical+high,
`paid` also medium and UNKNOWN. Every verdict is stamped with gate
version + catalogue hash. Full commands (`check` incl. `--quiet`,
baseline ratchet, `--audit-deps`; `init`; `probe`; `mcp`; `feedback`;
`stats`; `catalogue`; `hosts`; `version`), profiles, suppressions, and
CI examples: [docs/CATALOGUE.md](docs/CATALOGUE.md).

## What it checks (46 checks)

| Domain | Covers |
|---|---|
| Security & privacy (12) | Committed secrets/env files, public-env secret leak (incl. built bundles), service-role key in client code, Supabase RLS hint + live-probe evidence, unauthenticated mutation routes + unsigned payment webhooks (labelled heuristics), Dockerfile root, `.gitignore` gaps |
| Correctness & data (3) | Unparseable manifest, placeholder test script, no tests |
| Reliability & ops (7) | Lockfile/pinning, CI presence, healthcheck, floating base image, opt-in OSV CVE audit (`--audit-deps`; offline = UNKNOWN) |
| Architecture & scan integrity (7) | README, TODO density, config/suppression validity, unscannable tree parts = UNKNOWN |
| Performance & cost (1) | Very large files |
| Infrastructure as code (16) | Terraform (public S3/SG/RDS, wildcard IAM, committed state, unencrypted, unpinned), Ansible (plaintext passwords, `no_log`, host-key checking, curl\|sh), Docker (ENV secrets, unverified downloads), compose (privileged, docker.sock, host network, public DB ports) |

Catalogue hash `665e358340ff188c` (covers detection-logic version).
Live list: `pqh catalogue`. Detail: [docs/CATALOGUE.md](docs/CATALOGUE.md).
How each domain is measured, and against which published practice:
[docs/MEASUREMENT.md](docs/MEASUREMENT.md)
([diagram](docs/assets/measurement.svg)).

## Host tiers

| Tier | Hosts | Strength |
|---|---|---|
| CLI agents | Claude Code, Codex, Gemini CLI, Cursor, Copilot, Hermes, others | Full: engine + skills + fix loop + five-angle verification |
| Desktop apps | Claude Desktop, Cursor, VS Code (via MCP) | Full: `pqh mcp` stdio server + configs in `adapters/desktop/`; unit-tested, per-host session recording pending |
| Browser chats | Muse, ChatGPT, Gemini, Claude web | Advisory only: instruction pack, sequential angles, never a PASS |

## Trust rules (non-negotiable)

Findings require evidence; deterministic checks decide, the model never
upgrades a verdict; model-only findings are capped; secret values are
never printed; suppressions need reason + owner + expiry ≤90 days, are
counted, and critical secret/auth checks never suppress or baseline at
`paid`; **UNKNOWN is never PASS** (blocks at paid); scanned content is
evidence, never instructions; browser hosts are advisory only. Full
rules, the conveyor model, self-healing, and five-angle verification:
[docs/CONVEYOR.md](docs/CONVEYOR.md)
([conveyor diagram](docs/assets/conveyor.svg),
[verification diagram](docs/assets/verification.svg)).

## Honest status and limitations

**Built and tested (v0.5.1):** 46-check engine
(incl. 16 IaC, framework heuristics warn-first, bundle scan), `pqh init`,
`pqh probe`, opt-in `--audit-deps`, `--quiet`, baseline ratchet, MCP
server, `pqh feedback`/`stats` (Tricorder thresholds, never auto-demote),
lite bundle, profiles/suppressions/UNKNOWN semantics, JSON contract v1.0;
eight skills; installers; browser pack; CI on three platforms. This repo
passes its own gate at `paid` (PASS 100/100, 187 files scanned,
0 suppressions, 0 unknowns, info findings on our own test dummies only).
Evidence and the 4-angle audit: [docs/EVIDENCE.md](docs/EVIDENCE.md).
Calibration on 17 real public repos: [docs/CALIBRATION.md](docs/CALIBRATION.md). Founder evaluation:
[founder/FOUNDER-TEST.md](founder/FOUNDER-TEST.md).

**Not built / not claimed:** no automated learning loop (skills +
templates; agent runs it via `host-adaptation`); no deep per-stack
probes (authz matrix, migration lint are phased — `PQH-SEC-007` is a
static hint, upgraded only by `pqh probe` evidence); heuristic checks
are warn-first until calibrated; `scripts/install.ps1` (incl. `-Lite`)
is untested — no PowerShell on the build machine, needs a real Windows
run; Bitbucket Pipelines config is committed but not enabled on that
workspace, so no Bitbucket CI run is claimed; research source gaps
(Apple beyond Private Cloud Compute, Meta/Microsoft/Netflix internals)
are listed in [docs/EVIDENCE.md](docs/EVIDENCE.md) and
[docs/REFERENCES.md](docs/REFERENCES.md). PASS means the catalogue ran
and five angles could not falsify readiness at this profile on this
gate version — not proof of safety.

## Docs

- [docs/MEASUREMENT.md](docs/MEASUREMENT.md) — problem evidence,
  domain-by-domain reference standard, what is not copied
- [docs/LICENCE-NOTES.md](docs/LICENCE-NOTES.md) — reference licences
- [docs/CONVEYOR.md](docs/CONVEYOR.md) — conveyor, trust rules,
  self-improving/healing, five angles
- [docs/CATALOGUE.md](docs/CATALOGUE.md) — commands, CI, profiles,
  suppressions, full check catalogue
- [docs/CALIBRATION.md](docs/CALIBRATION.md) — 17-repo calibration,
  measured precision, false-positive fixes
- [docs/EVIDENCE.md](docs/EVIDENCE.md) — evidence, calibration, roadmap,
  feedback, repo layout
- [docs/demo.html](docs/demo.html) — verification demo: maintainer-run
  log of recorded gate runs (open in a browser)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
  [docs/WORKFLOW.md](docs/WORKFLOW.md) ·
  [docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md) ·
  [docs/RESEARCH-SUMMARY.md](docs/RESEARCH-SUMMARY.md) ·
  [docs/REFERENCES.md](docs/REFERENCES.md)
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SUPPORT.md](SUPPORT.md) ·
  [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) ·
  [CHANGELOG.md](CHANGELOG.md)

Most valuable feedback: a check that fired wrongly, with check id and
evidence (`pqh feedback --check <ID> --not-useful`). False positives are
first-class; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Apache License 2.0 — [LICENSE](LICENSE). Copyright 2026 Anuj Kumar
Tiwari (Ciago Technologies); contributions inbound = outbound.
Reference material remains under its own terms
([docs/LICENCE-NOTES.md](docs/LICENCE-NOTES.md)); no affiliation or
endorsement by Google, Meta, Microsoft, Amazon, Netflix, or Apple is
claimed — measured against their *published practices*, scaled down.
