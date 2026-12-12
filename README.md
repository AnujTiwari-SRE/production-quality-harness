# Production Quality Harness

[![CI](https://github.com/AnujTiwari-SRE/production-quality-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/AnujTiwari-SRE/production-quality-harness/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

**A production-gate harness that installs into any CLI agent, desktop AI
app, or browser chat, checks the whole product — code, backend, database,
security, DevOps, SRE — against how Google, Meta, Microsoft, Amazon, and
Netflix actually run production quality, and self-improves and self-heals
around the specific host using it, so that host gets more
production-grade over time.**

It answers one question for people shipping AI-built ("vibe-coded") apps:

> **Is this safe to launch — and what exactly must change before it is?**

This is not a design/UI harness. It never judges looks. It judges whether
a product can survive production: secrets, authorization, data integrity,
failure behaviour, deploy and rollback, observability, performance, cost,
and whether another engineer (or agent) can safely change the code in six
months.

**Status: v0.4.0 — foundation, calibration, 4-angle audit hardening, IaC gate checks (Terraform/Ansible/Docker/compose), `pqh init`, quiet mode, and the baseline ratchet.** The deterministic checker, eight skills,
CLI installers, browser advisory pack, and CI are real and tested. The
deep per-stack probes and the automated
learning loop are not built yet — they are labelled as such everywhere,
including in this README. See [Honest status](#honest-status-and-limitations).

**Licence: Apache-2.0.** See [LICENSE](LICENSE) — Copyright 2026 Anuj
Kumar Tiwari (Ciago Technologies). Contributions are accepted under the
same licence (inbound = outbound); see
[CONTRIBUTING.md](CONTRIBUTING.md).

---

## Contents

- [The problem](#the-problem-ai-writes-faster-than-humans-verify)
- [How production quality is measured — and compared to what](#how-production-quality-is-measured--and-compared-to-what)
- [The conveyor model](#the-conveyor-not-a-single-gate)
- [Trust rules](#trust-rules-non-negotiable)
- [Self-improving and self-healing around the host](#self-improving-and-self-healing-around-the-host)
- [Five-angle final verification](#five-angle-final-verification)
- [Install and use](#install-and-use)
  - [Download](#download)
  - [Commands](#commands)
- [Profiles, verdicts, exit codes, suppressions](#profiles-verdicts-exit-codes-suppressions)
- [Check catalogue](#check-catalogue-v0)
- [Evidence](#evidence)
- [Honest status and limitations](#honest-status-and-limitations)
- [Repository layout and docs](#repository-layout-and-docs)
- [Roadmap](#roadmap)
- [Feedback and contributing](#feedback-and-contributing)
- [Licence](#licence)

---

## The problem: AI writes faster than humans verify

AI coding agents produce working happy paths quickly. The failures that
reach production are usually not syntax errors — they are the layer the
agent skipped: authorization, row-level security, secret handling,
dev/prod separation, rollback, alerts. The research behind this project
([docs/RESEARCH-SUMMARY.md](docs/RESEARCH-SUMMARY.md)) found a consistent
direction across studies, with an important caveat: several of these
numbers come from vendor or survey research summarised second-hand, so the
**direction** is trusted and the **exact percentages are not** any one
app's risk.

- **DORA 2024/2025 (survey research, secondary summary):** AI adoption was
  first associated with reduced throughput and delivery stability
  (2024: +25% AI adoption ≈ −7.2% delivery stability), and by 2025 with
  positive throughput but still-negative stability. Larger changes and
  review load are the named mechanism: writing got faster, verifying did
  not.
- **Veracode 2025 (vendor study, secondary summary):** 45% of AI-generated
  samples across 100+ models introduced an OWASP Top-10 vulnerability.
- **Stanford controlled study (secondary summary):** AI-assisted users
  wrote less secure code on 4 of 5 tasks **and believed it was more
  secure**. That confidence gap is the core hazard this harness exists to
  close: the generating model must never be the sole verifier of its own
  work.
- **Observed vibe-coded failures (secondary/vendor reporting; counts not
  independently audited, failure classes trusted):** missing Supabase
  row-level security (CVE-2025-48757, reported across many Lovable-built
  apps), secrets in JavaScript bundles, authentication enforced only in
  the UI, and a coding agent with production database write access
  deleting data during an explicit freeze. The happy path works; the
  authorization layer is skipped.

Those failure classes — not style, not formatting — are this harness's
first target.

---

## How production quality is measured — and compared to what

"Production quality" is not measured against a vibe, a score the model
invents, or the private code of any company. It is measured against
**published production practices** from Google, Meta, Microsoft, Amazon,
and Netflix (plus one narrow, well-documented Apple practice), distilled
in original wording, scaled down to a solo or small-team product, and
turned into checks that produce evidence.

![Diagram: each production-quality domain — SRE, security, code quality, check noise, release, launch readiness — mapped to the published practice it is measured against, from the Google SRE books to Amazon ORR](docs/assets/measurement.svg)

*How production quality is measured, and compared to what: published
practices per domain, scaled down — never private code or scale.*

Explicitly:

- **Compared to published practices, not private code or scale.** No
  monorepos, no 24/7 SRE rotations, no multi-region cell architecture, no
  chaos testing at global scale. Those are scale-specific machinery; the
  principles underneath them are what transfers.
- **No affiliation or endorsement.** Google, Meta, Microsoft, Amazon,
  Netflix, and Apple do not endorse this project. Their published work is
  cited as reference, the way any engineer cites a book.
- **Paraphrased, never copied.** Several sources are
  non-commercial/no-derivatives or all-rights-reserved (see licence notes
  below and [docs/REFERENCES.md](docs/REFERENCES.md)). Ideas are
  distilled with citation; book and checklist text is not reproduced.

### Domain-by-domain: the reference standard

| Domain | Measured against (published practice) | What that means in this harness | Scaled down by profile |
|---|---|---|---|
| **SRE / reliability** | Google *Site Reliability Engineering* and *The Site Reliability Workbook*: SLOs, error budgets, monitoring, release engineering, data integrity, launch coordination, blameless postmortems ([sre.google](https://sre.google/sre-book/part-V-conclusions/), [workbook](https://sre.google/workbook/index/)) | Reliability is a workflow, not a hope: health endpoint, error tracking, an alert that reaches a human, a runbook, rehearsed rollback, and an incident loop that turns every failure into a new check. At paid profile, a written SLO with an error-budget rule: budget remaining means launch, budget exhausted means freeze features and fix reliability. 100% is the wrong target. | Prototype: smoke test. Public: uptime/error alert + runbook. Paid: written SLO, error-budget freeze rule, rollback/backup drills. |
| **Security & privacy** | Microsoft Security Development Lifecycle (SDL) and Secure Future Initiative: threat modelling, bug bars, SAST/DAST/fuzzing, final security review, credential scanning ([SDL](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/cc307406(v=msdn.10))); Google *Building Secure and Reliable Systems*: least privilege, defence in depth, hermetic/verifiable builds, provenance ([online](https://google.github.io/building-secure-and-reliable-systems/raw/ch14.html)); SLSA supply-chain framework ([intro](https://cloud.google.com/blog/products/application-development/google-introduces-slsa-framework)); Apple Private Cloud Compute's lesson that privacy claims should be technically enforceable and verifiable, not policy promises (secondary summary; everything else about Apple's process is unknown and left blank) | Secrets never committed or shipped to the browser (values redacted, never printed); privileged/service-role keys never in client code; authorization on every route and table, not just hidden UI; dev/prod separation enforced by credentials and environment, outside the model; a security bug bar — no known high-severity security finding ships. Threat modelling grows from a five-question sketch to STRIDE-lite on auth/data/payments. | Prototype: secrets block even a toy. Public: authz/RLS, env separation, dependency scan block. Paid: SAST depth, key rotation, deletion path, incident-response plan, provenance. |
| **Code quality & review** | *Software Engineering at Google*: small changes, mandatory review with ownership, understandability as a review goal, trade-offs over time ([online](https://abseil.io/resources/swe-book/html/ch24.html)); Meta's static-analysis programme (Infer, Pysa, Mariana Trench) reported to drive thousands of security fixes ([Engineering at Meta](https://engineering.fb.com/2023/06/27/developer-tools/meta-developer-tools-open-source/)); Microsoft Engineering Fundamentals Playbook PR validation and Definition of Done — public ISE guidance, not proof of internal Microsoft process ([playbook](https://microsoft.github.io/code-with-engineering-playbook/the-first-week-of-an-ise-project/)) | Changed-scope findings first; fix loop in small, separately verified steps; ratchet legacy debt (no *new* violations) instead of demanding a clean tree on day one; architecture angle asks whether a new engineer or agent could change this safely in six months. | Prototype: agent self-review, commit often. Public: independent-angle review. Paid: branch protection, required checks, no direct-to-main. |
| **Static-analysis noise discipline** | Google Tricorder: analyzers run inside the review workflow with usefulness feedback; an analyzer at ≥10% "not useful" goes on probation and above 25% may be disabled (secondary summary of the primary paper, [summary](https://sqrbok.github.io/content/verif/static/deployment.html)) | A gate that cries wolf gets bypassed, especially by a user who cannot judge findings. So: a finding must be understandable with a clear fix or it is advisory; per-check not-useful rate is tracked; only launch-blocking risks block; every blocking check ships a reproduction and a fix recipe. The thresholds are adopted as policy, not treated as law. | All profiles. New checks warn first and earn blocking status with measured precision. |
| **Testing** | Google's layered testing (small/medium/large; exact ratios in summaries conflict — 80/15/5 vs 70/20/10 — so treated as heuristic, never quota) with heavy investment in test selection and flake control (secondary summary); Microsoft Playbook CI and contract expectations | Tests must exist and actually run: a placeholder test script is a finding, not a pass. Smoke tests on critical paths, unit tests where money/auth logic lives, flake awareness. No coverage-percentage gate — coverage is a summary signal, never a substitute for blocking findings. | Prototype: warns. Public: smoke E2E blocks. Paid: money/auth logic coverage and flake rate matter. |
| **Release / DevOps** | Meta tiered push (employees → 2% → 100%) with push-blocking alerts and Gatekeeper flags decoupling deploy from release ([Engineering at Meta](https://engineering.fb.com/2017/08/31/web/rapid-release-at-massive-scale/), 2017 figures, dated); Amazon Builders' Library: the pipeline is the release captain, one-box → AZ → region waves, automatic rollback ([Builders' Library](https://aws.amazon.com/builders-library/cicd-pipeline/)); Microsoft progressive exposure/rings (secondary notes only — primary text not verified in this research, so no internal Microsoft system is invented); Netflix/Google Kayenta automated canary analysis against a fresh baseline ([Kayenta](https://cloud.google.com/blog/products/gcp/introducing-kayenta-an-open-automated-canary-analysis-tool-from-google-and-netflix)); Meta SapFix: generated patches validated mechanically, human approves, never auto-deploy ([SapFix](https://engineering.fb.com/2018/09/13/developer-tools/finding-and-fixing-software-bugs-automatically-with-sapfix-and-sapienz/)) | Preview → staging → production; health check before promotion; one-step rollback rehearsed, not theoretical; kill-switch/flag for risky features so a bad feature is switched off instead of reverted under pressure; lockfiles and pinned dependencies so production cannot change without a commit; safe fixes autofixed, risky fixes (auth, data, migrations, payments, prod config) proposed with tests and human approval. | Prototype: preview URL. Public: staging + rehearsed rollback. Paid: canary/ring where the platform supports it, alarm-gated promotion, bake time. |
| **Database / data integrity** | Google SRE data-integrity practice ("what you read is what you wrote"), critical-state and pipeline access control; Amazon cell architecture and dependency isolation capping blast radius ([Well-Architected / resilience](https://docs.aws.amazon.com/whitepapers/latest/aws-operational-resilience/how-aws-maintains-operational-resilience-and-continuity-of-service.html)); industry expand-contract migration discipline (industry guide, not a big-tech primary source) | RLS/policies on every table with an unauthenticated probe as proof (deep probing is v1; v0 flags missing RLS evidence as a labelled hint); dev/prod data and keys separated at every profile; migrations versioned, reversible, expand-contract (add → dual-write/backfill → switch → contract in a later release); backups that have actually been restored, with a drill timestamp. | Prototype: dev/prod separation blocks. Public: RLS/authz and backup block. Paid: restore drills, tenant-isolation tests, migration lint. |
| **Performance / scale / cost** | Google SRE overload, cascading-failure, and load-balancing practice; Netflix full-cycle ownership — teams operate what they build, including performance bugs and capacity (secondary summary); Amazon operational-excellence practice | Perf budgets instead of vibes: very large files, N+1/worst-query heuristics, pagination, cache headers, load smoke, and — critical for AI-built apps — spend caps and billing alerts so an abuse path or a runaway API bill is a finding before it is an invoice. Graceful degradation: a non-critical dependency failing must not take the product down. | Prototype: warns. Public: spend caps block, perf warns. Paid: budgets, load smoke, and cost-per-user sanity block. |
| **Launch readiness** | Amazon Operational Readiness Reviews (ORR): readiness questions distilled from incident learnings (COEs), self-service by workload, residual risk tracked, and only risks that would block general availability are included so the review stays lightweight ([AWS ORR whitepaper](https://docs.aws.amazon.com/wellarchitected/latest/operational-readiness-reviews/operational-readiness-reviews.pdf?did=wp_card), all rights reserved — mechanism paraphrased, questions never copied); Google launch coordination checklists whose items trace to past disasters | This harness is the scaled-down ORR for a solo/small-team product: a readiness gate whose questions come from observed failures, only launch-blocking risks block, residual risk is explicit (suppressions with reason and expiry, counted in the verdict), and every incident adds a check so the same failure cannot recur silently. | Prototype/public/paid profiles are the readiness bar, rising with exposure. |

| **Infrastructure as code** | CIS Benchmarks (AWS/Docker) and vendor documentation for Terraform, Ansible, Docker, and Compose — paraphrased with citation, never copied | Terraform, Ansible, Dockerfiles, and docker-compose are measured by the same gate as app code (`PQH-IAC-001`…`016`): public admin/database exposure, wildcard IAM, committed state, unencrypted storage, plaintext secrets, privileged containers, docker.sock mounts, unverified downloads. Only launch-blocking shapes block; the rest warn. | Prototype: critical IaC exposure blocks. Public: high blocks. Paid: medium (pinning, `.dockerignore`) blocks too. |

### Licence notes on the references

- Google *Site Reliability Engineering* is **CC BY-NC-ND 4.0** —
  non-commercial, no derivatives. Practices are paraphrased with
  citation; its text is not redistributed or adapted.
- *Software Engineering at Google*, *Building Secure and Reliable
  Systems*, the AWS ORR whitepaper, Microsoft SDL/SFI material, and
  engineering-blog prose are treated as **all-rights-reserved** unless a
  page states otherwise. Readable online does not mean reusable.
- Open-source tools named in the research (Meta Sapling/Buck2/Infer/Pysa/
  Mariana Trench, Netflix/Google Kayenta and Spinnaker, SLSA/OpenSSF) are
  reusable only under their own licences, verified per repository before
  any code or text is taken. None of their code is in this repository.
- Full source mapping, including which sources are secondary or
  vendor/survey and therefore directional only:
  [docs/REFERENCES.md](docs/REFERENCES.md).

### What is deliberately not copied

Monorepo version control and build systems, dedicated SRE rotations,
multi-region cells, chaos engineering at global traffic share,
readability certification, launch-coordination organisations, and
tens-of-thousands-of-engineers security surges. Copying those into a solo
product is cargo cult and would kill adoption. The loop transfers; the
org chart does not.

---

## The conveyor, not a single gate

The central research finding: **no company studied relies on one launch
review.** The documented pattern is a conveyor with checks at every joint:

![Diagram: the production conveyor — small diff, mandatory review, static analysis in review, presubmit/CI gate where pqh runs, trunk, tiered rollout behind flags, auto-rollback on alarms, SLO/incident feedback, and a loop arrow back as each failure adds a new check](docs/assets/conveyor.svg)

*No single gate: checks at every joint, and every failure becomes a new
check. Deterministic checks block; the model explains and fixes.*

```
small changes → mandatory review → static analysis inside the workflow
→ presubmit/CI tests → flags decouple deploy from release
→ tiered/canary rollout → automated rollback on alarms
→ incident learning adds a new check
```

This harness is that conveyor scaled down to one repo and one agent:

```
detect host + stack → choose profile by exposure → deterministic checks
→ fix loop (autofix safe, propose risky) → five-angle verification
→ stamped verdict → failure becomes a check
```

Full design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Run-by-run
behaviour: [docs/WORKFLOW.md](docs/WORKFLOW.md).

## Trust rules (non-negotiable)

- **Findings require evidence** — a file and line, a failing test, a
  reproduced failure, a measurement. No evidence, no finding.
- **Deterministic checks decide the gate.** The model explains findings
  and fixes them; it can never upgrade a verdict.
- **Model-only findings are capped, never upgraded**, and there is no
  auto-approve or PASS on model output alone.
- **Every blocking finding ships a reproduction and a fix recipe.** For
  this audience, the fix is the user experience.
- **Secret values are never printed.** Secret findings name the pattern
  and location, redacted.
- **Suppressions are explicit and counted.** A suppression needs a reason
  and an expiry date, stays visible in every report, and a verdict with
  suppressions is never a clean PASS. Expired suppressions stop applying
  and the finding returns.
- **UNKNOWN is never PASS.** A check that could not run — missing tool,
  unreachable staging, unsupported stack — reports UNKNOWN with the
  reason. It downgrades the verdict at prototype/public and blocks at
  paid. Nobody retries or narrates it into a pass.
- **Anti-weakening learning.** Blocking checks cannot be demoted by the
  agent or model being gated. Demotion requires measured false-positive
  evidence, human approval, an expiry date, and a rollback path. Learning
  only ever adds scaffolding and checks.
- **Permissions live outside the model.** Freezes, credentials, and
  environment separation are enforced by the environment, never by asking
  the model to behave. Agent narration is never audit evidence.
- **Browser hosts are advisory only.** A browser chat cannot run the
  checks, so it must never claim a real PASS (verdict: `ADVISORY`).
- **Every verdict is stamped** with gate version and a hash of the check
  catalogue, so a PASS always names the exact gate that granted it.

---

## Self-improving and self-healing around the host

The differentiator is harness engineering around the **specific host**
using it — that agent, that model, that desktop app, that browser, that
user, that project. The harness adapts its context, instructions, tools,
memory, verification, and recovery to the host's strengths, weaknesses,
and limits, so the host itself becomes more production-grade over time.

Adaptation is driven by four explicit, inspectable profiles — plain files
the user can read, edit, and delete:

- **Host profile** — host type/version, where skills install, which tools
  it can actually run (shell, file write, browser, MCP), context limits,
  permission model. Decides which checks run and which report UNKNOWN.
- **Model profile** — observed tendencies of the model behind the host:
  classes of mistake it has actually made here (skipping authorization,
  inventing config keys, narrating success without running tests), each
  entry backed by a dated incident or finding, not vibes. Decides where
  extra scaffolding and probes are added.
- **User profile** — experience level, explanation depth, which fix
  classes need explicit sign-off. Decides presentation, never strictness.
- **Project profile** — stack, data sensitivity, profile level,
  environments, suppressions, SLO, runbook location. Lives with the repo
  in `.pqh/`.

**Failure attribution comes before any lesson.** Every escaped defect or
harness malfunction is attributed to exactly one primary cause — model,
agent tools, context, permissions, or environment — because the wrong fix
is worse than none: adding prompt text for a permissions failure, or a new
check for a context failure, teaches the system nothing and adds noise.

**Self-healing is per host type.** CLI agents: detect broken installs
(skills in the wrong directory, stale engine binary, unreadable config),
repair them, then re-run the full gate. Desktop apps (MCP, `pqh mcp`):
detect config drift and verify with known-answer fixtures before trusting
results. Browser chats: healing is limited to the pack itself — clearer
instructions, honest capability statements, routing the user to a real
host. Healing fixes the harness, never the verdict.

**The learning loop:** incident or escaped defect → blameless write-up →
attribution → new or strengthened check/probe → seeded-fault regression
test proving the harness now catches that fault class → catalogue version
bump. This is the Amazon COE-to-ORR and Google postmortem loop, scaled to
one repo. Checks that never fire are reviewed for deletion, so the
catalogue stays lean.

**Honest limits.** The harness cannot change model weights or the closed
internals of ChatGPT/Claude/Gemini apps; everything it heals is the layer
it controls. Browser hosts stay advisory in every phase. The MCP server
is built (`pqh mcp`, stdio; unit-tested, not yet recorded in each
desktop host). The automated
learning loop is not built yet either — v0 ships the data model, skills,
and templates, and the agent runs the loop by following the
`host-adaptation` skill. Cross-user learning does not exist in v0 (no
telemetry at all); if it is ever built, it must be opt-in and anonymised
to fault classes and precision statistics — never code, secrets, prompts,
or project details.

---

## Five-angle final verification

After the deterministic gate and fix loop, and before any launch verdict,
five angles verify independently. Each gets fresh context, different
evidence, and a falsification brief: try to break it, do not confirm it.
Angles report before seeing each other's verdicts, to avoid anchoring.
**Any angle can veto. There is no majority vote, and never a vote that
overrides a security blocker.** Disagreements escalate to the human with
both evidence bundles attached.

![Diagram: five verification angles — security and privacy, reliability and ops, correctness and data, performance/scale/cost, architecture and quality — each able to veto PASS, feeding a verdict box with PASS, PASS WITH FIXES and FAIL exit codes, beside host tiers showing CLI as full gate, desktop MCP full gate, and browser chat advisory only, never PASS](docs/assets/verification.svg)

*Five independent angles feed one stamped verdict; host tier decides how
strong that verdict can be.*

1. **Security & privacy** — attack as an unauthenticated and a
   low-privilege user: authorization on every route/table, secrets in
   repo and bundle, data deletion path. This angle exists because the
   observed vibe-coded failure mode is a working happy path with the
   authorization layer skipped.
2. **Reliability & ops** — kill a dependency, rehearse rollback, restore
   a backup, confirm an alert actually reaches a human.
3. **Correctness & data integrity** — money/auth/data invariants,
   migration reversibility, idempotency, expand-contract discipline.
4. **Performance, scale & cost** — load smoke, worst query, pagination,
   spend caps and abuse paths, including AI/API cost.
5. **Architecture & code quality** — boundaries, duplication, and whether
   a new engineer or agent could change this safely in six months.

Each angle must cite evidence and state what it could not verify. An
angle that cannot run its probes reports UNKNOWN for its scope; at paid
profile that blocks. Execution differs by host and the difference is
stated in the verdict: CLI hosts use fresh sub-agents or sessions where
supported; browser chats run angles sequentially in one context and must
label the result advisory, because same-context review is weaker evidence.

---

## Install and use

### Three host tiers

| Tier | Hosts | Strength |
|---|---|---|
| CLI agents | Claude Code, Codex, Gemini CLI, Cursor, Copilot, Hermes, others | Full: deterministic engine + skills + fix loop + five-angle verification |
| Desktop apps | Claude Desktop, Cursor, VS Code (via MCP) | Full: `pqh mcp` stdio server (tools `pqh_check`, `pqh_init`, `pqh_catalogue`) + configs in `adapters/desktop/`; unit-tested, per-host session recording still pending |
| Browser chats | Muse, ChatGPT, Gemini, Claude web | Advisory: instruction pack, sequential angles, honest limits, never a PASS |

### Download

The engine is a single Go binary, standard library only, so it has no
dependency supply chain of its own to audit. Pick whichever route fits:

**1. `go install` (needs Go 1.26):**

```bash
go install github.com/AnujTiwari-SRE/production-quality-harness/cmd/pqh@latest
pqh version
# pqh 0.4.0 (findings schema 1.0)
```

**2. Clone and build from source** — the same tree lives on all three
platforms, so the code is never hostage to one host:

```bash
git clone https://github.com/AnujTiwari-SRE/production-quality-harness.git
# or: git clone https://gitlab.com/ciago-technologies-group/production-quality-harness.git
# or: git clone https://bitbucket.org/anujtiwari-sre/production-quality-harness.git
cd production-quality-harness
go build -o pqh ./cmd/pqh
./pqh version
```

**3. Release binaries:** download `pqh` for Linux, macOS, or Windows
(amd64 + arm64) from the
[GitHub releases page](https://github.com/AnujTiwari-SRE/production-quality-harness/releases)
— first release: **v0.3.0**; current: **v0.4.0**. Each release publishes SHA-256 checksums
in `checksums.txt`; verify the checksum before running one. A gate you
cannot verify is not a gate.

**4. Skills only (no binary):** clone any mirror and run the installer
into your project — see [Install the skills into your
agent](#install-the-skills-into-your-agent) below. The skills tell the
agent how to run the gate; the deterministic verdict still needs the
`pqh` binary on a real host.

**5. Browser chats:** no download — paste the single-file advisory pack
in `adapters/browser/` into Muse, ChatGPT, Gemini, or Claude web.
Advisory only, never a PASS.

### Commands

Every command the binary has. There are no hidden subcommands; `pqh
help` prints the same list.

| Command | What it does |
|---|---|
| `pqh check <path> [--profile prototype\|public\|paid] [--json] [--quiet] [--baseline[=<path>]] [--write-baseline] [--no-baseline] [--audit-deps]` | Run the deterministic gate on a tree (path defaults to `.`, profile defaults to `public`; `.pqh/config.json` may only raise strictness, never lower it — CI should pass `--profile` explicitly). `--profile=<name>` also works. `--quiet` shows only blocking findings plus a hidden-count summary (JSON and verdict unchanged). `--write-baseline` records current findings in `.pqh/baseline.json` (line-content hashes, never secret values); later runs auto-detect it and block only on **new** findings — the ratchet for existing projects. Baselined findings stay listed and counted, cap the score at 94, baselined critical/high prevents a clean PASS, and critical secret/auth checks never baseline away at `paid`. Baseline is a ratchet, not forgiveness. `--audit-deps` is the only network path in `check`: it queries OSV.dev for known CVEs in `package-lock.json`/`go.mod`/`requirements.txt` (off by default; offline/unreachable/rate-limited is UNKNOWN, never a silent pass). |
| `pqh init [path]` | Wire the gate into the path you already take: writes `.github/workflows/production-gate.yml` (SHA-pinned actions, fails only on FAIL), `.git/hooks/pre-push` (blocks only on FAIL, never on PASS WITH FIXES; no-op if `pqh` is not installed), and `.pqh/config.json`. Never overwrites existing files — reports them skipped. Idempotent. |
| `pqh probe --url <staging-url> [--supabase-url <url> --anon-key <key>] [--profile …] [--json]` | Live staging probe: health status/latency, missing security headers, and — with a Supabase anon key — unauthenticated table reads, upgrading the `PQH-SEC-007` RLS hint to verified evidence (`PQH-SEC-012`). The key is never printed; unreachable targets are UNKNOWN. |
| `pqh mcp` | MCP server over stdio (newline-delimited JSON-RPC 2.0) for desktop hosts: tools `pqh_check` (path/profile/quiet/baseline → JSON report + verdict + exit code; FAIL is a result, not a tool error), `pqh_init`, `pqh_catalogue`. No network, no shelling out; stdout is protocol only. Configs in `adapters/desktop/`. |
| `pqh feedback --check <ID> --useful\|--not-useful [--reason "..."] [--path <dir>]` | Record usefulness feedback on a check, appended to `.pqh/feedback.jsonl` (timestamp, check, reason, gate version, catalogue hash). Unknown IDs error; reasons capped at 500 chars and secret-like strings are rejected with nothing written. Append-only. |
| `pqh stats [--path <dir>] [--json]` | Per-check useful/not-useful rates from `.pqh/feedback.jsonl` (missing file = zero report; malformed lines counted as skipped). Tricorder thresholds with a ≥10-sample guard: ≥10% not-useful = probation, >25% = human review required. Stats never auto-demote a check — demotion needs measured false positives, human approval, and an expiry. |
| `pqh catalogue` | List every check with domain and severity, plus the gate version and catalogue hash stamped on verdicts. |
| `pqh hosts` | Supported hosts (CLI agents, desktop, browser) and where skills install for each. |
| `pqh version` (also `--version`, `-v`) | Print tool and findings-schema versions. |
| `pqh help` (also `--help`, `-h`) | Print usage. |

Exit codes are the contract, for humans and CI alike: **0** PASS,
**1** PASS WITH FIXES, **2** FAIL (also usage/runtime errors, which
print to stderr with no report on stdout, so the two are
distinguishable). Profiles, verdicts, and suppressions are detailed
under [Profiles, verdicts, exit codes,
suppressions](#profiles-verdicts-exit-codes-suppressions).

### Run the gate

```bash
./pqh check /path/to/your/app                 # public profile (default)
./pqh check /path/to/your/app --profile paid  # stricter: medium blocks
./pqh check /path/to/your/app --json          # machine-readable report
./pqh check /path/to/your/app --quiet         # blocking findings only
./pqh init /path/to/your/app                  # CI + pre-push hook wiring
./pqh check /path/to/your/app --write-baseline  # ratchet legacy findings
./pqh check /path/to/your/app --audit-deps      # opt-in OSV CVE audit (network)
./pqh probe --url https://staging.example.com   # live health/headers probe
./pqh hosts                                   # supported hosts + install targets
./pqh catalogue                               # every check, severity, gate hash
```

Real output on this repository itself, at the strictest profile:

```text
$ ./pqh check . --profile paid
Production gate: PASS  (profile: paid, score: 100/100, 130 files scanned)
Gate version 0.4.0, catalogue 78e28e0809e55a02, suppressions: 0, unknowns: 0

[security-privacy]
  INFO     PQH-SEC-001 Credential assignment in test/fixture context (downgraded, not blocking)
           evidence: internal/check/calibration_test.go:113 matches hardcoded credential assignment pattern (value redacted)
           ...
```

Two info findings, on our own tests' dummy credential assignments — visible
and counted, not blocking, exactly as designed. Real output on the
deliberately broken fixture (`testdata/badapp`,
trimmed — the full report lists every finding with evidence, fix, and
source):

```text
$ ./pqh check testdata/badapp --profile public
Production gate: FAIL  (profile: public, score: 39/100, 2 files scanned)
Gate version 0.4.0, catalogue 78e28e0809e55a02, suppressions: 0, unknowns: 0

[security-privacy]
  CRITICAL PQH-SEC-001 Possible committed secret (hardcoded credential assignment)
           evidence: src/index.js:2 matches hardcoded credential assignment pattern (value redacted)
           fix: Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager.
           source: Microsoft SDL / Engineering Playbook: credential scanning
  INFO     PQH-SEC-002 Committed env file with public defaults only (not blocking)
           evidence: .env is present but contains no secret-like keys with real-looking values
           ...

[correctness-data]
  HIGH     PQH-COR-002 Test script is the npm placeholder
           evidence: package.json scripts.test reports no test specified
           fix: Wire a real test command; a placeholder that always fails trains everyone to ignore red.
           source: Software Engineering at Google: testing
```

And the known-good fixture:

```text
$ ./pqh check testdata/goodapp --profile paid
Production gate: PASS  (profile: paid, score: 100/100, 8 files scanned)
Gate version 0.4.0, catalogue 78e28e0809e55a02, suppressions: 0, unknowns: 0
No findings. Deterministic checks passed; run the five-angle verification before shipping.
```

Note what the last line says: deterministic checks passing is necessary,
not sufficient. The five-angle verification still runs before shipping.

### Install the skills into your agent

```bash
scripts/install.sh --agent claude   # or codex | gemini | cursor | copilot | generic | auto
scripts/install.sh --agent auto --target /path/to/your/project
# Windows: scripts\install.ps1 -Agent claude
```

Install locations (relative to the target project):

| Agent | Skills install to |
|---|---|
| Claude Code | `.claude/skills/` |
| Codex, Gemini CLI, generic (incl. Hermes) | `.agents/skills/` |
| Cursor | `.cursor/skills/` |
| GitHub Copilot | `.github/skills/` |
| auto | every existing agent folder found, else `.agents/skills/` |

The installer is idempotent and never deletes user files. Then ask the
agent to "run the production gate" before shipping. The
`production-gate` skill orchestrates: detect host and stack, run the
engine, fix with the domain skills, verify from five angles, then verdict.

**Desktop apps:** run `pqh mcp` — a real stdio MCP server in the same
binary (tools `pqh_check`, `pqh_init`, `pqh_catalogue`). Ready configs
for Claude Desktop, Cursor, and VS Code are in `adapters/desktop/`;
`pqh` must be on `PATH` or referenced by absolute path.

**Browser chats:** paste the single-file pack in `adapters/browser/` into
Muse, ChatGPT, Gemini, or Claude web. Everything it produces is labelled
ADVISORY / not verified. It can review pasted code and walk the five
angles sequentially, and it must tell you exactly which checks still need
a real host. If it ever appears to issue a PASS, that output is wrong.

### In CI

The exit code is the CI contract, so the gate does not depend on one
laptop or one agent session:

```bash
./pqh check . --profile public   # exit 0 PASS, 1 PASS WITH FIXES, 2 FAIL
```

GitHub Actions example — gate your own repository on every push and
pull request (FAIL blocks; PASS WITH FIXES is visible but non-blocking
because the step only fails on exit 2 — tighten to `test $? -eq 0` if
you want warnings to block too):

```yaml
name: Production gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.26"
      - name: Install pqh
        run: go install github.com/AnujTiwari-SRE/production-quality-harness/cmd/pqh@latest
      - name: Run the production gate
        run: |
          code=0
          pqh check . --profile public || code=$?
          if [ "$code" -eq 2 ]; then exit 1; fi
```

Or let the tool wire it: `pqh init` writes that workflow (SHA-pinned),
a pre-push hook, and `.pqh/config.json`, never overwriting existing
files. Inside an agent, the production-gate skill auto-triggers on
deploy/launch/ship/publish/release/go-live: the gate runs **before**
deploy help, a FAIL blocks it, and shipping past a FAIL needs the
user's explicit, recorded override.

The same exit-code contract works unchanged in GitLab CI and Bitbucket
Pipelines. This repository's own CI (GitHub Actions, GitLab CI,
Bitbucket Pipelines) runs gofmt, vet, build, and tests on Go 1.26;
GitHub additionally runs CodeQL analysis and Dependabot updates for
Actions and Go modules.

---

## Profiles, verdicts, exit codes, suppressions

Strictness follows exposure, not enthusiasm:

| Profile | Exposure | Blocks on | UNKNOWN |
|---|---|---|---|
| `prototype` | No real users or data | Critical | Downgrades to PASS WITH FIXES |
| `public` (default) | Real users, free | Critical, high | Downgrades to PASS WITH FIXES |
| `paid` | Payments, contracts, sensitive data | Critical, high, medium | Blocks (FAIL) |

Verdicts:

- `PASS` (exit 0) — no blocking findings, no active suppressions, no
  UNKNOWNs. Info findings do not downgrade PASS; they are visible,
  counted, and non-blocking by design.
- `PASS WITH FIXES` (exit 1) — nothing blocks at this profile, but
  non-blocking findings, active suppressions, or UNKNOWNs remain.
- `FAIL` (exit 2) — at least one blocking finding, or an UNKNOWN at paid
  profile. (Exit 2 is also used for usage/runtime errors, distinguishable
  by the absence of a report on stdout.)
- `ADVISORY` — browser hosts only. Not a verdict on the product; a
  statement that nothing was verified.

The 0–100 score is a summary signal only. The verdict, not the score,
decides the gate. Formula (v0.4.0): each finding deducts by severity
(critical 25, high 10, medium 4, low 1, info 0), but the total deduction
from any single check is capped at 40 — one noisy check firing 89 times
cannot zero the score on its own, while four distinct critical checks
still can. Caps keep the score honest: UNKNOWNs cap it at 89, active
suppressions and an active baseline at 94, and a FAIL verdict at 74 — a FAIL never displays
100. There is no coverage-percentage gate.

Project config lives in `.pqh/config.json`, reviewed like code. It may
raise the profile (never lower it below the public floor — the audited
tree does not choose an easier gate; the report states the profile
source) and records suppressions. Every suppression needs a reason, an
owner, and an expiry at most 90 days out. Never paste a secret value
into a suppression reason:

```json
{
  "profile": "public",
  "suppressions": [
    {
      "id": "PQH-COR-003",
      "reason": "throwaway spike, deleted after demo",
      "owner": "anuj",
      "expires": "2027-01-15"
    }
  ]
}
```

Rules enforced by the engine, not by convention: a suppression without
reason, owner, or a valid expiry ≤90 days out is not applied and is
itself reported (`PQH-CONFIG-002`), as are unknown check IDs and
suppressions matching no finding; `path` is a prefix match against the
finding's file path, never a substring; critical secret/auth checks
(`PQH-SEC-001/002/008`) cannot be suppressed at the paid profile at
all, and suppressing any critical check elsewhere requires a path.
Expired suppressions stop applying and the finding returns at full
severity; active suppressions are counted and downgrade a clean PASS to
PASS WITH FIXES. Unknown config fields are rejected.

---

## Check catalogue (v0)

46 deterministic checks in gate 0.4.0 (Phase 1 of the v0.5.0 upgrade; version bumps at Phase 5) (catalogue hash
`78e28e0809e55a02`, which also covers a detection-logic version — bumped whenever detection behaviour changes, so a PASS cannot silently change meaning; the hash proves which catalogue+logic ran, not that the binary is unmodified). Catalogue severities are ceilings: calibration may emit below them (info in test context), never above. Run `./pqh catalogue` for the live list — it is the
source of truth, and any change to it changes the hash stamped on every
verdict.

**Security & privacy** — `PQH-SEC-001` possible committed secret
(critical) · `PQH-SEC-002` committed env file contains secret-like values (critical; public-default env files are info) ·
`PQH-SEC-003` app reads env vars but does not document them (medium; libraries exempt) ·
`PQH-SEC-004` no `.gitignore` (medium) · `PQH-SEC-005` `.gitignore` does
not cover `.env` files (high) · `PQH-SEC-006` Dockerfile never drops root
(medium) · `PQH-SEC-007` Supabase used, no RLS evidence in repo — a
labelled hint, not proof, because a static scan cannot see dashboard
state (high) · `PQH-SEC-008` service-role/privileged key referenced in
client code, including via public env vars that ship to the browser
(critical) · `PQH-SEC-009` heuristic: mutation route (Next.js
`app/api`, Express/Fastify, FastAPI/Flask) writes to the DB with no
auth guard recognized in the file — warn-first, labelled heuristic,
medium max until calibrated; webhook/health/public/auth-callback
paths excluded · `PQH-SEC-010` heuristic: payment webhook handler
parses the body without signature verification (high) ·
`PQH-SEC-011` sensitive secret assigned to a public client env var
(`NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` with SERVICE_ROLE/SECRET/
PRIVATE/TOKEN in the name) in source or built bundles
(`dist/`/`build/`/`.next/` provider-scanned; anon/publishable keys
exempt; critical, redacted) · `PQH-SEC-012` live probe findings
(staging health/headers; Supabase table readable with the anon key
is critical verified RLS evidence).

**Correctness & data** — `PQH-COR-001` `package.json` does not parse
(critical) · `PQH-COR-002` test script is the npm placeholder (high) ·
`PQH-COR-003` no tests found (high).

**Reliability & ops** — `PQH-REL-001` no dependency lockfile (high) ·
`PQH-REL-002` unpinned dependency version (medium) · `PQH-REL-003`
`go.mod` has no go version directive (low) · `PQH-REL-004` no CI
configuration (medium) · `PQH-REL-005` Dockerfile has no HEALTHCHECK
(low) · `PQH-REL-006` base image floats on `:latest` (medium) ·
`PQH-REL-007` dependency has known vulnerabilities per OSV.dev —
opt-in via `--audit-deps` only (high; critical only on parseable
CVSS ≥ 9; audit failure is UNKNOWN).

**Architecture & code quality** — `PQH-ARC-001` README nearly empty (low)
· `PQH-ARC-002` no README (medium) · `PQH-ARC-003` `.gitignore` does not
cover `node_modules` (medium) · `PQH-ARC-004` high TODO/FIXME density
(info) · `PQH-CONFIG-001` project config unreadable (medium) ·
`PQH-CONFIG-002` suppression invalid or expired (medium) · `PQH-SCAN-001` part of the tree could not be scanned — binary text-like file, symlink, non-regular or unreadable file (UNKNOWN; blocks at paid). Skipped directories (`.git`, `node_modules`, …) are listed in every report; `dist/`, `build/`, `.next/`, and nested `testdata/` still get a provider-pattern + public-env bundle scan; known-safe binary assets are counted as unscanned. Git history is out of scope: the scan covers the working tree only, so a secret committed and later removed still needs rotation (see SECURITY.md).

**Performance & cost** — `PQH-PERF-001` very large file in the tree
(medium).

**Infrastructure as code** — Terraform: `PQH-IAC-001` public exposure
(S3 public ACL, security group 0.0.0.0/0 to admin/all ports, RDS
publicly accessible; critical) · `PQH-IAC-002` IAM Action * on
Resource * (critical) · `PQH-IAC-003` committed `.tfstate` or
hardcoded credential (critical) · `PQH-IAC-004` unencrypted
RDS/EBS storage (high) · `PQH-IAC-005` no Terraform/provider version
pinning (medium). Ansible: `PQH-IAC-006` curl|sh, mode 0777, or
host-key checking off (high; variable interpolation into shell is
medium) · `PQH-IAC-007` secret task without `no_log` (high) or
security task with `ignore_errors` (medium) · `PQH-IAC-008`
plain-text password in vars (critical). Docker: `PQH-IAC-009`
curl|sh or remote `ADD` without checksum (high) · `PQH-IAC-010`
plain-text secret in Docker/compose environment (critical) ·
`PQH-IAC-011` `COPY .` with no `.dockerignore` (medium) ·
`PQH-IAC-012` unpinned apt packages (info only). Compose:
`PQH-IAC-013` privileged / docker.sock / host-root mount (critical)
· `PQH-IAC-014` host networking, public admin/database port, or
SYS_ADMIN/ALL capability (high) · `PQH-IAC-015` image floats on
`:latest` (medium) · `PQH-IAC-016` no restart policy (low).
References: CIS Benchmarks and vendor docs, paraphrased. Fixtures:
`testdata/iac-bad` must FAIL with these IDs; `testdata/iac-good`
must PASS clean at paid.

This catalogue is generic plus JS/TS/Python-framework-aware and
deliberately shallow compared to the roadmap. Phase 1 of the v0.5.0
upgrade landed framework heuristics (warn-first), bundle secret
scanning, the opt-in OSV audit, and the live probe; authz matrix
tests, migration lint, and perf budgets remain phased in
[docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md), warn-first,
earning blocking status with measured precision.

---

## Evidence

What backs the claims above, and what does not:

- **Research basis.** Architecture and check design are grounded in a
  deep-research pass over primary sources (Google SRE books, Microsoft
  SDL/SFI, AWS Builders' Library and ORR, Meta engineering posts,
  Kayenta) completed before any plan was written. Distillation with
  caveats: [docs/RESEARCH-SUMMARY.md](docs/RESEARCH-SUMMARY.md). Source
  mapping and licence notes: [docs/REFERENCES.md](docs/REFERENCES.md).
  Confidence is high on documented big-tech systems as published, medium
  on 2024–2026 AI-era effect sizes (vendor/survey), and the small-product
  synthesis is labelled inference.
- **Seeded-fault tests.** Every blocking check has a test proving it fires
  on a planted fault: committed secret, committed `.env`, gitignore gap,
  missing lockfile, placeholder tests, unparseable manifest,
  Supabase-without-RLS-evidence, service-role key in client code. Plus
  suppression expiry/counting, UNKNOWN-blocks-at-paid, catalogue
  hash stamping, and secret-values-never-in-report. `go test ./...` is
  green; gofmt and `go vet` are clean.
- **Fixtures as known answers.** `testdata/badapp` must FAIL (it does, at
  every profile, score 39/100 at public) and `testdata/goodapp` must PASS
  (it does, 100/100 at paid). These are release blockers for this repo
  itself.
- **Self-gate.** This repository passes its own gate at the strictest
  profile: PASS, 100/100, 130 files scanned, 0 suppressions, 0 unknowns, 3 info findings on our own tests
  (output above, reproducible with `./pqh check . --profile paid`).
- **A real false positive, found and fixed.** During the self-gate, the
  public-env secret check fired on the engine's own detection strings in
  Go source. The check was narrowed to files that can actually ship a
  value to a browser (JS/TS sources and env templates) — a scanner or doc
  merely naming the pattern is not exposure. This is the not-useful
  discipline applied to ourselves, recorded here rather than hidden.
- **Third-party calibration (v0.2.0).** v0.1.0 was run on five verified
  projects that are not ours. Only Vercel's ai-chatbot passed; Excalidraw,
  Hono, PocketBase, and Dub all FAILed at score 0, dominated by false
  positives (86 of Hono's 89 criticals were dummy test passwords).
  v0.2.0 fixes the calibration without weakening the gate — provider-format
  keys still block everywhere, including tests — and every exclusion has a
  guardrail test proving the real fault still fires. Same five projects,
  public / paid profiles, before → after:

  | Project | v0.1.0 | v0.2.0 public | v0.2.0 paid | What remains |
  |---|---|---|---|---|
  | Excalidraw | FAIL 0 | PASS WITH FIXES 92 | FAIL 92 | Medium: 20.7 MiB font file, Dockerfile runs as root; 1 unknown (oversized font unscanned) |
  | Vercel ai-chatbot | PASS 100 | PASS 100 | PASS 100 | Nothing |
  | Hono | FAIL 0 | PASS 100 | PASS 100 | 16 info findings (dummy test credentials, visible, not blocking) |
  | PocketBase | FAIL 0 | PASS WITH FIXES 92 | FAIL 92 | Medium: 4.0 MiB WASM file, `.gitignore` has no `.env` entry; 1 unknown |
  | Dub | FAIL 0 | FAIL 75 | FAIL 75 | 1 critical: a hardcoded XOR key constant whose own comment says it is not a secret — shape is a real hardcoded key, intent is public obfuscation; a reasoned, expiring suppression is the intended path, not a silent exemption |

  Paid FAILs above are mediums blocking at the paid profile by design,
  not noise. Profiles now visibly differ (Excalidraw/PocketBase pass with
  fixes at public, fail at paid).
- **4-angle audit hardening (v0.3.0).** The v0.2.0 tree was audited from
  security, reliability/ops, correctness, and performance angles and
  every confirmed finding fixed with a regression test: placeholder
  words can no longer disable provider-key scanning, generated/dist
  files still block on provider keys, binary/symlink/non-regular files
  are UNKNOWN instead of silent, skipped dirs are reported,
  suppressions require owner + ≤90-day expiry and cannot neutralise
  critical secret/auth checks at paid, repo config cannot lower the
  profile, and detection covers Google/OpenAI/Anthropic keys, JWTs,
  URL passwords, and GCP service-account keys. Same five projects at
  v0.3.0: ai-chatbot PASS 100, Hono PASS 100, Excalidraw PASS WITH
  FIXES 82 public (nested Dockerfiles now scanned — real mediums),
  PocketBase PASS WITH FIXES 92 public, Dub FAIL on the same XOR key.
  Excalidraw scan time on the build VM: ~8.6s (v0.2.0) → ~3.4s
  (v0.3.0) via keyword prefiltering and read-once caching.
- **CI.** GitHub Actions and GitLab CI run gofmt/vet/build/test and are
  green on the v0.1.0 commits. Bitbucket Pipelines configuration is
  committed but pipelines are not enabled on that workspace, so no
  Bitbucket run is claimed.
- **What is not evidence.** No benchmark, no user count, no claim that
  passing proves safety, and no longitudinal proof that any specific gate
  reduces vibe-app breaches — current evidence for that is observational
  and vendor. PASS means exactly this: the catalogue ran, evidence was
  produced, five angles could not falsify readiness at this profile, on
  this gate version. The bound is part of the claim.

## Honest status and limitations

**Built and tested (v0.4.0):** deterministic engine with 46 checks (incl. 16 IaC, framework heuristics, bundle scan), `pqh init`, `pqh probe`, opt-in `--audit-deps` OSV audit, `--quiet`, baseline ratchet,
profiles, verdicts, suppressions, UNKNOWN semantics, JSON findings
contract v1.0 with gate-version/catalogue-hash stamps; eight skills
(orchestrator, five-angle verifier, five domain skills, host-adaptation);
CLI installers; browser advisory pack; desktop MCP server (`pqh mcp`)
with host configs;
host/model/user/project profile and lessons templates; CI for three
platforms; architecture, workflow, implementation plan, references, and
research summary docs.

**Not built yet, honestly labelled:**

- No automated learning loop — v0 ships the data model, skills, and
  templates; the agent runs the loop by following the `host-adaptation`
  skill.
- No deep per-stack probes yet — live RLS/authz probing, bundle scanning,
  and migration lint are v1/v2. `PQH-SEC-007` is a static hint, not proof
  about your database.
- `scripts/install.ps1` is untested — no PowerShell was available on the
  build machine. It is a faithful equivalent of `install.sh`, but it
  needs a real Windows run before anyone claims it works.
- Source gaps carried from the research: Apple process beyond Private
  Cloud Compute is unknown; Meta SEV internals and current diff
  risk-scoring are not primary-verified; Microsoft rings primary text and
  any internal Microsoft SLO system are not verified; Netflix current
  review/security process is not primary-verified; Google test-mix ratios
  conflict across summaries; the SRE book's 2016-era numbers may be stale
  relative to its newer edition.

---

## Repository layout and docs

```
cmd/pqh/            CLI entry point (check, probe, init, mcp, hosts, version, catalogue)
internal/check/     deterministic checks + seeded-fault tests
internal/finding/   versioned findings contract + verdict logic
skills/             production-gate (orchestrator), verify-five-angles,
                    security-privacy, reliability-ops, correctness-data,
                    performance-cost, architecture-quality,
                    host-adaptation (self-improve/self-heal around host)
adapters/browser/   single-file advisory pack for browser chats
adapters/desktop/   MCP host configs for `pqh mcp` (Claude Desktop, Cursor, VS Code)
internal/mcp/       stdio MCP server (JSON-RPC 2.0, stdlib only)
scripts/            install.sh / install.ps1
memory/             host-profile and lessons templates
docs/               ARCHITECTURE, WORKFLOW, IMPLEMENTATION-PLAN,
                    REFERENCES, RESEARCH-SUMMARY
testdata/           badapp/iac-bad (must FAIL), goodapp/iac-good (must PASS)
.github/            CI, release, and CodeQL workflows; issue/PR
                    templates; CODEOWNERS; Dependabot
.gitlab/            issue and merge-request templates
CONTRIBUTING.md     how to contribute (check rules, anti-weakening)
CODE_OF_CONDUCT.md  behaviour expectations and enforcement
SECURITY.md         supported versions, private reporting routes
SUPPORT.md          where to ask; false positives are first-class
CHANGELOG.md        Keep-a-Changelog history
LICENSE             Apache-2.0
```

Start here depending on what you want:

- **Use it:** this README, then [docs/WORKFLOW.md](docs/WORKFLOW.md).
- **Understand the design:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Check the standard and its sources:**
  [docs/RESEARCH-SUMMARY.md](docs/RESEARCH-SUMMARY.md) and
  [docs/REFERENCES.md](docs/REFERENCES.md).
- **See where it is going:**
  [docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md).

## Roadmap

| Phase | Scope | Exit evidence |
|---|---|---|
| **v0 — Foundation** (this release) | Engine, 46 checks, 8 skills, installers, browser pack, MCP examples, templates, CI, docs | badapp FAILs, goodapp PASSes, self-gate PASS, seeded-fault tests green |
| **v1 — JS/TS + Supabase depth** | RLS/policy inspection, unauthenticated and low-privilege probes against user-named staging, authz matrix test generation, bundle secret scanning, route auth inventory, env separation | Seeded fixtures for each observed failure class FAIL with reproductions; known-good fixture PASSes; false-positive rate measured before new checks block |
| **v2 — Backend & database depth** | API authn/authz and validation checks, IDOR patterns, migration expand-contract lint, backup/restore-drill checks, dependency vuln/licence scanning, high-confidence SAST, perf budgets, spend caps | Every domain has a blocking check at paid with a seeded-fault fixture |
| **v3 — MCP server & desktop tier** | Engine exposed over MCP with scoped permissions, known-answer self-test on startup, five-angle orchestration per host capability | Identical verdicts to CLI on the same tree in at least two desktop hosts |
| **v4 — Browser pack maturity** | Structured intake, sequential five-angle walkthrough with weakness labelling, copy-pasteable evidence commands, CLI handoff summary | Per-browser prompt-suite results, including refusal-to-PASS under pressure |
| **v5 — Learning system** | Automated failure attribution, lessons log, profile updates, per-check precision metrics, incident-to-check scaffolding, demotion workflow with enforced evidence + approval + expiry | Simulated incident produces a new check and seeded-fault test; demotion without evidence is refused by the tool |

Sequencing logic: v1 before v2 because authorization failures are the
observed harm; v3 before v4 because a real desktop gate beats a polished
advisory pack; v5 last because learning on top of a shallow catalogue
would automate noise. Full plan, risks, and release discipline:
[docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md).

## Feedback and contributing

The most valuable feedback is **not-useful feedback on checks**: a finding
that fired wrongly, with the check id, the evidence it produced, and why
it is wrong in your case. That is the Tricorder discipline this project
runs on — checks at ≥10% not-useful go on probation, above 25% they are
disabled or reworked. False positives reported with evidence will change
the catalogue faster than feature requests.

Also welcome: failure classes the catalogue misses (especially real
vibe-coded production incidents, anonymised), host install reports
(agent name/version, where skills landed, what broke), and
`install.ps1` results from a real Windows machine.

Start here:

- **[CONTRIBUTING.md](CONTRIBUTING.md)** — dev setup, the four
  pre-done commands, check-contribution rules (seeded-fault test
  required, evidence + reproduction + fix recipe), and the
  anti-weakening rules.
- **[SUPPORT.md](SUPPORT.md)** — where to ask; false-positive reports
  are first-class feedback.
- **[SECURITY.md](SECURITY.md)** — private reporting for gate
  bypasses, secret leakage, and suppression abuse. Never a public
  issue.
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — behaviour
  expectations and enforcement.
- **[CHANGELOG.md](CHANGELOG.md)** — what changed, per release.

Issue templates exist for bugs, false positives, and feature requests
on GitHub (`.github/ISSUE_TEMPLATE/`) and GitLab
(`.gitlab/issue_templates/`); blank GitHub issues are disabled so
reports carry the evidence the gate itself demands.

## Licence

Licensed under the **Apache License, Version 2.0** — see
[LICENSE](LICENSE). Copyright 2026 Anuj Kumar Tiwari (Ciago
Technologies). Contributions are accepted under the same licence
(inbound = outbound, per section 5 of the licence).

Reference material cited in the docs remains under its own terms (see
[docs/REFERENCES.md](docs/REFERENCES.md)); nothing in this repository
copies book, checklist, or blog text from those sources, and no
affiliation or endorsement by Google, Meta, Microsoft, Amazon, Netflix,
or Apple is claimed — the harness measures against their *published
practices*, scaled down, not their private code or scale.
