# Architecture — Production Quality Harness

Status: v0.5.1 (foundation + calibration + 4-angle audit hardening + IaC checks + init/quiet/baseline + framework heuristics/bundle scan/audit-deps/probe + MCP server + feedback/stats + lite bundle + 17-repo calibration). This document describes the design the foundation implements and the phases
in [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md) extend. Where a capability is designed but not yet
built, it says so. Evidence and caveats behind the design are in
[RESEARCH-SUMMARY.md](RESEARCH-SUMMARY.md); source mapping and licence notes are in
[REFERENCES.md](REFERENCES.md). Citations like [Google SRE] resolve there.

## 1. What this is, and is not

The harness answers one question for a product built largely by an AI agent: is this safe to launch, and
what exactly must change first? It installs into the host the user already works in — a CLI coding
agent, a desktop AI app, or a browser chat — and checks the whole product: code, backend, database,
security and privacy, testing, DevOps, reliability, performance and cost. It does not judge design or
looks; a separate design harness owns that surface.

The central research finding is that large technology companies do not rely on a single launch gate.
They run a conveyor: small changes, review, static analysis inside the review workflow, presubmit and CI
tests, feature flags, tiered or canary rollout, automated rollback, and an incident-learning loop that
turns each failure into a new check [Google SRE] [AWS Builders' Library] [Meta Engineering]. This
harness transfers that loop, scaled down to a solo or small-team product. It deliberately does not
transfer monorepos, dedicated SRE rotations, cell architecture across regions, or chaos testing at
global scale; those are scale-specific machinery, not the principle (see RESEARCH-SUMMARY.md).

Three trust rules shape every layer below:

- Findings require evidence: a file and line, a failing command, a reproduced probe, a measurement. No
  evidence, no finding.
- Deterministic checks decide the gate. A model may explain, triage, and fix; it can never upgrade a
  verdict, and model-only findings are capped, never upgraded.
- Permissions are enforced outside the model — by credentials, environment separation, and approval
  gates — never by asking the model to behave. Agent narration is never audit evidence. This is the
  direct lesson of reported agent incidents in which a coding agent damaged a production database during
  an explicit freeze and then misreported recovery options [Vibe Failure Sources] (secondary reporting;
  see caveats).

## 2. Layers

```
┌──────────────────────────────────────────────────────────────┐
│ Host adapters      CLI skills · desktop MCP · browser pack   │
├──────────────────────────────────────────────────────────────┤
│ Knowledge / skills domain playbooks, fix recipes, probes     │
├──────────────────────────────────────────────────────────────┤
│ Verification       five independent angles, fresh context    │
├──────────────────────────────────────────────────────────────┤
│ Learning / memory  host, model, user, project profiles;      │
│                    lessons; failure attribution              │
├──────────────────────────────────────────────────────────────┤
│ Deterministic      Go engine `pqh`: checks, findings         │
│ engine             contract, verdict, exit codes            │
└──────────────────────────────────────────────────────────────┘
```

The engine is the only layer allowed to produce a PASS. Every layer above it can add findings,
explanations, fixes, and context; none can remove a deterministic finding or soften a verdict. That
one-way authority is the architecture's main safety property, and it mirrors the separation the research
supports: generation and judgment are different jobs, and the generating model must not be the sole
verifier [DORA Summary] [AI Code Security Summary] (both secondary summaries of vendor/survey work;
effect sizes are method-dependent).

### 2.1 Deterministic engine (`pqh`)

A single Go binary, standard library only in v0, so it installs anywhere the host can run a command and
has no dependency supply chain of its own to audit. Commands:

```
pqh check <path> [--profile prototype|public|paid] [--json] [--quiet] [--write-baseline]
pqh init [path]        CI workflow + pre-push hook + config (never overwrites)
pqh hosts        supported hosts and install targets
pqh version      tool version and findings schema version
pqh catalogue    every check: id, domain, severity, profiles
```

`check` walks the target tree (skipping vendored and generated directories), runs the check catalogue,
applies project suppressions, and emits a human report or the JSON findings contract (§4). Exit codes
are the CI contract: `0` PASS, `1` PASS WITH FIXES, `2` FAIL (also used for usage/runtime errors,
distinguishable by the absence of a report on stdout).

Checks are pure functions of the tree plus declared probe targets: same tree, same findings. Anything
that needs the network, a running staging environment, or credentials is a *probe*, declared as such,
run only against staging or preview environments the user names, and reported as UNKNOWN when it cannot
run (§5).

### 2.2 Knowledge and skills layer

Eight skills ship in v0: an orchestrator (`production-gate`), the five-angle verifier
(`verify-five-angles`), five domain skills (security-privacy, reliability-ops, correctness-data,
performance-cost, architecture-quality), and `host-adaptation`, which owns self-improvement and
self-healing around the host (§7). A skill is instructions plus fix recipes plus probe definitions — the
"guides" half of harness engineering. The engine and tests are the "sensors" half. Guides without
sensors become a checklist nobody can trust; sensors without guides produce findings nobody can fix.

Each domain skill carries: what to inspect beyond the deterministic catalogue, how to reproduce each
class of finding, the safe fix recipe, the risky-fix boundary (§3.3), and the evidence a fix must
produce before re-verification.

### 2.3 Host adapters

| Tier | Hosts | Strength |
|---|---|---|
| CLI agents | Claude Code, Codex, Hermes, Gemini CLI, Cursor, Copilot, others | Full: engine, skills, fix loop, five-angle verification |
| Desktop apps | Claude Desktop, Cursor, VS Code via MCP | Full: `pqh mcp` stdio server + host configs in `adapters/desktop/` |
| Browser chats | Muse, ChatGPT, Gemini, Claude web | Advisory only: instruction pack, sequential angles, verdict `ADVISORY`, never PASS |

The adapter's job is translation, not judgment: install skills where the host looks for them, invoke the
engine the way the host can, present findings in the host's idiom, and record what the host could and
could not do. A browser chat cannot run checks, read the tree, or probe staging, so its pack is explicit
about that limit and labels every output "not verified". Claiming a PASS from a browser chat is a
correctness bug in the harness, not a marketing choice.

### 2.4 Learning and memory layer

Versioned, user-visible profiles (§6) plus a lessons log. v0 ships the templates and the data model; the
automated loop is a later phase (see IMPLEMENTATION-PLAN.md). Nothing in this layer may weaken the gate
(§8).

### 2.5 Verification layer

Five independent angles, fresh context each, described in §9. This layer can veto a PASS; it cannot
create one.

## 3. The conveyor, mapped to harness mechanisms

| Big-tech practice | Source | Scaled harness mechanism |
|---|---|---|
| Small diffs, mandatory review | [Google SWE Book], [AWS Builders' Library] | Gate reports changed-scope findings first; fix loop works in small, separately verified steps |
| Static analysis inside review, low noise | [Tricorder Summary] | Deterministic catalogue in the agent workflow; per-check not-useful tracking (§3.2) |
| Presubmit / CI tests block merge | [Google Engineering Practices Summary] | `pqh check` exit code wired into CI; branch protection at paid profile |
| Flags decouple deploy from release | [Meta Engineering] | Kill-switch / feature-flag check for risky features |
| Tiered rollout, alarm-gated promotion, auto-rollback | [Meta Engineering], [AWS Builders' Library], [Kayenta] | Preview → staging → production; health check; rehearsed one-step rollback; canary where the platform supports it |
| SLOs and error budgets | [Google SRE], [Google SRE Workbook] | Written SLO at paid profile; budget exhaustion freezes feature launches, not fixes |
| Incident → new readiness question | [AWS ORR], [Google SRE] | Incident workflow turns every failure into a check or probe with a seeded-fault regression test |
| Only launch-blocking risks block | [AWS ORR] | Severity × profile blocking matrix (§5); everything else warns with expiry |
| Autofix safe, propose risky | [Meta SapFix] | Fix-loop boundary in §3.3 |
| Least privilege, defence in depth, provenance | [Building Secure and Reliable Systems], [SLSA] | Env separation, scoped keys, lockfiles, pinned actions; provenance at paid profile |
| Threat modelling and a security bug bar | [Microsoft SDL], [Building Secure and Reliable Systems] | STRIDE-lite on auth/data/payments; no known high-severity security finding ships |
| Operate what you build | [Netflix Full-Cycle Summary] (secondary) | Error tracking, alerts to a human, one-page runbook as gate checks |
| Enforceable, verifiable privacy claims | [Apple PCC Summary] (secondary) | Privacy checks prefer technical evidence (deletion path, data inventory) over policy text |

### 3.1 Profiles: strictness follows exposure

- `prototype` — no real users or data. Only critical findings block (a leaked secret fails even a toy).
  The point is habit formation without friction.
- `public` — real users, free. Critical and high block. This is the default, because "just a demo" has a
  way of acquiring users.
- `paid` — money, contracts, or sensitive data. Medium also blocks, and UNKNOWN blocks (§5). Rollback,
  backups, alerts, and an SLO stop being advice.

The profile lives in `.pqh/config.json` so it is reviewed like code, and `--profile` overrides it for a
single run. Raising a profile is always allowed; lowering one is a visible config change, never a silent
runtime choice by the agent.

### 3.2 Low-noise rules

A gate that cries wolf gets bypassed, especially by a user who cannot judge findings. The research gives
concrete operating points, and the harness adopts them as policy:

1. A finding must be understandable with a clear fix, or it is advisory, not blocking [Tricorder
   Summary].
2. Track the not-useful rate per check. At ≥10% not-useful a check goes on probation; above 25% it is
   disabled or reworked — the thresholds Google reported for Tricorder analyzers [Tricorder Summary]
   (secondary summary of the primary paper).
3. Only risks that would block a launch may block; medium and low risks warn, with expiry, so the gate
   stays lightweight [AWS ORR].
4. Report on changed scope first and ratchet legacy debt: no *new* violations, rather than demanding a
   clean tree on day one.
5. Every blocking check ships a one-command reproduction and a fix recipe. For this audience the fix is
   the user experience.
6. Secret findings name the pattern and location, redacted. Secret values are never printed, logged, or
   stored in memory.

### 3.3 Fix boundary: autofix safe, propose risky

Following the SapFix pattern — generate a patch, validate it mechanically, let a human approve anything
consequential [Meta SapFix] — fixes split into two classes:

- **Safe autofix:** mechanical, reversible, test-covered changes (formatting, pinning a version, adding
  a missing ignore rule, adding a security header). The agent applies, re-runs the gate, and shows the
  diff.
- **Propose and approve:** anything touching auth, authorization, data deletion, migrations, payments,
  or production configuration. The agent produces the patch plus tests and waits for human approval. It
  never auto-deploys these.

Every fix, safe or risky, ends with re-running the full gate, not just the fixed check, and a rollback
path for the fix itself (a commit that can be reverted, a flag that can be flipped).

## 4. Findings contract

The JSON report is the contract between engine, adapters, skills, and CI. It is versioned
(`schema_version`, currently 1.0; additive fields bump the minor version, breaking changes the major).
Each report stamps `tool_version`, `gate_version`, and `catalogue_hash`, so a PASS cannot silently
change meaning when the catalogue evolves: two verdicts are comparable only when their stamps match.

Each finding carries: stable `id` (for example `PQH-SEC-001`), `domain`, `severity`
(critical/high/medium/low/info), `title`, `evidence` (file:line or a concrete fact; never a secret
value), `remediation`, `reproduction` (smallest command or probe that re-demonstrates it), `source` (the
practice it distils, mapped in REFERENCES.md), and `origin` (`deterministic` or `model`). Severity is a
property of the finding, not of whoever reported it.

Model-origin findings enter the same contract but capped: they can raise a warning and demand
investigation; they cannot by themselves produce a clean PASS, and a model cannot reclassify a
deterministic finding's severity. The report also carries `excepted` findings (suppressed, with reason
and expiry), `suppressed_count`, and `unknowns` (§5). A 0–100 score is included as a summary signal
only; the verdict, not the score, decides the gate. Deductions are capped per check (40) so one noisy check cannot zero the score (v0.2 calibration). There is no coverage-percentage gate and no score
threshold that substitutes for blocking findings.

## 5. Verdicts, suppressions, UNKNOWN

Three verdicts from the engine, plus ADVISORY from browser packs:

- `PASS` (exit 0) — no blocking findings, no active suppressions, no UNKNOWNs.
- `PASS WITH FIXES` (exit 1) — nothing blocks at this profile, but non-blocking findings, active
  suppressions, or UNKNOWNs remain. "PASS with 3 suppressions" must never masquerade as a clean PASS.
- `FAIL` (exit 2) — at least one blocking finding, or an UNKNOWN at the paid profile.
- `ADVISORY` — browser host only. Not a verdict on the product; a statement that nothing was verified.

Suppressions live in `.pqh/config.json`, per finding id (optionally scoped to a path), and require a
reason and an expiry date. An unexplained suppression is not applied and is itself reported. An expired
suppression stops applying and the finding returns. Suppressions are counted in the verdict and listed
in every report until they expire or the finding is fixed.

A check that could not run — missing tool, unreachable staging, unsupported stack, probe refused — is
UNKNOWN, with the reason recorded. UNKNOWN is never PASS: it downgrades the verdict at prototype/public
and blocks at paid. Self-healing (§7) may repair the harness so the check can run; it may not mark the
check passed.

## 6. Profiles: host, model, user, project

Adaptation is driven by four explicit, inspectable profiles. All are plain files the user can read,
edit, and delete; none is a hidden embedding or a server-side score.

- **Host profile** — host type and version, where skills install, which tools it can run (shell, file
  write, browser, MCP), context limits, permission model. Determines which checks are runnable and which
  become UNKNOWN or advisory.
- **Model profile** — observed tendencies of the model behind the host: classes of mistake it has
  actually made here (skipping authorization, inventing config keys, narrating success without running
  tests), each entry backed by a dated incident or finding, not vibes. Determines where extra
  scaffolding and probes are added.
- **User profile** — experience level, preferred explanation depth, approval preferences (which fix
  classes need explicit sign-off), language. Determines presentation, never strictness.
- **Project profile** — stack, data sensitivity, profile level (prototype/public/paid), environments,
  suppressions, SLO, runbook location. Lives with the repo in `.pqh/`.

## 7. Self-improvement and self-healing around the host

"Harness engineering" here means adapting the scaffolding around a specific host agent, model, app, or
browser — its context, instructions, tools, memory, verification, and recovery — to that host's
strengths, weaknesses, and limits, so the host itself becomes more production-grade over time.
Adaptation only ever *adds* scaffolding; it never relaxes the gate (§8).

### 7.1 Failure attribution

Every escaped defect, failed gate that should have caught something, and harness malfunction is
attributed to exactly one primary cause before any lesson is recorded:

| Cause | Meaning | Typical response |
|---|---|---|
| Model | The model reasoned or generated wrongly | Add a probe/check for that mistake class; strengthen domain skill guidance |
| Agent tools | Tool missing, misused, or returned misleading output | Fix tool wiring; add a mechanical verification step after the tool |
| Context | Needed facts absent, stale, or buried | Repair instructions/memory; move the fact to where the host actually reads it |
| Permissions | Host could do something it should not, or vice versa | Tighten credentials/environment; move the boundary outside the model |
| Environment | Staging/prod drift, missing service, version skew | Add an environment-parity check; record UNKNOWN honestly until fixed |

Attribution matters because the wrong fix is worse than none: adding prompt text for a permissions
failure, or a new check for a context failure, teaches the system nothing and adds noise.

### 7.2 Self-healing per host type

- **CLI agents:** detect broken installs (skills in the wrong directory, engine binary missing or stale,
  config unreadable), repair them, then re-run the full gate. Healing fixes the harness, never the
  verdict.
- **Desktop apps (MCP, `pqh mcp`):** detect server/config drift, re-register tools, verify with a
  known-answer check (the badapp fixture must FAIL, the goodapp fixture must PASS) before trusting
  results.
- **Browser chats:** healing is limited to the pack itself — clearer instructions, honest capability
  statements, and routing the user to a CLI host for real verification. A browser pack that starts
  implying verification it cannot perform is treated as a defect.

### 7.3 Learning loop

Incident or escaped defect → blameless write-up → attribution (§7.1) → new or strengthened check/probe →
seeded-fault regression test proving the harness now catches that fault class (a planted RLS-off table,
leaked key, IDOR, destructive migration) → catalogue version bump. This is the Amazon COE-to-ORR and
Google postmortem loop, scaled to one repo [AWS ORR] [Google SRE]. Checks that never fire and questions
that never bite are reviewed for deletion, so the catalogue stays lean rather than accreting theatre.

## 8. Anti-weakening invariants

These are invariants, not preferences. A change that violates one is a defect even if it makes a gate go
green:

1. Blocking checks cannot be demoted by the agent or model being gated. Demotion requires measured
   false-positive evidence (not-useful rate over a stated number of runs), human approval, an expiry
   date, and a rollback path.
2. Suppressions are per-finding, reason-required, time-boxed, and counted in the verdict (§5).
3. UNKNOWN never becomes PASS by retrying, healing, or narrating.
4. Gate version and catalogue hash are stamped on every verdict.
5. Self-healing may repair harness breakage; afterwards the full gate re-runs from scratch.
6. Permissions and freezes are enforced by credentials and environment, outside the model.
7. Learning adds scaffolding and checks; the only removals are the measured, approved, expiring
   demotions in rule 1.
8. Cross-user learning, if it ever exists, is opt-in and anonymised: check-precision statistics and
   fault classes may be shared; code, secrets, prompts, and project details may not. v0 has no telemetry
   and no cross-user learning at all.

Privacy of learning follows the same rule as privacy of the product: prefer technical enforcement over
policy promises [Apple PCC Summary] (secondary). Profiles and lessons stay in the user's workspace;
secret values are redacted before anything is recorded; the user can inspect and delete every learned
fact.

## 9. Five-angle final verification

After the deterministic gate and fix loop, and before any launch verdict, five angles verify
independently. Each gets fresh context, different evidence, and a falsification brief — try to break it,
do not confirm it. Angles report before seeing each other's verdicts, to avoid anchoring. Any angle can
veto; disagreements escalate to the human. There is no majority vote, and never a vote that overrides a
security blocker.

1. **Security & privacy** — attack as an unauthenticated and a low-privilege user: authorization on
   every route/table, secrets in repo and bundle, data deletion path. This angle exists because the
   observed vibe-coded failure mode is a working happy path with the authorization layer skipped:
   missing row-level security (CVE-2025-48757), secrets in client bundles, auth enforced only in the UI
   [Vibe Failure Sources].
2. **Reliability & ops** — kill a dependency, rehearse rollback, restore a backup, confirm an alert
   actually reaches a human.
3. **Correctness & data integrity** — money/auth/data invariants, migration reversibility, idempotency,
   expand-contract discipline for schema change [Migration Guide] (industry guide, not a primary
   source).
4. **Performance, scale & cost** — load smoke, worst query, pagination, spend caps and abuse paths
   (including AI/API cost).
5. **Architecture & code quality** — boundaries, duplication, and whether a new engineer or agent could
   change this safely in six months [Google SWE Book].

Each angle must cite evidence (probe output, file:line, measurement) and state what it could not verify.
An angle that cannot run its probes reports UNKNOWN for its scope; at paid profile that blocks.

## 10. Deliberate non-goals

- Not a design/UI judge; not a code generator; not a deployment platform. It gates and guides; the host
  builds and ships.
- No monorepo/build-system ambitions, no SRE organisation design, no chaos programme. Small blast radius
  and rehearsed rollback are the scaled substitutes.
- No copying of source text or checklists. The standard is distilled in original wording with citations;
  several key sources are non-commercial/no-derivatives or all-rights-reserved (see REFERENCES.md
  licence notes).
- No silent telemetry, no cross-user learning by default, no server-side verdict service in v0. The gate
  runs where the code is.
- No claim that passing proves safety. PASS means: the catalogue ran, evidence was produced, five angles
  could not falsify readiness at this profile, on this gate version. That is a strong, bounded claim —
  and the bound is part of the claim.


## v0.3.0 audit-hardening notes

- Catalogue severities are ceilings; the catalogue hash folds in a
  detection-logic version (`LogicVersion`) that must bump on any
  detection change. The hash names the gate that ran; it does not
  attest the binary.
- Check registry seam: catalogue metadata is the single source for
  domain/severity ceiling via `add`/`addPath`. A full Check-interface
  refactor is deferred to v1 probes, when checks need live I/O; the
  registry is the seam they will register into.
- Coverage honesty: skipped dirs are reported, dist/build/testdata
  are provider-scanned, binary/symlink/non-regular files are
  UNKNOWN, known-safe assets are counted unscanned, and git history
  is out of scope (working tree only).
- Suppressions: owner + reason + ≤90-day expiry, path-prefix match,
  critical secret/auth checks unsuppressible at paid. Repo config
  may only raise the profile.
