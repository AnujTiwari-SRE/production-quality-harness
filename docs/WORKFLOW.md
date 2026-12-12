# Workflow — Production Quality Harness

How a gate run actually proceeds, from install to verdict to lesson. Design rationale is in
[ARCHITECTURE.md](ARCHITECTURE.md); citations like [AWS ORR] resolve in [REFERENCES.md](REFERENCES.md).
The short version: detect the host and stack, pick a profile by exposure, run deterministic checks, fix
in small verified steps, verify from five independent angles, issue a stamped verdict, and turn every
failure into a check so it cannot recur silently.

## 1. Install

CLI agents (full strength):

```bash
go build -o pqh ./cmd/pqh
scripts/install.sh --agent claude   # codex | gemini | cursor | copilot | generic | auto
# Windows: scripts\install.ps1 -Agent claude
./pqh hosts                          # confirm install targets for your host
```

The installer places the eight skills where the host looks for them (for example `.claude/skills/` for
Claude Code, `.agents/skills/` for Codex/Gemini/generic hosts including Hermes, `.cursor/skills/`,
`.github/skills/` for Copilot) and verifies the engine binary runs. If verification fails, that is a
harness defect to fix now, not a warning to carry into a gate run.

Desktop apps: `pqh mcp` is a real stdio MCP server; host configs in `adapters/desktop/` (see
IMPLEMENTATION-PLAN.md). Until it lands, desktop users run the CLI engine in a terminal and paste the
JSON report, or use a CLI agent. Do not present example configs as a working desktop gate.

Browser chats: paste the single-file advisory pack (`adapters/browser/`) into Muse, ChatGPT, Gemini, or
Claude web. Everything it produces is labelled ADVISORY / not verified. It can review pasted code, walk
the five angles sequentially, and tell the user exactly which checks still need a real host. It can
never issue PASS, and if it appears to, that output is wrong and must be corrected in the conversation.

## 2. Detect host and stack

Before checking anything, the orchestrator records:

- **Host:** type (CLI/desktop/browser), name and version if known, what it can actually do here — run
  shell commands, write files, reach staging, spawn fresh-context sub-agents. Capabilities decide which
  checks run and which report UNKNOWN; they never decide severity.
- **Stack:** languages, frameworks, database and auth provider, hosting, CI system, package manager and
  lockfile state. Detection is from files in the tree, not from the model's memory of the conversation.
- **Environments:** is there a preview/staging separate from production, with separate data and keys?
  Dev/prod separation is itself a blocking check at every profile for secrets and data, because
  agent-with-production-access is an observed catastrophic failure mode [Vibe Failure Sources]
  (secondary reporting).
- **Exposure:** real users? real data? payments? This selects the profile (§3). When in doubt, choose
  the stricter profile; lowering it later is a reviewed config change.

Detection results go into the project profile (`.pqh/`) so the next run starts from facts, and so a
different host picking up the same repo inherits the same ground truth.

## 3. Choose the profile

| Profile | Exposure | Blocks on | UNKNOWN |
|---|---|---|---|
| `prototype` | No real users/data | Critical | Downgrades to PASS WITH FIXES |
| `public` (default) | Real users, free | Critical, high | Downgrades to PASS WITH FIXES |
| `paid` | Payments, contracts, sensitive data | Critical, high, medium | Blocks (FAIL) |

Set it in `.pqh/config.json` so it is reviewed like code, or override per run: `pqh check <path>
--profile paid`. Only launch-blocking risks block; the rest warn with expiry — the discipline that keeps
a readiness gate lightweight enough to actually run [AWS ORR].

## 4. Run the gate

```bash
pqh check /path/to/app                 # human report
pqh check /path/to/app --json          # findings contract for CI/agents
pqh check /path/to/app --quiet         # blocking findings only
pqh init /path/to/app                  # CI workflow + pre-push hook + config
pqh check /path/to/app --write-baseline  # ratchet: only new findings block
pqh catalogue                          # what will be checked, by domain (41 checks, incl. IaC)
```

The report groups findings by domain (security-privacy, reliability-ops, correctness-data,
performance-cost, architecture-quality), each with evidence, remediation, reproduction, and source. It
lists suppressions and UNKNOWNs explicitly and stamps gate version and catalogue hash. Exit codes: `0`
PASS, `1` PASS WITH FIXES, `2` FAIL.

Order of work is deliberate: critical and high first, changed scope before legacy debt (ratchet: no new
violations), and authorization and secrets before style — a gate that blocks on formatting while
row-level security is off has its priorities inverted. The v1 target failure modes come first because
they are the ones observed in the wild: missing RLS/authorization, secrets in bundle or repo, auth
enforced only in the UI, agents holding production database access, and dev/prod not separated [Vibe
Failure Sources].

If a check cannot run — tool missing, staging unreachable, stack unsupported — it reports UNKNOWN with
the reason. Nobody retries until it says PASS, nobody narrates it into a pass, and at paid profile the
gate fails until it genuinely runs.

## 5. Fix loop

Work findings one class at a time, smallest verified step first. This is the conveyor in miniature:
small change, mechanical verification, then the next change [Google SWE Book] [AWS Builders' Library].

**Safe autofix** — mechanical, reversible, test-covered: formatting, pinning versions, ignore rules,
security headers, adding a health endpoint stub with a test. The agent applies the fix, shows the diff,
re-runs the full gate, and commits as its own revertible step.

**Propose and approve** — anything touching authentication, authorization/RLS, data deletion,
migrations, payments, or production configuration. The agent writes the patch plus tests that fail
before and pass after (for authorization: an authz matrix test proving user A cannot read user B's data;
for RLS: an unauthenticated probe against staging), explains the risk in plain language, and waits for
human approval. This follows the SapFix boundary: machines generate and validate, humans approve
consequential change [Meta SapFix]. Risky fixes are never auto-deployed.

**Rollback** is part of every fix, not an afterthought: a commit that can be reverted, a flag that can
be flipped instead of a redeploy [Meta Engineering], a migration written expand-contract so old and new
code both run against the schema [Migration Guide] (industry guide). If a fix cannot be rolled back, it
is escalated before it is applied, not after it breaks.

After each fix class: re-run the **full** gate, not only the fixed check, because fixes regress
neighbours. The loop ends when no blocking findings remain, or when the remaining findings are
consciously suppressed (§7) — never when the agent gets tired or the conversation gets long. Findings
the user disputes are handled through the not-useful mechanism (§8), not by arguing the verdict down in
chat.

## 6. Five-angle verification

Only after the deterministic gate is clean (or consciously suppressed) do the five angles run. Each
angle gets fresh context, its own evidence, and a falsification brief. Angles report independently
before seeing each other's conclusions. Any angle can veto; a security blocker cannot be outvoted;
disagreements go to the human with both evidence bundles attached.

1. **Security & privacy** — unauthenticated and low-privilege attack on auth, authorization, RLS,
   secrets, deletion path.
2. **Reliability & ops** — dependency failure, rollback rehearsal, backup restore, alert actually
   reaching a human.
3. **Correctness & data** — invariants, idempotency, migration reversibility, money/auth logic tests.
4. **Performance, scale & cost** — load smoke, worst query, pagination, spend caps, abuse paths.
5. **Architecture & code quality** — boundaries, duplication, safe changeability by a new engineer or
   agent.

Per-host execution differs, and the difference is stated in the verdict: CLI hosts run angles as fresh
sub-agents or sessions where supported, otherwise as sequential fresh-context passes; desktop hosts will
do the same via MCP when the server ships; browser chats run the angles sequentially in one context and
must label the result advisory, because same-context sequential review is weaker evidence and the user
deserves to know which kind they got. An angle that cannot run its probes reports UNKNOWN for its scope.

## 7. Verdict and suppressions

The verdict is computed, not negotiated: PASS, PASS WITH FIXES, or FAIL from severities, profile,
suppressions, and UNKNOWNs (ARCHITECTURE.md §5), stamped with gate version and catalogue hash. The
human-facing summary states, in plain language: verdict and profile, what blocked or still warns,
suppressions in force with expiry dates, UNKNOWNs and why, which angles ran and what they could not
verify, and the next concrete action. No summary may claim more than the evidence supports; "looks good"
is not a verdict.

**Suppression workflow.** When a finding is real but consciously accepted for now:

1. Record it in `.pqh/config.json`: finding id, optional path scope, a reason a reviewer would accept,
   and an expiry date.
2. The finding stays visible in every report, counted in the verdict; a verdict with suppressions is at
   best PASS WITH FIXES.
3. On expiry the suppression stops applying and the finding returns at full severity. Renewing requires
   a new reason, reviewed like code — suppress-forever is an anti-pattern, not a feature.
4. A suppression without a reason is not applied and is itself reported. The agent may propose a
   suppression; only the human approves one, and the agent being gated can never suppress its own
   blocking finding silently.

## 8. Learn: failure becomes a check

The run is not finished at the verdict. Two feedback paths close the loop, mirroring
postmortem-to-readiness practice [Google SRE] [AWS ORR]:

**Not-useful feedback.** Every finding the user judges wrong or useless is recorded against its check.
At ≥10% not-useful the check is on probation; above 25% it is disabled or reworked — the operating
thresholds reported for Google's Tricorder [Tricorder Summary] (secondary summary). Demotion
additionally requires human approval and an expiry; the model that produced or failed a check cannot
demote it (ARCHITECTURE.md §8).

**Incident → new check.** When something breaks in production, or an escaped defect is found by any
means:

1. Write the blameless incident note: timeline, impact, detection, what the gate said last time and why
   it missed this.
2. Attribute the failure: model, agent tools, context, permissions, or environment (ARCHITECTURE.md
   §7.1). The attribution chooses the remedy; do not add prompt text for a permissions failure.
3. Add or strengthen a check or probe that would have caught it, with reproduction and fix recipe like
   every blocking check.
4. Add a seeded-fault regression test: a fixture with the fault planted, proving the harness catches it,
   kept forever.
5. Bump the catalogue version, note the incident link in the check's source field, and update the
   host/model profile if a tendency was revealed — adaptation adds scaffolding, never relaxes the gate.

Metrics reviewed on a cadence the user actually keeps: escaped defects by domain, per-check not-useful
rate, suppression count and age, UNKNOWN frequency, time-to-fix, rollback/backup drill recency.
Throughput and stability are read together, because optimising one while the other rots is the
documented AI-era failure pattern [DORA Summary] (secondary summary of survey research; treat effect
sizes as directional, not personal risk numbers).

## 9. Per-host summary

| Step | CLI agent | Desktop (MCP) | Browser chat |
|---|---|---|---|
| Install | Skills + engine binary | Example configs in v0; server later | Paste advisory pack |
| Detect | Files + shell | Via MCP tools (later) | Ask user; unverified |
| Check | `pqh check`, probes vs staging | Engine via MCP (later) | Cannot run; ADVISORY |
| Fix | Autofix safe, propose risky | Same, once server ships | Suggest patches; user applies |
| Verify | Five fresh-context angles | Five angles via MCP (later) | Sequential, same context, labelled |
| Verdict | PASS / PASS WITH FIXES / FAIL | Same, once server ships | ADVISORY, never PASS |
| Learn | Profiles + lessons in workspace | Same store | User carries lessons to a real host |

The honest row in that table is the product: a harness that admits what a host cannot do is worth more
than one that performs verification it never ran.
