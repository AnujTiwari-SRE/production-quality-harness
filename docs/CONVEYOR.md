# The conveyor, trust rules, self-healing, five angles

Moved verbatim from the README (Phase 4 trim). Back to [README](../README.md).

## The conveyor, not a single gate

The central research finding: **no company studied relies on one launch
review.** The documented pattern is a conveyor with checks at every joint:

![Diagram: the production conveyor — small diff, mandatory review, static analysis in review, presubmit/CI gate where pqh runs, trunk, tiered rollout behind flags, auto-rollback on alarms, SLO/incident feedback, and a loop arrow back as each failure adds a new check](assets/conveyor.svg)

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

Full design: [docs/ARCHITECTURE.md](ARCHITECTURE.md). Run-by-run
behaviour: [docs/WORKFLOW.md](WORKFLOW.md).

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

![Diagram: five verification angles — security and privacy, reliability and ops, correctness and data, performance/scale/cost, architecture and quality — each able to veto PASS, feeding a verdict box with PASS, PASS WITH FIXES and FAIL exit codes, beside host tiers showing CLI as full gate, desktop MCP full gate, and browser chat advisory only, never PASS](assets/verification.svg)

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

