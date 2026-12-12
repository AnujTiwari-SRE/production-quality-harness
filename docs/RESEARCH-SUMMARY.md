# Research Summary — What Big Tech Actually Does, Distilled

Original-wording distillation of the research report dated 2026-12-12 that preceded this harness.
Citations resolve in [REFERENCES.md](REFERENCES.md), including licence notes: several sources are
non-commercial/no-derivatives or all-rights-reserved, so ideas are paraphrased with citation and no book
or checklist text is copied. Confidence is high on the documented systems of Google, Meta, Amazon, and
Microsoft as published; medium on 2024–2026 AI-era effect sizes, which rest mostly on vendor and survey
studies; the synthesis for small products is inference and is labelled as such. Where a source is
secondary, this summary says so.

## The headline: a conveyor, not a gate

No company studied relies on one launch review. The documented pattern is a conveyor with checks at
every joint: small changes, mandatory review, static analysis inside the review workflow, presubmit/CI
tests, trunk, tiered or canary rollout behind flags, automated rollback on alarms, and an
incident-learning loop that adds a new check after each failure [Google SRE] [AWS Builders' Library]
[Meta Engineering]. The transferable unit is that loop. Monorepos, 24/7 SRE rotations, multi-region cell
architecture, chaos at global scale, readability certification, and launch-coordination organisations
are scale-specific machinery; copying them into a solo product is cargo cult (inference).

## Per company, in brief

**Google** is the most documented. Every change is reviewed, with ownership approval; a large study of
its review system found small median change size and fast turnaround, with understandability and
knowledge transfer as stated purposes alongside defect-finding [Google Engineering Practices Summary]
(secondary). Tricorder runs analyzers on every change and posts findings in review with one-click fixes
and usefulness feedback [Tricorder Summary] (secondary summary of the primary paper). Testing is layered
(small/medium/large; exact ratios in summaries conflict and are a heuristic, not a quota), with heavy
investment in test selection and flake control [Google Engineering Practices Summary]. Security and
reliability are treated as one discipline: threat modelling, least privilege, defence in depth, hermetic
and verifiable builds, provenance [Building Secure and Reliable Systems] [SLSA]. Releases are small,
canaried, progressively rolled out, and automatically rolled back [Google SWE Book] [Google SRE
Workbook]. Reliability is managed through SLOs and error budgets: budget remaining means launch, budget
exhausted means freeze features and invest in reliability; 100% is the wrong target [Google SRE]. Launch
coordination checklists exist, with items tracing to past disasters [Google SRE]. Caveat: the original
SRE book is from 2016/17 and a rewritten edition including AI is now advertised, so its numbers should
not be assumed current [Google SRE Update].

**Meta** optimises for velocity with tiered push and flags. The documented web push went employees → 2%
of production → 100%, with push-blocking alerts, an emergency stop, and user-report aggregation;
Gatekeeper flags decouple feature release from code deployment, so a bad feature is switched off rather
than reverted [Meta Engineering] (2017 post; figures dated). CI is three layers — builds, static
analysis/linters, testing — run repeatedly per change [Meta Engineering]. Security leans heavily on
static analysis (Infer, RacerD, Zoncolan, Pysa, Mariana Trench), reported to have driven thousands of
fixes [Meta Engineering]. SapFix generates patches, validates them mechanically, and requires human
approval — explicitly not auto-deploy [Meta SapFix]; that boundary is adopted wholesale by this harness.
Meta's SEV process and newer diff risk-scoring are referenced publicly but were not verified from
primary sources in this research; treat internals as unknown.

**Microsoft** is the security-lifecycle exemplar. The SDL, running since 2004, layers training,
requirements, threat modelling, attack -surface reduction, SAST/DAST/fuzzing, bug bars, and a final
security review [Microsoft SDL] (linked page is a previous-version document). The Secure Future
Initiative (2023 onward) added governance after major breaches — secure by design/default/operations,
CodeQL across commercial products, security in performance reviews [Microsoft SFI]. That history is
itself the lesson: even a mature SDL decays without governance (inference). The Engineering Fundamentals
Playbook documents PR validation, Definition of Done, and developer-experience measures, but it is ISE
"code-with" guidance, not proof of internal product process [Microsoft Playbook]. Progressive exposure
through rings is described in secondary notes; the primary safe-deployment text was not fetched in this
research, and no Microsoft error-budget system should be invented — its public SRE canon is far thinner
than Google's or Amazon's.

**Amazon/AWS** runs on mechanisms. All changes need approved review before merging to trunk; changes are
small (hours to days); the CI/CD pipeline is the release captain, promoting through stages of increasing
parallelism (one-box → availability zone → region) with integration tests and alarm monitoring as
approval steps and automatic rollback on failure [AWS Builders' Library]. Operational Readiness Reviews
are the closest public analogue to this harness: questions distilled from incident learnings (COEs),
self-service by workload, residual risk tracked, and — critically — only risks that would block general
availability are included, so the review stays lightweight [AWS ORR]. Blast radius is capped by cell
architecture and dependency isolation [AWS Well-Architected / Resilience].

**Netflix** is documented mainly through full-cycle ownership — teams operate what they build, with
central teams providing paved roads [Netflix Full-Cycle Summary] (secondary) — plus automated canary
judgment (Kayenta: canary versus a fresh baseline, statistical tests, auto-promote/fail/human decision)
[Kayenta] and chaos engineering with small blast radius. Current (2024–2026) Netflix review and security
process was not primary-verified; older material is dated and should not be cited as current.

**Apple** publishes almost nothing about production-quality process. The exception is Private Cloud
Compute (2024): stateless computation, technically enforceable privacy guarantees, no privileged runtime
access, and external verifiability via attestation and a transparency log [Apple PCC Summary]
(secondary). Transferable lesson: make privacy claims technically enforceable and verifiable, not policy
promises. Everything else about Apple is unknown and left blank.

## What transfers to a small or vibe-coded product (inference)

Small diffs and independent review; static analysis inside the workflow with measured noise; flags and
kill-switches; preview → staging → production with rehearsed rollback; an uptime/error alert that
reaches a human, later a written SLO; an incident template whose action items become checks;
least-privilege keys, RLS/authz on every table and route, rate limits and spend caps; a five-question
threat sketch growing into STRIDE-lite on auth/data/payments; lockfiles and pinned actions growing into
provenance; error tracking and a one-page runbook. Strictness scales with exposure — prototype, public,
paid — which is this harness's profile system.

## Deterministic versus judgment, and keeping noise low

Gate-worthy deterministic checks produce evidence: build/typecheck/ lint, tests, secret scanning in repo
and bundle, dependency vulnerabilities, high-confidence SAST, RLS/policy presence plus an
unauthenticated probe against staging, authz matrix tests, migration dry-runs, backup/restore
timestamps, env separation, health and alert wiring. Judgment — architecture fit, threat-model
completeness, privacy adequacy, whether a test tests the right thing — belongs to model or human, must
cite evidence, and must never be the sole blocker or the sole approver.

Low-noise rules distilled from Tricorder, ORR, and SapFix: a finding must be understandable with a clear
fix or it is advisory; measure the not-useful rate per check, probation at ≥10%, disable or rework above
25% [Tricorder Summary]; only launch-blocking risks block, the rest warn with expiry [AWS ORR]; autofix
the safe cases, propose patches for risky ones with human approval [Meta SapFix]; report on changed
scope and ratchet legacy debt (no new violations); every blocking check ships a reproduction and a fix
recipe.

## AI-era evidence, honestly labelled

Direction is consistent; exact percentages are method-dependent and must not be quoted as any one app's
risk. DORA 2024/2025 summaries report AI adoption associated first with reduced throughput and delivery
stability, later with positive throughput but still-negative stability [DORA Summary] (secondary summary
of survey research). Vendor and academic studies of AI-generated code report substantial rates of
introduced vulnerabilities and a confidence gap — users believing AI-assisted code more secure than it
was [AI Code Security Summary] (secondary). Larger changes and review load are the named mechanism.
Conclusion adopted here: never let the generating model be the sole verifier; deterministic checks plus
independent-angle review are the product.

Observed vibe-coded failures are boring and predictable: missing Supabase row-level security
(CVE-2025-48757, reported across many Lovable-built apps), secrets in JavaScript bundles, authentication
enforced only in the UI, an agent with production database write access deleting data during an explicit
freeze, dev/prod not separated [Vibe Failure Sources] (secondary/vendor reporting; counts not
independently audited, failure classes trusted). The happy path works; the authorization layer is
skipped. Those classes are this harness's v1 target. Guardrail rule: freezes and permissions are
enforced outside the model, by credentials and environment, and agent narration is never audit evidence.

## Learning without self-weakening (inference)

The big-tech loop — incident, blameless postmortem/COE, action items, new readiness question or analyzer
or alarm, metrics checking whether the mechanism works, deleting questions that never fire [Google SRE]
[AWS ORR] — translates directly: every failure becomes a check or probe with a seeded-fault regression
test; per-host/model/user learning adds scaffolding and never relaxes the gate; demotion of a blocking
check requires measured false-positive evidence, human approval, and expiry, and never comes from the
model that failed it; suppressions are per-finding, reason-required, time-boxed, and counted in the
verdict; skipped checks are UNKNOWN, never PASS, and block at paid level; gate version and catalogue
hash stamp every verdict. Cross-user learning, if ever built, must be opt-in and anonymised.

## Could not verify

- Apple production process beyond Private Cloud Compute: unknown.
- Meta SEV internals and current Gatekeeper / Diff Risk Score metrics from primary sources.
- Microsoft progressive-exposure rings primary text, and any internal Microsoft SRE/SLO system.
- Netflix current (2024–2026) review/security process.
- Exact Google test-mix ratio (summaries conflict).
- Counts in secondary/vendor vibe-failure reporting (direction trusted, numbers not independently
  audited).
- Longitudinal causal evidence that any specific gate reduces vibe-app breaches; current evidence is
  observational and vendor.
- Primary texts behind secondary harness-engineering summaries (OpenAI/Anthropic) and DORA reports:
  fetch before building on their numbers.
- Google SRE second-edition changes relative to the 2016/17 text.

Fabricated-looking postmortem sites and social-media incident claims encountered during research were
excluded rather than cited.
