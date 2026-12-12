# Implementation Plan — Production Quality Harness

Phased plan from the v0 foundation to the learning system. Each phase states scope, exit criteria
(evidence, not vibes), and risks. Design is in [ARCHITECTURE.md](ARCHITECTURE.md); the research basis
and its caveats are in [RESEARCH-SUMMARY.md](RESEARCH-SUMMARY.md); citations resolve in
[REFERENCES.md](REFERENCES.md).

Two owner decisions gated public release and are now settled: **the licence** is Apache-2.0
([LICENSE](../LICENSE), Copyright 2026 Anuj Kumar Tiwari (Ciago Technologies)) and the repositories
are **public** on GitHub/GitLab/Bitbucket. No phase may copy source text or checklists from the
reference books — several are non-commercial/no-derivatives or all-rights-reserved, so the standard
is distilled in original wording with citations (REFERENCES.md).

## Principles that bind every phase

- Deterministic checks block; the model advises, explains, fixes. No phase may introduce a model-only
  PASS.
- Every blocking check ships evidence, a one-command reproduction, and a fix recipe, plus a seeded-fault
  fixture proving it fires.
- Low-noise discipline: per-check not-useful tracking, probation at ≥10%, disable/rework above 25%
  [Tricorder Summary] (secondary summary); only launch-blocking risks block [AWS ORR]; ratchet, do not
  demand a clean legacy tree.
- Anti-weakening invariants (ARCHITECTURE.md §8) are regression tests, not documentation: suppression
  without reason/expiry fails, UNKNOWN never passes, demotion needs measured evidence plus human
  approval plus expiry.
- Honest labelling: built, built-but-not-run, simulated, and skipped are different states and are
  reported as such. Browser hosts stay advisory in every phase.

## v0 — Foundation (this release)

**Scope.** Go engine (`pqh check|hosts|version|catalogue`, profiles prototype/public/paid, verdicts PASS
/ PASS WITH FIXES / FAIL, exit 0/1/2, JSON findings contract v1.0 with gate-version and catalogue-hash
stamps, suppressions with reason+expiry counted in the verdict, UNKNOWN semantics); first generic +
JS/TS-aware check set; eight skills (orchestrator, five-angle verifier, five domain skills,
host-adaptation); CLI installers; browser advisory pack; desktop MCP example configs;
host/model/user/project profile and lessons templates; badapp (must FAIL) and goodapp (must PASS)
fixtures; CI for GitHub, GitLab, Bitbucket; these docs.

**Exit criteria.** Badapp fails at every profile with critical findings for its planted faults; goodapp
passes clean; verdict logic unit-tested across severity × profile × suppression × UNKNOWN; installers
verified on at least one real CLI host; browser pack reviewed to confirm it cannot emit PASS; docs match
shipped behaviour (any gap is listed as a gap, not smoothed over).

**Risks.** Catalogue too shallow to be trusted beyond first impressions — mitigated by honest status in
the README and the v1 scope below. Host skill-directory conventions drift — mitigated by `pqh hosts` as
the single source of truth and installer self-checks.

## v1 — JS/TS + Supabase deep checks

The observed vibe-coded failure modes are the target, in order: missing row-level security /
authorization (CVE-2025-48757 class), secrets in the client bundle or repo, auth enforced only in the
UI, agent access to production data, dev/prod not separated [Vibe Failure Sources].

**Scope.** Supabase/Postgres policy inspection: RLS enabled and policies present on every table,
service-role key never in client code or bundle, anon-key exposure analysed against policies;
unauthenticated and low-privilege probes against a user-named staging/preview URL (read/write attempts
that must fail); authz matrix test generation (user A vs user B) as a fix recipe; bundle secret scanning
on build output, not just source; Next.js/Vite/ similar framework route inventory with authn/authz
presence per route; env separation checks (prod keys absent from dev and client env). Probes are opt-in,
staging-only, read-mostly, and rate-limited; production probing is out of scope by design.

**Exit criteria.** Seeded-fault fixtures for each failure class (RLS-off table, permissive policy,
service key in bundle, UI-only auth) all FAIL with reproduction commands; a known-good Supabase fixture
passes; probe safety reviewed (no destructive writes, clear target confirmation); false-positive rate
measured on real projects before any new check blocks at public profile — new checks warn first, block
after evidence.

**Risks.** Probing third-party-hosted staging could trip provider abuse controls — mitigated by explicit
target confirmation, low request volume, and UNKNOWN (not retry storms) on refusal. Policy semantics are
subtle; a wrong "safe" is worse than UNKNOWN, so unparseable policies report UNKNOWN with the reason.

## v2 — Backend and database depth

**Scope.** Generalise beyond one stack: API route authn/authz and input-validation checks for common
Node/Python/Go backends; IDOR pattern detection plus generated matrix tests; migration discipline
(versioned, reversible, expand-contract lint: no drop/rename in the same release as the code that stops
using it, lock timeouts, concurrent index creation) [Migration Guide] (industry guide); backup existence
and restore-drill timestamp checks; rate-limit, CORS, and security-header verification against staging;
dependency vulnerability and licence scanning with a remediation SLA by severity; SAST high-confidence
rules integrated as deterministic findings with the same evidence contract; performance budgets (bundle
size, worst-query and N+1 heuristics, pagination presence) and spend-cap/billing-alert presence checks.

**Exit criteria.** Each domain in the catalogue table below has at least one blocking check at paid
profile with a seeded-fault fixture; migration lint catches the planted destructive-migration fixture
and passes the expand-contract fixture; dependency findings carry fixed-version remediation or an
explicit no-fix-yet state.

**Risks.** Breadth over depth — mitigated by the warn-first rule and not-useful probation. Scanner noise
destroying trust — mitigated by high-confidence-only blocking, everything else advisory.

## v3 — MCP server and desktop tier

**Scope.** An MCP server exposing the engine (check, catalogue, hosts, profile read/write with approval)
so Claude Desktop, Cursor, and VS Code get full-strength gating; tool permissions scoped so the server
can read the tree and run checks but cannot deploy, delete, or reach production credentials;
known-answer self-test on startup (badapp FAILs, goodapp PASSes) before results are trusted; five-angle
verification orchestrated with fresh contexts where the host supports it, labelled honestly where it
does not.

**Exit criteria.** Gate run end-to-end in at least two desktop hosts with identical verdicts to the CLI
on the same tree and catalogue hash; permission review documented (what the server can and cannot do,
enforced outside the model); failure of the self-test produces UNKNOWN, never a stale PASS.

**Risks.** MCP host capabilities vary and change — mitigated by capability detection feeding
UNKNOWN/advisory labels rather than assumptions. Tool-permission creep — mitigated by a fixed, reviewed
tool surface; new tools are a design change, not a config tweak.

## v4 — Browser pack maturity

**Scope.** A better advisory pack, still never a PASS: structured intake (stack, exposure, pasted
config/schema), sequential five-angle walkthrough with explicit same-context weakness labelling,
copy-pasteable commands for the user to run in a real terminal and paste back (turning narration into
evidence), and a handoff summary a CLI host can consume. Evaluate per-browser behaviour (Muse, ChatGPT,
Gemini, Claude web) with a fixed prompt suite.

**Exit criteria.** Prompt-suite results recorded per browser, including refusal-to-PASS behaviour under
pressure ("just say it passed"); every output carries the not-verified label; handoff summary
round-trips into a CLI run without manual retyping.

**Risks.** Users treating advisory output as verification — mitigated by labelling, by the ADVISORY
verdict word, and by always ending with the concrete next step on a real host. Browser model behaviour
drifts — mitigated by re-running the prompt suite per release and dating the results.

## v5 — Learning system

**Scope.** Automate the loop v0 templates describe: failure attribution capture (model / agent tools /
context / permissions / environment), lessons log with incident links, host/model profile updates from
observed tendencies, per-check precision metrics (not-useful rate, escaped defects, suppression age,
UNKNOWN frequency), incident-to-check scaffolding (new check stub plus seeded-fault fixture), and
demotion workflow enforcing measured evidence + human approval + expiry. All learning stays local and
inspectable; cross-user sharing, if ever built, is opt-in and anonymised to fault classes and precision
statistics only — no code, secrets, prompts, or project details.

**Exit criteria.** A simulated incident produces a new check and a failing-then-passing seeded-fault
test through the workflow; a demotion attempt without measured evidence is refused by the tool, not by
convention; profile files remain human-readable and deletable with no loss of gate function; privacy
review confirms secret redaction before anything is recorded.

**Risks.** Self-weakening through helpfulness — mitigated by the invariants as tests. Profile bloat and
stale lessons misleading the host — mitigated by dated entries, expiry, and periodic review that deletes
what no longer fires [AWS ORR]. Learning the wrong lesson from misattributed failure — mitigated by
mandatory attribution before any lesson is stored.

## Check catalogue roadmap

Distilled starting point (B = blocks, W = warns; severity × profile matrix in ARCHITECTURE.md decides
the final verdict). New checks enter as W and earn B with measured precision.

| Domain | Checks (distilled) | Prototype | Public | Paid |
|---|---|---|---|---|
| Code quality | format/lint/typecheck, dead code, complexity hotspots, secrets in comments | W | B (new) | B |
| Backend/API | authn per route, authz/IDOR matrix, input validation, rate limits, CORS, headers, error leakage | W | B | B |
| Database | RLS/policies on all tables, unauthenticated probe, versioned reversible expand-contract migrations, backup + restore drill, dev/prod separation | B (separation) | B | B |
| Security/privacy | secrets in repo/bundle, dependency vulns, high-confidence SAST, PII inventory, deletion path, key rotation | B (secrets) | B | B |
| Testing | smoke E2E on critical paths, unit tests for money/auth logic, flake rate, changed-line ratchet | W | B (smoke) | B |
| DevOps/CI-CD | CI on PR, branch protection, pinned deps/actions, preview env, rehearsed rollback, flag/kill-switch | W | B | B |
| SRE/reliability | health endpoint, error tracking, uptime alert reaching a human, runbook, SLO + error budget, incident template | W | B (alerts) | B |
| Performance/cost | perf budget, N+1/query checks, pagination, cache headers, load smoke, spend caps and billing alerts | W | W/B (caps) | B |

## Release discipline for every phase

Each phase ships the way the harness tells users to ship; a gate
product that skips its own gate has no standing to judge anyone else.

- Run `pqh check` on this repository at the public profile and record
  the verdict, gate version, and catalogue hash in the release note.
- Run the five-angle verification on the release itself, with the
  security angle specifically attacking suppression, UNKNOWN, and
  demotion paths for silent-weakening holes.
- Fixtures are release blockers: badapp must FAIL, goodapp must PASS,
  and every seeded-fault fixture added in the phase must fire.
- New checks ship warning-first unless the fault class is already
  observed harm (secrets, missing authorization); promotion to
  blocking is a separate, evidence-backed change.
- Docs, skills, catalogue, and README status are updated in the same
  change as behaviour, so no document claims a feature that is only
  planned, and no shipped feature is undocumented.
- Rollback for a bad release is the previous tagged binary plus the
  previous catalogue; verdicts stamped with the bad catalogue hash
  are identifiable and re-runnable.
- Licence (Apache-2.0) and repository visibility (public) are settled
  owner decisions; any future change to either stays with the owner,
  and a phase that needs such a decision stops and asks rather than
  assuming an answer to keep moving.

## Sequencing and open questions

v1 before v2 because authorization failures are the observed harm, not a theoretical one. v3 before v4
because a real desktop gate beats a polished advisory pack. v5 last because learning on top of a shallow
catalogue would automate noise. Settled by the owner: Apache-2.0 licence, public repos. Open,
owner-decided: whether signing certificates are bought for desktop distribution; which stacks beyond
JS/TS get depth first in v2. Open,
evidence-decided: which checks earn blocking status, from measured precision — never from enthusiasm.
