# Measurement: how production quality is compared, and to what

Moved verbatim from the README (Phase 4 trim) — evidence preserved, not deleted. Back to [README](../README.md).

## The problem: AI writes faster than humans verify

AI coding agents produce working happy paths quickly. The failures that
reach production are usually not syntax errors — they are the layer the
agent skipped: authorization, row-level security, secret handling,
dev/prod separation, rollback, alerts. The research behind this project
([docs/RESEARCH-SUMMARY.md](RESEARCH-SUMMARY.md)) found a consistent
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

![Diagram: each production-quality domain — SRE, security, code quality, check noise, release, launch readiness — mapped to the published practice it is measured against, from the Google SRE books to Amazon ORR](assets/measurement.svg)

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
  below and [docs/REFERENCES.md](REFERENCES.md)). Ideas are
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
  [docs/REFERENCES.md](REFERENCES.md).

### What is deliberately not copied

Monorepo version control and build systems, dedicated SRE rotations,
multi-region cells, chaos engineering at global traffic share,
readability certification, launch-coordination organisations, and
tens-of-thousands-of-engineers security surges. Copying those into a solo
product is cargo cult and would kill adoption. The loop transfers; the
org chart does not.

---

