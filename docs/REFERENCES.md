# References — Production Quality Harness

Every practice in this harness is distilled, in original wording, from the sources below. Citations in
the other docs (for example [Google SRE]) resolve to the labels here. URLs are as recorded in the
research report dated 2026-12-12; sources marked † were re-fetched and checked against the live page
that day. "Secondary" and "vendor/survey" labels are kept from the research: those sources summarise or
sell something, so their numbers are treated as directional, never as a user's personal risk.

## Licence rules that bind this project

- Paraphrase ideas with citation; never copy book, checklist, or blog text into the harness, skills, or
  docs.
- Readable online does not mean reusable. Where no licence is stated on the page, treat the source as
  all-rights-reserved.
- Open-source tools are reusable only under their own licences, verified per repository before any code
  or text is taken.
- This project's own licence is Apache-2.0 ([LICENSE](../LICENSE), Copyright 2026 Anuj Kumar
  Tiwari (Ciago Technologies)). That licence covers this project's original code and docs only;
  it grants no rights in the reference material cited here, which remains under its own terms.

## Primary sources

**[Google SRE]** — *Site Reliability Engineering* (Google, O'Reilly). SLOs/error budgets, toil,
monitoring, release engineering, data integrity, launch coordination, postmortems.
https://sre.google/sre-book/part-V-conclusions/ † Licence: CC BY-NC-ND 4.0 (stated on the page) —
non-commercial, no derivatives. Paraphrase only; do not redistribute or adapt its text commercially.

**[Google SRE Workbook]** — *The Site Reliability Workbook*. Canarying releases, example error-budget
policy, practical SLO work. https://sre.google/workbook/index/ Licence: check the page before reuse;
treat as restricted like the SRE book unless it states otherwise. Paraphrase only.

**[Google SRE Update]** — Google's note on the SRE book update / new edition. Used only to flag that
2016-era numbers may be stale. https://sre.google/resources/book-update/ and https://sre.google/
Licence: all rights reserved unless stated. Cite and paraphrase.

**[Google SWE Book]** — *Software Engineering at Google* (O'Reilly, readable online). Code review,
testing, release engineering, change over time, trade-offs.
https://abseil.io/resources/swe-book/html/ch24.html Licence: readability is not a reuse licence; treat
as all-rights-reserved. Paraphrase only.

**[Building Secure and Reliable Systems]** — Google (O'Reilly, readable online). Threat modelling, least
privilege, defence in depth, hermetic/reproducible/verifiable builds, provenance.
https://google.github.io/building-secure-and-reliable-systems/raw/ch14.html#hermeticcomma_reproduciblecomma_or_veri
Licence: treat as all-rights-reserved. Paraphrase only.

**[AWS ORR]** — AWS Operational Readiness Reviews whitepaper. Readiness questions distilled from
incident learnings; only GA-blocking risks included; residual-risk tracking.
https://docs.aws.amazon.com/wellarchitected/latest/operational-readiness-reviews/operational-readiness-reviews.pdf?did=wp_card
† Licence: © Amazon Web Services, all rights reserved (stated in the document). Never copy its
questions/checklists; paraphrase the mechanism with citation.

**[AWS Builders' Library]** — Amazon Builders' Library, CI/CD pipeline article (plus linked
safe-deployment and rollback-safety articles). Trunk-based small changes, approved review before merge,
stage/approval/promotion pipelines, one-box-to-region waves, automatic rollback.
https://aws.amazon.com/builders-library/cicd-pipeline/ † Related:
https://aws.amazon.com/about-aws/whats-new/2020/06/new-abl-article-automating-safe-hands-off-deployments/
Licence: all rights reserved. Cite and paraphrase.

**[AWS Well-Architected / Resilience]** — Operational excellence pillar and operational resilience
whitepaper. Deployment-risk mitigation, cell-based architecture, blast-radius caps.
https://docs.aws.amazon.com/wellarchitected/latest/operational-excellence-pillar/ops_mit_deploy_risks_deploy_mgmt_sys.html
https://docs.aws.amazon.com/whitepapers/latest/aws-operational-resilience/how-aws-maintains-operational-resilience-and-continuity-of-service.html
Licence: all rights reserved. Cite and paraphrase.

**[Microsoft Playbook]** — Microsoft Engineering Fundamentals Playbook (ISE "code-with" guidance —
public guidance, not proof of internal product process). PR build validation, Definition of Done, review
checklists, CI and developer-experience measures.
https://microsoft.github.io/code-with-engineering-playbook/the-first-week-of-an-ise-project/
https://microsoft.github.io/code-with-engineering-playbook/code-reviews/recipes/csharp/
https://microsoft.github.io/code-with-engineering-playbook/developer-experience/ Licence: public GitHub
Pages site; check the repository licence before copying anything. Paraphrase until verified.

**[Microsoft SDL]** — Microsoft Security Development Lifecycle. Training, requirements, threat
modelling, SAST/DAST/fuzzing, bug bars, final security review, incident response.
https://learn.microsoft.com/en-us/previous-versions/windows/desktop/cc307406(v=msdn.10) Licence: all
rights reserved. Cite and paraphrase. Note: the linked page is a previous-version document; verify
current SDL text before relying on detail.

**[Microsoft SFI]** — Secure Future Initiative progress reporting. Secure by design/default/operations,
CodeQL coverage, governance after breaches. Primary PDF via a third-party mirror in the report; fetch
from Microsoft directly before quoting figures.
https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/SFI_September_2024_progress_report.pdf?ref=cyberrisks.ai
Licence: all rights reserved. Cite and paraphrase.

**[Meta Engineering]** — Engineering at Meta posts. Tiered push (employees → 2% → 100%), push-blocking
alerts, Gatekeeper flags decoupling deploy from release, three-layer CI, open-source tools.
https://engineering.fb.com/2017/08/31/web/rapid-release-at-massive-scale/ †
https://engineering.fb.com/2023/06/27/developer-tools/meta-developer-tools-open-source/
https://engineering.fb.com/2023/04/06/open-source/buck2-open-source-large-scale-build-system/ Licence:
blog prose all rights reserved (cite/paraphrase); the open-source tools named (Sapling, Buck2, Infer,
Pysa, Mariana Trench) carry their own licences — verify per repository.

**[Meta SapFix]** — SapFix/Sapienz post. Generated patches validated mechanically, human approves;
explicitly not auto-deploy. Basis for the autofix-safe / propose-risky boundary.
https://engineering.fb.com/2018/09/13/developer-tools/finding-and-fixing-software-bugs-automatically-with-sapfix-and-sapienz/
Licence: all rights reserved. Cite and paraphrase. See also
https://engineering.fb.com/2021/10/20/security/static-analysis-award/ and the ACM paper
https://dl.acm.org/doi/pdf/10.1145/3338112?cookieSet=1

**[Kayenta]** — Automated canary analysis (Google + Netflix, open source via Spinnaker). Canary vs fresh
baseline, statistical judgment, auto-promote / fail / human approval.
https://cloud.google.com/blog/products/gcp/introducing-kayenta-an-open-automated-canary-analysis-tool-from-google-and-netflix
Licence: blog all rights reserved; Kayenta/Spinnaker code under their own open-source licences — verify
before reuse.

**[SLSA]** — SLSA supply-chain framework (now OpenSSF). Provenance, attestation, digest pinning,
graduated levels.
https://cloud.google.com/blog/products/application-development/google-introduces-slsa-framework Licence:
blog all rights reserved; SLSA specification/tooling under OpenSSF terms — verify before reuse.

## Secondary and vendor/survey sources (labelled, directional)

**[Tricorder Summary]** — Secondary summary of Sadowski et al. (ICSE 2015) on Google Tricorder:
analyzers in review, not-useful feedback, probation at ≥10%, possible disable above 25%.
https://sqrbok.github.io/content/verif/static/deployment.html Licence: summary site; underlying paper is
the primary source to cite for publication. Thresholds adopted as policy, not as law.

**[Google Engineering Practices Summary]** — Secondary summary of Google review/testing practice (change
size, test taxonomy, TAP scale). Test-mix ratios in summaries conflict (80/15/5 vs 70/20/10); treated as
heuristic, never quota.
https://sqrbok.github.io/content/organization/05-practice/08-google-engineering-practices.html

**[DORA Summary]** — Secondary summary of DORA 2024/2025 AI-era findings (adoption vs
throughput/stability). Survey research; effect sizes are method-dependent.
https://www.ajayk.sh/blog/devops-still-matters-ai-era-dora-2026/

**[AI Code Security Summary]** — Secondary summary of Veracode, Stanford, NYU, and BaxBench results on
AI-generated code security. Vendor and academic studies mixed; direction consistent, exact percentages
not transferable to any single app. https://usesaqr.com/blog/is-ai-generated-code-secure/

**[Vibe Failure Sources]** — Secondary/vendor reporting of vibe-coded app failures: CVE-2025-48757
missing Supabase RLS on Lovable-built apps, exposed secrets/PII scans, agent production database
deletion (Replit, Jul 2025), auth bypass reports. Counts are not independently audited; the failure
*classes* are the design input. https://www.ajayk.sh/blog/vibe-coded-apps-security-2026/
https://devcrew.tech/blog/vibe-coded-apps-security-evidence
https://www.companyscope.io/register/air-2026-001

**[Netflix Full-Cycle Summary]** — Secondary summary of Netflix full-cycle developers ("operate what you
build"). Chaos/canary detail in the report rests partly on academic and secondary pages; current Netflix
process is not primary-verified.
https://envzone.com/full-cycle-development-a-giant-leap-to-optimal-operations-excellence-at-netflix/
https://arxiv.org/pdf/1905.04648 https://parikshan.dmj.one/learn/cases/netflix-chaos-engineering

**[Apple PCC Summary]** — Secondary summary of Apple Private Cloud Compute (2024): enforceable privacy
guarantees, attestation, transparency log. The only Apple material used; everything else about Apple's
process is unknown and left blank. https://aiholics.com/private-cloud-compute-apple-cloud-ai-privacy/

**[Migration Guide]** — Industry guide to zero-downtime database migrations (expand-contract). Not an
Amazon/Google primary source. https://platform.synaptagrid.io/guides/zero-downtime-database-migrations

**Other report sources, not directly relied on:** Microsoft rings secondary notes
(https://www.ultratranscender.net/az-401/notes/progressive-deployment-strategies/), Meta Diff Risk Score
secondary summary (https://the-ai-record.com/topics/bugs-and-incidents), Amazon Working Backwards PR/FAQ
secondary summary (https://www.pmmkb.com/framework/working-backwards-pr-faq), AWS operational-excellence
session write-up
(https://dev.to/kazuya_dev/aws-reinvent-2025-behind-the-scenes-how-aws-drives-operational-excellence-reliability-cop415-1ank),
Microsoft SFI news coverage
(https://windowsreport.com/microsoft-expands-its-built-in-security-with-new-secure-future-initiative/),
and harness-engineering secondary summary (https://researchaudio.io/p/new-post-288f). Each is secondary;
fetch primaries before building on their numbers.
