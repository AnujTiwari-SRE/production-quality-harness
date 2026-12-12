# Evidence, roadmap, feedback, layout

Moved verbatim from the README (Phase 4 trim). Back to [README](../README.md).

## Evidence

What backs the claims above, and what does not:

- **Research basis.** Architecture and check design are grounded in a
  deep-research pass over primary sources (Google SRE books, Microsoft
  SDL/SFI, AWS Builders' Library and ORR, Meta engineering posts,
  Kayenta) completed before any plan was written. Distillation with
  caveats: [docs/RESEARCH-SUMMARY.md](RESEARCH-SUMMARY.md). Source
  mapping and licence notes: [docs/REFERENCES.md](REFERENCES.md).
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
- **Offline network-feature tests.** `pqh probe` and `--audit-deps` are
  covered by deterministic `httptest` tests (no external network in CI):
  health 200/500/timeout, each security header missing individually,
  plain-HTTP non-loopback vs loopback, Supabase anon reads
  (rows/401/403/empty, key never echoed), OSV severity mapping
  (numeric CVSS ≥ 9 critical, textual capped high), and every OSV
  failure mode (500/429/malformed/mismatched count/timeout) proving
  UNKNOWN, never PASS.
- **Fixtures as known answers.** `testdata/badapp` must FAIL (it does, at
  every profile, score 39/100 at public) and `testdata/goodapp` must PASS
  (it does, 100/100 at paid). These are release blockers for this repo
  itself.
- **Self-gate.** This repository passes its own gate at the strictest
  profile: PASS, 100/100, 136 files scanned, 0 suppressions, 0 unknowns, 3 info findings on our own tests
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
                    REFERENCES, RESEARCH-SUMMARY, MEASUREMENT,
                    LICENCE-NOTES, CONVEYOR, CATALOGUE, EVIDENCE
skills-lite/        condensed verify-five-angles for --lite bundle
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

- **Use it:** this README, then [docs/WORKFLOW.md](WORKFLOW.md).
- **Understand the design:** [docs/ARCHITECTURE.md](ARCHITECTURE.md).
- **Check the standard and its sources:**
  [docs/RESEARCH-SUMMARY.md](RESEARCH-SUMMARY.md) and
  [docs/REFERENCES.md](REFERENCES.md).
- **See where it is going:**
  [docs/IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md).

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
[docs/IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md).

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

- **[CONTRIBUTING.md](../CONTRIBUTING.md)** — dev setup, the four
  pre-done commands, check-contribution rules (seeded-fault test
  required, evidence + reproduction + fix recipe), and the
  anti-weakening rules.
- **[SUPPORT.md](../SUPPORT.md)** — where to ask; false-positive reports
  are first-class feedback.
- **[SECURITY.md](../SECURITY.md)** — private reporting for gate
  bypasses, secret leakage, and suppression abuse. Never a public
  issue.
- **[CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md)** — behaviour
  expectations and enforcement.
- **[CHANGELOG.md](../CHANGELOG.md)** — what changed, per release.

Issue templates exist for bugs, false positives, and feature requests
on GitHub (`.github/ISSUE_TEMPLATE/`) and GitLab
(`.gitlab/issue_templates/`); blank GitHub issues are disabled so
reports carry the evidence the gate itself demands.

## Licence

Licensed under the **Apache License, Version 2.0** — see
[LICENSE](../LICENSE). Copyright 2026 Anuj Kumar Tiwari (Ciago
Technologies). Contributions are accepted under the same licence
(inbound = outbound, per section 5 of the licence).

Reference material cited in the docs remains under its own terms (see
[docs/REFERENCES.md](REFERENCES.md)); nothing in this repository
copies book, checklist, or blog text from those sources, and no
affiliation or endorsement by Google, Meta, Microsoft, Amazon, Netflix,
or Apple is claimed — the harness measures against their *published
