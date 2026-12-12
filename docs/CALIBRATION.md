# Calibration — 17 real public repos (2026-12-12)

Method: shallow clones (`--depth 1`) of 17 real public repos,
`pqh check --json` at `public` and `paid` profiles, every
critical/high finding audited by hand, mediums sampled. Fixes were
made only for false positives, each with a regression test; seeded
faults still fail. No check was demoted to make numbers look good.
Gate: v0.5.0, 46 checks, catalogue `b26fc82d693a92a2`, logic
version 7. Sample bias: mostly mature open-source projects and
frameworks, not vibe-coded apps — precision on the target audience
will differ. Static analysis only; heuristics are labelled.

## Repos and final verdicts

| Repo | Commit | Public | Paid |
| --- | --- | --- | --- |
| vercel/ai-chatbot | a8989b5 | PASS 100 | PASS 100 |
| honojs/hono | f6e5ce1 | PASS 100 | PASS 100 |
| excalidraw/excalidraw | a0351b8 | PASS WITH FIXES 82 | FAIL 74 |
| pocketbase/pocketbase | 7f2773e | PASS WITH FIXES 92 | FAIL 74 |
| encode/starlette | 3b1f01e | PASS WITH FIXES 96 | FAIL 74 |
| golang/example | 7f05d21 | PASS WITH FIXES 92 | FAIL 74 |
| umami-software/umami | 71b7be5 | PASS WITH FIXES 90 | FAIL 74 |
| documenso/documenso | d95266f | PASS WITH FIXES 14 | FAIL 14 |
| nestjs/nest | f4ec6fd | PASS WITH FIXES 63 | FAIL 63 |
| outline/outline | d00ac46 | PASS WITH FIXES 78 | FAIL 74 |
| dubinc/dub | d491d09 | FAIL 52 | FAIL 52 |
| expressjs/express | 43fca52 | FAIL 74 | FAIL 74 |
| vercel/nextjs-subscription-payments | bdd0813 | FAIL 74 | FAIL 74 |
| terraform-aws-modules/terraform-aws-vpc | de96717 | FAIL 74 | FAIL 74 |
| tiangolo/fastapi | a11076c | FAIL 56 | FAIL 56 |
| supabase/supabase-js | 55f0ccb | FAIL 0 | FAIL 0 |
| docker/awesome-compose | 2fee7d3 | FAIL 0 | FAIL 0 |

Paid FAILs at 74 are mediums blocking at paid profile by design
(large assets, floating images, missing healthchecks), not
criticals. documenso/nest scores are dragged by many mediums
(workspace `*` deps, floating images) — counted, not hidden.

## Before → after (public profile, all 17 repos)

| Severity | Before fixes | After fixes |
| --- | ---: | ---: |
| Critical | 150 | 58 |
| High | 46 | 12 |
| SEC-009 heuristic (medium) | 25 | 3 |
| SEC-010 heuristic (high) | 6 | 0 |
| SEC-008 (critical) | 15 | 0 |
| REL-001 (high) | 18 | 1 |

## Audited classification of remaining critical/high (70)

| Class | Count | Examples |
| --- | ---: | --- |
| True positive | 4 | Dub hardcoded XOR key (SEC-001), Dub compose DB port public (IAC-014), awesome-compose `curl\|sh` Dockerfiles ×2 (IAC-009) |
| Heuristic-noise (arguably correct warning) | 52 | awesome-compose example default passwords/privileged/socket mounts (33), supabase-js auth test-infra compose literal secrets (19) — copy-paste/dev-infra risk, kept blocking by design |
| False positive (kept, documented) | 14 | FastAPI tutorial JWTs in docs ×13 (provider-format keys stay critical even in docs — deliberate anti-weakening trade-off), Express library with no lockfile (REL-001) |
| Noise (medium-grade, high severity) | 2* | No-tests (COR-003) on a Terraform module and a template repo |

\* COR-003 counted in high total; classes overlap rounding-free:
4 + 52 + 14 = 70 including COR-003 in heuristic-noise.

Measured precision on audited critical/high: 4/70 strict true
positives (6%), 56/70 (80%) if heuristic-noise warnings count as
correct. Excluding the two example/dev-infra collections
(awesome-compose, supabase-js infra), 4 true positives, 13 docs-JWT
false positives, and 3 noise findings remain across 15 repos — the
docs-JWT trade-off is the dominant residual false positive and is
kept deliberately: a real leaked provider key in docs must block.

## False-positive fixes made (each with regression tests)

- REL-001: lockfile existence by file size, not content read —
  a 1.17 MB monorepo lockfile no longer invisible (17 findings → 0
  on documenso); large lockfiles provider-scanned by streaming.
- SEC-001: assignments/URL passwords in docs/markdown and
  test/sample/example/integration/fixture paths are info; i18n
  labels, key-name restatements, and public UUID identifiers
  (WebAuthn AAGUIDs) are not findings; test-cert private key in
  integration/test paths is info. Provider-format keys and private
  keys elsewhere, docs included, stay critical.
- SEC-002: `.env.example/.sample/.template/.test` values are info
  unless provider-format.
- SEC-008: `NEXT_PUBLIC_` trigger needs SECRET/SERVICE_ROLE/
  PRIVATE/PASSWORD/TOKEN (SITE_KEY, SUPPORT_EMAIL are public by
  design); `*.d.ts` excluded; service-role references critical
  only in client-looking paths, info in test/server/lib/sdk code.
- SEC-009: `withWorkspace`/`withSession`-style wrapper exports,
  `parseRequest`, session/user getters, password/TOTP verifiers
  count as guards; library internals are not routes (25 → 3).
- SEC-010: payment markers + route-handler entry required;
  lib/scripts/process helpers and non-payment webhooks excluded
  (6 → 0; Dub's real Stripe webhook verifies signatures).
- IAC-010/013/014: placeholder values (replace-me/example/…)
  info at most; test/sample/example/integration compose info.
  Root/prod literal secrets stay critical.

## Honest limits

Static, line/block-based parsing: dynamic values, modules, YAML
anchors, and auth enforced in separate middleware files can evade
or misattribute. SEC-009/010 remain heuristics. Example-collection
repos (awesome-compose) will always FAIL — their defaults are the
finding. No live probing was run against these repos.
