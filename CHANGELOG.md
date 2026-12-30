# Changelog

All notable changes to production-quality-harness are recorded here.
Format follows Keep a Changelog; versions follow SemVer once releases
begin.

## [Unreleased]

- **CI: SonarQube + OWASP ZAP** (main pushes, pull requests,
  weekly, manual; ZAP is a required status check on `main`
  (real scan), Sonar is not required yet — Route 1 below). SonarQube is scanner-only against the ONE shared Ciago
  SonarQube server (corrected 2026-12-30 per the shared-server
  guide; an ephemeral in-job server ran once on 2026-12-30 and
  found 0 issues — dated evidence, not ongoing coverage). pqh is
  project `ciago-production-quality-harness` exists (private,
  verified 2026-12-30). Route 1 (Anuj, 2026-12-30): real scans
  run VM-locally (127.0.0.1:19001, VM token file) on main+schedule
  only, never fork PR code on the VM; hosted CI cannot reach the
  loopback server (Cloudflare Access OTP cannot work for a CI
  scanner), so the hosted Sonar job reports UNKNOWN (loud
  warning, neutral exit — never a PASS, no scan ran) and Sonar
  becomes a required check only after one real VM-local scan is
  proven. `sonar-project.properties` carries the confirmed key. ZAP baseline scans
  `docs/demo.html` served locally — docs-page DAST only, labelled as
  such, because pqh itself has no web server; FAIL-level alerts fail
  the job, WARNs stay in the report. GitHub + GitLab run both;
  Bitbucket carries manual-only parity steps (Pipelines not enabled
  there, untested, no result claimed).

## [0.5.2] — 2026-12-28

Security audit fixes (behaviour breaks labelled):

- **Baseline authority (BREAKING)**: `--write-baseline` now stamps
  `created`/`expires` (90 days) and a per-entry duplicate `count`.
  A baseline that is expired, undated, over-long, or whose entries
  lack a positive count is invalid: CONFIG-001, not applied,
  findings block (fail closed). Baselines written by older versions
  must be regenerated. Extra duplicate findings beyond an entry's
  count stay blocking; no-line findings bind to the whole file
  content hash; stale entries are reported as an info finding.
- **Symlink/FIFO safety**: `pqh init` refuses symlinked
  `.github`/`.github/workflows`/`.pqh`/`.git`/`.git/hooks`
  components and leaves (reported skipped, never written through);
  baseline/feedback writes and reads refuse symlinked `.pqh`/leaf
  and non-regular files (FIFO/device) instead of following or
  hanging. Baseline writes are temp-file-plus-rename.
- **Probe hardening**: displayed URLs strip userinfo/query/fragment
  and redact secret-shaped path segments; transport errors are
  classified without echoing the URL; redirects are capped at 5,
  credential headers are stripped on cross-host/https→http hops,
  redirects to metadata/link-local addresses are blocked, and the
  whole probe has a 60s deadline. A service-role-shaped `--anon-key`
  and a plain-HTTP non-loopback Supabase URL are high findings.
- **Audit bounds**: OSV vuln IDs in evidence are sanitized/capped,
  dependencies are capped at 20,000 (remainder UNKNOWN, never
  silent), the audit has a 90s global deadline, and OSV redirects
  must stay same-host/https.
- **Output/feedback/MCP**: text reports strip control/ANSI
  characters and cap field lengths; feedback reasons reject more
  secret shapes (`sb_secret_`, `sbp_`, `glpat-`, `npm_`, credential
  query parameters, Basic/Bearer values, short password
  assignments); MCP rejects unknown argument keys and honours an
  optional `PQH_MCP_ROOT` path allowlist. Generated/repo workflows
  use `persist-credentials: false` and current action pins.
- **False-PASS fixes (logic version 11, catalogue
  `4cab213117c585c7`)**: env files in `dist/`/`build/`/`.next/`/
  `testdata/` are now SEC-002-checked (previously clean PASS);
  placeholder words must dominate a value to downgrade it (a long
  real secret containing "example" stays critical); quoted
  JSON/YAML keys, `export` unquoted, `.ENV`, `.envrc`, spaced
  passphrases and short public-prefix secrets are detected; IaC
  variants (compose bool spellings/names, any `docker.sock` path,
  flow `cap_add`, Terraform public DB/admin ports, IAM service
  wildcards, public S3 principal, Dockerfile name variants,
  continuation-joined `curl | sh`) are detected; SEC-005 requires
  a pattern covering `.env` itself.
- **Authority/coverage (BREAKING)**: at `paid`, every
  critical-severity finding (incl. IAC/COR/REL-007) is
  unsuppressible and unbaselinable; skipped code dirs
  (`node_modules`, `vendor`, …) cap the verdict at PASS WITH
  FIXES / score 94 — never a clean PASS; binary assets up to
  8 MiB are provider-pattern scanned (oversize = UNKNOWN);
  config load refuses symlink/FIFO/trailing/duplicate-key JSON;
  suppression paths match on `/` boundaries only and secret-like
  reason/owner invalidates a suppression; evidence/paths are
  secret-redacted and control-stripped at creation. DoS caps:
  64 MiB large-lockfile scan, 256 MiB content cache, 200-entry
  emission caps for unknowns/excepted/baselined with omitted
  counts (verdict uses full totals).
- **Round-3 false-PASS fixes (logic version 12, catalogue
  `dd96371ee3df3bf9`)**: provider patterns add Supabase secret/PAT,
  GitLab PAT, and npm tokens (source, `dist/`, `.env` under any key
  name, binary assets; dummy-marker test downgrade consistent);
  Terraform flat rules (`aws_security_group_rule`,
  `aws_vpc_security_group_ingress_rule`), trailing port comments,
  split `/1` CIDRs, more sensitive ports (2376/6443/10250/2379/
  8200/8500), and simple GCP firewall / Azure NSG public-admin
  patterns; compose quoted/`!!bool`/anchor/flow `privileged`,
  `NET_ADMIN`/`SYS_PTRACE`/`SYS_MODULE` caps at any indent, and
  podman/containerd socket mounts; download-exec via Ansible block
  scalars, `curl | /bin/sh`, `curl | env bash`, `sh -c "$(curl …)"`,
  and download-then-exec of the same file (checksum-verified form
  exempt); `.gitignore` last-match-wins for `.env` (a later
  `!.env`/`!.env*` negation re-includes it and SEC-005 fires); IaC
  checks iterate provider-scan dirs (`dist/`/`build/`/`.next/`
  full severity, `testdata/` info — scanning `testdata/iac-bad`
  directly still FAILs); hardcoded credential assignments in shipped
  JS bundles are critical (`testdata/` info); multiline assignment
  values (next-line, template literal, Python triple-quoted) and
  PEM blocks with blank lines / 32-char wrap are detected; shell
  `declare -x`/`readonly`/`local` and fish `set -x` assignments and
  bearer/signing/session key names (real-looking values only) are
  credential-like.
- **Baseline/probe/report hardening (BREAKING)**: an explicit
  `--baseline` path refuses any symlinked ancestor component on
  read and write; duplicate JSON keys and per-entry `count` above
  1000 make a baseline invalid (not applied); stale baseline
  entries are now a **medium** CONFIG-001 (blocks `paid`, PASS WITH
  FIXES at `public`; previously info) with sanitized/redacted
  evidence; baseline line binding derives the line from the
  `path:line` evidence prefix, so colon-in-filename paths hash the
  right line. Probe redirects to trailing-dot metadata hosts and
  `100.100.100.200` are blocked, and a plain-HTTP non-loopback
  Supabase URL now skips every Supabase request — the key is never
  sent (high finding + UNKNOWN stand). Text reports count omitted
  unknowns in the header and never print the "checks passed" tail
  under a FAIL verdict.

## [0.5.1] — 2026-12-14

Polish (logic version 10, catalogue hash `665e358340ff188c`):

- **SEC-001 dummy-marker fixture downgrade**: a provider-format
  token in test/fixture context whose value itself contains `1234`
  or `abcd` is info (visible, counted, not blocking) instead of
  critical — security-tool repos must contain secret-shaped strings
  in tests, and provider tokens are randomly generated, so a marker
  inside the token is evidence of synthesis (~7e-6 chance per marker
  in a random token). Markerless tokens in tests, marker tokens in
  production code, and shipping trees (`dist/`/`build/`/`.next/`)
  stay critical; markers elsewhere on the line never count.

- **Indie/AI-built calibration** (8 repos, docs/CALIBRATION.md):
  route-path assignments (`passwordReset: '/auth/...'`) are not
  credential findings; Supabase local demo JWTs (`iss=supabase-demo`)
  are info, real project JWTs stay critical; boolean
  `NEXT_PUBLIC_AUTH_PASSWORD=true` feature flags and public
  `*_WEB_TOKEN` client tokens are not SEC-008 criticals.

- **UTF-16 BOM decoding**: UTF-16 LE/BE text files (common for
  Windows-generated `types_db.ts` from `supabase gen types`) are
  decoded in memory and secret/content-scanned instead of
  `UNKNOWN PQH-SCAN-001`. True binary — including binary wearing a
  BOM — stays UNKNOWN; a secret planted in a UTF-16 file blocks.
- **`--audit-deps` lockfiles**: `pnpm-lock.yaml` (v6 + v9 keys),
  `yarn.lock` (v1 + berry), and `uv.lock`/`poetry.lock` join
  `package-lock.json`/`go.mod`/`requirements.txt`. Workspace/link/
  file/git dependencies are skipped; a recognised lockfile that
  yields nothing is UNKNOWN, never a silent pass.
- **Deterministic probe/audit tests**: offline `httptest` coverage for
  `pqh probe` (health status/timeout, each security header, plain-HTTP
  loopback rules, Supabase anon-read outcomes, anon key never echoed
  to stdout/stderr/JSON) and `--audit-deps` (OSV severity mapping,
  clean response, 500/429/malformed/mismatched-count/timeout all
  UNKNOWN, never PASS). No external network or flaky timing in CI.
- **`pqh mcp --print-config [claude|cursor|vscode]`**: prints a
  ready-to-paste MCP config snippet with the running binary's
  absolute path (pure JSON to stdout, paste instruction to stderr).
  Writes nothing — global IDE configs are never modified.

## [0.5.0] — framework heuristics, MCP, feedback loop, calibration

Calibration round 2 (17 real repos, docs/CALIBRATION.md; logic
version 7, catalogue hash `b26fc82d693a92a2`):

- **Lockfiles by size, not content**: REL-001 uses the walk's file
  list/size, so a >1 MiB monorepo lockfile satisfies nested
  manifests; large lockfiles are provider-scanned by streaming
  instead of UNKNOWN.
- **Secret calibration**: credential assignments and URL passwords
  in docs/markdown and test/testing/sample/example/integration/
  fixture paths are info; i18n labels and key-name restatements are
  not findings; a test-certificate private key in integration/test
  paths is info. Provider-format keys and private keys elsewhere
  (docs included) stay critical.
- **Env templates**: `.env.example`/`.env.sample`/`.env.template`/
  `.env.test` secret-like values are info, critical only for a
  provider-format key.
- **SEC-008**: privileged `NEXT_PUBLIC_` names must carry
  SECRET/SERVICE_ROLE/PRIVATE/PASSWORD/TOKEN (bare KEY/SITE_KEY/
  SUPPORT_EMAIL are public by design); `*.d.ts` excluded;
  service-role references are critical only in client-looking
  paths, info in test and server/lib/sdk code.
- **SEC-009/010 heuristics**: wrapper exports (`withWorkspace`/
  `withSession`/`withAuth`…), `parseRequest`, session/user getters,
  and password/TOTP verification helpers count as guards; library
  internals and commented examples are not routes. SEC-010 covers
  only payment webhooks in route-handler entry files (lib/scripts/
  process/transform helpers and non-payment webhooks excluded).
- **UUID identifiers**: public UUIDs (WebAuthn AAGUIDs) assigned
  to non-credential names are not secrets; a UUID on an exact
  secret/password/token key still blocks.
- **IaC calibration**: placeholder values (replace-me/change-me/
  example/your-…) are info at most; compose/Dockerfile
  IAC-010/013/014 in test/sample/example/integration paths are
  info. Root/prod compose literal secrets stay critical.

Phase 4 (lighter footprint, tighter README):

- **Lite bundle**: `scripts/install.sh --lite` / `install.ps1 -Lite`
  install a compact 2-skill bundle for smaller/faster models —
  `production-gate` reused as-is from `skills/` (no drift) plus a
  condensed `verify-five-angles` in `skills-lite/` (same veto,
  evidence, and browser-advisory rules). Default install unchanged
  (8 skills). `install.ps1` parity added; still untested on Windows.
- **README trimmed** 922 → 202 lines: 60-second quickstart
  (install → check → init → mcp), sample output, compact 46-check
  summary, host tiers, honest status. Deep content moved verbatim,
  not deleted: `docs/MEASUREMENT.md`, `docs/LICENCE-NOTES.md`,
  `docs/CONVEYOR.md`, `docs/CATALOGUE.md`, `docs/EVIDENCE.md`
  (diagrams embedded there, linked from README).

Phase 1 (framework/bundle/supply-chain; catalogue 41 → 46 checks):

- **Framework heuristics (warn-first, labelled)**: `PQH-SEC-009`
  mutation routes (Next.js `app/api/**/route.*`, Express/Fastify,
  FastAPI/Flask) performing DB writes with no auth guard recognized
  in the file (medium max until calibrated; webhook/health/public/
  auth-callback paths excluded); `PQH-SEC-010` payment webhook
  handlers parsing bodies without signature verification (high).
- **Bundle secret scan**: `dist/`, `build/`, and `.next/` are
  provider-scanned (`.next/` no longer skipped) plus `PQH-SEC-011`
  sensitive `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` assignments
  (SERVICE_ROLE/SECRET/PRIVATE/TOKEN names, real-looking values) in
  bundles and source; anon/publishable keys exempt; values redacted;
  critical secret/auth checks (now incl. SEC-010/011/012) never
  suppress or baseline at paid.
- **Opt-in `--audit-deps`**: parses `package-lock.json`, `go.mod`,
  `requirements.txt` (pinned `==`) and queries OSV.dev querybatch
  (10s timeout, batched); `PQH-REL-007` per vulnerable package
  (high cap, critical only on parseable CVSS ≥ 9);
  offline/unreachable/rate-limited/unparseable = UNKNOWN, never a
  silent pass. Zero network without the flag.
- **`pqh probe`**: staging health status/latency, missing security
  headers, and Supabase anon-key table reads upgrading the
  `PQH-SEC-007` RLS hint to verified `PQH-SEC-012` evidence (rows
  readable = critical; key and row content never printed;
  unreachable = UNKNOWN).
- Seeded-fault tests for every new rule (httptest for OSV/probe, no
  real network in tests); `testdata/framework-bad` FAILs with
  SEC-009/010/011, `testdata/framework-good` PASSes clean at paid.


Phase 2 (working stdio MCP server):

- **`pqh mcp` stdio MCP server** (JSON-RPC 2.0, newline-delimited,
  stdlib only): `initialize` (protocol negotiation), `ping`,
  `tools/list`, `tools/call` with tools `pqh_check`
  (path/profile/quiet/baseline → JSON report + verdict + exit code;
  FAIL is a result, `isError: false`), `pqh_init` (idempotent), and
  `pqh_catalogue`. Malformed JSON returns `-32700` and the server
  keeps serving; unknown methods `-32601`; notifications get no
  reply. No network, no shelling out; stdout is protocol only.
- **Desktop tier is real**: `adapters/desktop/` configs now point at
  the working `pqh mcp` command (Claude Desktop, Cursor, VS Code).
  Verified by unit tests + smoke test; a recorded session in each
  desktop host is still pending and labelled as such.

Phase 3 (deterministic feedback + precision loop):

- **`pqh feedback` + `pqh stats`**: deterministic precision loop.
  Feedback appends JSONL to `.pqh/feedback.jsonl` (validated check
  ID, exactly one of `--useful`/`--not-useful`, reason ≤500 chars,
  secret-like reasons rejected with nothing written, append-only).
  Stats reports per-check not-useful rates (human + `--json`;
  missing file = zero report, malformed lines counted skipped) and
  flags probation (≥10%) / human review (>25%) only at ≥10 samples
  (Tricorder thresholds). Stats never auto-demote: demotion still
  needs measured false positives, human approval, and an expiry.
- `host-adaptation` skill now uses `pqh feedback`/`pqh stats` for
  the probation/review workflow; production-gate skill records
  user marks the same way. Anti-weakening rules unchanged.

## [0.4.0] — IaC gate, habit + convenience fixes

Founder-panel driven: ships-fast users forget the gate, scanner
owners see one more tool to interpret. Catalogue grows 25 → 41
checks (logic version 4, catalogue hash `dcbeb2a9a4ddfb5a`);
findings schema stays 1.0 (baseline fields are additive).

- **IaC checks (`PQH-IAC-001`…`016`)**: Terraform (public S3/SG/RDS
  exposure, wildcard IAM, committed state, hardcoded credentials,
  unencrypted storage, version pinning), Ansible (curl|sh, 0777,
  host-key checking off, missing `no_log`, `ignore_errors` on
  security tasks, plain-text passwords), Docker (unverified
  downloads, secrets in ENV/ARG, `COPY .` without `.dockerignore`,
  unpinned apt as info), docker-compose (privileged, docker.sock,
  host-root mount, host networking, public admin/database ports,
  dangerous capabilities, `:latest`, no restart policy). CIS
  Benchmarks / vendor docs paraphrased with citation. Seeded-fault
  test per blocking check; `testdata/iac-bad` FAILs with the IaC
  IDs, `testdata/iac-good` PASSes clean at paid.
- **Habit fix**: production-gate skill (mirrored in
  AGENTS/CLAUDE/GEMINI.md) auto-triggers on deploy/launch/ship/
  publish/release/go-live — gate before deploy help, FAIL blocks,
  override explicit and recorded. New `pqh init`: SHA-pinned CI
  workflow + pre-push hook + `.pqh/config.json`, never overwrites,
  idempotent; CI/hook fail only on FAIL.
- **Convenience fix**: `pqh check --quiet` (blocking findings +
  hidden-count summary; JSON/verdict unchanged) and baseline
  ratchet (`--write-baseline`, auto-detected `.pqh/baseline.json`,
  `--baseline[=path]`, `--no-baseline`): only new findings block;
  baselined findings listed/counted, score capped at 94,
  baselined critical/high prevents clean PASS, critical
  secret/auth checks never baseline away at paid, invalid
  baseline fails closed. Baseline stores line-content hashes,
  never secret values.

## [0.3.0] — 4-angle audit hardening

Every confirmed finding from a security / reliability-ops /
correctness / performance audit of v0.2.0, fixed with regression
tests. Behaviour changes: catalogue grows to 25 checks
(`PQH-SCAN-001` scan-coverage UNKNOWN), catalogue hash now covers a
detection-logic version.

- Security: provider-key scanning independent of placeholder words
  and generated-file status; `dist/`/`build/`/nested `testdata/`
  provider-scanned; skipped dirs reported; binary/symlink/
  non-regular/unreadable files are UNKNOWN (known-safe assets counted
  unscanned); suppressions require owner, ≤90-day expiry, path-prefix
  matching, and cannot suppress critical secret/auth checks at paid;
  repo config cannot lower the profile (report states profile
  source); stat-first capped reads, symlinks never followed; new
  detection: Google/OpenAI/Anthropic keys, JWT shape, URL passwords,
  GCP service-account keys, backtick/unquoted-YAML assignments,
  token/credential/DSN names; dummy/constant-name exemptions gained
  length ceilings; env parsing broadened with proper URL host checks;
  Supabase RLS evidence only from SQL/migrations, dynamic import
  detected, SEC-008 widened to browser-shippable JS/TS.
- Reliability: release/CI self-gate builds the binary outside the
  tree; version stamped from the release tag via `-ldflags -X`;
  re-runnable releases with prerelease flags; workflow timeouts,
  concurrency, SHA-pinned actions; CLI help/flag/argument fixes.
- Correctness: Dockerfile stage parsing (final-stage USER,
  HEALTHCHECK NONE, untagged bases), nested monorepo manifests and
  Dockerfiles, line-parsed .gitignore, empty artefacts no longer
  count as tests/CI/lockfiles, score caps (FAIL never shows 100),
  `scanned_files` counts content-scanned files (`files_seen` added),
  JSON `unknowns`/`excepted` always present.
- Performance: keyword prefilter, hoisted regexes, read-once cache,
  per-check emission cap with truthful counts, benchmark added.
  Excalidraw scan ~8.6s → ~3.4s on the build VM. Five-project
  results hold: ai-chatbot/Hono PASS 100, Excalidraw PASS WITH FIXES
  82 public, PocketBase 92 public, Dub FAIL on the XOR key.

- **Licence: Apache-2.0** (`LICENSE`, Copyright 2026 Anuj Kumar Tiwari
  (Ciago Technologies)); repositories are public on GitHub, GitLab, and
  Bitbucket. Contributions are inbound = outbound under the same
  licence.
- Root README rewritten in detail for public repositories: how
  production quality is measured and against which published references
  (domain-by-domain mapping to Google SRE/SWE, Microsoft SDL/SFI, Meta,
  Amazon ORR, Netflix Kayenta practices, with licence notes), conveyor
  model, trust rules, host self-improvement/self-healing, five-angle
  verification, download routes (`go install`, clone/build, release
  binaries on version tags, skills-only, browser pack), every `pqh`
  command with flags and exit codes, CI usage snippet, check catalogue,
  evidence, honest status, and roadmap.
- Go module renamed to
  `github.com/AnujTiwari-SRE/production-quality-harness` so
  `go install github.com/AnujTiwari-SRE/production-quality-harness/cmd/pqh@latest`
  works.
- Contribution infrastructure: `CONTRIBUTING.md` (check rules,
  seeded-fault requirement, anti-weakening rules), `CODE_OF_CONDUCT.md`,
  `SECURITY.md` (supported versions, private reporting), `SUPPORT.md`,
  GitHub issue templates (bug / false-positive / feature, blank issues
  off), PR template, `CODEOWNERS`, Dependabot (Actions + Go modules),
  GitLab issue/MR templates.
- GitHub workflows: CI job given the stable required-check name
  `test`; new tag-triggered release workflow (Linux/macOS/Windows ×
  amd64/arm64 binaries + SHA-256 checksums, self-gate before release);
  CodeQL analysis for Go.

## [0.2.0] — calibration

v0.1.0 was tested on five verified third-party projects (Excalidraw,
Vercel ai-chatbot, Hono, PocketBase, Dub). Only ai-chatbot passed; the
other four FAILed at score 0, dominated by false positives. This release
fixes the calibration without weakening the gate: every exclusion is
principled, documented in code, and covered by tests in both directions
(benign pattern no longer blocks; seeded real fault still fires).
Findings schema stays 1.0; gate/catalogue hash changed
(`116a4ba73b9a0699`).

- **SEC-001 secrets:** provider-format keys (AWS, GitHub, Slack, Stripe
  live, real private-key blocks) stay critical everywhere, including
  tests. Credential assignments in test/fixture/example/CI context, in
  code comments, or with dummy/placeholder values downgrade to info
  (visible and counted, never dropped). Public-by-design keys
  (publishable, anon, `NEXT_PUBLIC_`/`VITE_`, Algolia search keys),
  constant-name values (storage-key/type/prefix identifiers), generated
  or minified files, lockfiles, and base64 blobs no longer fire.
  A private-key header without key material (regex/comment) is not a leak.
- **SEC-002 env files:** committed env files are parsed; only
  secret-like keys with real-looking values (or embedded URL passwords
  for non-loopback hosts) block. Public-default env files are info.
  Env templates containing real-looking secrets block.
- **SEC-003 env documentation:** libraries/frameworks are exempt;
  nested monorepo `.env.example`, committed public defaults, or
  README/docs documentation downgrade to info.
- **SEC-005:** `.gitignore` missing `.env` is high only when a
  secret-bearing env file is already committed, else medium.
- **SEC-007 Supabase hint:** requires real usage (`@supabase/`
  dependency/import or project URL in code/config), not logo/guide
  mentions.
- **Scoring:** per-check deduction cap (40) so one noisy check cannot
  zero the score; distinct critical checks still can.
- **Profiles** verified to differ: medium-only trees pass with fixes at
  prototype/public and fail at paid; Excalidraw and PocketBase now pass
  with fixes at public and fail at paid on real mediums.
- **Before/after on the five projects (public/paid):** Excalidraw
  FAIL 0 → PASS WITH FIXES 92 / FAIL 92 (mediums); ai-chatbot PASS 100 →
  PASS 100; Hono FAIL 0 → PASS 100 (16 info); PocketBase FAIL 0 →
  PASS WITH FIXES 92 / FAIL 92 (mediums); Dub FAIL 0 → FAIL 75 (one
  hardcoded XOR key constant, intentionally public — suppression path).
- Anti-weakening verified: seeded AWS key in source, service-role key
  in client code, and `.env` with a real secret all still FAIL critical.

## [0.1.0] — foundation

First foundation release. What exists:

- Deterministic checker (`pqh check <path> [--profile prototype|public|paid]
  [--json]`, exit 0 PASS / 1 PASS WITH FIXES / 2 FAIL) with a first set
  of generic + JS/TS-aware checks and a versioned findings contract.
- Eight skills: `production-gate` (orchestrator), `verify-five-angles`,
  five domain skills (`security-privacy`, `reliability-ops`,
  `correctness-data`, `performance-cost`, `architecture-quality`), and
  `host-adaptation` (self-improve/self-heal around the host).
- Installers: `scripts/install.sh` and `scripts/install.ps1` for
  Claude Code, Codex, Gemini CLI, Cursor, Copilot, generic, and auto.
- Browser advisory pack (`adapters/browser/`) — advisory verdict only,
  never a PASS.
- Desktop MCP example configs (`adapters/desktop/`) — examples only.
- Learning/memory templates (`memory/`): host profile + lessons log.
- Docs: architecture, workflow, implementation plan, references.
- CI for GitHub Actions, GitLab CI, and Bitbucket Pipelines
  (gofmt, vet, build, test on Go 1.26).

What does **not** exist yet, honestly:

- No MCP server — the desktop tier is example configs pointing at a
  future `pqh mcp` placeholder.
- No automated learning loop — v0 ships the model and templates; the
  agent runs the loop by following the `host-adaptation` skill.
- No deep per-stack checks yet (backend/database depth is a later phase).
- No licence file in 0.1.0 itself — Apache-2.0 was added afterwards
  (see Unreleased).
