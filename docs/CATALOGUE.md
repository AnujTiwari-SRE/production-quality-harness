# Commands, profiles, and check catalogue

Moved verbatim from the README (Phase 4 trim). Live list: `pqh catalogue`. Back to [README](../README.md).

### Commands

Every command the binary has. There are no hidden subcommands; `pqh
help` prints the same list.

| Command | What it does |
|---|---|
| `pqh check <path> [--profile prototype\|public\|paid] [--json] [--quiet] [--baseline[=<path>]] [--write-baseline] [--no-baseline] [--audit-deps]` | Run the deterministic gate on a tree (path defaults to `.`, profile defaults to `public`; `.pqh/config.json` may only raise strictness, never lower it — CI should pass `--profile` explicitly). `--profile=<name>` also works. `--quiet` shows only blocking findings plus a hidden-count summary (JSON and verdict unchanged). `--write-baseline` records current findings in `.pqh/baseline.json` (line-content hashes, never secret values); later runs auto-detect it and block only on **new** findings — the ratchet for existing projects. Baselined findings stay listed and counted, cap the score at 94, baselined critical/high prevents a clean PASS, and critical secret/auth checks never baseline away at `paid`. Baseline is a ratchet, not forgiveness. `--audit-deps` is the only network path in `check`: it queries OSV.dev for known CVEs in `package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`/`go.mod`/`requirements.txt`/`uv.lock`/`poetry.lock` (off by default; offline/unreachable/rate-limited is UNKNOWN, never a silent pass). |
| `pqh init [path]` | Wire the gate into the path you already take: writes `.github/workflows/production-gate.yml` (SHA-pinned actions, fails only on FAIL), `.git/hooks/pre-push` (blocks only on FAIL, never on PASS WITH FIXES; no-op if `pqh` is not installed), and `.pqh/config.json`. Never overwrites existing files — reports them skipped. Idempotent. |
| `pqh probe --url <staging-url> [--supabase-url <url> --anon-key <key>] [--profile …] [--json]` | Live staging probe: health status/latency, missing security headers, and — with a Supabase anon key — unauthenticated table reads, upgrading the `PQH-SEC-007` RLS hint to verified evidence (`PQH-SEC-012`). The key is never printed; unreachable targets are UNKNOWN. |
| `pqh mcp` | MCP server over stdio (newline-delimited JSON-RPC 2.0) for desktop hosts: tools `pqh_check` (path/profile/quiet/baseline → JSON report + verdict + exit code; FAIL is a result, not a tool error), `pqh_init`, `pqh_catalogue`. No network, no shelling out; stdout is protocol only. Configs in `adapters/desktop/`. |
| `pqh mcp --print-config [claude\|cursor\|vscode]` | Print a ready-to-paste MCP config snippet with the running binary's absolute path filled in (no arg = claude shape; VS Code uses the `servers` key). Pure JSON to stdout, paste instruction to stderr; writes nothing — your IDE config is never modified. Unknown host is a usage error (exit 2). |
| `pqh feedback --check <ID> --useful\|--not-useful [--reason "..."] [--path <dir>]` | Record usefulness feedback on a check, appended to `.pqh/feedback.jsonl` (timestamp, check, reason, gate version, catalogue hash). Unknown IDs error; reasons capped at 500 chars and secret-like strings are rejected with nothing written. Append-only. |
| `pqh stats [--path <dir>] [--json]` | Per-check useful/not-useful rates from `.pqh/feedback.jsonl` (missing file = zero report; malformed lines counted as skipped). Tricorder thresholds with a ≥10-sample guard: ≥10% not-useful = probation, >25% = human review required. Stats never auto-demote a check — demotion needs measured false positives, human approval, and an expiry. |
| `pqh catalogue` | List every check with domain and severity, plus the gate version and catalogue hash stamped on verdicts. |
| `pqh hosts` | Supported hosts (CLI agents, desktop, browser) and where skills install for each. |
| `pqh version` (also `--version`, `-v`) | Print tool and findings-schema versions. |
| `pqh help` (also `--help`, `-h`) | Print usage. |

Exit codes are the contract, for humans and CI alike: **0** PASS,
**1** PASS WITH FIXES, **2** FAIL (also usage/runtime errors, which
print to stderr with no report on stdout, so the two are
distinguishable). Profiles, verdicts, and suppressions are detailed
under [Profiles, verdicts, exit codes,
suppressions(CATALOGUE.md#profiles-verdicts-exit-codes-suppressions).

### Run the gate

```bash
./pqh check /path/to/your/app                 # public profile (default)
./pqh check /path/to/your/app --profile paid  # stricter: medium blocks
./pqh check /path/to/your/app --json          # machine-readable report
./pqh check /path/to/your/app --quiet         # blocking findings only
./pqh init /path/to/your/app                  # CI + pre-push hook wiring
./pqh check /path/to/your/app --write-baseline  # ratchet legacy findings
./pqh check /path/to/your/app --audit-deps      # opt-in OSV CVE audit (network)
./pqh probe --url https://staging.example.com   # live health/headers probe
./pqh hosts                                   # supported hosts + install targets
./pqh catalogue                               # every check, severity, gate hash
```

Real output on this repository itself, at the strictest profile:

```text
$ ./pqh check . --profile paid
Production gate: PASS  (profile: paid, score: 100/100, 199 files scanned)
Gate version 0.5.2, catalogue dd96371ee3df3bf9, suppressions: 0, unknowns: 0

[security-privacy]
  INFO     PQH-SEC-001 Credential assignment in test/fixture context (downgraded, not blocking)
           evidence: internal/check/calibration_test.go:113 matches hardcoded credential assignment pattern (value redacted)
           ...
```

Info findings on our own tests' dummy credential assignments and
testdata IaC fixtures — visible and counted, not blocking, exactly
as designed. Real output on the
deliberately broken fixture (`testdata/badapp`,
trimmed — the full report lists every finding with evidence, fix, and
source):

```text
$ ./pqh check testdata/badapp --profile public
Production gate: FAIL  (profile: public, score: 39/100, 2 files scanned)
Gate version 0.5.2, catalogue dd96371ee3df3bf9, suppressions: 0, unknowns: 0

[security-privacy]
  CRITICAL PQH-SEC-001 Possible committed secret (hardcoded credential assignment)
           evidence: src/index.js:2 matches hardcoded credential assignment pattern (value redacted)
           fix: Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager.
           source: Microsoft SDL / Engineering Playbook: credential scanning
  INFO     PQH-SEC-002 Committed env file with public defaults only (not blocking)
           evidence: .env is present but contains no secret-like keys with real-looking values
           ...

[correctness-data]
  HIGH     PQH-COR-002 Test script is the npm placeholder
           evidence: package.json scripts.test reports no test specified
           fix: Wire a real test command; a placeholder that always fails trains everyone to ignore red.
           source: Software Engineering at Google: testing
```

And the known-good fixture:

```text
$ ./pqh check testdata/goodapp --profile paid
Production gate: PASS  (profile: paid, score: 100/100, 8 files scanned)
Gate version 0.5.2, catalogue dd96371ee3df3bf9, suppressions: 0, unknowns: 0
No findings. Deterministic checks passed; run the five-angle verification before shipping.
```

Note what the last line says: deterministic checks passing is necessary,
not sufficient. The five-angle verification still runs before shipping.


### In CI

The exit code is the CI contract, so the gate does not depend on one
laptop or one agent session:

```bash
./pqh check . --profile public   # exit 0 PASS, 1 PASS WITH FIXES, 2 FAIL
```

GitHub Actions example — gate your own repository on every push and
pull request (FAIL blocks; PASS WITH FIXES is visible but non-blocking
because the step only fails on exit 2 — tighten to `test $? -eq 0` if
you want warnings to block too):

```yaml
name: Production gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.26"
      - name: Install pqh
        run: go install github.com/AnujTiwari-SRE/production-quality-harness/cmd/pqh@latest
      - name: Run the production gate
        run: |
          code=0
          pqh check . --profile public || code=$?
          if [ "$code" -eq 2 ]; then exit 1; fi
```

Or let the tool wire it: `pqh init` writes that workflow (SHA-pinned),
a pre-push hook, and `.pqh/config.json`, never overwriting existing
files. Inside an agent, the production-gate skill auto-triggers on
deploy/launch/ship/publish/release/go-live: the gate runs **before**
deploy help, a FAIL blocks it, and shipping past a FAIL needs the
user's explicit, recorded override.

The same exit-code contract works unchanged in GitLab CI and Bitbucket
Pipelines. This repository's own CI (GitHub Actions, GitLab CI,
Bitbucket Pipelines) runs gofmt, vet, build, and tests on Go 1.26;
GitHub additionally runs CodeQL analysis and Dependabot updates for
Actions and Go modules.

---

## Profiles, verdicts, exit codes, suppressions

Strictness follows exposure, not enthusiasm:

| Profile | Exposure | Blocks on | UNKNOWN |
|---|---|---|---|
| `prototype` | No real users or data | Critical | Downgrades to PASS WITH FIXES |
| `public` (default) | Real users, free | Critical, high | Downgrades to PASS WITH FIXES |
| `paid` | Payments, contracts, sensitive data | Critical, high, medium | Blocks (FAIL) |

Verdicts:

- `PASS` (exit 0) — no blocking findings, no active suppressions, no
  UNKNOWNs. Info findings do not downgrade PASS; they are visible,
  counted, and non-blocking by design.
- `PASS WITH FIXES` (exit 1) — nothing blocks at this profile, but
  non-blocking findings, active suppressions, or UNKNOWNs remain.
- `FAIL` (exit 2) — at least one blocking finding, or an UNKNOWN at paid
  profile. (Exit 2 is also used for usage/runtime errors, distinguishable
  by the absence of a report on stdout.)
- `ADVISORY` — browser hosts only. Not a verdict on the product; a
  statement that nothing was verified.

The 0–100 score is a summary signal only. The verdict, not the score,
decides the gate. Formula (v0.5.0): each finding deducts by severity
(critical 25, high 10, medium 4, low 1, info 0), but the total deduction
from any single check is capped at 40 — one noisy check firing 89 times
cannot zero the score on its own, while four distinct critical checks
still can. Caps keep the score honest: UNKNOWNs cap it at 89, active
suppressions and an active baseline at 94, and a FAIL verdict at 74 — a FAIL never displays
100. There is no coverage-percentage gate.

Project config lives in `.pqh/config.json`, reviewed like code. It may
raise the profile (never lower it below the public floor — the audited
tree does not choose an easier gate; the report states the profile
source) and records suppressions. Every suppression needs a reason, an
owner, and an expiry at most 90 days out. Never paste a secret value
into a suppression reason:

```json
{
  "profile": "public",
  "suppressions": [
    {
      "id": "PQH-COR-003",
      "reason": "throwaway spike, deleted after demo",
      "owner": "anuj",
      "expires": "2027-01-15"
    }
  ]
}
```

Rules enforced by the engine, not by convention: a suppression without
reason, owner, or a valid expiry ≤90 days out is not applied and is
itself reported (`PQH-CONFIG-002`), as are unknown check IDs and
suppressions matching no finding; `path` is a prefix match against the
finding's file path, never a substring; critical secret/auth checks
(`PQH-SEC-001/002/008`) cannot be suppressed at the paid profile at
all, and suppressing any critical check elsewhere requires a path.
Expired suppressions stop applying and the finding returns at full
severity; active suppressions are counted and downgrade a clean PASS to
PASS WITH FIXES. Unknown config fields are rejected.

---

## Check catalogue (v0)

46 deterministic checks in gate 0.5.2 (catalogue hash
`dd96371ee3df3bf9`, which also covers a detection-logic version — bumped whenever detection behaviour changes, so a PASS cannot silently change meaning; the hash proves which catalogue+logic ran, not that the binary is unmodified). Catalogue severities are ceilings: calibration may emit below them (info in test context), never above. Run `./pqh catalogue` for the live list — it is the
source of truth, and any change to it changes the hash stamped on every
verdict.

**Security & privacy** — `PQH-SEC-001` possible committed secret
(critical; one narrow exception — a provider-format token in
test/fixture context whose value itself contains a dummy sequence
marker, `1234` or `abcd`, is info, visible and counted, because
provider tokens are randomly generated and cannot be crafted to
contain a marker: chance a random alphanumeric token contains a
specific 4-char sequence is ~(1/62)^4 ≈ 1.7e-7 per position, ≈7e-6
over ~40 positions, per marker. Markerless tokens in tests, marker
tokens in production code, and anything in shipping trees
`dist/`/`build/`/`.next/` stay critical; a marker elsewhere on the
line never counts) · `PQH-SEC-002` committed env file contains secret-like values (critical; public-default env files are info) ·
`PQH-SEC-003` app reads env vars but does not document them (medium; libraries exempt) ·
`PQH-SEC-004` no `.gitignore` (medium) · `PQH-SEC-005` `.gitignore` does
not cover `.env` files (high) · `PQH-SEC-006` Dockerfile never drops root
(medium) · `PQH-SEC-007` Supabase used, no RLS evidence in repo — a
labelled hint, not proof, because a static scan cannot see dashboard
state (high) · `PQH-SEC-008` service-role/privileged key referenced in
client code, including via public env vars that ship to the browser
(critical) · `PQH-SEC-009` heuristic: mutation route (Next.js
`app/api`, Express/Fastify, FastAPI/Flask) writes to the DB with no
auth guard recognized in the file — warn-first, labelled heuristic,
medium max until calibrated; webhook/health/public/auth-callback
paths excluded · `PQH-SEC-010` heuristic: payment webhook handler
parses the body without signature verification (high) ·
`PQH-SEC-011` sensitive secret assigned to a public client env var
(`NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` with SERVICE_ROLE/SECRET/
PRIVATE/TOKEN in the name) in source or built bundles
(`dist/`/`build/`/`.next/` provider-scanned; anon/publishable keys
exempt; critical, redacted) · `PQH-SEC-012` live probe findings
(staging health/headers; Supabase table readable with the anon key
is critical verified RLS evidence).

**Correctness & data** — `PQH-COR-001` `package.json` does not parse
(critical) · `PQH-COR-002` test script is the npm placeholder (high) ·
`PQH-COR-003` no tests found (high).

**Reliability & ops** — `PQH-REL-001` no dependency lockfile (high) ·
`PQH-REL-002` unpinned dependency version (medium) · `PQH-REL-003`
`go.mod` has no go version directive (low) · `PQH-REL-004` no CI
configuration (medium) · `PQH-REL-005` Dockerfile has no HEALTHCHECK
(low) · `PQH-REL-006` base image floats on `:latest` (medium) ·
`PQH-REL-007` dependency has known vulnerabilities per OSV.dev —
opt-in via `--audit-deps` only (high; critical only on parseable
CVSS ≥ 9; audit failure is UNKNOWN).

**Architecture & code quality** — `PQH-ARC-001` README nearly empty (low)
· `PQH-ARC-002` no README (medium) · `PQH-ARC-003` `.gitignore` does not
cover `node_modules` (medium) · `PQH-ARC-004` high TODO/FIXME density
(info) · `PQH-CONFIG-001` project config unreadable (medium) ·
`PQH-CONFIG-002` suppression invalid or expired (medium) · `PQH-SCAN-001` part of the tree could not be scanned — binary text-like file, symlink, non-regular or unreadable file (UNKNOWN; blocks at paid). UTF-16 LE/BE BOM text (e.g. Windows-generated `types_db.ts`) is decoded in memory and scanned normally; binary wearing a BOM stays UNKNOWN. Skipped directories (`.git`, `node_modules`, …) are listed in every report; `dist/`, `build/`, `.next/`, and nested `testdata/` still get a provider-pattern + public-env bundle scan; known-safe binary assets are counted as unscanned. Git history is out of scope: the scan covers the working tree only, so a secret committed and later removed still needs rotation (see SECURITY.md).

**Performance & cost** — `PQH-PERF-001` very large file in the tree
(medium).

**Infrastructure as code** — Terraform: `PQH-IAC-001` public exposure
(S3 public ACL, security group 0.0.0.0/0 to admin/all ports, RDS
publicly accessible; critical) · `PQH-IAC-002` IAM Action * on
Resource * (critical) · `PQH-IAC-003` committed `.tfstate` or
hardcoded credential (critical) · `PQH-IAC-004` unencrypted
RDS/EBS storage (high) · `PQH-IAC-005` no Terraform/provider version
pinning (medium). Ansible: `PQH-IAC-006` curl|sh, mode 0777, or
host-key checking off (high; variable interpolation into shell is
medium) · `PQH-IAC-007` secret task without `no_log` (high) or
security task with `ignore_errors` (medium) · `PQH-IAC-008`
plain-text password in vars (critical). Docker: `PQH-IAC-009`
curl|sh or remote `ADD` without checksum (high) · `PQH-IAC-010`
plain-text secret in Docker/compose environment (critical) ·
`PQH-IAC-011` `COPY .` with no `.dockerignore` (medium) ·
`PQH-IAC-012` unpinned apt packages (info only). Compose:
`PQH-IAC-013` privileged / docker.sock / host-root mount (critical)
· `PQH-IAC-014` host networking, public admin/database port, or
SYS_ADMIN/ALL capability (high) · `PQH-IAC-015` image floats on
`:latest` (medium) · `PQH-IAC-016` no restart policy (low).
References: CIS Benchmarks and vendor docs, paraphrased. Fixtures:
`testdata/iac-bad` must FAIL with these IDs; `testdata/iac-good`
must PASS clean at paid.

This catalogue is generic plus JS/TS/Python-framework-aware and
deliberately shallow compared to the roadmap. Phase 1 of the v0.5.0
upgrade landed framework heuristics (warn-first), bundle secret
scanning, the opt-in OSV audit, and the live probe; authz matrix
tests, migration lint, and perf budgets remain phased in
[docs/IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md), warn-first,
earning blocking status with measured precision.

---

