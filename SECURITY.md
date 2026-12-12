# Security Policy

Production Quality Harness is a gate other people trust before launch,
so a flaw in the gate is a security issue for its users, not just a bug.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x | Yes |
| 0.2.x | No — unsupported; upgrade to 0.3.x first, then report if it persists |
| Older | No — upgrade first, then report if it persists |

Security fixes land on the latest release line (currently 0.3.x);
there is no long-term-support branch yet. Note that
`go install ...@latest` may lag or lead the latest tag — the version
printed by `pqh version` is the source of truth when reporting.

## How to report

Please report privately, not in a public issue:

- **GitHub:** use private vulnerability reporting / Security Advisories
  on https://github.com/AnujTiwari-SRE/production-quality-harness
  (Security tab → "Report a vulnerability").
- **GitLab:** open a confidential issue on
  https://gitlab.com/ciago-technologies-group/production-quality-harness
  and mark it confidential.

There is no security email address for this project; do not send
reports to addresses you find elsewhere. Conduct reports use the same
routes — see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Include, as far as you can: the affected version or commit, the host
(CLI agent / desktop / browser), a reproduction, and the impact. Never
include real secret values in a report — name the pattern and location,
redacted, exactly as the tool itself reports findings. The same rule
applies everywhere else a finding is discussed: never paste a real
secret into a suppression reason in `.pqh/config.json`, an issue, or a
pull/merge request. A secret pasted into a suppression reason is still
a leaked secret, now with a longer shelf life.

## What counts as a security issue here

- **Gate bypass:** a tree that should FAIL getting PASS — e.g. a
  suppression without reason/owner/path/expiry (or with an expiry more
  than 90 days out) being applied, an expired suppression still
  applying, a critical secret/auth check (`PQH-SEC-001`, `PQH-SEC-002`,
  `PQH-SEC-008`) being suppressed at the `paid` profile, a skipped
  check reported as passed, or a profile being lowered silently.
- **Secret leakage:** `pqh` printing a secret value in any report
  format (text or JSON), or skills instructing an agent to expose one.
- **Suppression abuse:** ways to hide findings from the verdict count
  or from the catalogue-hash stamp.
- **Installer harm:** `scripts/install.sh` / `install.ps1` deleting or
  overwriting user files outside their documented targets.
- **Supply chain:** anything that makes the released binary or the
  release workflow produce artefacts that do not match the source.
- Vulnerabilities in the checker itself (path traversal, code execution
  from a scanned tree, etc.). Scanning an untrusted tree must never
  execute it.

## Scope: git history is not scanned

`pqh` scans the **working tree only**. It does not scan git history,
so a secret that was committed and later deleted from the tree will
not be found by `pqh` — and must still be treated as leaked: **rotate
it** (deleting the commit is not enough), then rewrite history with a
dedicated tool (e.g. `git filter-repo`) if the repository is shared.
History rewriting is a separate, deliberate operation; `pqh` will
never do it for you, and a clean `pqh` run says nothing about what
history contains.

Ordinary false positives and false negatives in check coverage are
valuable feedback but usually belong in a public false-positive issue
(see [SUPPORT.md](SUPPORT.md)) — unless the false negative is a
reliable gate bypass, in which case report it privately first.

## Response expectations

This is a small project maintained on a best-effort basis. There is no
SLA and no guaranteed response time, and this policy will not invent
one. What you can expect: reports are read, confirmed issues get a fix
or a documented mitigation, and credit is given in the changelog unless
you ask otherwise.

## Disclosure

Please give the maintainer a reasonable chance to fix before public
disclosure. Once a fix is released, the issue, its cause, and the
seeded-fault test that now guards it are documented openly — every
failure becomes a check, including ours.
