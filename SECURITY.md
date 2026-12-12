# Security Policy

Production Quality Harness is a gate other people trust before launch,
so a flaw in the gate is a security issue for its users, not just a bug.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |
| Older | No — upgrade first, then report if it persists |

The project is at v0.1.x foundation stage. Security fixes land on the
latest release line; there is no long-term-support branch yet.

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
redacted, exactly as the tool itself reports findings.

## What counts as a security issue here

- **Gate bypass:** a tree that should FAIL getting PASS — e.g. a
  suppression without reason/expiry being applied, an expired
  suppression still applying, a skipped check reported as passed, or a
  profile being lowered silently.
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
