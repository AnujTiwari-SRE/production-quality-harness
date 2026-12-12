# Contributing to Production Quality Harness

Thanks for helping. This project is a production gate: deterministic
checks decide PASS / PASS WITH FIXES / FAIL, and the model explains and
fixes. Contributions are judged by the same standard the harness applies
to everyone else — evidence first, honest status, no invented claims.

## The most valuable contribution

**False-positive ("not-useful") reports.** A finding that fired wrongly,
with the check id, the evidence it produced, and why it is wrong in your
case. That is the Tricorder discipline this project runs on: checks at
≥10% not-useful go on probation, above 25% they are disabled or
reworked. Use the false-positive issue template — it feeds the
not-useful tracking directly.

Also welcome: failure classes the catalogue misses (especially real
vibe-coded production incidents, anonymised), host install reports
(agent name/version, where skills landed, what broke), and
`install.ps1` results from a real Windows machine.

## Development setup

- Go 1.26 (the version in `go.mod` and CI). The engine is standard
  library only — keep it that way unless there is a strong, discussed
  reason. No dependency supply chain is a feature.
- Clone from any mirror:
  - https://github.com/AnujTiwari-SRE/production-quality-harness
  - https://gitlab.com/ciago-technologies-group/production-quality-harness
  - https://bitbucket.org/anujtiwari-sre/production-quality-harness

```bash
git clone https://github.com/AnujTiwari-SRE/production-quality-harness.git
cd production-quality-harness
go build -o pqh ./cmd/pqh
./pqh version
```

## Before you claim done

All four, every time — CI runs the same checks:

```bash
gofmt -l .          # must print nothing
go vet ./...
go test ./...
./pqh check . --profile paid   # self-gate must PASS
```

The self-gate is not ceremonial. If your change makes this repository
fail its own gate, fix the change or document the finding honestly —
never suppress your way to green without a reason and an expiry in
`.pqh/config.json`, reviewed like code.

## Contributing a check

A check is a claim about production risk. To add or change one:

1. **Evidence or it doesn't count.** Every finding carries evidence
   (file:line, failing test, reproduced failure, measurement), a
   one-command reproduction, and a fix recipe. A finding a user cannot
   understand or act on is advisory at best.
2. **Seeded-fault test required.** Every blocking check ships with a
   test (or fixture) that plants the fault and proves the check fires,
   plus proof it stays quiet on the known-good fixture. See
   `internal/check/seeded_test.go` and `testdata/`.
3. **Only launch-blocking risks block.** Style and preference findings
   are warnings or info. If everything blocks, users bypass the gate
   and nothing is protected.
4. **Measure noise before blocking.** A new check starts advisory or
   warning-level until its false-positive rate is understood. Report
   what you ran it against.
5. **Cite the standard.** Each check names the published practice it
   measures against (Google SRE, Microsoft SDL, Amazon ORR, …) in its
   `source` field. Paraphrase practices with citations — never copy
   book, checklist, or blog text into this repo. See
   [docs/REFERENCES.md](docs/REFERENCES.md) for licence rules.
6. **Secret values are never printed.** Name the pattern and location,
   redacted. A test must prove the value does not appear in the report.

## Anti-weakening rules (non-negotiable)

Learning must be monotonic: the gate never silently relaxes.

- A failure becomes a new check or probe with a seeded-fault regression
  test, so the same failure cannot recur unnoticed.
- A check may be demoted (blocking → warning → removed) only with
  **measured** false-positive evidence, maintainer approval, and an
  expiry/review date. The agent or model that failed a check never
  demotes it.
- Suppressions are per-finding, need a reason and an expiry, are counted
  in every report, and downgrade a clean PASS. Suppress-forever is not
  a contribution.
- A skipped check is UNKNOWN, never PASS. UNKNOWN blocks at the paid
  profile.
- Deterministic checks decide the gate. Model-only findings are capped,
  never upgraded. No PASS on model output alone; browser hosts are
  advisory only.

## Contributing skills and docs

- Skills live in `skills/<name>/SKILL.md` with `name` + `description`
  frontmatter. Keep procedures real and host-honest: state what the
  deterministic engine covers versus what the agent must probe, and
  label browser-mode weakness instead of hiding it.
- Docs must keep honest status: shipped, example-only, and not-built
  are labelled as such. No invented benchmarks, users, or safety
  proofs. PASS is a bounded claim; write it that way.
- Reference material is paraphrased with citations and licence notes,
  per [docs/REFERENCES.md](docs/REFERENCES.md).

## Commits and pull/merge requests

- Small, focused changes. One concern per PR/MR.
- Explain the production risk or user problem, the evidence, and how
  you verified (commands run, fixtures, self-gate result).
- Update `CHANGELOG.md` under **Unreleased** for user-visible changes.
- CI must be green: gofmt, vet, build, test. The required GitHub check
  is named `test`.
- The PR template checklist is the contract; fill it in honestly,
  including "not applicable" where true.

## Licence of contributions

This project is licensed under the Apache License 2.0 (see
[LICENSE](LICENSE)). By contributing, you agree your contribution is
licensed under the same terms (inbound = outbound), per section 5 of
the licence. Only contribute material you have the right to license.

## Conduct and security

- Behaviour: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Security reports: [SECURITY.md](SECURITY.md) — privately, please.
- Questions and false positives: [SUPPORT.md](SUPPORT.md).
