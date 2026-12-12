# Support

## Where to ask

- **Bugs, questions, feature requests:** open an issue on GitHub
  (https://github.com/AnujTiwari-SRE/production-quality-harness/issues)
  or GitLab
  (https://gitlab.com/ciago-technologies-group/production-quality-harness/-/issues).
  GitHub is the primary tracker; mirrors exist so the code is never
  hostage to one platform.
- **Security issues:** privately, per [SECURITY.md](SECURITY.md).
  Never in a public issue.

This is a small project; support is best-effort and there is no SLA.

## False positives are first-class feedback

The fastest way to improve this harness is to report a finding that
fired wrongly. Use the false-positive issue template and include:

- the check id (e.g. `PQH-SEC-001`) and profile (`prototype`,
  `public`, `paid`),
- the evidence line the tool produced (redacted — never paste a real
  secret value),
- why it is wrong in your case, and what the code actually does.

Checks are tracked by not-useful rate: ≥10% puts a check on probation,
above 25% it is disabled or reworked. Your report is the measurement.

## Before opening an issue

1. Run `./pqh version` and `./pqh catalogue` — include the gate version
   and catalogue hash in your report so the exact check set is known.
2. Try the smallest reproduction you can: the `testdata/` fixtures show
   the expected FAIL/PASS shapes.
3. Check [docs/WORKFLOW.md](docs/WORKFLOW.md) for host/profile
   behaviour, and the README's honest-status section for what is
   example-only or not built yet (MCP server, automated learning loop,
   deep per-stack probes).

## Contributing instead

See [CONTRIBUTING.md](CONTRIBUTING.md) — especially the check rules:
seeded-fault test required, evidence + reproduction + fix recipe, and
the anti-weakening rules.
