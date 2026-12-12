# Memory — learning loop templates

This folder holds the harness's memory model: how it self-improves and
self-heals around a specific host (agent / model / desktop app /
browser), user, and project. **Honest status:** v0 ships the model and
these templates; there is no automated learning system yet. The loop
below is run by the agent following `skills/host-adaptation/SKILL.md`.

## Files

- `host-profile.json` — template: host, model, capabilities, known
  weaknesses, adaptations, per-check not-useful feedback counts.
  Copy it per host/project and fill it in; read it at the start of a
  gate run, update it at the end.
- `lessons.md` — dated lesson log: date, failure, attribution,
  adaptation, verified?

## The loop

**Observe → attribute → adapt → verify → keep/prune.**

1. Observe the failure or friction; record it verbatim.
2. Attribute it: model / agent-tools / context / permissions /
   environment. The fix depends on the cause.
3. Adapt with the smallest change that addresses the cause (checklist
   step, scaffold, different tool path, earlier context load, probe).
4. Verify: re-run what failed. Unverified adaptations are labelled so.
5. Keep verified adaptations with date + evidence; prune stale ones.
   When host/model/project changes, re-verify what still holds.

## Privacy

- Local by default. Cross-user or cross-project learning is opt-in and
  anonymised only; one user's code, findings, or secrets never train
  another user's harness.
- Store capabilities and failure *classes*, not secrets, credentials,
  user data, or code excerpts beyond naming the failure.

## Anti-weakening (non-negotiable)

- Gate rules never silently relax. No lesson or adaptation may lower a
  severity, skip a check, or soften a verdict to make runs pass.
- Demoting a check requires measured false-positive evidence, human
  approval, and an expiry — recorded like a suppression in
  `.pqh/config.json` and counted in every report.
- "Not-useful" feedback tunes wording, ordering, and grouping only.
- Permissions stay enforced outside the model; adaptation never widens
  access or bypasses approval.
