# Lessons log

One entry per failure or friction worth remembering, newest first.
Format per entry:

```
## YYYY-MM-DD — short title
- Failure: what happened, verbatim where possible
- Attribution: model | agent-tools | context | permissions | environment
- Adaptation: smallest change made in response
- Verified? yes (original failure no longer reproduces; evidence) / no
```

Rules: attribute before adapting; an adaptation counts as verified
only when the original failure no longer reproduces; prune stale or
unverified adaptations from `host-profile.json` instead of hoarding
them. Never record secrets, credentials, or user data here. Gate rules
never relax through this log — demoting a check needs measured
false-positive evidence + human approval + expiry (see
`skills/host-adaptation/SKILL.md`).

---

<!-- Example (delete when real entries exist):
## 2026-01-01 — Example entry
- Failure: agent claimed RLS was enabled after reading the schema, without probing
- Attribution: model
- Adaptation: security-privacy checklist now requires a two-account probe result
- Verified? yes — re-ran probe on the same project, cross-read correctly blocked
-->
