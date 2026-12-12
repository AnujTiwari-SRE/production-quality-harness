<!--
Thanks for contributing. Keep the change small and focused, and fill
this in honestly — "not applicable" is a fine answer where true.
See CONTRIBUTING.md for the full rules.
-->

## What and why

<!-- The production risk or user problem, and what this change does. -->

## Evidence

<!-- Reproduction, report output (redacted), measurements, sources.
     For a new/changed check: the seeded fault it catches and the
     known-good case it stays quiet on. -->

## Checklist

- [ ] `gofmt -l .` prints nothing
- [ ] `go vet ./...` clean
- [ ] `go test ./...` green
- [ ] Self-gate PASS: `go build -o /tmp/pqh ./cmd/pqh && /tmp/pqh check . --profile paid` (binary outside the tree)
- [ ] New/changed blocking check has a seeded-fault test proving it
      fires, and stays quiet on the known-good fixture
- [ ] Findings carry evidence + reproduction + fix recipe + source
- [ ] No secret values printed anywhere (text or JSON), with a test
- [ ] No check demoted/removed without measured false-positive
      evidence + maintainer approval + expiry (anti-weakening rules)
- [ ] Docs/README/CHANGELOG updated for user-visible changes
- [ ] Honest status preserved: nothing example-only or not-built is
      described as shipped
- [ ] Contribution is mine to license under Apache-2.0
      (inbound = outbound)
