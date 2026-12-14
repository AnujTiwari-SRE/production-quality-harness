package check

// `pqh init` (v0.4.0, habit fix): wire the gate into the path the
// user already takes — CI on every push/PR and a pre-push hook —
// so remembering to run it is no longer part of the workflow.
// Existing files are never overwritten; they are reported skipped.
// Idempotent: a second run writes nothing.

import (
	"fmt"
	"os"
	"path/filepath"
)

// InitResult lists what init wrote and what it skipped.
type InitResult struct {
	Written []string
	Skipped []string
}

// Actions are SHA-pinned, matching this repo's own ci.yml pins.
const initWorkflow = `name: Production gate

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  production-gate:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      # Actions are SHA-pinned (supply-chain); comments name the tag.
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5
        with:
          go-version: "1.26"
          cache: false
      - name: Install pqh
        run: go install github.com/AnujTiwari-SRE/production-quality-harness/cmd/pqh@v0.5.1
      - name: Production gate
        # Fails only on FAIL (exit 2). PASS WITH FIXES (exit 1)
        # is reported but does not block the pipeline.
        run: |
          set +e
          "$(go env GOPATH)/bin/pqh" check . --profile public
          code=$?
          if [ "$code" -eq 2 ]; then
            echo "Production gate: FAIL — fix blocking findings before shipping."
            exit 1
          fi
          exit 0
`

const initPrePush = `#!/bin/sh
# Production gate pre-push hook (written by pqh init).
# Blocks the push only on FAIL (exit 2); PASS WITH FIXES never blocks.
# If pqh is not installed, the hook is a no-op — CI still gates.
if command -v pqh >/dev/null 2>&1; then
  pqh check . --quiet
  code=$?
  if [ "$code" -eq 2 ]; then
    echo "Production gate: FAIL — push blocked. Fix blocking findings, or bypass once with git push --no-verify (record why)." >&2
    exit 1
  fi
fi
exit 0
`

const initConfig = `{
  "profile": "public",
  "suppressions": []
}
`

// Init writes the gate wiring into root. It never overwrites an
// existing file.
func Init(root string) (*InitResult, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	res := &InitResult{}
	write := func(rel, content string, perm os.FileMode) error {
		full := filepath.Join(abs, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if os.IsExist(err) {
			res.Skipped = append(res.Skipped, rel+" (already exists, not overwritten)")
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := f.WriteString(content); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		// OpenFile perm is masked by umask; make the hook executable.
		if perm&0o111 != 0 {
			if err := os.Chmod(full, perm); err != nil {
				return err
			}
		}
		res.Written = append(res.Written, rel)
		return nil
	}
	if err := write(".github/workflows/production-gate.yml", initWorkflow, 0o644); err != nil {
		return nil, err
	}
	if err := write(".pqh/config.json", initConfig, 0o644); err != nil {
		return nil, err
	}
	gitDir := filepath.Join(abs, ".git")
	if gi, err := os.Stat(gitDir); err == nil && gi.IsDir() {
		if err := write(".git/hooks/pre-push", initPrePush, 0o755); err != nil {
			return nil, err
		}
	} else {
		res.Skipped = append(res.Skipped, ".git/hooks/pre-push (no .git directory here)")
	}
	return res, nil
}
