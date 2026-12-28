package check

// `pqh init` (v0.4.0, habit fix): wire the gate into the path the
// user already takes — CI on every push/PR and a pre-push hook —
// so remembering to run it is no longer part of the workflow.
// Existing files are never overwritten; they are reported skipped.
// Idempotent: a second run writes nothing.
//
// Symlink safety (audit fix): like scripts/install.sh, init refuses
// to write through any symlinked component below the target root
// (.github, .github/workflows, .pqh, .git, .git/hooks) or onto a
// symlinked leaf. A hostile checkout must not be able to redirect
// init's writes outside the tree. The root itself may be a symlink
// the user chose; everything below it is checked component by
// component with Lstat, and directories are created one level at a
// time (never MkdirAll through an unchecked path).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: "1.26"
          cache: false
      - name: Install pqh
        run: go install github.com/AnujTiwari-SRE/production-quality-harness/cmd/pqh@v0.5.2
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

// ensureRealDirBelow creates base/rel one component at a time,
// refusing if any existing component is a symlink or a
// non-directory. rel is slash-separated. It returns a refusal
// reason (for per-file skip reporting) instead of an error when a
// component is unsafe; genuine I/O failures are errors.
func ensureRealDirBelow(base, rel string) (refusal string, err error) {
	cur := base
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		switch {
		case lerr == nil:
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Sprintf("refused: %s is a symlink; not writing through it", rel), nil
			}
			if !info.IsDir() {
				return fmt.Sprintf("refused: %s exists and is not a directory", rel), nil
			}
		case os.IsNotExist(lerr):
			if merr := os.Mkdir(cur, 0o755); merr != nil {
				if os.IsExist(merr) {
					// Lost a race: re-check what appeared.
					info, lerr = os.Lstat(cur)
					if lerr != nil {
						return "", lerr
					}
					if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
						return fmt.Sprintf("refused: %s is a symlink or not a directory; not writing through it", rel), nil
					}
					continue
				}
				return "", merr
			}
		default:
			return "", lerr
		}
	}
	return "", nil
}

// ensureRealDir creates dir (and any missing ancestors) refusing a
// symlinked or non-directory dir itself. Ancestors that already
// exist above the missing chain are the caller's chosen path (e.g.
// /tmp on macOS is a symlink) and are not second-guessed; every
// component this function creates is a fresh real directory, and
// dir itself is Lstat-checked when it already exists. Used for
// .pqh writes (baseline/feedback), where dir is the .pqh directory
// or an explicit baseline parent.
func ensureRealDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write through symlinked directory %s", dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", dir)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	// Collect the missing chain up to the first existing ancestor.
	var missing []string
	cur := dir
	for {
		if _, lerr := os.Lstat(cur); lerr == nil {
			break
		} else if !os.IsNotExist(lerr) {
			return lerr
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			return fmt.Errorf("cannot create directory %s", dir)
		}
		cur = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if merr := os.Mkdir(missing[i], 0o755); merr != nil {
			if !os.IsExist(merr) {
				return merr
			}
			// Appeared concurrently: it must be a real directory.
			info, lerr := os.Lstat(missing[i])
			if lerr != nil {
				return lerr
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("refusing to write through symlinked directory %s", missing[i])
			}
		}
	}
	return nil
}

// checkRegularLeaf Lstats path for a read/append target: a symlink
// or non-regular file (FIFO, device, socket, directory) is refused
// before any open, so a FIFO can never hang the process and a
// symlink is never followed. Missing is reported as os.IsNotExist.
func checkRegularLeaf(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to follow symlinked file %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file; refusing to open it", path)
	}
	return info, nil
}

// Init writes the gate wiring into root. It never overwrites an
// existing file and never writes through a symlinked component.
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
		dirRel := rel[:strings.LastIndex(rel, "/")]
		refusal, err := ensureRealDirBelow(abs, dirRel)
		if err != nil {
			return err
		}
		if refusal != "" {
			res.Skipped = append(res.Skipped, rel+" ("+refusal+")")
			return nil
		}
		full := filepath.Join(abs, filepath.FromSlash(rel))
		if li, lerr := os.Lstat(full); lerr == nil {
			if li.Mode()&os.ModeSymlink != 0 {
				res.Skipped = append(res.Skipped, rel+" (refused: existing file is a symlink; not writing through it)")
			} else {
				res.Skipped = append(res.Skipped, rel+" (already exists, not overwritten)")
			}
			return nil
		} else if !os.IsNotExist(lerr) {
			return lerr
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
	// .git must be a real directory: a symlinked .git (or a gitdir
	// file, as in worktrees/submodules) must not redirect the hook
	// write outside the tree.
	gitDir := filepath.Join(abs, ".git")
	gi, gerr := os.Lstat(gitDir)
	switch {
	case gerr == nil && gi.Mode()&os.ModeSymlink != 0:
		res.Skipped = append(res.Skipped, ".git/hooks/pre-push (refused: .git is a symlink; not writing through it)")
	case gerr == nil && gi.IsDir():
		if err := write(".git/hooks/pre-push", initPrePush, 0o755); err != nil {
			return nil, err
		}
	case gerr == nil:
		res.Skipped = append(res.Skipped, ".git/hooks/pre-push (.git is not a directory here; install the hook in the real git dir)")
	default:
		res.Skipped = append(res.Skipped, ".git/hooks/pre-push (no .git directory here)")
	}
	return res, nil
}
