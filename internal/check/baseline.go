package check

// Baseline mode (v0.4.0): the ratchet for existing projects.
// `pqh check --write-baseline` records current findings in
// .pqh/baseline.json as {id, path, hash, count} — hash of the
// offending line's content, never a secret value. Later runs
// auto-detect the file (or take --baseline) and block only on NEW
// findings.
//
// Anti-weakening rules, same spirit as suppressions:
//   - baselined findings stay listed (original severity), counted,
//     cap the score at 94, and any baselined critical/high prevents
//     a clean PASS (PASS WITH FIXES at best);
//   - critical secret/auth checks (SEC-001/002/008) are never
//     baselined at the paid profile — a pre-existing leaked secret
//     blocks until rotated, baseline or not;
//   - an unreadable/invalid baseline file is a CONFIG finding and
//     is not applied (fail closed);
//   - if the offending line changes, its hash changes and the
//     finding is new again;
//   - the baseline expires: write-baseline stamps created+expires
//     (90 days, like suppressions); an expired, undated, or
//     over-long baseline is invalid and not applied;
//   - duplicates are counted: an entry with count N ratchets at
//     most N identical findings; extra copies stay blocking;
//   - findings with no line number bind to the whole file content
//     hash, so editing the file makes them new again;
//   - stale entries (matching nothing) are reported as a medium
//     CONFIG finding (blocks paid, PASS WITH FIXES at public),
//     never silently kept;
//   - writes/reads refuse symlinked .pqh/leaf and non-regular
//     files (FIFO/device), so a hostile tree cannot redirect or
//     hang the gate.
// Baseline is a ratchet, not forgiveness: the debt is named in
// every report until it is fixed and the baseline shrinks.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// Options controls optional Run behaviour.
type Options struct {
	// BaselinePath: explicit baseline file. Empty means auto-detect
	// .pqh/baseline.json under the target.
	BaselinePath string
	// NoBaseline disables auto-detection.
	NoBaseline bool
	// WriteBaseline records current findings to the baseline file
	// (BaselinePath or the default) and applies it this run.
	WriteBaseline bool
	// AuditDeps enables the opt-in OSV dependency CVE audit
	// (--audit-deps). Off by default: pqh check makes zero network
	// calls without it.
	AuditDeps bool
	// OSVEndpoint overrides the OSV querybatch URL (tests).
	OSVEndpoint string
	// AuditTimeout bounds the OSV query (default 10s).
	AuditTimeout time.Duration
	// HTTPClient injects a client for the audit (tests).
	HTTPClient *http.Client
}

// BaselineEntry is one recorded pre-existing finding. Count is how
// many identical findings (same id/path/hash) the entry ratchets;
// extra copies beyond Count stay blocking.
type BaselineEntry struct {
	ID    string `json:"id"`
	Path  string `json:"path"`
	Hash  string `json:"hash"`
	Count int    `json:"count"`
}

type baselineFile struct {
	Version int             `json:"version"`
	Created string          `json:"created"`
	Expires string          `json:"expires"`
	Entries []BaselineEntry `json:"entries"`
}

// baselineMaxAge bounds a baseline's lifetime, matching the
// suppression cap: debt is re-approved deliberately, not forever.
const baselineMaxAge = 90 * 24 * time.Hour

func defaultBaselinePath(root string) string {
	return filepath.Join(root, ".pqh", "baseline.json")
}

// baselineHasher hashes findings, caching split lines and whole
// file content hashes per path so N findings in one file cost one
// split, not N (the scanner already caches file content).
type baselineHasher struct {
	s           *scanner
	lines       map[string][]string
	contentHash map[string]string
	readable    map[string]bool
}

func newBaselineHasher(s *scanner) *baselineHasher {
	return &baselineHasher{
		s:           s,
		lines:       map[string][]string{},
		contentHash: map[string]string{},
		readable:    map[string]bool{},
	}
}

func (h *baselineHasher) fileLines(path string) ([]string, bool) {
	if lines, ok := h.lines[path]; ok {
		return lines, h.readable[path]
	}
	content, ok := h.s.read(path)
	h.readable[path] = ok
	if !ok {
		h.lines[path] = nil
		return nil, false
	}
	lines := strings.Split(content, "\n")
	h.lines[path] = lines
	sum := sha256.Sum256([]byte(content))
	h.contentHash[path] = hex.EncodeToString(sum[:])
	return lines, true
}

// hash binds a finding to what it was recorded against: the
// offending line's content when the finding names a file:line,
// else the finding title plus the whole file content hash (so a
// no-line finding cannot ratchet a changed file), else the title
// for project-level findings. Content is hashed, never stored, so
// a baselined secret line leaks nothing.
func (h *baselineHasher) hash(f finding.Finding) string {
	material := f.Title
	if f.Path != "" {
		lines, ok := h.fileLines(f.Path)
		bound := false
		if ok {
			// Derive the line from the evidence prefix
			// f.Path+":"+digits, never the first :digits in the
			// evidence: a filename containing ":123" must not
			// bind the hash to line 123.
			if rest, found := strings.CutPrefix(f.Evidence, f.Path+":"); found {
				digits := rest
				for i, r := range rest {
					if r < '0' || r > '9' {
						digits = rest[:i]
						break
					}
				}
				if n, err := strconv.Atoi(digits); err == nil && digits != "" && n >= 1 && n <= len(lines) {
					material = strings.TrimSpace(lines[n-1])
					bound = true
				}
			}
			if !bound {
				// No usable line: bind to the whole file.
				material = f.Title + "\x00file:" + h.contentHash[f.Path]
			}
		} else {
			material = f.Title + "\x00path:" + f.Path
		}
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])[:16]
}

func (s *scanner) findingHash(f finding.Finding) string {
	return newBaselineHasher(s).hash(f)
}

func (s *scanner) baselineEntries(findings []finding.Finding) []BaselineEntry {
	hasher := newBaselineHasher(s)
	byKey := map[string]int{}
	var entries []BaselineEntry
	for _, f := range findings {
		if f.ID == "PQH-CONFIG-001" || f.ID == "PQH-CONFIG-002" {
			continue // config problems are never baselined away
		}
		e := BaselineEntry{ID: f.ID, Path: f.Path, Hash: hasher.hash(f), Count: 1}
		key := e.ID + "|" + e.Path + "|" + e.Hash
		if idx, ok := byKey[key]; ok {
			entries[idx].Count++
			continue
		}
		byKey[key] = len(entries)
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ID != entries[j].ID {
			return entries[i].ID < entries[j].ID
		}
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Hash < entries[j].Hash
	})
	if entries == nil {
		entries = []BaselineEntry{}
	}
	return entries
}

// writeBaselineFile stamps created/expires (90 days) and writes
// via an O_EXCL temp file in the same directory plus rename, so an
// existing regular baseline.json is replaced (operator intent)
// but a symlinked leaf is refused outright and never written
// through. A symlinked parent (.pqh) is refused too.
// checkBaselineAncestors Lstat-checks every existing ancestor
// component of an explicit baseline path (relative to root when the
// path is inside root, else every component below the filesystem
// root): a symlinked ancestor is refused, so --baseline link/x.json
// cannot redirect the ratchet outside the tree.
func checkBaselineAncestors(root, path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(abs)
	var components []string
	if root != "" {
		if rel, err := filepath.Rel(root, dir); err == nil &&
			rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if rel == "." {
				return nil
			}
			cur := root
			for _, part := range strings.Split(rel, string(filepath.Separator)) {
				cur = filepath.Join(cur, part)
				components = append(components, cur)
			}
		}
	}
	if components == nil {
		cur := filepath.Dir(abs)
		for {
			components = append([]string{cur}, components...)
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		// The filesystem root itself is not an ancestor to refuse.
		if len(components) > 0 && components[0] == filepath.Dir(components[0]) {
			components = components[1:]
		}
	}
	for _, component := range components {
		info, err := os.Lstat(component)
		if err != nil {
			if os.IsNotExist(err) {
				continue // missing ancestors are created/checked later
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing baseline through symlinked ancestor %s", component)
		}
		if !info.IsDir() {
			return fmt.Errorf("baseline ancestor %s is not a directory", component)
		}
	}
	return nil
}

func writeBaselineFile(path string, entries []BaselineEntry) error {
	return writeBaselineFileChecked("", path, entries, false)
}

func writeBaselineFileChecked(root, path string, entries []BaselineEntry, explicit bool) error {
	if explicit {
		if err := checkBaselineAncestors(root, path); err != nil {
			return err
		}
	}
	dir := filepath.Dir(path)
	if err := ensureRealDir(dir); err != nil {
		return err
	}
	if _, err := checkRegularLeaf(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	data, err := json.MarshalIndent(baselineFile{
		Version: 1,
		Created: now.Format(time.RFC3339),
		Expires: now.Add(baselineMaxAge).Format(time.RFC3339),
		Entries: entries,
	}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".baseline-"+hex.EncodeToString(rnd[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	cleanup := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	// Re-check the leaf immediately before rename: if it became a
	// symlink/non-regular since the first check, refuse rather
	// than replace it. (Rename itself replaces the link, never
	// its target, but silently swapping a planted symlink for a
	// baseline would hide the tampering.)
	if _, err := checkRegularLeaf(path); err != nil && !os.IsNotExist(err) {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

var baselineHashRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// loadBaselineFile reads and validates a baseline. Anything
// malformed — symlinked/FIFO leaf, symlinked .pqh, missing or
// expired dates, an over-long validity window, entries without a
// positive count, duplicate entry keys, trailing data — is an
// error: the caller reports CONFIG-001 and does not apply it
// (fail closed). Baselines written before created/expires/count
// existed are therefore invalid and must be regenerated.
func loadBaselineFile(path string) ([]BaselineEntry, error) {
	return loadBaselineFileChecked("", path, false)
}

func loadBaselineFileChecked(root, path string, explicit bool) ([]BaselineEntry, error) {
	if explicit {
		if err := checkBaselineAncestors(root, path); err != nil {
			return nil, err
		}
	}
	if filepath.Base(filepath.Dir(path)) == ".pqh" {
		if info, err := os.Lstat(filepath.Dir(path)); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to read baseline through symlinked .pqh directory")
		}
	}
	leaf, err := checkRegularLeaf(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Verify the opened file is the regular file we Lstat'ed (a
	// swap to a FIFO/symlink between check and open is refused;
	// the Lstat-first order means a planted FIFO never blocks).
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || !os.SameFile(leaf, info) {
		return nil, fmt.Errorf("baseline file changed while opening; refusing to read it")
	}
	data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 4<<20 {
		return nil, fmt.Errorf("baseline file exceeds the 4 MiB limit; not applied")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return nil, fmt.Errorf("baseline file: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var bf baselineFile
	if err := dec.Decode(&bf); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("baseline file has trailing data")
	}
	if bf.Version != 1 {
		return nil, fmt.Errorf("unsupported baseline version %d", bf.Version)
	}
	created, err := time.Parse(time.RFC3339, bf.Created)
	if err != nil {
		return nil, fmt.Errorf("baseline has no valid created date; regenerate with pqh check --write-baseline")
	}
	expires, err := time.Parse(time.RFC3339, bf.Expires)
	if err != nil {
		return nil, fmt.Errorf("baseline has no valid expires date; regenerate with pqh check --write-baseline")
	}
	now := time.Now().UTC()
	switch {
	case created.After(now.Add(5 * time.Minute)):
		return nil, fmt.Errorf("baseline created date is in the future; not applied")
	case !expires.After(created):
		return nil, fmt.Errorf("baseline expires before it was created; not applied")
	case expires.Sub(created) > baselineMaxAge+24*time.Hour:
		return nil, fmt.Errorf("baseline validity window exceeds 90 days; regenerate with pqh check --write-baseline")
	case !expires.After(now):
		return nil, fmt.Errorf("baseline expired on %s; findings block again until it is deliberately regenerated with pqh check --write-baseline", bf.Expires)
	}
	if bf.Entries == nil {
		return nil, fmt.Errorf("baseline entries missing; regenerate with pqh check --write-baseline")
	}
	seen := map[string]bool{}
	for _, e := range bf.Entries {
		if e.ID == "" || !baselineHashRe.MatchString(e.Hash) {
			return nil, fmt.Errorf("baseline entry has missing id or malformed hash; regenerate with pqh check --write-baseline")
		}
		if e.Count < 1 {
			return nil, fmt.Errorf("baseline entry %s has no positive count; regenerate with pqh check --write-baseline", e.ID)
		}
		if e.Count > 1000 {
			return nil, fmt.Errorf("baseline entry %s count %d exceeds the 1000 cap; regenerate with pqh check --write-baseline", e.ID, e.Count)
		}
		key := e.ID + "|" + e.Path + "|" + e.Hash
		if seen[key] {
			return nil, fmt.Errorf("baseline has duplicate entries for %s; regenerate with pqh check --write-baseline", e.ID)
		}
		seen[key] = true
	}
	return bf.Entries, nil
}

// applyBaseline splits findings into kept (blocking as usual) and
// baselined (listed, counted, non-blocking except the paid secret
// rule). Each entry ratchets at most Count identical findings;
// extra copies stay kept. Entries matching fewer findings than
// their count are stale and reported as a medium CONFIG finding in
// the kept list (blocks paid, PASS WITH FIXES at public: a stale
// ratchet must be regenerated deliberately, not carried silently).
func (s *scanner) applyBaseline(findings []finding.Finding, entries []BaselineEntry, profile finding.Profile) ([]finding.Finding, []finding.Finding) {
	remaining := map[string]int{}
	matched := map[string]int{}
	for _, e := range entries {
		remaining[e.ID+"|"+e.Path+"|"+e.Hash] = e.Count
	}
	hasher := newBaselineHasher(s)
	var kept, baselined []finding.Finding
	for _, f := range findings {
		key := f.ID + "|" + f.Path + "|" + hasher.hash(f)
		neverBaseline := profile == finding.ProfilePaid && unsuppressableAtPaid[f.ID]
		configFinding := f.ID == "PQH-CONFIG-001" || f.ID == "PQH-CONFIG-002"
		if remaining[key] > 0 && !configFinding {
			matched[key]++
			if !neverBaseline {
				remaining[key]--
				baselined = append(baselined, f)
				continue
			}
			// Matched but never baselined at paid: not stale,
			// still blocking. Consume the match so duplicate
			// accounting stays honest.
			remaining[key]--
		}
		kept = append(kept, f)
	}
	staleCopies := 0
	var staleDesc []string
	for _, e := range entries {
		key := e.ID + "|" + e.Path + "|" + e.Hash
		if matched[key] < e.Count {
			staleCopies += e.Count - matched[key]
			if len(staleDesc) < 10 {
				desc := e.ID
				if e.Path != "" {
					desc += " at " + truncateRunes(e.Path, 120)
				}
				// Entry id/path are baseline-file-controlled text:
				// redact secret shapes and strip controls.
				staleDesc = append(staleDesc, sanitizeEvidence(desc))
			}
		}
	}
	if staleCopies > 0 {
		info := catalogueByID["PQH-CONFIG-001"]
		kept = append(kept, finding.Finding{
			ID: "PQH-CONFIG-001", Domain: info.Domain, Severity: finding.SeverityMedium,
			Title: "Baseline has stale entries matching no finding",
			Evidence: sanitizeEvidence(fmt.Sprintf(".pqh/baseline.json: %d recorded finding(s) no longer occur (%s); stale entries hide future findings if they return unchanged",
				staleCopies, strings.Join(staleDesc, ", "))),
			Remediation:  "Regenerate the baseline with pqh check --write-baseline so it only records debt that still exists.",
			Source:       "docs/ARCHITECTURE.md (anti-weakening: baseline is a ratchet)",
			Reproduction: "pqh check <path> --json  # finding PQH-CONFIG-001",
			Origin:       "deterministic",
		})
	}
	if kept == nil {
		kept = []finding.Finding{}
	}
	if baselined == nil {
		baselined = []finding.Finding{}
	}
	return kept, baselined
}

// truncateRunes caps a string for evidence display.
func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
