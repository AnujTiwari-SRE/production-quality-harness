package check

// Baseline mode (v0.4.0): the ratchet for existing projects.
// `pqh check --write-baseline` records current findings in
// .pqh/baseline.json as {id, path, hash} — hash of the offending
// line's content, never a secret value. Later runs auto-detect the
// file (or take --baseline) and block only on NEW findings.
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
//     finding is new again.
// Baseline is a ratchet, not forgiveness: the debt is named in
// every report until it is fixed and the baseline shrinks.

import (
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

// BaselineEntry is one recorded pre-existing finding.
type BaselineEntry struct {
	ID   string `json:"id"`
	Path string `json:"path"`
	Hash string `json:"hash"`
}

type baselineFile struct {
	Version int             `json:"version"`
	Entries []BaselineEntry `json:"entries"`
}

func defaultBaselinePath(root string) string {
	return filepath.Join(root, ".pqh", "baseline.json")
}

var evidenceLineRe = regexp.MustCompile(`:(\d+)\b`)

// findingHash hashes the offending line's content when the finding
// names a file:line, else the finding title. Line content is hashed,
// never stored, so a baselined secret line leaks nothing.
func (s *scanner) findingHash(f finding.Finding) string {
	material := f.Title
	if f.Path != "" {
		if m := evidenceLineRe.FindStringSubmatch(f.Evidence); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				if content, ok := s.read(f.Path); ok {
					lines := strings.Split(content, "\n")
					if n >= 1 && n <= len(lines) {
						material = strings.TrimSpace(lines[n-1])
					}
				}
			}
		}
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])[:16]
}

func (s *scanner) baselineEntries(findings []finding.Finding) []BaselineEntry {
	seen := map[string]bool{}
	var entries []BaselineEntry
	for _, f := range findings {
		if f.ID == "PQH-CONFIG-001" || f.ID == "PQH-CONFIG-002" {
			continue // config problems are never baselined away
		}
		e := BaselineEntry{ID: f.ID, Path: f.Path, Hash: s.findingHash(f)}
		key := e.ID + "|" + e.Path + "|" + e.Hash
		if seen[key] {
			continue
		}
		seen[key] = true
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

func writeBaselineFile(path string, entries []BaselineEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(baselineFile{Version: 1, Entries: entries}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func loadBaselineFile(path string) ([]BaselineEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 4<<20))
	dec.DisallowUnknownFields()
	var bf baselineFile
	if err := dec.Decode(&bf); err != nil {
		return nil, err
	}
	if bf.Version != 1 {
		return nil, fmt.Errorf("unsupported baseline version %d", bf.Version)
	}
	return bf.Entries, nil
}

// applyBaseline splits findings into kept (blocking as usual) and
// baselined (listed, counted, non-blocking except the paid secret
// rule). It returns the split plus whether a baseline was applied.
func (s *scanner) applyBaseline(findings []finding.Finding, entries []BaselineEntry, profile finding.Profile) ([]finding.Finding, []finding.Finding) {
	set := map[string]bool{}
	for _, e := range entries {
		set[e.ID+"|"+e.Path+"|"+e.Hash] = true
	}
	var kept, baselined []finding.Finding
	for _, f := range findings {
		key := f.ID + "|" + f.Path + "|" + s.findingHash(f)
		neverBaseline := profile == finding.ProfilePaid && unsuppressableAtPaid[f.ID]
		if set[key] && !neverBaseline && f.ID != "PQH-CONFIG-001" && f.ID != "PQH-CONFIG-002" {
			baselined = append(baselined, f)
		} else {
			kept = append(kept, f)
		}
	}
	if kept == nil {
		kept = []finding.Finding{}
	}
	if baselined == nil {
		baselined = []finding.Finding{}
	}
	return kept, baselined
}
