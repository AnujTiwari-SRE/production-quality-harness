package check

// Opt-in dependency CVE audit (Phase 1): `pqh check --audit-deps`.
//
// Parses package-lock.json, go.mod, and requirements.txt (pinned ==)
// and queries OSV.dev querybatch. This is the ONLY network path in
// `pqh check`, it is off by default, and failure is UNKNOWN —
// offline, unreachable, rate-limited, or unparseable lockfiles never
// silently pass. Findings cap at high; critical only when a numeric
// CVSS score >= 9 is parseable from the OSV record.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

const defaultOSVEndpoint = "https://api.osv.dev/v1/querybatch"

type depRef struct {
	Ecosystem string
	Name      string
	Version   string
	Source    string // lockfile rel path
}

func (s *scanner) collectDeps() ([]depRef, []string) {
	seen := map[string]bool{}
	var deps []depRef
	var problems []string
	add := func(d depRef) {
		if d.Name == "" || d.Version == "" {
			return
		}
		key := d.Ecosystem + "|" + d.Name + "|" + d.Version
		if seen[key] {
			return
		}
		seen[key] = true
		deps = append(deps, d)
	}
	for _, f := range s.files {
		base := filepath.Base(f.rel)
		switch {
		case base == "package-lock.json":
			content, ok := s.read(f.rel)
			if !ok {
				problems = append(problems, f.rel+" unreadable")
				continue
			}
			parsed, err := parsePackageLock(content)
			if err != nil {
				problems = append(problems, f.rel+" does not parse: "+err.Error())
				continue
			}
			for _, d := range parsed {
				d.Source = f.rel
				add(d)
			}
		case base == "go.mod":
			content, ok := s.read(f.rel)
			if !ok {
				problems = append(problems, f.rel+" unreadable")
				continue
			}
			for _, d := range parseGoMod(content) {
				d.Source = f.rel
				add(d)
			}
		case base == "requirements.txt":
			content, ok := s.read(f.rel)
			if !ok {
				problems = append(problems, f.rel+" unreadable")
				continue
			}
			for _, d := range parseRequirements(content) {
				d.Source = f.rel
				add(d)
			}
		}
	}
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Ecosystem != deps[j].Ecosystem {
			return deps[i].Ecosystem < deps[j].Ecosystem
		}
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		return deps[i].Version < deps[j].Version
	})
	return deps, problems
}

func parsePackageLock(content string) ([]depRef, error) {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Name    string `json:"name"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(content), &lock); err != nil {
		return nil, err
	}
	var deps []depRef
	for path, pkg := range lock.Packages {
		if path == "" || pkg.Version == "" {
			continue // root package
		}
		name := pkg.Name
		if name == "" {
			// node_modules/foo or node_modules/@scope/foo (nested too)
			idx := strings.LastIndex(path, "node_modules/")
			if idx < 0 {
				continue
			}
			name = path[idx+len("node_modules/"):]
		}
		deps = append(deps, depRef{Ecosystem: "npm", Name: name, Version: pkg.Version})
	}
	var walkLegacy func(map[string]json.RawMessage)
	walkLegacy = func(m map[string]json.RawMessage) {
		for name, raw := range m {
			var entry struct {
				Version      string                     `json:"version"`
				Dependencies map[string]json.RawMessage `json:"dependencies"`
			}
			if err := json.Unmarshal(raw, &entry); err != nil {
				continue
			}
			if entry.Version != "" {
				deps = append(deps, depRef{Ecosystem: "npm", Name: name, Version: entry.Version})
			}
			walkLegacy(entry.Dependencies)
		}
	}
	walkLegacy(lock.Dependencies)
	return deps, nil
}

var goRequireRe = regexp.MustCompile(`^\s*(?:require\s+)?([A-Za-z0-9._~/-]+\.[A-Za-z]{2,}[A-Za-z0-9._~/-]*)\s+(v[0-9][^\s]*)\s*(?://.*)?$`)

func parseGoMod(content string) []depRef {
	var deps []depRef
	inBlock := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "require (" {
			inBlock = true
			continue
		}
		if inBlock && trimmed == ")" {
			inBlock = false
			continue
		}
		if !inBlock && !strings.HasPrefix(trimmed, "require ") {
			continue
		}
		if m := goRequireRe.FindStringSubmatch(line); m != nil {
			deps = append(deps, depRef{Ecosystem: "Go", Name: m[1], Version: m[2]})
		}
	}
	return deps
}

var reqRe = regexp.MustCompile(`^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)`)

func parseRequirements(content string) []depRef {
	var deps []depRef
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		if m := reqRe.FindStringSubmatch(line); m != nil {
			deps = append(deps, depRef{Ecosystem: "PyPI", Name: m[1], Version: m[2]})
		}
	}
	return deps
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

type osvVuln struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

type osvResponse struct {
	Results []struct {
		Vulns []osvVuln `json:"vulns"`
	} `json:"results"`
}

// osvSeverity: cap high; critical only on parseable numeric CVSS>=9.
func osvSeverity(v osvVuln) finding.Severity {
	for _, sev := range v.Severity {
		if score, err := strconv.ParseFloat(strings.TrimSpace(sev.Score), 64); err == nil && score >= 9 {
			return finding.SeverityCritical
		}
	}
	switch strings.ToUpper(v.DatabaseSpecific.Severity) {
	case "CRITICAL", "HIGH":
		return finding.SeverityHigh
	case "MODERATE", "MEDIUM":
		return finding.SeverityMedium
	case "LOW":
		return finding.SeverityLow
	}
	return finding.SeverityHigh // known-vulnerable, severity unstated
}

func (s *scanner) checkAuditDeps(opts Options) {
	endpoint := opts.OSVEndpoint
	if endpoint == "" {
		endpoint = defaultOSVEndpoint
	}
	timeout := opts.AuditTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	deps, problems := s.collectDeps()
	for _, p := range problems {
		s.unknowns = append(s.unknowns, finding.Unknown{
			CheckID: "PQH-REL-007",
			Reason:  "dependency audit could not parse " + p,
		})
	}
	if len(deps) == 0 {
		s.unknowns = append(s.unknowns, finding.Unknown{
			CheckID: "PQH-REL-007",
			Reason:  "--audit-deps requested but no parseable package-lock.json/go.mod/requirements.txt dependencies found; CVE status unverified",
		})
		return
	}
	const batchSize = 500
	for start := 0; start < len(deps); start += batchSize {
		end := min(start+batchSize, len(deps))
		batch := deps[start:end]
		queries := make([]osvQuery, len(batch))
		for i, d := range batch {
			queries[i].Package.Name = d.Name
			queries[i].Package.Ecosystem = d.Ecosystem
			queries[i].Version = d.Version
		}
		payload, err := json.Marshal(map[string]any{"queries": queries})
		if err != nil {
			s.auditUnknown(err)
			return
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			s.auditUnknown(err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			s.auditUnknown(fmt.Errorf("OSV query failed (offline/unreachable?): %w", err))
			return
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			s.auditUnknown(err)
			return
		}
		if resp.StatusCode != http.StatusOK {
			s.auditUnknown(fmt.Errorf("OSV query returned HTTP %d (rate-limited or unavailable)", resp.StatusCode))
			return
		}
		var parsed osvResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			s.auditUnknown(fmt.Errorf("OSV response did not parse: %w", err))
			return
		}
		if len(parsed.Results) != len(batch) {
			s.auditUnknown(fmt.Errorf("OSV returned %d results for %d queries", len(parsed.Results), len(batch)))
			return
		}
		for i, result := range parsed.Results {
			if len(result.Vulns) == 0 {
				continue
			}
			d := batch[i]
			sev := finding.SeverityLow
			var ids []string
			for _, v := range result.Vulns {
				ids = append(ids, v.ID)
				if osvSeverity(v).Rank() > sev.Rank() {
					sev = osvSeverity(v)
				}
			}
			sort.Strings(ids)
			s.addPath("PQH-REL-007", sev,
				"Dependency has known vulnerabilities (OSV)",
				d.Source,
				fmt.Sprintf("%s: %s %s@%s matches OSV record(s) %s", d.Source, d.Ecosystem, d.Name, d.Version, strings.Join(ids, ", ")),
				"Upgrade "+d.Name+" to a fixed version (see the OSV record for fixed ranges), re-run tests, and re-run pqh check --audit-deps.",
				"OSV.dev vulnerability database; Google SRE / Microsoft SDL (paraphrased): patch known-vulnerable dependencies before launch")
		}
	}
}

func (s *scanner) auditUnknown(err error) {
	s.unknowns = append(s.unknowns, finding.Unknown{
		CheckID: "PQH-REL-007",
		Reason:  "dependency CVE audit could not complete: " + err.Error() + "; CVE status unverified, never silently passed",
	})
}
