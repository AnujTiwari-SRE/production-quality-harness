package check

// Opt-in dependency CVE audit (Phase 1): `pqh check --audit-deps`.
//
// Parses package-lock.json, pnpm-lock.yaml, yarn.lock (v1 + berry),
// go.mod, requirements.txt (pinned ==), and uv.lock/poetry.lock, and
// queries OSV.dev querybatch. This is the ONLY network path in
// `pqh check`, it is off by default, and failure is UNKNOWN —
// offline, unreachable, rate-limited, or unparseable lockfiles never
// silently pass. Findings cap at high; critical only when a numeric
// CVSS score >= 9 is parseable from the OSV record.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

const defaultOSVEndpoint = "https://api.osv.dev/v1/querybatch"

// Audit bounds (audit fixes): a hostile lockfile/OSV response must
// not make the audit unbounded. Beyond maxAuditDeps the remainder
// is UNKNOWN, never silently skipped; the whole audit has a
// global deadline on top of the per-request timeout; OSV
// responses may not redirect cross-host or downgrade to plain
// HTTP (except a loopback test endpoint staying loopback).
const maxAuditDeps = 20000

var auditGlobalTimeout = 90 * time.Second

const (
	maxOSVVulnIDsShown = 20
	maxOSVVulnIDLen    = 64
)

// cleanAuditField sanitizes an attacker-controlled string
// (lockfile name/version, OSV id) for evidence: control characters
// become spaces and the length is capped.
func cleanAuditField(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || r == 0x7f {
			b.WriteRune(' ')
			continue
		}
		b.WriteRune(r)
	}
	return truncateRunes(strings.TrimSpace(b.String()), max)
}

// cleanOSVID keeps only the characters real advisory IDs use.
func cleanOSVID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.' || r == ':' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if runes := []rune(out); len(runes) > maxOSVVulnIDLen {
		out = string(runes[:maxOSVVulnIDLen])
	}
	if out == "" {
		out = "(malformed id)"
	}
	return out
}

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
	overflow := 0
	add := func(d depRef) {
		if d.Name == "" || d.Version == "" {
			return
		}
		key := d.Ecosystem + "|" + d.Name + "|" + d.Version
		if seen[key] {
			return
		}
		if len(deps) >= maxAuditDeps {
			overflow++
			return
		}
		seen[key] = true
		deps = append(deps, d)
	}
	for _, f := range s.files {
		base := filepath.Base(f.rel)
		var parse func(string) ([]depRef, error)
		switch base {
		case "package-lock.json":
			parse = parsePackageLock
		case "pnpm-lock.yaml":
			parse = func(c string) ([]depRef, error) { return parsePnpmLock(c), nil }
		case "yarn.lock":
			parse = func(c string) ([]depRef, error) { return parseYarnLock(c), nil }
		case "go.mod":
			parse = func(c string) ([]depRef, error) { return parseGoMod(c), nil }
		case "requirements.txt":
			parse = func(c string) ([]depRef, error) { return parseRequirements(c), nil }
		case "uv.lock", "poetry.lock":
			parse = func(c string) ([]depRef, error) { return parseTOMLLock(c), nil }
		default:
			continue
		}
		content, ok := s.readAuditFile(f.rel)
		if !ok {
			problems = append(problems, f.rel+" unreadable")
			continue
		}
		parsed, err := parse(content)
		if err != nil {
			problems = append(problems, f.rel+" does not parse: "+err.Error())
			continue
		}
		if len(parsed) == 0 {
			// A lockfile we recognise but extract nothing from is
			// unverified, not clean.
			problems = append(problems, f.rel+" yielded no parseable dependencies")
			continue
		}
		for _, d := range parsed {
			d.Source = f.rel
			add(d)
		}
	}
	if overflow > 0 {
		problems = append(problems, fmt.Sprintf(
			"%d dependencies beyond the %d-dependency audit cap were not audited; CVE status for the remainder is unverified",
			overflow, maxAuditDeps))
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

// readAuditFile reads a lockfile for dependency parsing with a
// larger cap than the 1 MiB content scan: real monorepo lockfiles
// exceed it, and an unparsed lockfile must not become a silent pass.
// UTF-16 BOM lockfiles decode the same way as scanned text.
func (s *scanner) readAuditFile(rel string) (string, bool) {
	// Lstat before open: a FIFO/device lockfile must error, never hang.
	leaf, err := checkRegularLeaf(filepath.Join(s.root, filepath.FromSlash(rel)))
	if err != nil {
		return "", false
	}
	f, err := os.Open(filepath.Join(s.root, filepath.FromSlash(rel)))
	if err != nil {
		return "", false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(leaf, info) || info.Size() > 32<<20 {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(f, 32<<20))
	if err != nil {
		return "", false
	}
	if decoded, ok := decodeUTF16BOM(data); ok {
		return decoded, true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", false
	}
	return string(data), true
}

// splitNameVersion splits "name@version" / "@scope/name@version"
// (pnpm package keys, yarn resolutions). ok=false for workspace/
// link/file/portal/git references and non-version suffixes.
func splitNameVersion(s string) (name, version string, ok bool) {
	s = strings.Trim(strings.TrimSpace(s), `"'`)
	s = strings.TrimPrefix(s, "/")
	// Strip peer-dependency suffix: name@1.0.0(peer@2.0.0)
	if i := strings.Index(s, "("); i >= 0 {
		s = s[:i]
	}
	at := strings.LastIndex(s, "@")
	if at <= 0 {
		return "", "", false
	}
	name, version = s[:at], s[at+1:]
	for _, proto := range []string{"workspace:", "link:", "file:", "portal:", "patch:", "exec:", "git+", "http:", "https:", "npm:"} {
		if strings.HasPrefix(version, proto) {
			if proto == "npm:" {
				// yarn berry resolution "name@npm:1.2.3"
				version = strings.TrimPrefix(version, "npm:")
				break
			}
			return "", "", false
		}
	}
	if name == "" || version == "" || strings.ContainsAny(name, " \t") {
		return "", "", false
	}
	// Version must look like a version (digit or v+digit start);
	// ranges (^1, ~1, latest, *) are not resolved versions.
	v := strings.TrimPrefix(version, "v")
	if v == "" || v[0] < '0' || v[0] > '9' {
		return "", "", false
	}
	return name, version, true
}

// parsePnpmLock extracts resolved packages from pnpm-lock.yaml
// package/snapshot keys, both v6 ("/name@1.0.0:", "/@scope/name@1.0.0:")
// and v9 ("name@1.0.0:", "'@scope/name@1.0.0':") shapes. Only
// two-space-indented keys under packages:/snapshots: count, so
// importer specifiers are not mistaken for resolved versions.
func parsePnpmLock(content string) []depRef {
	var deps []depRef
	section := ""
	for _, line := range strings.Split(content, "\n") {
		if line != "" && line[0] != ' ' && line[0] != '\t' {
			section = strings.TrimSuffix(strings.TrimSpace(line), ":")
			continue
		}
		if section != "packages" && section != "snapshots" {
			continue
		}
		// Package keys sit at exactly two spaces of indent.
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		key := strings.TrimSpace(line)
		if !strings.HasSuffix(key, ":") {
			continue
		}
		key = strings.TrimSuffix(key, ":")
		if name, version, ok := splitNameVersion(key); ok {
			deps = append(deps, depRef{Ecosystem: "npm", Name: name, Version: version})
		}
	}
	return deps
}

// parseYarnLock handles yarn v1 blocks
// ("name@^1.0.0":\n  version "1.2.3") and berry blocks
// ("name@npm:^1.0.0":\n  version: 1.2.3\n  resolution: "name@npm:1.2.3").
// Workspace/link/file/portal/git descriptors are skipped.
func parseYarnLock(content string) []depRef {
	var deps []depRef
	var names []string
	skipBlock := false
	flush := func(version string) {
		if skipBlock || version == "" {
			return
		}
		for _, name := range names {
			deps = append(deps, depRef{Ecosystem: "npm", Name: name, Version: version})
		}
	}
	version := ""
	for _, line := range strings.Split(content, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			// New block header (or berry metadata keys).
			flush(version)
			names, version, skipBlock = nil, "", false
			header := strings.TrimSuffix(strings.TrimSpace(line), ":")
			if header == "__metadata" {
				skipBlock = true
				continue
			}
			for _, desc := range splitYarnDescriptors(header) {
				name, proto := yarnDescriptorName(desc)
				if name == "" {
					continue
				}
				switch proto {
				case "", "npm":
					names = append(names, name)
				default: // workspace/link/file/portal/patch/exec/git…
					skipBlock = true
				}
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "version "): // v1: version "1.2.3"
			version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version ")), `"`)
		case strings.HasPrefix(trimmed, "version:"): // berry: version: 1.2.3
			version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version:")), `"'`)
		case strings.HasPrefix(trimmed, "resolution:"):
			res := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "resolution:")), `"'`)
			if _, _, ok := splitNameVersion(res); !ok {
				skipBlock = true // workspace:/link:/file: resolution
			}
		}
	}
	flush(version)
	return deps
}

// splitYarnDescriptors splits a yarn header on commas that are not
// inside quotes: `"a@^1", "b@^2"` / `a@^1, a@^2`.
func splitYarnDescriptors(header string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for _, r := range header {
		switch {
		case r == '"':
			inQuote = !inQuote
			cur.WriteRune(r)
		case r == ',' && !inQuote:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	out = append(out, cur.String())
	return out
}

// yarnDescriptorName extracts the package name and protocol (if any)
// from one descriptor: name@^1, @scope/name@npm:^1, name@workspace:*.
func yarnDescriptorName(desc string) (name, proto string) {
	desc = strings.Trim(strings.TrimSpace(desc), `"`)
	at := strings.LastIndex(desc, "@")
	if at <= 0 {
		return "", ""
	}
	name, rest := desc[:at], desc[at+1:]
	if i := strings.Index(rest, ":"); i > 0 {
		proto = rest[:i]
		// A range like "1.0.0" has no colon; a URL does.
		if strings.ContainsAny(proto, "/^~<>=* ") {
			proto = ""
		}
	}
	if strings.ContainsAny(name, " \t") {
		return "", ""
	}
	return name, proto
}

var (
	tomlNameRe    = regexp.MustCompile(`^name\s*=\s*"([^"]+)"`)
	tomlVersionRe = regexp.MustCompile(`^version\s*=\s*"([^"]+)"`)
	tomlTypeRe    = regexp.MustCompile(`^type\s*=\s*"([^"]+)"`)
)

// parseTOMLLock extracts [[package]] name/version pairs from
// uv.lock and poetry.lock. Non-registry sources (virtual/editable/
// directory/git/file — including the uv root project) are skipped:
// OSV PyPI records only cover registry releases.
func parseTOMLLock(content string) []depRef {
	var deps []depRef
	inPackage, inSource, skip := false, false, false
	name, version := "", ""
	flush := func() {
		if inPackage && !skip && name != "" && version != "" {
			deps = append(deps, depRef{Ecosystem: "PyPI", Name: name, Version: version})
		}
		name, version, skip = "", "", false
	}
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "[[package]]":
			flush()
			inPackage, inSource = true, false
			continue
		case strings.HasPrefix(trimmed, "["):
			// [package.source] (poetry) stays in the package;
			// any other table ends it.
			inSource = trimmed == "[package.source]"
			if !inSource {
				flush()
				inPackage = false
			}
			continue
		}
		if !inPackage {
			continue
		}
		if inSource {
			if m := tomlTypeRe.FindStringSubmatch(trimmed); m != nil && m[1] != "legacy" {
				skip = true // git/directory/file/url sources
			}
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "name"):
			if m := tomlNameRe.FindStringSubmatch(trimmed); m != nil && name == "" {
				name = m[1]
			}
		case strings.HasPrefix(trimmed, "version"):
			if m := tomlVersionRe.FindStringSubmatch(trimmed); m != nil && version == "" {
				version = m[1]
			}
		case strings.HasPrefix(trimmed, "source"):
			// uv inline source: { registry = "…" } is fine;
			// virtual/editable/directory/git are not PyPI releases.
			for _, marker := range []string{"virtual", "editable", "directory", "git"} {
				if strings.Contains(trimmed, marker) {
					skip = true
				}
			}
		}
	}
	flush()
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
	if u, err := url.Parse(endpoint); err != nil || u.Host == "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		s.auditUnknown(fmt.Errorf("OSV endpoint must be https (loopback http allowed for tests); dependency inventory not sent"))
		return
	}
	base := opts.HTTPClient
	if base == nil {
		base = &http.Client{Timeout: timeout}
	}
	// Clone so the redirect policy never mutates a caller's client.
	// Redirects: same host only, never https→http, at most 5 hops;
	// the query payload (dependency inventory) must not be bounced
	// to another origin.
	client := *base
	origRedirect := base.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many OSV redirects")
		}
		prev := via[len(via)-1].URL
		if !strings.EqualFold(prev.Host, req.URL.Host) {
			return fmt.Errorf("OSV redirect to a different host refused")
		}
		if prev.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("OSV redirect downgrading https refused")
		}
		if req.URL.Scheme == "http" && !isLoopbackHost(req.URL.Hostname()) {
			return fmt.Errorf("OSV redirect to plain http refused")
		}
		if origRedirect != nil {
			return origRedirect(req, via)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditGlobalTimeout)
	defer cancel()
	deps, problems := s.collectDeps()
	for _, p := range problems {
		s.unknowns = append(s.unknowns, finding.Unknown{
			CheckID: "PQH-REL-007",
			Reason:  "dependency audit: " + cleanAuditField(p, 300),
		})
	}
	if len(deps) > maxAuditDeps {
		// Defence in depth; collectDeps already caps and reports.
		s.unknowns = append(s.unknowns, finding.Unknown{
			CheckID: "PQH-REL-007",
			Reason: fmt.Sprintf("dependency audit capped at %d dependencies; %d not audited, CVE status unverified",
				maxAuditDeps, len(deps)-maxAuditDeps),
		})
		deps = deps[:maxAuditDeps]
	}
	if len(deps) == 0 {
		s.unknowns = append(s.unknowns, finding.Unknown{
			CheckID: "PQH-REL-007",
			Reason:  "--audit-deps requested but no parseable package-lock.json/pnpm-lock.yaml/yarn.lock/go.mod/requirements.txt/uv.lock/poetry.lock dependencies found; CVE status unverified",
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
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			s.auditUnknown(fmt.Errorf("could not build OSV request"))
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			// Classified, never the raw error (it embeds the URL).
			s.auditUnknown(fmt.Errorf("OSV query failed: %s (offline/unreachable?)", classifyProbeError(err)))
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
				ids = append(ids, cleanOSVID(v.ID))
				if osvSeverity(v).Rank() > sev.Rank() {
					sev = osvSeverity(v)
				}
			}
			sort.Strings(ids)
			shownIDs := ids
			more := ""
			if len(ids) > maxOSVVulnIDsShown {
				shownIDs = ids[:maxOSVVulnIDsShown]
				more = fmt.Sprintf(" (+%d more)", len(ids)-maxOSVVulnIDsShown)
			}
			name := cleanAuditField(d.Name, 120)
			s.addPath("PQH-REL-007", sev,
				"Dependency has known vulnerabilities (OSV)",
				d.Source,
				fmt.Sprintf("%s: %s %s@%s matches OSV record(s) %s%s",
					cleanAuditField(d.Source, 200), cleanAuditField(d.Ecosystem, 40),
					name, cleanAuditField(d.Version, 80),
					strings.Join(shownIDs, ", "), more),
				"Upgrade "+name+" to a fixed version (see the OSV record for fixed ranges), re-run tests, and re-run pqh check --audit-deps.",
				"OSV.dev vulnerability database; Google SRE / Microsoft SDL (paraphrased): patch known-vulnerable dependencies before launch")
		}
	}
}

func (s *scanner) auditUnknown(err error) {
	s.unknowns = append(s.unknowns, finding.Unknown{
		CheckID: "PQH-REL-007",
		Reason:  "dependency CVE audit could not complete: " + cleanAuditField(err.Error(), 300) + "; CVE status unverified, never silently passed",
	})
}
