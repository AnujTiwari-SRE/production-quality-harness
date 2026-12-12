// Package check implements the v0 deterministic production-gate checks.
//
// Every check is a pure function of the file tree: same tree, same
// findings. The model layer explains and fixes; it never decides.
package check

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// ToolVersion is reported in every report.
const ToolVersion = "0.2.0"

// Config is the optional project config at .pqh/config.json.
type Config struct {
	Profile string `json:"profile"`
	// Suppressions is the canonical key; Exceptions is accepted as an
	// alias so early configs keep working under the same rules.
	Suppressions []Exception `json:"suppressions"`
	Exceptions   []Exception `json:"exceptions"`
}

// AllSuppressions merges both config keys.
func (c Config) AllSuppressions() []Exception {
	return append(append([]Exception{}, c.Suppressions...), c.Exceptions...)
}

// Exception suppresses findings with a matching ID (and, when Path is
// set, evidence containing Path). Reason and Expires (YYYY-MM-DD) are
// both required: an unexplained or permanent suppression is not applied
// and is itself reported. An expired suppression stops applying and the
// finding returns — suppressions are time-boxed, never forever.
type Exception struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}

// CheckInfo describes one catalogue check. The catalogue is the gate's
// contract: its hash is stamped on every verdict.
type CheckInfo struct {
	ID       string
	Domain   string
	Severity finding.Severity
	Title    string
}

// Catalogue lists every check the engine can emit. Adding, removing, or
// re-severitising a check changes CatalogueHash, which is deliberate:
// a PASS must name the exact gate that granted it.
func Catalogue() []CheckInfo {
	c, h, m, l, i := finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow, finding.SeverityInfo
	return []CheckInfo{
		{"PQH-SEC-001", "security-privacy", c, "Possible committed secret"},
		{"PQH-SEC-002", "security-privacy", c, "Committed env file contains secret-like values"},
		{"PQH-SEC-003", "security-privacy", m, "App reads env vars but does not document them"},
		{"PQH-SEC-004", "security-privacy", m, "No .gitignore"},
		{"PQH-SEC-005", "security-privacy", h, ".gitignore does not cover .env files"},
		{"PQH-SEC-006", "security-privacy", m, "Dockerfile never drops root"},
		{"PQH-SEC-007", "security-privacy", h, "Supabase used, no RLS evidence in repo (hint)"},
		{"PQH-SEC-008", "security-privacy", c, "Service-role / privileged key referenced in client code"},
		{"PQH-COR-001", "correctness-data", c, "package.json does not parse"},
		{"PQH-COR-002", "correctness-data", h, "Test script is the npm placeholder"},
		{"PQH-COR-003", "correctness-data", h, "No tests found"},
		{"PQH-REL-001", "reliability-ops", h, "No dependency lockfile"},
		{"PQH-REL-002", "reliability-ops", m, "Unpinned dependency version"},
		{"PQH-REL-003", "reliability-ops", l, "go.mod has no go version directive"},
		{"PQH-REL-004", "reliability-ops", m, "No CI configuration"},
		{"PQH-REL-005", "reliability-ops", l, "Dockerfile has no HEALTHCHECK"},
		{"PQH-REL-006", "reliability-ops", m, "Base image floats on :latest"},
		{"PQH-ARC-001", "architecture-quality", l, "README is nearly empty"},
		{"PQH-ARC-002", "architecture-quality", m, "No README"},
		{"PQH-ARC-003", "architecture-quality", m, ".gitignore does not cover node_modules"},
		{"PQH-ARC-004", "architecture-quality", i, "High TODO/FIXME density"},
		{"PQH-PERF-001", "performance-cost", m, "Very large file in the tree"},
		{"PQH-CONFIG-001", "architecture-quality", m, "Project config is unreadable"},
		{"PQH-CONFIG-002", "architecture-quality", m, "Suppression invalid or expired"},
	}
}

// CatalogueHash is a stable digest of the check catalogue.
func CatalogueHash() string {
	var b strings.Builder
	for _, c := range Catalogue() {
		fmt.Fprintf(&b, "%s|%s|%s|%s\n", c.ID, c.Domain, c.Severity, c.Title)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:16]
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, ".next": true, "coverage": true, "__pycache__": true,
	".venv": true, "target": true,
}

const maxScanBytes = 1 << 20 // 1 MiB of text per file is plenty for v0

type fileInfo struct {
	rel  string // slash-separated, relative to root
	size int64
}

type scanner struct {
	root     string
	files    []fileInfo
	byRel    map[string]bool
	findings []finding.Finding
	unknowns []finding.Unknown
	todo     int
	envRefs  bool
	// envSecretCommitted: a committed env file held secret-like values.
	envSecretCommitted bool
	pkg                *packageJSON
	pkgKnown           bool
	pkgDone            bool
}

func (s *scanner) add(id, domain string, sev finding.Severity, title, evidence, remediation, source string) {
	s.findings = append(s.findings, finding.Finding{
		ID: id, Domain: domain, Severity: sev, Title: title,
		Evidence: evidence, Remediation: remediation, Source: source,
		Reproduction: "pqh check <path> --json  # finding " + id,
		Origin:       "deterministic",
	})
}

// Run checks the tree at root under the given profile. A zero profile
// means: use .pqh/config.json if present, else the public profile.
func Run(root string, profile finding.Profile) (*finding.Report, error) {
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

	cfg, cfgErr := loadConfig(abs)
	if profile == "" {
		profile = finding.ProfilePublic
		if cfg.Profile != "" {
			p, err := finding.ParseProfile(cfg.Profile)
			if err != nil {
				return nil, fmt.Errorf(".pqh/config.json: %w", err)
			}
			profile = p
		}
	}

	s := &scanner{root: abs, byRel: map[string]bool{}}
	if err := s.walk(); err != nil {
		return nil, err
	}
	if cfgErr != nil {
		s.add("PQH-CONFIG-001", "architecture-quality", finding.SeverityMedium,
			"Project config is unreadable", cfgErr.Error(),
			"Fix .pqh/config.json so profile and exceptions are explicit.",
			"docs/ARCHITECTURE.md (project profile)")
	}

	s.checkSecretsAndContent()
	s.checkEnvFiles()
	s.checkManifests()
	s.checkTests()
	s.checkCI()
	s.checkReadme()
	s.checkGitignore()
	s.checkDockerfile()
	s.checkLargeFiles()
	s.checkTodoDensity()
	s.checkSupabaseHints()
	if len(s.files) == 0 {
		s.unknowns = append(s.unknowns, finding.Unknown{
			CheckID: "PQH-SCAN-001",
			Reason:  "no files found in target tree; nothing could be verified",
		})
	}

	findings, excepted := applyExceptions(s.findings, cfg.AllSuppressions(), s)
	sortFindings(findings)

	counts := map[finding.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	return &finding.Report{
		SchemaVersion:   finding.SchemaVersion,
		Tool:            "pqh",
		ToolVersion:     ToolVersion,
		GateVersion:     ToolVersion,
		CatalogueHash:   CatalogueHash(),
		Profile:         profile,
		Target:          root,
		Verdict:         finding.VerdictForReport(findings, s.unknowns, len(excepted), profile),
		Score:           finding.ScoreFor(findings),
		ScannedFiles:    len(s.files),
		Counts:          counts,
		Findings:        findings,
		Excepted:        excepted,
		SuppressedCount: len(excepted),
		Unknowns:        s.unknowns,
	}, nil
}

func loadConfig(root string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(filepath.Join(root, ".pqh", "config.json"))
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf(".pqh/config.json: %w", err)
	}
	return cfg, nil
}

func applyExceptions(findings []finding.Finding, exceptions []Exception, s *scanner) ([]finding.Finding, []finding.ExceptedFinding) {
	now := time.Now().UTC()
	var kept []finding.Finding
	var excepted []finding.ExceptedFinding
	reported := map[string]bool{}
	reportInvalid := func(ex Exception, why string) {
		key := ex.ID + "|" + why
		if reported[key] {
			return
		}
		reported[key] = true
		s.add("PQH-CONFIG-002", "architecture-quality", finding.SeverityMedium,
			"Suppression invalid or expired, not applied",
			fmt.Sprintf(".pqh/config.json suppression for %s: %s", ex.ID, why),
			"Suppressions need a reason and a future expiry date (YYYY-MM-DD). Fix the underlying finding, or renew the suppression deliberately with a new reason and date.",
			"docs/ARCHITECTURE.md (anti-weakening: suppressions are time-boxed)")
	}
	for _, f := range findings {
		matched := false
		for _, ex := range exceptions {
			if ex.ID != f.ID || (ex.Path != "" && !strings.Contains(f.Evidence, ex.Path)) {
				continue
			}
			if strings.TrimSpace(ex.Reason) == "" {
				reportInvalid(ex, "no reason recorded")
				continue
			}
			expiry, err := time.Parse("2006-01-02", strings.TrimSpace(ex.Expires))
			if err != nil {
				reportInvalid(ex, "expires missing or not YYYY-MM-DD")
				continue
			}
			if expiry.Before(now.Truncate(24 * time.Hour)) {
				reportInvalid(ex, "expired on "+ex.Expires+"; the finding has returned")
				continue
			}
			excepted = append(excepted, finding.ExceptedFinding{Finding: f, Reason: ex.Reason, Expires: ex.Expires})
			matched = true
			break
		}
		if !matched {
			kept = append(kept, f)
		}
	}
	// Config findings added during suppression processing join the report.
	for _, f := range s.findings[len(findings):] {
		kept = append(kept, f)
	}
	if kept == nil {
		kept = []finding.Finding{}
	}
	return kept, excepted
}

func (s *scanner) walk() error {
	return filepath.WalkDir(s.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(s.root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// Nested testdata holds fixtures (often deliberately bad);
			// scanning the fixture itself still works because then it
			// is the root, not a nested directory.
			if rel != "." && (skipDirs[d.Name()] || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		s.files = append(s.files, fileInfo{rel: rel, size: info.Size()})
		s.byRel[rel] = true
		return nil
	})
}

func (s *scanner) read(rel string) (string, bool) {
	data, err := os.ReadFile(filepath.Join(s.root, filepath.FromSlash(rel)))
	if err != nil || len(data) > maxScanBytes {
		return "", false
	}
	for _, b := range data {
		if b == 0 {
			return "", false // binary
		}
	}
	return string(data), true
}

func (s *scanner) has(rel string) bool { return s.byRel[rel] }

func (s *scanner) hasAny(rels ...string) bool {
	for _, r := range rels {
		if s.has(r) {
			return true
		}
	}
	return false
}

// --- content checks: secrets, env references, TODO density ---

var (
	todoRe   = regexp.MustCompile(`\b(TODO|FIXME|XXX|HACK)\b`)
	envRefRe = regexp.MustCompile(`process\.env\.|os\.Getenv\(|os\.environ|System\.getenv`)
)

func isEnvFile(rel string) bool {
	base := filepath.Base(rel)
	if base == ".env.example" || base == ".env.sample" || base == ".env.template" {
		return false
	}
	return base == ".env" || strings.HasPrefix(base, ".env.")
}

// secretLikeEnvKey reports whether an env var name implies a secret
// value. Public-by-design prefixes (NEXT_PUBLIC_/VITE_/PUBLIC_) and
// anon/publishable keys are excluded: they are meant to ship.
func secretLikeEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, prefix := range []string{"NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_"} {
		if strings.HasPrefix(upper, prefix) {
			return false
		}
	}
	if strings.Contains(upper, "PUBLISHABLE") || strings.Contains(upper, "_ANON_") || strings.HasSuffix(upper, "_ANON_KEY") {
		return false
	}
	for _, marker := range []string{"SECRET", "TOKEN", "PASSWORD", "PASSWD", "PRIVATE", "API_KEY", "APIKEY", "ACCESS_KEY", "CLIENT_SECRET", "AUTH_KEY", "SIGNING"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

var urlPasswordRe = regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`)

// envSecretKeys parses an env file and returns the names (never the
// values) of keys that look like real secrets: secret-like name with a
// non-placeholder value, or any value embedding a URL password.
func envSecretKeys(content string) []string {
	var keys []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if value == "" || dummyValue(value) || placeholderRe.MatchString(value) {
			continue
		}
		// A URL password for a loopback host is local-dev config
		// (Dub's .env.example PlanetScale URL points at localhost),
		// not a production credential.
		localURL := strings.Contains(value, "@localhost") || strings.Contains(value, "@127.0.0.1") || strings.Contains(value, "@[::1]")
		if secretLikeEnvKey(key) && len(value) >= 8 && !localURL || urlPasswordRe.MatchString(value) && !localURL {
			keys = append(keys, key)
		}
	}
	return keys
}

func isEnvTemplate(rel string) bool {
	base := filepath.Base(rel)
	return base == ".env.example" || base == ".env.sample" || base == ".env.template"
}

// checkEnvFiles (SEC-002/003, v0.2 calibration): a committed env file
// blocks only when it actually contains secret-like values. Public
// defaults (.env.development with VITE_ flags and URLs — Excalidraw,
// PocketBase) are an info note, not a critical. Templates are exempt
// from presence findings but not from containing real secrets.
func (s *scanner) checkEnvFiles() {
	publicDefaults := false
	for _, f := range s.files {
		if isEnvTemplate(f.rel) {
			if content, ok := s.read(f.rel); ok {
				if keys := envSecretKeys(content); len(keys) > 0 {
					s.add("PQH-SEC-002", "security-privacy", finding.SeverityCritical,
						"Env template contains real-looking secret values",
						fmt.Sprintf("%s sets secret-like keys (%s) to non-placeholder values (values redacted)", f.rel, strings.Join(keys, ", ")),
						"Templates carry names and placeholders only. Remove the values, rotate them, and keep real values in the deployment environment.",
						"Microsoft SDL: secrets management")
				}
			}
			continue
		}
		if !isEnvFile(f.rel) {
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			s.add("PQH-SEC-002", "security-privacy", finding.SeverityCritical,
				"Environment file committed to the tree (unreadable, assumed sensitive)",
				f.rel+" is present and could not be parsed",
				"Remove it from version control and commit a .env.example with names only.",
				"Microsoft SDL: secrets management")
			continue
		}
		if keys := envSecretKeys(content); len(keys) > 0 {
			s.envSecretCommitted = true
			s.add("PQH-SEC-002", "security-privacy", finding.SeverityCritical,
				"Committed env file contains secret-like values",
				fmt.Sprintf("%s sets secret-like keys (%s) to non-placeholder values (values redacted)", f.rel, strings.Join(keys, ", ")),
				"Remove it from version control, rotate every secret in it, and commit a .env.example with names only.",
				"Microsoft SDL: secrets management")
		} else {
			publicDefaults = true
			s.add("PQH-SEC-002", "security-privacy", finding.SeverityInfo,
				"Committed env file with public defaults only (not blocking)",
				f.rel+" is present but contains no secret-like keys with real-looking values",
				"Public defaults (URLs, flags, VITE_/NEXT_PUBLIC_ values) are fine to commit. Keep real secrets in .env.local or the deployment environment, never in this file.",
				"Microsoft SDL: secrets management")
		}
	}
	s.checkEnvDocumentation(publicDefaults)
}

// checkEnvDocumentation (SEC-003): apps must document their env vars;
// libraries/frameworks are exempt (Hono reads env in adapters but is
// not deployed). A nested .env.example (monorepo app), committed
// public defaults, or README/docs env documentation downgrades the
// finding to info instead of medium.
func (s *scanner) checkEnvDocumentation(publicDefaults bool) {
	if !s.envRefs || s.isLibrary() {
		return
	}
	if s.hasAny(".env.example", ".env.sample", ".env.template") {
		return
	}
	for _, f := range s.files {
		if isEnvTemplate(f.rel) {
			s.add("PQH-SEC-003", "security-privacy", finding.SeverityInfo,
				"Env vars documented in nested .env.example (monorepo)",
				"no root .env.example, but "+f.rel+" documents variables for a nested app",
				"Consider a root .env.example pointing at the nested one so deployers find it first.",
				"Google SRE Workbook: configuration design")
			return
		}
	}
	if publicDefaults {
		s.add("PQH-SEC-003", "security-privacy", finding.SeverityInfo,
			"Env vars documented via committed public defaults",
			"environment references found in source; committed public-default env files document the variable names",
			"A .env.example is still clearer for secret variables, which must never enter the committed defaults.",
			"Google SRE Workbook: configuration design")
		return
	}
	if s.docsMentionEnv() {
		s.add("PQH-SEC-003", "security-privacy", finding.SeverityInfo,
			"Env vars documented in README/docs",
			"environment references found in source; README/docs mention environment variables but no .env.example exists",
			"A .env.example listing every variable name (no values) makes deploys fail loudly instead of silently.",
			"Google SRE Workbook: configuration design")
		return
	}
	s.add("PQH-SEC-003", "security-privacy", finding.SeverityMedium,
		"Code reads environment variables but no .env.example documents them",
		"environment references found in source; no .env.example/.env.sample/.env.template",
		"Add .env.example listing every variable name (no values) so deploys fail loudly instead of silently.",
		"Google SRE Workbook: configuration design")
}

func (s *scanner) docsMentionEnv() bool {
	for _, f := range s.files {
		base := filepath.Base(f.rel)
		if base != "README.md" && !strings.HasPrefix(f.rel, "docs/") {
			continue
		}
		if content, ok := s.read(f.rel); ok {
			lower := strings.ToLower(content)
			if strings.Contains(lower, ".env") || strings.Contains(lower, "environment variable") {
				return true
			}
		}
	}
	return false
}

var appFrameworkDeps = []string{"next", "nuxt", "@remix-run/node", "@sveltejs/kit", "astro", "@angular/core", "react-scripts", "gatsby"}

// isLibrary detects a library/framework rather than a deployable app:
// a package.json publishing entry points with no app-framework
// dependency and no dev/start app script, or a Go module with no
// package main. Ambiguous trees are treated as apps (the stricter
// reading), so the exemption cannot hide a real app's missing docs.
func (s *scanner) isLibrary() bool {
	if pkg, hasPkg := s.packageJSON(); hasPkg && pkg != nil {
		publishes := pkg.Main != "" || pkg.Module != "" || len(pkg.Exports) > 0
		if !publishes {
			return false
		}
		for _, dep := range appFrameworkDeps {
			if _, ok := pkg.Dependencies[dep]; ok {
				return false
			}
			if _, ok := pkg.DevDeps[dep]; ok {
				return false
			}
		}
		if _, ok := pkg.Scripts["dev"]; ok {
			return false
		}
		if _, ok := pkg.Scripts["start"]; ok {
			return false
		}
		return true
	}
	if s.has("go.mod") {
		for _, f := range s.files {
			if !strings.HasSuffix(f.rel, ".go") || strings.HasSuffix(f.rel, "_test.go") {
				continue
			}
			if content, ok := s.read(f.rel); ok && strings.Contains(content, "package main") {
				return false
			}
		}
		return true
	}
	return false
}

// --- manifests ---

type packageJSON struct {
	Scripts      map[string]string `json:"scripts"`
	Dependencies map[string]string `json:"dependencies"`
	DevDeps      map[string]string `json:"devDependencies"`
	// Library markers, used by SEC-003 calibration: a package that
	// publishes entry points is a library, not a deployable app.
	Main    string          `json:"main"`
	Module  string          `json:"module"`
	Exports json.RawMessage `json:"exports"`
	Bin     json.RawMessage `json:"bin"`
}

func (s *scanner) packageJSON() (*packageJSON, bool) {
	if s.pkgDone {
		return s.pkg, s.pkgKnown
	}
	s.pkgDone = true
	content, ok := s.read("package.json")
	if !ok {
		return nil, false
	}
	s.pkgKnown = true
	var pkg packageJSON
	if err := json.Unmarshal([]byte(content), &pkg); err != nil {
		s.add("PQH-COR-001", "correctness-data", finding.SeverityCritical,
			"package.json does not parse", "package.json: "+err.Error(),
			"Fix the manifest; nothing downstream (install, CI, deploy) can be trusted until it parses.",
			"Software Engineering at Google: build correctness")
		return nil, true
	}
	s.pkg = &pkg
	return s.pkg, true
}

func (s *scanner) checkManifests() {
	pkg, hasPkg := s.packageJSON()
	if hasPkg {
		if !s.hasAny("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock") {
			s.add("PQH-REL-001", "reliability-ops", finding.SeverityHigh,
				"No dependency lockfile",
				"package.json exists but no package-lock.json/yarn.lock/pnpm-lock.yaml/bun.lock",
				"Commit the lockfile so builds are reproducible and dependency changes are reviewable.",
				"Google SRE: release engineering (hermetic, reproducible builds)")
		}
		if pkg != nil {
			for name, version := range pkg.Dependencies {
				if version == "*" || version == "latest" {
					s.add("PQH-REL-002", "reliability-ops", finding.SeverityMedium,
						"Unpinned dependency version",
						fmt.Sprintf("package.json dependency %s is %q", name, version),
						"Pin a version range the lockfile can hold; floating versions make production change without a commit.",
						"Google SRE: release engineering")
				}
			}
		}
	}
	if content, ok := s.read("go.mod"); ok && !regexp.MustCompile(`(?m)^go \d+\.\d+`).MatchString(content) {
		s.add("PQH-REL-003", "reliability-ops", finding.SeverityLow,
			"go.mod has no go version directive", "go.mod",
			"Declare the Go version so CI and contributors build with the same toolchain.",
			"Software Engineering at Google: toolchain consistency")
	}
}

// --- tests, CI, README, gitignore, Docker, size, TODO ---

func (s *scanner) checkTests() {
	testFiles := 0
	for _, f := range s.files {
		base := filepath.Base(f.rel)
		if strings.HasSuffix(base, "_test.go") ||
			strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
			strings.HasPrefix(f.rel, "tests/") || strings.HasPrefix(f.rel, "test/") ||
			strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py") {
			testFiles++
		}
	}
	pkg, _ := s.packageJSON()
	script, hasScript := "", false
	if pkg != nil {
		script, hasScript = pkg.Scripts["test"]
	}
	placeholder := strings.Contains(script, "no test specified")
	if placeholder {
		s.add("PQH-COR-002", "correctness-data", finding.SeverityHigh,
			"Test script is the npm placeholder",
			"package.json scripts.test reports no test specified",
			"Wire a real test command; a placeholder that always fails trains everyone to ignore red.",
			"Software Engineering at Google: testing")
		return
	}
	if testFiles == 0 && !hasScript {
		s.add("PQH-COR-003", "correctness-data", finding.SeverityHigh,
			"No tests found",
			"no test files and no test script in the tree",
			"Add tests for the riskiest behaviour first (auth, money, data writes); production changes without tests are unverifiable.",
			"Software Engineering at Google: testing; Google SRE: testing for reliability")
	}
}

func (s *scanner) checkCI() {
	for _, f := range s.files {
		if strings.HasPrefix(f.rel, ".github/workflows/") ||
			f.rel == ".gitlab-ci.yml" || f.rel == "bitbucket-pipelines.yml" ||
			f.rel == "Jenkinsfile" || strings.HasPrefix(f.rel, ".circleci/") {
			return
		}
	}
	s.add("PQH-REL-004", "reliability-ops", finding.SeverityMedium,
		"No CI configuration",
		"no GitHub Actions/GitLab CI/Bitbucket Pipelines/Jenkins/CircleCI config found",
		"Add CI that at minimum builds and runs tests on every change; the gate must not depend on one laptop.",
		"Microsoft Engineering Playbook: CI; Google SRE: release engineering")
}

func (s *scanner) checkReadme() {
	for _, name := range []string{"README.md", "README", "readme.md"} {
		if content, ok := s.read(name); ok {
			if len(strings.TrimSpace(content)) < 200 {
				s.add("PQH-ARC-001", "architecture-quality", finding.SeverityLow,
					"README is nearly empty", name+" is under 200 characters",
					"Document what this is, how to run it, and how to deploy it; the next operator may be an agent with no other context.",
					"Software Engineering at Google: documentation")
			}
			return
		}
	}
	s.add("PQH-ARC-002", "architecture-quality", finding.SeverityMedium,
		"No README", "no README.md at the root",
		"Add a README: purpose, run, test, deploy, and where production lives.",
		"Software Engineering at Google: documentation")
}

func (s *scanner) checkGitignore() {
	content, ok := s.read(".gitignore")
	if !ok {
		s.add("PQH-SEC-004", "security-privacy", finding.SeverityMedium,
			"No .gitignore", ".gitignore missing at the root",
			"Add .gitignore covering .env files, dependencies, and build output before the first accidental commit.",
			"Microsoft SDL: secrets management")
		return
	}
	if !strings.Contains(content, ".env") {
		// High when a secret-bearing env file is already committed;
		// medium as a preventive gap when committed env files (if
		// any) hold public defaults only (PocketBase calibration).
		sev := finding.SeverityMedium
		if s.envSecretCommitted {
			sev = finding.SeverityHigh
		}
		s.add("PQH-SEC-005", "security-privacy", sev,
			".gitignore does not cover .env files", ".gitignore has no .env entry",
			"Ignore .env and .env.* (keeping .env.example and deliberate public defaults tracked via negation) so secrets cannot be committed by accident.",
			"Microsoft SDL: secrets management")
	}
	if s.has("package.json") && !strings.Contains(content, "node_modules") {
		s.add("PQH-ARC-003", "architecture-quality", finding.SeverityMedium,
			".gitignore does not cover node_modules",
			"package.json exists; .gitignore has no node_modules entry",
			"Ignore node_modules; dependencies belong in the lockfile, not the repo.",
			"Software Engineering at Google: source control hygiene")
	}
}

func (s *scanner) checkDockerfile() {
	content, ok := s.read("Dockerfile")
	if !ok {
		return
	}
	if !strings.Contains(content, "HEALTHCHECK") {
		s.add("PQH-REL-005", "reliability-ops", finding.SeverityLow,
			"Dockerfile has no HEALTHCHECK", "Dockerfile",
			"Add a healthcheck against a real readiness endpoint so orchestrators can tell alive from wedged.",
			"Google SRE: monitoring distributed systems")
	}
	if !regexp.MustCompile(`(?m)^USER `).MatchString(content) {
		s.add("PQH-SEC-006", "security-privacy", finding.SeverityMedium,
			"Dockerfile never drops root", "Dockerfile has no USER directive",
			"Run as a non-root user; a container escape or app bug should not start from root.",
			"Building Secure and Reliable Systems: least privilege")
	}
	if regexp.MustCompile(`(?mi)^FROM \S+:latest\b`).MatchString(content) {
		s.add("PQH-REL-006", "reliability-ops", finding.SeverityMedium,
			"Base image floats on :latest", "Dockerfile FROM line uses :latest",
			"Pin the base image by version (ideally digest) so the image you tested is the image you ship.",
			"Google SRE: release engineering")
	}
}

func (s *scanner) checkLargeFiles() {
	for _, f := range s.files {
		if f.size > 2<<20 {
			s.add("PQH-PERF-001", "performance-cost", finding.SeverityMedium,
				"Very large file in the tree",
				fmt.Sprintf("%s is %.1f MiB", f.rel, float64(f.size)/(1<<20)),
				"Move large assets to object storage or Git LFS; repo size taxes every clone, CI run, and agent context.",
				"Meta engineering: monorepo and tooling scale")
		}
	}
}

func (s *scanner) checkTodoDensity() {
	if s.todo > 20 {
		s.add("PQH-ARC-004", "architecture-quality", finding.SeverityInfo,
			"High TODO/FIXME density",
			fmt.Sprintf("%d TODO/FIXME/XXX/HACK markers in scanned files", s.todo),
			"Triage markers into tracked issues with owners; a marker nobody owns is a known defect shipping silently.",
			"Software Engineering at Google: technical debt")
	}
}

// checkSupabaseHints encodes the most common vibe-coded failure mode in
// the research: a Supabase-backed app whose tables have no row-level
// security, so the public anon key reads everyone's data. Static analysis
// cannot see dashboard state, so absence of RLS evidence in the repo is a
// high-severity hint to verify, never proof of exposure. A service-role
// key referenced from client code is different: that is a direct finding.
func (s *scanner) checkSupabaseHints() {
	usesSupabase := false
	rlsEvidence := false
	for _, f := range s.files {
		content, ok := s.read(f.rel)
		if !ok {
			continue
		}
		lower := strings.ToLower(content)
		if supabaseActuallyUsed(f.rel, content, lower) {
			usesSupabase = true
		}
		if strings.Contains(lower, "enable row level security") || strings.Contains(lower, "create policy") {
			rlsEvidence = true
		}
		base := filepath.Base(f.rel)
		clientish := strings.HasPrefix(f.rel, "src/") || strings.HasPrefix(f.rel, "app/") ||
			strings.HasPrefix(f.rel, "pages/") || strings.HasPrefix(f.rel, "components/") ||
			strings.Contains(base, ".tsx") || strings.Contains(base, ".jsx")
		if clientish && (strings.Contains(lower, "service_role") || strings.Contains(lower, "service-role")) {
			s.add("PQH-SEC-008", "security-privacy", finding.SeverityCritical,
				"Service-role / privileged key referenced in client code",
				f.rel+" references a service-role key in client-shipped code (value not read)",
				"Service-role keys bypass row-level security and must only exist on a server. Remove from client code, rotate the key, and use the anon key with RLS policies.",
				"Research: vibe-coded RLS/authz failures (CVE-2025-48757 pattern)")
		}
		// Only files that can actually ship a NEXT_PUBLIC_ value to a
		// browser count: JS/TS sources and env templates. A scanner or a
		// doc merely naming the pattern is not exposure.
		ext := strings.ToLower(filepath.Ext(f.rel))
		shippable := ext == ".js" || ext == ".ts" || ext == ".jsx" || ext == ".tsx" ||
			ext == ".mjs" || ext == ".cjs" || base == ".env.example" || base == ".env.sample"
		nextPublicSecret := false
		for _, line := range strings.Split(lower, "\n") {
			if !shippable {
				break
			}
			if strings.Contains(line, "next_public_") && (strings.Contains(line, "secret") || strings.Contains(line, "service")) {
				nextPublicSecret = true
			}
		}
		if nextPublicSecret {
			s.add("PQH-SEC-008", "security-privacy", finding.SeverityCritical,
				"Privileged key exposed via NEXT_PUBLIC_ variable",
				f.rel+" references a NEXT_PUBLIC_ secret/service variable, which ships to the browser",
				"Anything NEXT_PUBLIC_ is public. Move privileged keys server-side and rotate them.",
				"Research: secrets in client bundle")
		}
	}
	if usesSupabase && !rlsEvidence {
		s.add("PQH-SEC-007", "security-privacy", finding.SeverityHigh,
			"Supabase used, no row-level-security evidence in repo (hint, verify)",
			"Supabase client detected; no 'enable row level security' or 'create policy' found in repo SQL/migrations. Static scan cannot see dashboard state, so this is a hint, not proof.",
			"Verify every table has RLS enabled with policies, then probe as an unauthenticated user and as a second user. Commit migrations so the policies are reviewable. If RLS is managed outside the repo, suppress with reason+expiry and evidence.",
			"Research: CVE-2025-48757 missing-RLS pattern")
	}
}

var (
	supabaseImportRe = regexp.MustCompile(`(?m)(from\s+|require\(\s*|import\s+)["']@supabase/`)
	supabaseDepRe    = regexp.MustCompile(`"@supabase/[^"]+"\s*:`)
)

// supabaseActuallyUsed (SEC-007 calibration): real usage means a
// @supabase/ dependency in a package.json, a @supabase/ import in
// code, or a supabase.co project URL in code/config. Mere mentions —
// integration logos, guide pages, icons, markdown (Dub) — are not
// usage and must not fire the RLS hint.
func supabaseActuallyUsed(rel, content, lower string) bool {
	base := filepath.Base(rel)
	if base == "package.json" {
		return supabaseDepRe.MatchString(content)
	}
	ext := strings.ToLower(filepath.Ext(rel))
	code := ext == ".js" || ext == ".ts" || ext == ".jsx" || ext == ".tsx" ||
		ext == ".mjs" || ext == ".cjs" || ext == ".json" || ext == ".toml" || ext == ".yaml" || ext == ".yml"
	if !code {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "guides" || seg == "icons" || seg == "logos" || seg == "placeholders" {
			// Integration marketing surfaces mention many vendors.
			// A real import would still count, a URL would not.
			return supabaseImportRe.MatchString(content)
		}
	}
	return supabaseImportRe.MatchString(content) || strings.Contains(lower, ".supabase.co")
}

func sortFindings(findings []finding.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		if findings[i].ID != findings[j].ID {
			return findings[i].ID < findings[j].ID
		}
		return findings[i].Evidence < findings[j].Evidence
	})
}
