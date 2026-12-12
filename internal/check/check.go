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
const ToolVersion = "0.1.0"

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
		{"PQH-SEC-002", "security-privacy", c, "Environment file committed to the tree"},
		{"PQH-SEC-003", "security-privacy", m, "Env vars read but no .env.example"},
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
	pkg      *packageJSON
	pkgKnown bool
	pkgDone  bool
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

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"AWS access key id", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"GitHub token", regexp.MustCompile(`(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}`)},
	{"GitHub fine-grained token", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`)},
	{"Slack token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"private key block", regexp.MustCompile(`BEGIN [A-Z ]*PRIVATE KEY`)},
	{"hardcoded credential assignment", regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|auth[_-]?token)\s*[:=]\s*["'][^"'\s]{8,}["']`)},
}

var placeholderRe = regexp.MustCompile(`(?i)(example|changeme|placeholder|your[-_]|xxxx|dummy|sample|test[-_]?key|redacted|\$\{|process\.env|os\.environ|getenv)`)

var (
	todoRe   = regexp.MustCompile(`\b(TODO|FIXME|XXX|HACK)\b`)
	envRefRe = regexp.MustCompile(`process\.env\.|os\.Getenv\(|os\.environ|System\.getenv`)
)

func (s *scanner) checkSecretsAndContent() {
	for _, f := range s.files {
		if isEnvFile(f.rel) {
			continue // reported as a committed env file; never read values
		}
		if f.size > maxScanBytes {
			s.unknowns = append(s.unknowns, finding.Unknown{
				CheckID: "PQH-SEC-001",
				Reason:  f.rel + " exceeds the 1 MiB content-scan limit; secret scan did not cover it",
			})
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			continue
		}
		s.todo += len(todoRe.FindAllString(content, -1))
		if envRefRe.MatchString(content) {
			s.envRefs = true
		}
		for i, line := range strings.Split(content, "\n") {
			for _, p := range secretPatterns {
				if p.re.MatchString(line) && !placeholderRe.MatchString(line) {
					// Evidence names the pattern and location only.
					// The matched value is never copied into a report.
					s.add("PQH-SEC-001", "security-privacy", finding.SeverityCritical,
						"Possible committed secret ("+p.name+")",
						fmt.Sprintf("%s:%d matches %s pattern (value redacted)", f.rel, i+1, p.name),
						"Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager.",
						"Microsoft SDL / Engineering Playbook: credential scanning")
					break
				}
			}
		}
	}
}

func isEnvFile(rel string) bool {
	base := filepath.Base(rel)
	if base == ".env.example" || base == ".env.sample" || base == ".env.template" {
		return false
	}
	return base == ".env" || strings.HasPrefix(base, ".env.")
}

func (s *scanner) checkEnvFiles() {
	for _, f := range s.files {
		if isEnvFile(f.rel) {
			s.add("PQH-SEC-002", "security-privacy", finding.SeverityCritical,
				"Environment file committed to the tree", f.rel+" is present",
				"Remove it from version control, rotate every value in it, and commit a .env.example with names only.",
				"Microsoft SDL: secrets management")
		}
	}
	if s.envRefs && !s.hasAny(".env.example", ".env.sample", ".env.template") {
		s.add("PQH-SEC-003", "security-privacy", finding.SeverityMedium,
			"Code reads environment variables but no .env.example documents them",
			"environment references found in source; no .env.example/.env.sample/.env.template",
			"Add .env.example listing every variable name (no values) so deploys fail loudly instead of silently.",
			"Google SRE Workbook: configuration design")
	}
}

// --- manifests ---

type packageJSON struct {
	Scripts      map[string]string `json:"scripts"`
	Dependencies map[string]string `json:"dependencies"`
	DevDeps      map[string]string `json:"devDependencies"`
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
		s.add("PQH-SEC-005", "security-privacy", finding.SeverityHigh,
			".gitignore does not cover .env files", ".gitignore has no .env entry",
			"Ignore .env and .env.* (keeping .env.example tracked) so secrets cannot be committed by accident.",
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
		if strings.Contains(lower, "@supabase/") || strings.Contains(lower, "supabase.co") || strings.Contains(lower, "createclient(") && strings.Contains(lower, "supabase") {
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
