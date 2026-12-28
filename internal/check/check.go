// Package check implements the v0 deterministic production-gate checks.
//
// Every check is a pure function of the file tree: same tree, same
// findings. The model layer explains and fixes; it never decides.
package check

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// ToolVersion is reported in every report. It is a var so release
// builds can stamp it from the tag:
// -ldflags "-X github.com/AnujTiwari-SRE/production-quality-harness/internal/check.ToolVersion=X.Y.Z"
var ToolVersion = "0.5.2"

// LogicVersion versions detection logic itself. It is folded into
// CatalogueHash and MUST be bumped whenever detection behaviour
// changes, so a PASS cannot silently change meaning. The hash proves
// which catalogue+logic version ran; it does not prove the binary
// was built from unmodified source.
const LogicVersion = "12"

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

// Exception suppresses findings with a matching ID; Path, when set,
// is a prefix match against the finding's file path (never a
// substring of the evidence). Reason, Owner, and Expires
// (YYYY-MM-DD, at most 90 days out) are all required. At the paid
// profile no critical-severity finding can be suppressed (or
// baselined) at all, whatever check emitted it; at prototype/public
// suppressing a critical check additionally requires a Path. Path
// matching is exact or a directory-boundary prefix ("src" matches
// "src/app.js", never "src-evil/app.js"). A secret-like Reason or
// Owner invalidates the suppression and is never echoed. An invalid
// or expired suppression is not applied and is itself reported.
// Never paste a secret value into Reason.
type Exception struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	Owner   string `json:"owner"`
	Expires string `json:"expires"`
}

// CheckInfo describes one catalogue check. Severity is the ceiling:
// calibration may emit a finding below it (e.g. SEC-001 info in test
// context), never above it. The catalogue is the gate's contract:
// its hash (including LogicVersion) is stamped on every verdict.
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
		{"PQH-IAC-001", "security-privacy", c, "Terraform exposes admin/database/public storage to the internet"},
		{"PQH-IAC-002", "security-privacy", c, "IAM policy grants Action * on Resource *"},
		{"PQH-IAC-003", "security-privacy", c, "Terraform state committed or hardcoded credential"},
		{"PQH-IAC-004", "security-privacy", h, "Terraform storage is not encrypted"},
		{"PQH-IAC-005", "reliability-ops", m, "Terraform has no version pinning"},
		{"PQH-IAC-006", "security-privacy", h, "Ansible unsafe execution (curl|sh, 0777, host keys off)"},
		{"PQH-IAC-007", "security-privacy", h, "Ansible secret task without no_log / security task ignores errors"},
		{"PQH-IAC-008", "security-privacy", c, "Plain-text password in Ansible variables"},
		{"PQH-IAC-009", "security-privacy", h, "Dockerfile executes unverified downloaded code"},
		{"PQH-IAC-010", "security-privacy", c, "Plain-text secret in Docker/compose environment"},
		{"PQH-IAC-011", "security-privacy", m, "Dockerfile copies whole context with no .dockerignore"},
		{"PQH-IAC-012", "reliability-ops", l, "apt-get install without version pins (info)"},
		{"PQH-IAC-013", "security-privacy", c, "Compose service privileged / docker.sock / host root mount"},
		{"PQH-IAC-014", "security-privacy", h, "Compose host network / public admin-db port / dangerous capability"},
		{"PQH-IAC-015", "reliability-ops", m, "Compose image floats on :latest"},
		{"PQH-IAC-016", "reliability-ops", l, "Compose services have no restart policy"},
		{"PQH-SEC-009", "security-privacy", m, "Heuristic: mutation route writes to DB, no auth guard recognized"},
		{"PQH-SEC-010", "security-privacy", h, "Heuristic: payment webhook without signature verification"},
		{"PQH-SEC-011", "security-privacy", c, "Sensitive secret in public client env var (bundle/source)"},
		{"PQH-SEC-012", "security-privacy", c, "Live probe: staging health/headers/Supabase RLS verified"},
		{"PQH-REL-007", "reliability-ops", c, "Dependency has known vulnerabilities (OSV, opt-in --audit-deps)"},
		{"PQH-SCAN-001", "reliability-ops", h, "Part of the tree could not be scanned (UNKNOWN)"},
	}
}

// CatalogueHash is a stable digest of the check catalogue.
func CatalogueHash() string {
	var b strings.Builder
	fmt.Fprintf(&b, "logic|%s\n", LogicVersion)
	for _, c := range Catalogue() {
		fmt.Fprintf(&b, "%s|%s|%s|%s\n", c.ID, c.Domain, c.Severity, c.Title)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:16]
}

// skipDirs are not content-scanned but are reported in
// Report.SkippedDirs — never silent. providerScanDirs (dist, build,
// nested testdata) ship or seed fixtures, so they still get a
// provider-pattern scan even though assignments there are noise.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true,
	"coverage": true, "__pycache__": true,
	".venv": true, "target": true,
}

var providerScanDirs = map[string]bool{"dist": true, "build": true, "testdata": true, ".next": true}

var catalogueByID = func() map[string]CheckInfo {
	m := map[string]CheckInfo{}
	for _, c := range Catalogue() {
		m[c.ID] = c
	}
	return m
}()

const maxScanBytes = 1 << 20 // 1 MiB of text per file is plenty for v0

type fileInfo struct {
	rel  string // slash-separated, relative to root
	size int64
}

type scanner struct {
	root          string
	files         []fileInfo
	providerFiles []fileInfo
	skippedDirs   []string
	filesSeen     int
	scanned       int
	unscanned     int
	byRel         map[string]bool
	fileSizes     map[string]int64
	findings      []finding.Finding
	unknowns      []finding.Unknown
	todo          int
	envRefs       bool
	cache         map[string]cachedRead
	cacheBytes    int64 // retained content bytes, capped (see storeCache)
	// envSecretCommitted: a committed env file held secret-like values.
	envSecretCommitted bool
	pkg                *packageJSON
	pkgKnown           bool
	pkgDone            bool
}

// add emits a finding through the catalogue registry: domain comes
// from the catalogue (single source), severity is capped at the
// catalogue ceiling, and an unknown ID is a programming error made
// visible as a CONFIG finding rather than silently emitted.
func (s *scanner) add(id, domain string, sev finding.Severity, title, evidence, remediation, source string) {
	s.addPath(id, sev, title, "", evidence, remediation, source)
}

func (s *scanner) addPath(id string, sev finding.Severity, title, path, evidence, remediation, source string) {
	info, known := catalogueByID[id]
	domain := "architecture-quality"
	if known {
		domain = info.Domain
		if sev.Rank() > info.Severity.Rank() {
			sev = info.Severity
		}
	} else {
		title = "Internal: uncatalogued check " + id + ": " + title
	}
	// Filenames and evidence are attacker-controlled text: a file
	// named with a provider token or ANSI escapes must not smuggle
	// either into the report (or the baseline, which persists the
	// redacted path consistently). Normal paths are unchanged, so
	// suppression path matching keeps working.
	title = sanitizeEvidence(title)
	path = sanitizeEvidence(path)
	evidence = sanitizeEvidence(evidence)
	repro := "pqh check <path> --json  # finding " + id
	if path != "" {
		repro = "pqh check <path> --json  # " + id + " at " + path
	}
	s.findings = append(s.findings, finding.Finding{
		ID: id, Domain: domain, Severity: sev, Title: title, Path: path,
		Evidence: evidence, Remediation: sanitizeEvidence(remediation), Source: source,
		Reproduction: repro,
		Origin:       "deterministic",
	})
}

// sanitizeEvidence redacts provider-pattern substrings and strips
// control characters (including ANSI escape introducers) from text
// that reaches a report. Applied at finding creation to title, path,
// evidence, and remediation, and again to report lists that are built
// outside addPath (unknowns, skipped dirs, excepted reason/owner).
func sanitizeEvidence(text string) string {
	for _, p := range providerPatterns {
		text = p.re.ReplaceAllString(text, "[redacted]")
	}
	for _, re := range feedbackSecretRes {
		text = re.ReplaceAllString(text, "[redacted]")
	}
	text = privateKeyHeaderRe.ReplaceAllString(text, "[redacted]")
	text = urlPasswordScanRe.ReplaceAllString(text, "$1://$2:[redacted]@$4")
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			// dropped: control / ANSI escape introducer
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Run checks the tree at root under the given profile. A zero profile
// means: use .pqh/config.json if it raises strictness, else public.
// Repo config can never lower strictness below the public floor (S6):
// the audited tree does not get to choose an easier gate.
func Run(root string, profile finding.Profile) (*finding.Report, error) {
	return RunWithOptions(root, profile, Options{})
}

// RunWithOptions is Run plus baseline handling (see baseline.go).
func RunWithOptions(root string, profile finding.Profile, opts Options) (*finding.Report, error) {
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
	// Config profile is always validated, even when --profile wins.
	var cfgProfile finding.Profile
	if cfg.Profile != "" {
		p, err := finding.ParseProfile(cfg.Profile)
		if err != nil {
			return nil, fmt.Errorf(".pqh/config.json: %w", err)
		}
		cfgProfile = p
	}
	profileSource := "flag"
	if profile == "" {
		profile = finding.ProfilePublic
		profileSource = "default"
		if cfgProfile != "" {
			if profileRank(cfgProfile) > profileRank(finding.ProfilePublic) {
				profile = cfgProfile
				profileSource = "config"
			} else if cfgProfile != finding.ProfilePublic {
				profileSource = "default-floor"
			} else {
				profileSource = "config"
			}
		}
	}

	s := &scanner{root: abs, byRel: map[string]bool{}, fileSizes: map[string]int64{}, cache: map[string]cachedRead{}}
	if err := s.walk(); err != nil {
		return nil, err
	}
	if cfgErr != nil {
		s.add("PQH-CONFIG-001", "architecture-quality", finding.SeverityMedium,
			"Project config is unreadable", cfgErr.Error(),
			"Fix .pqh/config.json so profile and exceptions are explicit. Unknown fields are rejected.",
			"docs/ARCHITECTURE.md (project profile)")
	}
	if profileSource == "default-floor" {
		s.add("PQH-CONFIG-001", "architecture-quality", finding.SeverityInfo,
			"Config profile below public floor ignored",
			".pqh/config.json requests profile "+string(cfgProfile)+"; repo config may only raise strictness, so public was used",
			"Pass --profile explicitly for a prototype run; CI should always pass --profile explicitly.",
			"docs/ARCHITECTURE.md (project profile)")
	}

	s.checkSecretsAndContent()
	s.checkEnvFiles()
	s.checkManifests()
	s.checkTests()
	s.checkCI()
	s.checkReadme()
	s.checkGitignore()
	s.checkDockerfiles()
	s.checkLargeFiles()
	s.checkTodoDensity()
	s.checkSupabaseHints()
	s.checkIaC()
	s.checkFrameworkRoutes()
	if opts.AuditDeps {
		s.checkAuditDeps(opts)
	}
	if len(s.files) == 0 && len(s.providerFiles) == 0 {
		s.unknowns = append(s.unknowns, finding.Unknown{
			CheckID: "PQH-SCAN-001",
			Reason:  "no files found in target tree; nothing could be verified",
		})
	}
	sort.Strings(s.skippedDirs)

	findings, excepted := applyExceptions(s.findings, cfg.AllSuppressions(), s, profile)
	sortFindings(findings)

	// Baseline (ratchet): write first if asked, then apply. An
	// invalid baseline is a CONFIG finding and is not applied.
	baselinePath := opts.BaselinePath
	if baselinePath == "" {
		baselinePath = defaultBaselinePath(abs)
	} else if !filepath.IsAbs(baselinePath) {
		baselinePath = filepath.Join(abs, baselinePath)
	}
	baselineWritten := false
	if opts.WriteBaseline {
		if err := writeBaselineFileChecked(abs, baselinePath, s.baselineEntries(findings), opts.BaselinePath != ""); err != nil {
			return nil, fmt.Errorf("write baseline: %w", err)
		}
		baselineWritten = true
	}
	baselined := []finding.Finding{}
	baselineApplied := false
	if !opts.NoBaseline {
		entries, err := loadBaselineFileChecked(abs, baselinePath, opts.BaselinePath != "")
		switch {
		case err == nil:
			findings, baselined = s.applyBaseline(findings, entries, profile)
			baselineApplied = true
		case os.IsNotExist(err) && opts.BaselinePath == "":
			// No baseline file: normal run.
		default:
			s.add("PQH-CONFIG-001", "architecture-quality", finding.SeverityMedium,
				"Baseline file is unreadable, not applied",
				baselinePath+": "+err.Error(),
				"Fix or delete .pqh/baseline.json (regenerate with pqh check --write-baseline). An unreadable baseline never silently unblocks findings.",
				"docs/ARCHITECTURE.md (anti-weakening: baseline is a ratchet)")
			findings = append(findings, s.findings[len(s.findings)-1])
			sortFindings(findings)
		}
	}

	counts := map[finding.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	verdict := finding.VerdictForReport(findings, s.unknowns, len(excepted), profile, s.skippedDirs)
	// Baselined critical/high debt prevents a clean PASS.
	if verdict == finding.VerdictPass {
		for _, f := range baselined {
			if f.Severity.Rank() >= finding.SeverityHigh.Rank() {
				verdict = finding.VerdictPassWithFixes
				break
			}
		}
	}
	emitted, omitted := capFindings(findings, 50)
	if s.unknowns == nil {
		s.unknowns = []finding.Unknown{}
	}
	if excepted == nil {
		excepted = []finding.ExceptedFinding{}
	}
	if s.skippedDirs == nil {
		s.skippedDirs = []string{}
	}
	// Emission caps for the auxiliary lists, mirroring capFindings:
	// verdict/score/counts above already used the full totals, and
	// the omitted counts are reported — never silent truncation.
	unknownsEmitted, unknownsOmitted := capUnknowns(s.unknowns, maxEmittedUnknowns)
	exceptedEmitted, exceptedOmitted := capExcepted(excepted, maxEmittedExcepted)
	baselinedEmitted, baselinedOmitted := capBaselined(baselined, maxEmittedBaselined)
	// Sanitize report text built outside addPath (unknown reasons
	// and skipped dirs carry raw relative paths; excepted entries
	// carry config-supplied reason/owner).
	for i := range unknownsEmitted {
		unknownsEmitted[i].Reason = sanitizeEvidence(unknownsEmitted[i].Reason)
	}
	for i := range exceptedEmitted {
		exceptedEmitted[i].Reason = sanitizeEvidence(exceptedEmitted[i].Reason)
		exceptedEmitted[i].Owner = sanitizeEvidence(exceptedEmitted[i].Owner)
	}
	skippedDirs := make([]string, len(s.skippedDirs))
	for i, dir := range s.skippedDirs {
		skippedDirs[i] = sanitizeEvidence(dir)
	}
	for i := range baselinedEmitted {
		baselinedEmitted[i].Title = sanitizeEvidence(baselinedEmitted[i].Title)
		baselinedEmitted[i].Path = sanitizeEvidence(baselinedEmitted[i].Path)
		baselinedEmitted[i].Evidence = sanitizeEvidence(baselinedEmitted[i].Evidence)
	}
	return &finding.Report{
		SchemaVersion:    finding.SchemaVersion,
		Tool:             "pqh",
		ToolVersion:      ToolVersion,
		GateVersion:      ToolVersion,
		CatalogueHash:    CatalogueHash(),
		Profile:          profile,
		ProfileSource:    profileSource,
		Target:           root,
		Verdict:          verdict,
		Score:            baselineCappedScore(findings, s.unknowns, len(excepted), len(baselined), verdict, s.skippedDirs),
		ScannedFiles:     s.scanned,
		FilesSeen:        s.filesSeen,
		SkippedDirs:      skippedDirs,
		UnscannedFiles:   s.unscanned,
		Counts:           counts,
		Findings:         emitted,
		Excepted:         exceptedEmitted,
		SuppressedCount:  len(excepted),
		Unknowns:         unknownsEmitted,
		FindingsOmitted:  omitted,
		UnknownsOmitted:  unknownsOmitted,
		ExceptedOmitted:  exceptedOmitted,
		BaselinedOmitted: baselinedOmitted,
		Baselined:        baselinedEmitted,
		BaselinedCount:   len(baselined),
		BaselineApplied:  baselineApplied,
		BaselineWritten:  baselineWritten,
	}, nil
}

// baselineCappedScore: like suppressions, an active baseline caps
// the score at 94 — ratcheted debt is visible in the number.
func baselineCappedScore(findings []finding.Finding, unknowns []finding.Unknown, suppressed, baselined int, verdict finding.Verdict, skippedDirs []string) int {
	score := finding.ScoreForReport(findings, unknowns, suppressed, verdict, skippedDirs)
	if baselined > 0 && score > 94 {
		score = 94
	}
	return score
}

func profileRank(p finding.Profile) int {
	switch p {
	case finding.ProfilePrototype:
		return 0
	case finding.ProfilePaid:
		return 2
	default:
		return 1
	}
}

// capFindings limits emitted findings per check ID (first N after
// sorting) while Counts stay truthful; omitted counts are reported.
func capFindings(findings []finding.Finding, perCheck int) ([]finding.Finding, map[string]int) {
	seen := map[string]int{}
	var emitted []finding.Finding
	var omitted map[string]int
	for _, f := range findings {
		seen[f.ID]++
		if seen[f.ID] > perCheck {
			if omitted == nil {
				omitted = map[string]int{}
			}
			omitted[f.ID]++
			continue
		}
		emitted = append(emitted, f)
	}
	if emitted == nil {
		emitted = []finding.Finding{}
	}
	return emitted, omitted
}

// Emission caps for auxiliary report lists. A hostile or huge tree
// can generate unbounded unknowns/excepted/baselined entries; the
// emitted lists are capped and the omitted counts reported, while
// verdict, score, and summary counts use the full totals.
const (
	maxEmittedUnknowns  = 200
	maxEmittedExcepted  = 200
	maxEmittedBaselined = 200
)

func capUnknowns(in []finding.Unknown, max int) ([]finding.Unknown, int) {
	if len(in) <= max {
		return in, 0
	}
	return in[:max], len(in) - max
}

func capExcepted(in []finding.ExceptedFinding, max int) ([]finding.ExceptedFinding, int) {
	if len(in) <= max {
		return in, 0
	}
	return in[:max], len(in) - max
}

func capBaselined(in []finding.Finding, max int) ([]finding.Finding, int) {
	if len(in) <= max {
		return in, 0
	}
	return in[:max], len(in) - max
}

// loadConfig reads .pqh/config.json fail-closed: a symlinked .pqh
// directory or config leaf, or a non-regular file (FIFO/device), is
// refused by Lstat before any open, so a hostile tree cannot hang
// the gate on a FIFO or redirect the config outside the tree.
// Trailing data after the JSON value and duplicate object keys are
// rejected: what the gate reads must be exactly what a reviewer sees.
func loadConfig(root string) (Config, error) {
	var cfg Config
	dir := filepath.Join(root, ".pqh")
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return cfg, fmt.Errorf(".pqh/config.json: refusing to read config through symlinked .pqh directory")
		}
		if !info.IsDir() {
			return cfg, fmt.Errorf(".pqh/config.json: .pqh is not a directory")
		}
	} else if !os.IsNotExist(err) {
		return cfg, err
	}
	path := filepath.Join(dir, "config.json")
	leaf, err := checkRegularLeaf(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf(".pqh/config.json: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	// Verify the opened file is the regular file we Lstat'ed (a swap
	// to a FIFO/symlink between check and open is refused).
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || !os.SameFile(leaf, info) {
		return cfg, fmt.Errorf(".pqh/config.json: config file changed while opening; refusing to read it")
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return cfg, err
	}
	if len(data) > 1<<20 {
		return Config{}, fmt.Errorf(".pqh/config.json: config exceeds the 1 MiB limit")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return Config{}, fmt.Errorf(".pqh/config.json: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf(".pqh/config.json: %w", err)
	}
	// Trailing garbage (a second value or junk) is rejected, not
	// ignored: the reviewed file and the parsed file must agree.
	if dec.More() {
		return Config{}, fmt.Errorf(".pqh/config.json: trailing data after the config object")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Config{}, fmt.Errorf(".pqh/config.json: trailing data after the config object")
	}
	return cfg, nil
}

// rejectDuplicateJSONKeys walks the JSON token stream and rejects
// any object that repeats a key. encoding/json silently keeps the
// last value, which would let a reviewed "profile" differ from the
// parsed one.
func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil // scalar
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := keyTok.(string)
				if seen[key] {
					return fmt.Errorf("duplicate key %q in JSON object", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token() // closing }
			return err
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token() // closing ]
			return err
		}
		return nil
	}
	return walk()
}

// unsuppressableAtPaid lists every catalogue check whose severity
// ceiling is critical (plus SEC-010, high but a payment-auth check):
// at the paid profile none of them can be suppressed or baselined.
// baseline.go reads this same map, so the rule covers both paths.
// REL-007 is included although its findings vary in severity — the
// catalogue ceiling is critical, and a known-vulnerable dependency
// at paid is fixed or the profile is wrong, never papered over.
// applyExceptions additionally refuses, by severity at apply time,
// any critical-severity finding at paid whatever check emitted it.
var unsuppressableAtPaid = map[string]bool{
	"PQH-SEC-001": true, "PQH-SEC-002": true, "PQH-SEC-008": true,
	"PQH-SEC-010": true, "PQH-SEC-011": true, "PQH-SEC-012": true,
	"PQH-COR-001": true,
	"PQH-IAC-001": true, "PQH-IAC-002": true, "PQH-IAC-003": true,
	"PQH-IAC-008": true, "PQH-IAC-010": true, "PQH-IAC-013": true,
	"PQH-REL-007": true,
}

const maxSuppressionDays = 90

// suppressionPathMatches: a suppression path matches a finding path
// exactly, or as a directory prefix ending at a "/" boundary. "src"
// and "src/" match "src/app.js"; neither matches "src-evil/app.js",
// and "." matches nothing.
func suppressionPathMatches(suppressionPath, findingPath string) bool {
	prefix := strings.TrimSuffix(suppressionPath, "/")
	if prefix == "" || prefix == "." {
		return false
	}
	return findingPath == prefix || strings.HasPrefix(findingPath, prefix+"/")
}

// applyExceptions validates every suppression up front (invalid ones
// are reported even if they match nothing), then applies the valid
// ones. Config findings themselves are never suppressible.
func applyExceptions(findings []finding.Finding, exceptions []Exception, s *scanner, profile finding.Profile) ([]finding.Finding, []finding.ExceptedFinding) {
	now := time.Now().UTC().Truncate(24 * time.Hour)
	reportInvalid := func(ex Exception, why string) {
		s.add("PQH-CONFIG-002", "architecture-quality", finding.SeverityMedium,
			"Suppression invalid or expired, not applied",
			fmt.Sprintf(".pqh/config.json suppression for %s: %s", ex.ID, why),
			"Suppressions need reason, owner, and an expiry at most 90 days out. No critical-severity finding can be suppressed at paid; elsewhere critical checks need a path. Reason/owner must never contain a secret value. Fix the finding, or renew deliberately.",
			"docs/ARCHITECTURE.md (anti-weakening: suppressions are time-boxed)")
	}
	var valid []Exception
	for _, ex := range exceptions {
		info, known := catalogueByID[ex.ID]
		switch {
		case !known:
			reportInvalid(ex, "unknown check id (not in catalogue)")
		case strings.TrimSpace(ex.Reason) == "":
			reportInvalid(ex, "no reason recorded")
		case strings.TrimSpace(ex.Owner) == "":
			reportInvalid(ex, "no owner recorded")
		case secretLikeReason(ex.Reason) || secretLikeReason(ex.Owner):
			// Never echo the offending text: it may be the secret.
			reportInvalid(ex, "reason/owner looks like it contains a secret value; describe the finding, never paste the credential (value not echoed)")
		default:
			expiry, err := time.Parse("2006-01-02", strings.TrimSpace(ex.Expires))
			switch {
			case err != nil:
				reportInvalid(ex, "expires missing or not YYYY-MM-DD")
			case expiry.Before(now):
				reportInvalid(ex, "expired on "+ex.Expires+"; the finding has returned")
			case expiry.After(now.AddDate(0, 0, maxSuppressionDays)):
				reportInvalid(ex, "expires more than 90 days out; suppressions are time-boxed")
			case profile == finding.ProfilePaid && unsuppressableAtPaid[ex.ID]:
				reportInvalid(ex, "critical-severity checks cannot be suppressed at the paid profile")
			case info.Severity == finding.SeverityCritical && strings.TrimSpace(ex.Path) == "":
				reportInvalid(ex, "suppressing a critical check requires a path prefix")
			default:
				valid = append(valid, ex)
			}
		}
	}
	used := make([]bool, len(valid))
	// Index valid suppressions by check ID so matching is not
	// O(findings x suppressions) on a hostile config/tree pair.
	byID := map[string][]int{}
	for i, ex := range valid {
		byID[ex.ID] = append(byID[ex.ID], i)
	}
	var kept []finding.Finding
	var excepted []finding.ExceptedFinding
	for _, f := range findings {
		matched := false
		// Paid rule by severity at apply time: a critical-severity
		// finding cannot be suppressed at paid, whatever check
		// emitted it (the catalogue list above is the first gate;
		// this is the belt to its braces).
		paidCritical := profile == finding.ProfilePaid && f.Severity == finding.SeverityCritical
		if f.ID != "PQH-CONFIG-001" && f.ID != "PQH-CONFIG-002" && !paidCritical {
			for _, i := range byID[f.ID] {
				ex := valid[i]
				if ex.Path != "" && !suppressionPathMatches(ex.Path, f.Path) {
					continue
				}
				excepted = append(excepted, finding.ExceptedFinding{
					Finding: f, Reason: ex.Reason, Owner: ex.Owner, Expires: ex.Expires})
				used[i] = true
				matched = true
				break
			}
		}
		if !matched {
			kept = append(kept, f)
		}
	}
	for i, ex := range valid {
		if !used[i] {
			s.add("PQH-CONFIG-002", "architecture-quality", finding.SeverityMedium,
				"Suppression matches no finding",
				fmt.Sprintf(".pqh/config.json suppression for %s (path %q) matched nothing; stale suppressions hide future findings", ex.ID, ex.Path),
				"Remove suppressions whose finding is gone; re-add deliberately if it returns.",
				"docs/ARCHITECTURE.md (anti-weakening: suppressions are time-boxed)")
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
			rel, _ := filepath.Rel(s.root, path)
			s.unknowns = append(s.unknowns, finding.Unknown{
				CheckID: "PQH-SCAN-001",
				Reason:  filepath.ToSlash(rel) + " could not be walked: " + err.Error(),
			})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(s.root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		// Symlinks are never followed (S7): a symlinked dir could
		// hide code or escape the tree; a symlinked file could read
		// outside the root. Recorded as UNKNOWN, documented.
		if d.Type()&fs.ModeSymlink != 0 {
			s.unknowns = append(s.unknowns, finding.Unknown{
				CheckID: "PQH-SCAN-001",
				Reason:  rel + " is a symlink; symlinks are not followed, so its content was not scanned",
			})
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				s.skippedDirs = append(s.skippedDirs, rel)
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			s.unknowns = append(s.unknowns, finding.Unknown{
				CheckID: "PQH-SCAN-001",
				Reason:  rel + " could not be stat'ed; not scanned",
			})
			return nil
		}
		if !info.Mode().IsRegular() {
			s.unknowns = append(s.unknowns, finding.Unknown{
				CheckID: "PQH-SCAN-001",
				Reason:  rel + " is not a regular file; not scanned",
			})
			return nil
		}
		s.filesSeen++
		fi := fileInfo{rel: rel, size: info.Size()}
		s.fileSizes[rel] = info.Size()
		if inProviderScanDir(rel) {
			s.providerFiles = append(s.providerFiles, fi)
			return nil
		}
		s.files = append(s.files, fi)
		s.byRel[rel] = true
		return nil
	})
}

// inProviderScanDir: any path segment is dist/build/testdata. The
// root itself being such a dir still scans normally because segments
// are relative to the root.
func inProviderScanDir(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, seg := range parts[:len(parts)-1] {
		if providerScanDirs[seg] {
			return true
		}
	}
	return false
}

type readState int

const (
	readOK readState = iota
	readBinary
	readTooLarge
	readUnreadable
)

type cachedRead struct {
	content string
	state   readState
}

// maxCacheBytes bounds total retained file content in the scanner
// cache. Beyond it, reads are not retained and later checks re-read
// the file: correctness is preserved, memory is not exhausted by a
// huge tree of just-under-1MiB files.
const maxCacheBytes = 256 << 20

func (s *scanner) storeCache(rel string, result cachedRead) {
	if _, ok := s.cache[rel]; ok {
		return
	}
	if s.cacheBytes+int64(len(result.content)) > maxCacheBytes {
		return // do not retain; re-read next time
	}
	s.cacheBytes += int64(len(result.content))
	s.cache[rel] = result
}

// readState reads a file once (cached), stat-first via the walk's
// size, capped with LimitReader so a growing file or FIFO can never
// hang or exhaust memory (S7).
func (s *scanner) readState(rel string) (string, readState) {
	if c, ok := s.cache[rel]; ok {
		return c.content, c.state
	}
	var result cachedRead
	f, err := os.Open(filepath.Join(s.root, filepath.FromSlash(rel)))
	if err != nil {
		result = cachedRead{state: readUnreadable}
		s.storeCache(rel, result)
		return result.content, result.state
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		result = cachedRead{state: readUnreadable}
		s.storeCache(rel, result)
		return result.content, result.state
	}
	if info.Size() > maxScanBytes {
		result = cachedRead{state: readTooLarge}
		s.storeCache(rel, result)
		return result.content, result.state
	}
	data, err := io.ReadAll(io.LimitReader(f, maxScanBytes+1))
	switch {
	case err != nil:
		result = cachedRead{state: readUnreadable}
	case len(data) > maxScanBytes:
		result = cachedRead{state: readTooLarge}
	default:
		if decoded, ok := decodeUTF16BOM(data); ok {
			// Windows-generated text (e.g. `supabase gen types`
			// types_db.ts) is UTF-16 with a BOM: decode in memory
			// and scan it like any other text instead of UNKNOWN.
			result = cachedRead{content: decoded, state: readOK}
		} else if bytes.IndexByte(data, 0) >= 0 {
			result = cachedRead{state: readBinary}
		} else {
			result = cachedRead{content: string(data), state: readOK}
		}
	}
	s.storeCache(rel, result)
	return result.content, result.state
}

func (s *scanner) read(rel string) (string, bool) {
	content, state := s.readState(rel)
	return content, state == readOK
}

// decodeUTF16BOM decodes a UTF-16 LE (FF FE) or BE (FE FF)
// BOM-prefixed file to UTF-8 text. ok=false means "not plausibly
// UTF-16 text": no BOM, or decoded content that is really binary
// (NULs, a flood of control characters, or mostly replacement
// runes from unpaired surrogates) — the caller then falls through
// to the normal binary UNKNOWN path. An odd trailing byte is
// dropped (truncated final code unit cannot hide a secret).
func decodeUTF16BOM(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	var bigEndian bool
	switch {
	case data[0] == 0xFF && data[1] == 0xFE:
		// UTF-32 LE also starts FF FE 00 00; that is not UTF-16
		// text we can scan — leave it binary/UNKNOWN.
		if len(data) >= 4 && data[2] == 0 && data[3] == 0 {
			return "", false
		}
	case data[0] == 0xFE && data[1] == 0xFF:
		bigEndian = true
	default:
		return "", false
	}
	body := data[2:]
	units := make([]uint16, 0, len(body)/2)
	for i := 0; i+1 < len(body); i += 2 {
		if bigEndian {
			units = append(units, uint16(body[i])<<8|uint16(body[i+1]))
		} else {
			units = append(units, uint16(body[i+1])<<8|uint16(body[i]))
		}
	}
	runes := utf16.Decode(units)
	controls, replacements := 0, 0
	for _, r := range runes {
		switch {
		case r == 0:
			return "", false // decoded NUL: binary wearing a BOM
		case r == '�':
			replacements++
		case r < 0x20 && r != '\t' && r != '\n' && r != '\r':
			controls++
		case r == 0x7F:
			controls++
		}
	}
	if len(runes) > 0 && (controls*20 > len(runes) || replacements*10 > len(runes)) {
		return "", false
	}
	return string(runes), true
}

// isSafeAssetExt: known-safe binary asset extensions are counted as
// unscanned instead of UNKNOWN. Anything text-like (or unknown)
// that is binary is an UNKNOWN — a NUL byte in a .js/.json/.env
// must never pass silently.
func isSafeAssetExt(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".avif",
		".woff", ".woff2", ".ttf", ".otf", ".eot",
		".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov",
		".pdf", ".zip", ".gz", ".tar", ".wasm", ".bin", ".dat",
		".exe", ".dll", ".so", ".dylib", ".class", ".jar",
		".pxm", ".db", ".sqlite", ".sqlite3", ".lockb":
		return true
	}
	return false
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

var envRefRe = regexp.MustCompile(`process\.env\.|os\.Getenv\(|os\.environ|System\.getenv`)

// isEnvFile: .env, .env.<anything>, .envrc, and uppercase variants
// (.ENV, .Env.Production) are env files. Templates (.env.example /
// .sample / .template, any case) are not.
func isEnvFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	if base == ".env.example" || base == ".env.sample" || base == ".env.template" {
		return false
	}
	return base == ".env" || strings.HasPrefix(base, ".env.") ||
		base == ".envrc" || strings.HasPrefix(base, ".envrc.")
}

// secretLikeEnvKey reports whether an env var name implies a secret
// value. Public-by-design prefixes (NEXT_PUBLIC_/VITE_/PUBLIC_) and
// anon/publishable keys are excluded: they are meant to ship.
func secretLikeEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	if hasPublicPrefix(upper) {
		return false
	}
	if strings.Contains(upper, "PUBLISHABLE") || strings.Contains(upper, "_ANON_") || strings.HasSuffix(upper, "_ANON_KEY") {
		return false
	}
	if strings.HasSuffix(upper, "_KEY") || strings.HasSuffix(upper, "_PASS") {
		return true
	}
	for _, marker := range []string{"SECRET", "TOKEN", "PASSWORD", "PASSWD", "PRIVATE", "API_KEY", "APIKEY", "ACCESS_KEY", "CLIENT_SECRET", "AUTH_KEY", "SIGNING", "JWT", "DSN", "CREDENTIAL", "ENCRYPTION"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

var urlPasswordRe = regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`)

// envSecretKeys parses an env file and returns the names (never the
// values) of keys that look like real secrets: secret-like name with a
// non-placeholder value, a sensitive public-prefix name (VITE_/
// NEXT_PUBLIC_ secrets ship to browsers), or any value embedding a
// URL password. Quoted values may span lines; the lines are joined
// before judging, so a secret cannot hide below the first line.
func envSecretKeys(content string) []string {
	var keys []string
	lines := strings.Split(content, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[i]), "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if len(value) >= 1 && (value[0] == '"' || value[0] == '\'') {
			quote := value[0]
			// Join a multiline quoted value until its closing quote
			// (bounded, so an unterminated quote cannot swallow the
			// whole file into one value).
			for strings.IndexByte(value[1:], quote) < 0 && i+1 < len(lines) && len(value) < 8192 {
				i++
				value += "\n" + lines[i]
			}
			if end := strings.IndexByte(value[1:], quote); end >= 0 {
				value = value[1 : 1+end]
			} else {
				value = strings.Trim(value, `"'`)
			}
			value = strings.ReplaceAll(value, "\n", "")
		} else if idx := strings.Index(value, " #"); idx >= 0 {
			value = strings.TrimSpace(value[:idx])
		}
		if value == "" || isSupabaseDemoJWT(value) {
			continue
		}
		// A URL value is judged by its password, not its host: a real
		// password at db.example.com or evil.example stays critical,
		// and a placeholder password stays a placeholder wherever it
		// points. A URL password for a loopback host is local-dev
		// config. The host is parsed properly: "@localhost" as a
		// substring (localhost.evil.example) does not exempt anything.
		if m := urlPasswordScanRe.FindStringSubmatch(value); m != nil {
			pass := m[3]
			if !urlHostLoopback(value) && len(pass) >= 8 &&
				!dummyValue(pass) && !placeholderPrefixValue(pass) && !placeholderishValue(pass) &&
				!strings.ContainsAny(pass, "[]<>{}") && !strings.Contains(pass, "${") {
				keys = append(keys, key)
			}
			continue
		}
		// Provider-format value under any (even innocent) key name
		// is a leaked credential: sb_secret_/sbp_/glpat-/npm_ and
		// every other provider pattern, not only secret-named keys.
		providerValue := false
		for _, pat := range providerPatterns {
			for _, loc := range pat.re.FindAllStringIndex(value, -1) {
				if !isPlaceholderToken(value[loc[0]:loc[1]]) && hasTokenBoundary(value, loc) {
					providerValue = true
				}
			}
		}
		if providerValue {
			keys = append(keys, key)
			continue
		}
		if dummyValue(value) || placeholderPrefixValue(value) || placeholderishValue(value) {
			continue
		}
		localURL := urlHostLoopback(value)
		switch {
		case secretLikeEnvKey(key) && len(value) >= 8 && !localURL:
			keys = append(keys, key)
		case sensitivePublicEnvKey(key) && publicSecretValueReal(value):
			// VITE_/NEXT_PUBLIC_ secret-named values are inlined into
			// the client bundle; even a short one (<12 chars) flags.
			keys = append(keys, key)
		case urlPasswordRe.MatchString(value) && !localURL:
			keys = append(keys, key)
		}
	}
	return keys
}

// sensitivePublicEnvKey: a public-prefix env name (NEXT_PUBLIC_,
// VITE_, REACT_APP_, PUBLIC_) that names a credential value, not a
// public-by-design anon/publishable key or a boolean flag.
func sensitivePublicEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	if !hasPublicPrefix(upper) {
		return false
	}
	if strings.Contains(upper, "ANON") || strings.Contains(upper, "PUBLISHABLE") {
		return false
	}
	for _, marker := range []string{"SERVICE_ROLE", "SECRET", "PRIVATE", "PASSWORD", "TOKEN", "API_KEY"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

// publicSecretValueReal: a public-prefix secret value is real-looking
// at 12+ chars, or at 6+ chars when it is not a plain word/boolean
// (digit, symbol, or mixed case present).
func publicSecretValueReal(value string) bool {
	if strings.Contains(value, "${") || strings.HasPrefix(value, "pk_live_") || strings.HasPrefix(value, "pk_test_") {
		return false
	}
	switch strings.ToLower(value) {
	case "true", "false", "enabled", "disabled", "yes", "no", "on", "off":
		return false
	}
	if len(value) >= 12 {
		return true
	}
	if len(value) < 6 {
		return false
	}
	var digit, upper, lower, symbol bool
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		default:
			symbol = true
		}
	}
	return digit || symbol || (upper && lower)
}

func isEnvTemplate(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == ".env.example" || base == ".env.sample" || base == ".env.template"
}

// isEnvTemplateLike: template/test env files (.env.example, .env.sample,
// .env.template, .env.test). Calibration: these carry placeholders and
// local-test defaults by design, so secret-like values there are info,
// not critical — unless a value is a provider-format key, which is a
// leaked credential in any file (SEC-002 guardrail).
func isEnvTemplateLike(rel string) bool {
	return isEnvTemplate(rel) || strings.ToLower(filepath.Base(rel)) == ".env.test"
}

// checkEnvFiles (SEC-002/003, v0.2 calibration): a committed env file
// blocks only when it actually contains secret-like values. Public
// defaults (.env.development with VITE_ flags and URLs — Excalidraw,
// PocketBase) are an info note, not a critical. Template/test env
// files are info for secret-like values, critical only for a
// provider-format key.
func (s *scanner) checkEnvFiles() {
	publicDefaults := false
	// Provider-scan dirs (dist/build/.next/testdata) are included:
	// scanFileContent returns early for env files, so iterating only
	// s.files left dist/.env and friends completely unscanned — a
	// clean PASS with a committed secret. Env files get SEC-002
	// treatment wherever they sit.
	all := append(append([]fileInfo{}, s.files...), s.providerFiles...)
	for _, f := range all {
		inProviderDir := inProviderScanDir(f.rel)
		if isEnvTemplateLike(f.rel) {
			content, ok := s.read(f.rel)
			switch {
			case ok && contentHasProviderSecret(content):
				s.envSecretCommitted = true
				s.addPath("PQH-SEC-002", finding.SeverityCritical,
					"Env template/test file contains a provider-format key", f.rel,
					f.rel+" contains a provider-format credential (value redacted); template/test naming does not make a real key safe",
					"Remove the key, rotate it (it is compromised once committed), and keep only names and placeholders in template/test env files.",
					"Microsoft SDL: secrets management")
			case ok:
				if keys := envSecretKeys(content); len(keys) > 0 {
					s.addPath("PQH-SEC-002", finding.SeverityInfo,
						"Env template/test file sets secret-like keys (downgraded, not blocking)", f.rel,
						fmt.Sprintf("%s sets secret-like keys (%s) to non-placeholder values (values redacted); template/test env files carry local defaults by design", f.rel, strings.Join(keys, ", ")),
						"No action required if these are placeholders/local-test defaults. If any value is a real credential, rotate it and replace it with a placeholder; provider-format keys block even here.",
						"Microsoft SDL: secrets management")
				}
			default:
				s.addPath("PQH-SEC-002", finding.SeverityInfo,
					"Env template/test file could not be parsed (downgraded, not blocking)", f.rel,
					f.rel+" is present and could not be parsed, so its values were not verified",
					"Keep template/test env files small and text-only with placeholder values.",
					"Microsoft SDL: secrets management")
			}
			continue
		}
		if !isEnvFile(f.rel) {
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			s.addPath("PQH-SEC-002", finding.SeverityCritical,
				"Environment file committed to the tree (unreadable, assumed sensitive)", f.rel,
				f.rel+" is present and could not be parsed",
				"Remove it from version control and commit a .env.example with names only.",
				"Microsoft SDL: secrets management")
			continue
		}
		if contentHasProviderSecret(content) {
			// A provider-format key under any key name (FOO=AKIA...)
			// is a leaked credential, not a public default.
			s.envSecretCommitted = true
			s.addPath("PQH-SEC-002", finding.SeverityCritical,
				"Committed env file contains a provider-format key", f.rel,
				f.rel+" contains a provider-format credential (value redacted)",
				"Remove it from version control, rotate the key (it is compromised once committed), and commit a .env.example with names only.",
				"Microsoft SDL: secrets management")
		} else if keys := envSecretKeys(content); len(keys) > 0 {
			s.envSecretCommitted = true
			s.addPath("PQH-SEC-002", finding.SeverityCritical,
				"Committed env file contains secret-like values", f.rel,
				fmt.Sprintf("%s sets secret-like keys (%s) to non-placeholder values (values redacted)", f.rel, strings.Join(keys, ", ")),
				"Remove it from version control, rotate every secret in it, and commit a .env.example with names only.",
				"Microsoft SDL: secrets management")
		} else {
			if !inProviderDir {
				publicDefaults = true
			}
			s.addPath("PQH-SEC-002", finding.SeverityInfo,
				"Committed env file with public defaults only (not blocking)", f.rel,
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
	Main         string            `json:"main"`
	Module       string            `json:"module"`
	Exports      json.RawMessage   `json:"exports"`
}

func (s *scanner) parsePackageJSON(rel string) *packageJSON {
	content, ok := s.read(rel)
	if !ok {
		return nil
	}
	var pkg packageJSON
	if err := json.Unmarshal([]byte(content), &pkg); err != nil {
		s.addPath("PQH-COR-001", finding.SeverityCritical,
			"package.json does not parse", rel, rel+": "+err.Error(),
			"Fix the manifest; nothing downstream (install, CI, deploy) can be trusted until it parses.",
			"Software Engineering at Google: build correctness")
		return nil
	}
	return &pkg
}

func (s *scanner) packageJSON() (*packageJSON, bool) {
	if s.pkgDone {
		return s.pkg, s.pkgKnown
	}
	s.pkgDone = true
	if !s.has("package.json") {
		return nil, false
	}
	s.pkgKnown = true
	s.pkg = s.parsePackageJSON("package.json")
	return s.pkg, true
}

var lockfileNames = []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"}

// lockfileOK: a plausible lockfile exists beside the manifest (or
// at the root for monorepos). A 3-byte "{ }" artefact is not a
// lockfile: each type needs a minimum size and, when readable
// within the content cap, its format marker. Oversize lockfiles
// (>1 MiB, normal in monorepos — documenso's is 1.17 MB) count on
// size alone; they cannot be an empty artefact.
func (s *scanner) lockfileOK(dir string) bool {
	for _, name := range lockfileNames {
		for _, cand := range []string{joinRel(dir, name), name} {
			size, ok := s.fileSizes[cand]
			if !ok || size < lockfileMinBytes(name) {
				continue
			}
			if size > maxScanBytes {
				return true
			}
			content, readable := s.read(cand)
			if !readable {
				// bun.lockb is binary; size is its plausibility.
				if name == "bun.lockb" {
					return true
				}
				continue
			}
			if lockfileContentPlausible(name, content) {
				return true
			}
		}
	}
	return false
}

func lockfileMinBytes(name string) int64 {
	switch name {
	case "package-lock.json":
		return 40 // {"name":...,"lockfileVersion":3,"packages":{...}}
	case "bun.lockb":
		return 100
	default: // yarn.lock, pnpm-lock.yaml, bun.lock
		return 20
	}
}

func lockfileContentPlausible(name, content string) bool {
	switch name {
	case "package-lock.json":
		return strings.Contains(content, `"lockfileVersion"`) ||
			strings.Contains(content, `"packages"`) ||
			strings.Contains(content, `"dependencies"`)
	case "yarn.lock":
		return strings.Contains(content, "# yarn lockfile") ||
			strings.Contains(content, "__metadata") ||
			strings.Contains(content, "resolved ") ||
			strings.Contains(content, "resolution:")
	case "pnpm-lock.yaml", "bun.lock":
		return strings.Contains(content, "lockfileVersion")
	case "bun.lockb":
		return true
	}
	return false
}

func isLockfileName(rel string) bool {
	base := filepath.Base(rel)
	for _, name := range lockfileNames {
		if base == name {
			return true
		}
	}
	return false
}

func joinRel(dir, name string) string {
	if dir == "." || dir == "" {
		return name
	}
	return dir + "/" + name
}

var goVersionRe = regexp.MustCompile(`(?m)^go \d+\.\d+`)

// checkManifests covers every package.json in the tree (C2: nested
// monorepo manifests, not root-only).
func (s *scanner) checkManifests() {
	for _, f := range s.files {
		if filepath.Base(f.rel) != "package.json" {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(f.rel))
		pkg := s.parsePackageJSON(f.rel)
		if f.rel == "package.json" && !s.pkgDone {
			s.pkg, s.pkgKnown, s.pkgDone = pkg, true, true
		}
		if !s.lockfileOK(dir) {
			s.addPath("PQH-REL-001", finding.SeverityHigh,
				"No dependency lockfile", f.rel,
				f.rel+" exists but no non-empty package-lock.json/yarn.lock/pnpm-lock.yaml/bun.lock beside it or at the root",
				"Commit the lockfile so builds are reproducible and dependency changes are reviewable.",
				"Google SRE: release engineering (hermetic, reproducible builds)")
		}
		if pkg != nil {
			for name, version := range pkg.Dependencies {
				if version == "*" || version == "latest" {
					s.addPath("PQH-REL-002", finding.SeverityMedium,
						"Unpinned dependency version", f.rel,
						fmt.Sprintf("%s dependency %s is %q", f.rel, name, version),
						"Pin a version range the lockfile can hold; floating versions make production change without a commit.",
						"Google SRE: release engineering")
				}
			}
		}
	}
	if content, ok := s.read("go.mod"); ok && !goVersionRe.MatchString(content) {
		s.addPath("PQH-REL-003", finding.SeverityLow,
			"go.mod has no go version directive", "go.mod", "go.mod",
			"Declare the Go version so CI and contributors build with the same toolchain.",
			"Software Engineering at Google: toolchain consistency")
	}
}

// --- tests, CI, README, gitignore, Docker, size, TODO ---

func isTestFile(rel string) bool {
	base := filepath.Base(rel)
	return strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasPrefix(rel, "tests/") || strings.HasPrefix(rel, "test/") ||
		strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py")
}

func (s *scanner) checkTests() {
	testFiles := 0
	for _, f := range s.files {
		if isTestFile(f.rel) && f.size > 0 {
			if content, ok := s.read(f.rel); ok && len(strings.TrimSpace(content)) > 0 {
				testFiles++
			}
		}
	}
	pkg, _ := s.packageJSON()
	script, hasScript := "", false
	if pkg != nil {
		script, hasScript = pkg.Scripts["test"]
	}
	trimmed := strings.TrimSpace(script)
	placeholder := strings.Contains(script, "no test specified")
	noop := isNoopTestScript(trimmed)
	if placeholder || noop {
		s.addPath("PQH-COR-002", finding.SeverityHigh,
			"Test script does not run tests", "package.json",
			"package.json scripts.test is a placeholder/no-op ("+trimmed+")",
			"Wire a real test command; a placeholder that always passes or always fails trains everyone to ignore the result.",
			"Software Engineering at Google: testing")
		return
	}
	if testFiles == 0 && !hasScript {
		s.add("PQH-COR-003", "correctness-data", finding.SeverityHigh,
			"No tests found",
			"no non-empty test files and no test script in the tree",
			"Add tests for the riskiest behaviour first (auth, money, data writes); production changes without tests are unverifiable.",
			"Software Engineering at Google: testing; Google SRE: testing for reliability")
	}
}

// isNoopTestScript: every shell segment (split on &&, ||, ;) is a
// no-op (echo/printf/true/exit 0/:), e.g. "echo ok && true". One
// real command anywhere makes it a real test script.
func isNoopTestScript(script string) bool {
	if script == "" {
		return false
	}
	segments := strings.FieldsFunc(script, func(r rune) bool { return r == ';' })
	var parts []string
	for _, seg := range segments {
		parts = append(parts, strings.Split(seg, "&&")...)
	}
	segments = nil
	for _, seg := range parts {
		segments = append(segments, strings.Split(seg, "||")...)
	}
	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if seg == "true" || seg == ":" || seg == "exit 0" ||
			strings.HasPrefix(seg, "echo ") || seg == "echo" ||
			strings.HasPrefix(seg, "printf ") {
			continue
		}
		return false
	}
	return true
}

// checkCI requires a non-empty, plausible CI config (C4): an empty
// file or a non-YAML file in .github/workflows does not count.
func (s *scanner) checkCI() {
	for _, f := range s.files {
		content, ok := s.read(f.rel)
		if !ok || len(strings.TrimSpace(content)) == 0 {
			continue
		}
		// A CI file must plausibly run something: a jobs:/pipelines:
		// header alone (or GitLab stages: alone) is an empty shell.
		switch {
		case strings.HasPrefix(f.rel, ".github/workflows/") &&
			(strings.HasSuffix(f.rel, ".yml") || strings.HasSuffix(f.rel, ".yaml")) &&
			strings.Contains(content, "jobs:") &&
			(strings.Contains(content, "steps:") || strings.Contains(content, "uses:")):
			return
		case f.rel == ".gitlab-ci.yml" && strings.Contains(content, "script:"):
			return
		case f.rel == "bitbucket-pipelines.yml" && strings.Contains(content, "pipelines:") &&
			(strings.Contains(content, "script:") || strings.Contains(content, "step:")):
			return
		case f.rel == "Jenkinsfile" && strings.Contains(content, "pipeline") &&
			(strings.Contains(content, "stages") || strings.Contains(content, "steps") || strings.Contains(content, "sh ")):
			return
		case strings.HasPrefix(f.rel, ".circleci/") && strings.Contains(content, "jobs:") &&
			(strings.Contains(content, "steps:") || strings.Contains(content, "command:")):
			return
		}
	}
	s.add("PQH-REL-004", "reliability-ops", finding.SeverityMedium,
		"No CI configuration",
		"no non-empty GitHub Actions/GitLab CI/Bitbucket Pipelines/Jenkins/CircleCI config found",
		"Add CI that at minimum builds and runs tests on every change; the gate must not depend on one laptop.",
		"Microsoft Engineering Playbook: CI; Google SRE: release engineering")
}

func (s *scanner) checkReadme() {
	for _, name := range []string{"README.md", "README", "readme.md"} {
		if content, ok := s.read(name); ok {
			if len(strings.TrimSpace(content)) < 200 {
				s.addPath("PQH-ARC-001", finding.SeverityLow,
					"README is nearly empty", name, name+" is under 200 characters",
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

// gitignoreCovers parses .gitignore by lines (C3): comments and
// negations do not satisfy coverage.
// gitignoreCoversEnv evaluates .gitignore patterns in order for the
// path ".env": the last matching pattern wins, so a covering pattern
// followed by a negation (!.env / !.env*) re-includes .env and does
// NOT satisfy SEC-005. !.env.example does not match .env itself.
func gitignoreCoversEnv(content string) bool {
	ignored := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		negated := strings.HasPrefix(line, "!")
		pat := strings.TrimPrefix(line, "!")
		if gitignorePatternMatchesEnv(pat) {
			ignored = !negated
		}
	}
	return ignored
}

func gitignorePatternMatchesEnv(pat string) bool {
	pat = strings.TrimSpace(pat)
	if pat == "" || strings.HasSuffix(pat, "/") {
		return false
	}
	pat = strings.TrimPrefix(pat, "**/")
	if strings.Contains(pat, "/") {
		// Anchored pattern: only a root-level match covers .env.
		pat = strings.TrimPrefix(pat, "/")
		if strings.Contains(pat, "/") {
			return false
		}
	}
	matched, err := path.Match(pat, ".env")
	return err == nil && matched
}

func gitignoreCovers(content string, patterns ...string) bool {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		for _, pat := range patterns {
			if line == pat {
				return true
			}
		}
	}
	return false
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
	// Only a pattern covering .env itself satisfies SEC-005:
	// .envrc, .env.local, .env.*.local, and even .env.* (which
	// requires a suffix) leave plain .env committable.
	if !gitignoreCoversEnv(content) {
		sev := finding.SeverityMedium
		if s.envSecretCommitted {
			sev = finding.SeverityHigh
		}
		s.addPath("PQH-SEC-005", sev,
			".gitignore does not cover .env files", ".gitignore",
			".gitignore does not ignore .env itself (.envrc/.env.local/.env.* do not cover it, and a later !.env/!.env* negation re-includes it; last matching pattern wins)",
			"Ignore .env (and .env.* for variants, keeping .env.example tracked via negation) so secrets cannot be committed by accident.",
			"Microsoft SDL: secrets management")
	}
	if s.has("package.json") && !gitignoreCovers(content, "node_modules", "node_modules/", "/node_modules", "**/node_modules", "**/node_modules/") {
		s.addPath("PQH-ARC-003", finding.SeverityMedium,
			".gitignore does not cover node_modules", ".gitignore",
			"package.json exists; .gitignore has no node_modules ignore pattern",
			"Ignore node_modules; dependencies belong in the lockfile, not the repo.",
			"Software Engineering at Google: source control hygiene")
	}
}

// isDockerfile: Dockerfile, dockerfile (lowercase), Containerfile,
// and suffixed/prefixed variants (Dockerfile.prod, prod.Dockerfile,
// api.containerfile), any case.
func isDockerfile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") ||
		strings.HasSuffix(base, ".dockerfile") ||
		base == "containerfile" || strings.HasPrefix(base, "containerfile.") ||
		strings.HasSuffix(base, ".containerfile")
}

// checkDockerfiles parses stages in every Dockerfile (C1/C2): the
// final stage must drop root and carry a real HEALTHCHECK; base
// images must be pinned by tag or digest.
func (s *scanner) checkDockerfiles() {
	for _, f := range append(append([]fileInfo{}, s.files...), s.providerFiles...) {
		if !isDockerfile(f.rel) {
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			continue
		}
		type stage struct {
			from, user string
			health     bool
		}
		var stages []stage
		stageNames := map[string]bool{}
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Fields(line)
			if len(parts) < 2 {
				continue
			}
			switch strings.ToUpper(parts[0]) {
			case "FROM":
				img := ""
				for _, p := range parts[1:] {
					if strings.HasPrefix(p, "--") {
						continue // --platform=... etc.
					}
					img = p
					break
				}
				if img == "" {
					continue
				}
				name := ""
				for i, p := range parts {
					if strings.EqualFold(p, "AS") && i+1 < len(parts) {
						name = strings.ToLower(parts[i+1])
					}
				}
				stages = append(stages, stage{from: img})
				if name != "" {
					stageNames[name] = true
				}
				if img != "scratch" && !stageNames[strings.ToLower(img)] {
					if strings.HasSuffix(img, ":latest") {
						s.addPath("PQH-REL-006", iacTestdataSeverity(f.rel, finding.SeverityMedium),
							"Base image floats on :latest", f.rel,
							f.rel+" FROM "+img+" uses :latest",
							"Pin the base image by version (ideally digest) so the image you tested is the image you ship.",
							"Google SRE: release engineering")
					} else if !strings.Contains(img, "@") && !strings.Contains(img[strings.LastIndex(img, "/")+1:], ":") {
						s.addPath("PQH-REL-006", iacTestdataSeverity(f.rel, finding.SeverityMedium),
							"Base image has no tag (implicit :latest)", f.rel,
							f.rel+" FROM "+img+" has no tag or digest",
							"Pin the base image by version (ideally digest) so the image you tested is the image you ship.",
							"Google SRE: release engineering")
					}
				}
			case "USER":
				if len(stages) > 0 {
					stages[len(stages)-1].user = parts[1]
				}
			case "HEALTHCHECK":
				if len(stages) > 0 && !strings.EqualFold(parts[1], "NONE") {
					stages[len(stages)-1].health = true
				}
			}
		}
		if len(stages) == 0 {
			continue
		}
		final := stages[len(stages)-1]
		if final.user == "" || final.user == "root" || final.user == "0" ||
			strings.HasPrefix(final.user, "root:") || strings.HasPrefix(final.user, "0:") {
			s.addPath("PQH-SEC-006", iacTestdataSeverity(f.rel, finding.SeverityMedium),
				"Dockerfile final stage runs as root", f.rel,
				f.rel+" final stage USER is "+map[bool]string{true: "absent", false: final.user}[final.user == ""],
				"Run as a non-root user in the final stage; a container escape or app bug should not start from root.",
				"Building Secure and Reliable Systems: least privilege")
		}
		if !final.health {
			s.addPath("PQH-REL-005", iacTestdataSeverity(f.rel, finding.SeverityLow),
				"Dockerfile has no HEALTHCHECK", f.rel, f.rel+" final stage has no HEALTHCHECK (or HEALTHCHECK NONE)",
				"Add a healthcheck against a real readiness endpoint so orchestrators can tell alive from wedged.",
				"Google SRE: monitoring distributed systems")
		}
	}
}

func (s *scanner) checkLargeFiles() {
	for _, f := range append(append([]fileInfo{}, s.files...), s.providerFiles...) {
		if f.size > 2<<20 {
			s.addPath("PQH-PERF-001", finding.SeverityMedium,
				"Very large file in the tree", f.rel,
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
		// RLS evidence only counts from SQL/migration files (S11):
		// a README saying "create policy" is not a policy.
		if strings.HasSuffix(strings.ToLower(f.rel), ".sql") || strings.Contains(f.rel, "migrations/") {
			// Comment-only or string-literal mentions are not RLS:
			// "-- enable row level security" must not clear SEC-007.
			sql := stripSQLCommentsAndStrings(lower)
			if strings.Contains(sql, "enable row level security") || strings.Contains(sql, "create policy") {
				rlsEvidence = true
			}
		}
		s.checkPrivilegedKeyReference(f.rel, content, lower)
	}
	if usesSupabase && !rlsEvidence {
		s.add("PQH-SEC-007", "security-privacy", finding.SeverityHigh,
			"Supabase used, no row-level-security evidence in repo (hint, verify)",
			"Supabase client detected; no 'enable row level security' or 'create policy' found in repo SQL/migrations. Static scan cannot see dashboard state, so this is a hint, not proof.",
			"Verify every table has RLS enabled with policies, then probe as an unauthenticated user and as a second user. Commit migrations so the policies are reviewable. If RLS is managed outside the repo, suppress with reason+expiry and evidence.",
			"Research: CVE-2025-48757 missing-RLS pattern")
	}
}

// stripSQLCommentsAndStrings blanks -- line comments, /* */ block
// comments, and single-quoted string literals (with ” escaping),
// preserving newlines, so RLS evidence must be an actual statement.
func stripSQLCommentsAndStrings(content string) string {
	var b strings.Builder
	b.Grow(len(content))
	i := 0
	for i < len(content) {
		switch {
		case content[i] == '-' && i+1 < len(content) && content[i+1] == '-':
			for i < len(content) && content[i] != '\n' {
				i++
			}
		case content[i] == '/' && i+1 < len(content) && content[i+1] == '*':
			i += 2
			for i+1 < len(content) && !(content[i] == '*' && content[i+1] == '/') {
				if content[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			i += 2
			if i > len(content) {
				i = len(content)
			}
		case content[i] == '\'':
			i++
			for i < len(content) {
				if content[i] == '\'' {
					if i+1 < len(content) && content[i+1] == '\'' {
						i += 2 // escaped quote
						continue
					}
					i++
					break
				}
				if content[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			b.WriteByte(' ')
		default:
			b.WriteByte(content[i])
			i++
		}
	}
	return b.String()
}

var nextPublicNameRe = regexp.MustCompile(`(?i)NEXT_PUBLIC_[A-Z0-9_]+`)

// privilegedNextPublicName: a NEXT_PUBLIC_ name is only privileged
// when the NAME itself carries SECRET / SERVICE_ROLE / PRIVATE /
// PASSWORD / TOKEN. Bare KEY, SITE_KEY (Turnstile/reCAPTCHA site keys
// are public by design), SUPPORT_EMAIL, TERMS_OF_SERVICE_URL (the old
// any-line "service" match) etc. are public by design: no finding.
func privilegedNextPublicName(content string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		for _, name := range nextPublicNameRe.FindAllString(line, -1) {
			upper := strings.ToUpper(name)
			if !isPrivilegedPublicName(upper) {
				continue
			}
			// Boolean feature flag, not a credential value:
			// NEXT_PUBLIC_AUTH_PASSWORD=true or === 'true' toggles
			// password auth on/off (Makerkit calibration).
			rest := line[strings.Index(strings.ToUpper(line), upper)+len(upper):]
			rest = strings.TrimSpace(rest)
			if strings.HasPrefix(rest, "=== 'true'") || strings.HasPrefix(rest, `=== "true"`) ||
				strings.HasPrefix(rest, "=== 'false'") || strings.HasPrefix(rest, `=== "false"`) ||
				strings.HasPrefix(rest, "== 'true'") || strings.HasPrefix(rest, "== 'false'") ||
				rest == "=true" || rest == "=false" || strings.HasPrefix(rest, "= true") || strings.HasPrefix(rest, "= false") {
				continue
			}
			return upper, true
		}
	}
	return "", false
}

// isPrivilegedPublicName: the marker must name a credential value,
// not a feature flag — NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP,
// NEXT_PUBLIC_TOKEN_EXPIRY, and NEXT_PUBLIC_PRIVATE_MODE are flags,
// while NEXT_PUBLIC_API_SECRET / _SERVICE_ROLE_KEY / _AUTH_TOKEN /
// _PRIVATE_KEY name values that must never ship.
func isPrivilegedPublicName(upper string) bool {
	parts := strings.Split(upper, "_")
	if len(parts) <= 2 {
		return false
	}
	rest := parts[2:] // after NEXT_PUBLIC
	switch rest[0] {
	case "DISABLE", "ENABLE", "ALLOW", "HIDE", "SHOW", "REQUIRE", "USE", "IS", "HAS", "CAN":
		return false // boolean flag name
	}
	for i, part := range rest {
		next := ""
		if i+1 < len(rest) {
			next = rest[i+1]
		}
		switch part {
		case "SECRET":
			return true
		case "SERVICE":
			if next == "ROLE" {
				return true
			}
		case "PRIVATE":
			if next != "MODE" && next != "PROFILE" && next != "ACCOUNT" {
				return true
			}
		case "PASSWORD", "TOKEN":
			// *_WEB_TOKEN (Vapi etc.) is a public client token by
			// design, like a publishable key.
			if part == "TOKEN" && i > 0 && (rest[i-1] == "WEB" || rest[i-1] == "PUBLIC") {
				continue
			}
			switch next {
			case "", "KEY", "SECRET", "VALUE", "HASH", "CREDENTIAL":
				return true
			}
		}
	}
	return false
}

// clientLookingPath: paths whose code ships to a browser —
// components/, pages/, public/, app/ (excluding app/api), plus
// React component files and plain src/ app code. Server/library
// segments (server, lib, sdk, utils, api, backend, scripts, bin,
// packages — SDK/monorepo library code) are not client-looking.
func clientLookingPath(rel string) bool {
	segs := strings.Split(strings.ToLower(rel), "/")
	for i, seg := range segs {
		switch seg {
		case "components", "pages", "public":
			return true
		case "app":
			if i+1 < len(segs) && segs[i+1] != "api" {
				return true
			}
		}
	}
	for _, seg := range segs {
		switch seg {
		case "server", "lib", "sdk", "utils", "util", "api", "backend", "scripts", "bin", "packages":
			return false
		}
	}
	ext := strings.ToLower(filepath.Ext(rel))
	if ext == ".tsx" || ext == ".jsx" {
		return true
	}
	for _, seg := range segs {
		if seg == "src" {
			return true
		}
	}
	return false
}

// checkPrivilegedKeyReference (SEC-008 calibration): a service-role
// reference is critical only where it can reach a browser
// (client-looking path, or a privileged NEXT_PUBLIC_ name). Test
// paths and server/lib/sdk code legitimately reference the
// service-role key — those are info, visible but not blocking.
// Declaration files (*.d.ts) carry types, never values: excluded.
func (s *scanner) checkPrivilegedKeyReference(rel, content, lower string) {
	if strings.HasSuffix(strings.ToLower(rel), ".d.ts") {
		return
	}
	ext := strings.ToLower(filepath.Ext(rel))
	shippable := ext == ".js" || ext == ".ts" || ext == ".jsx" || ext == ".tsx" ||
		ext == ".mjs" || ext == ".cjs" || ext == ".json" || ext == ".yml" ||
		ext == ".yaml" || ext == ".toml" || isEnvFile(rel) || isEnvTemplateLike(rel)
	if name, ok := privilegedNextPublicName(content); ok && shippable {
		sev, title := finding.SeverityCritical, "Privileged key exposed via NEXT_PUBLIC_ variable"
		if isDowngradeContext(rel) {
			sev, title = finding.SeverityInfo, "Privileged NEXT_PUBLIC_ name in test/example context (downgraded, not blocking)"
		}
		s.addPath("PQH-SEC-008", sev, title, rel,
			rel+" references "+name+", a privileged NEXT_PUBLIC_ variable, which ships to the browser",
			"Anything NEXT_PUBLIC_ is public. Move privileged keys server-side (no public prefix) and rotate them.",
			"Research: secrets in client bundle")
		return // one SEC-008 per file; the NEXT_PUBLIC_ name is the sharper evidence
	}
	// Any JS/TS file can reference the key; classification below
	// decides critical (client-looking) vs info (test/server/lib).
	switch ext {
	case ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs":
	default:
		return
	}
	if !(strings.Contains(lower, "service_role") || strings.Contains(lower, "service-role")) {
		return
	}
	switch {
	case isDowngradeContext(rel):
		s.addPath("PQH-SEC-008", finding.SeverityInfo,
			"Service-role key referenced in test/example context (downgraded, not blocking)", rel,
			rel+" references a service-role key in test/example code (value not read)",
			"No action required for test fixtures. Never let a real service-role key reach client code; provider-format keys block even in tests unless the value itself carries a dummy marker (1234/abcd) in test/fixture context.",
			"Research: vibe-coded RLS/authz failures (CVE-2025-48757 pattern)")
	case clientLookingPath(rel):
		s.addPath("PQH-SEC-008", finding.SeverityCritical,
			"Service-role / privileged key referenced in client code", rel,
			rel+" references a service-role key in client-shipped code (value not read)",
			"Service-role keys bypass row-level security and must only exist on a server. Remove from client code, rotate the key, and use the anon key with RLS policies.",
			"Research: vibe-coded RLS/authz failures (CVE-2025-48757 pattern)")
	default:
		s.addPath("PQH-SEC-008", finding.SeverityInfo,
			"Service-role key referenced in server/library code (downgraded, not blocking)", rel,
			rel+" references a service-role key outside client-looking paths (value not read); server/library code legitimately uses it",
			"Verify this module is never bundled for the browser. If it can reach client code, move the key behind a server-only boundary and rotate it.",
			"Research: vibe-coded RLS/authz failures (CVE-2025-48757 pattern)")
	}
}

var (
	supabaseImportRe = regexp.MustCompile(`(?m)(from\s+|require\(\s*|import\s*\(?\s*)["']@supabase/`)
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
