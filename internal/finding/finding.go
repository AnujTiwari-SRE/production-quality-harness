// Package finding defines the versioned findings contract shared by the
// deterministic engine, host adapters, and the verification skills.
//
// Trust rules encoded here: a finding must carry evidence, severity is a
// property of the finding (not of the model reporting it), and the verdict
// is computed from severities and the active profile only.
package finding

import (
	"fmt"
	"strings"
)

// SchemaVersion is the findings JSON contract version. Bump the minor
// version for additive fields, the major version for breaking changes.
const SchemaVersion = "1.0"

// Severity ranks a finding. Ordered from most to least serious.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Rank returns a comparable weight; higher is more serious.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Profile scales gate strictness to the product's exposure.
type Profile string

const (
	ProfilePrototype Profile = "prototype"
	ProfilePublic    Profile = "public"
	ProfilePaid      Profile = "paid"
)

// ParseProfile validates a profile name.
func ParseProfile(s string) (Profile, error) {
	switch Profile(s) {
	case ProfilePrototype, ProfilePublic, ProfilePaid:
		return Profile(s), nil
	default:
		return "", fmt.Errorf("unknown profile %q (want prototype, public, or paid)", s)
	}
}

// Blocking reports whether a severity blocks the gate under this profile.
//
//	prototype: only critical blocks (a leaked secret fails even a toy)
//	public:    critical and high block
//	paid:      critical, high, and medium block
func (p Profile) Blocking(s Severity) bool {
	switch p {
	case ProfilePrototype:
		return s == SeverityCritical
	case ProfilePaid:
		return s.Rank() >= SeverityMedium.Rank()
	default: // public
		return s.Rank() >= SeverityHigh.Rank()
	}
}

// Verdict is the gate outcome. ADVISORY is produced only by browser-host
// packs, never by this engine: a browser chat cannot run deterministic
// checks, so it must never claim a real PASS.
type Verdict string

const (
	VerdictPass          Verdict = "PASS"
	VerdictPassWithFixes Verdict = "PASS WITH FIXES"
	VerdictFail          Verdict = "FAIL"
	VerdictAdvisory      Verdict = "ADVISORY"
)

// ExitCode maps a verdict to the CLI exit code.
func (v Verdict) ExitCode() int {
	switch v {
	case VerdictPass:
		return 0
	case VerdictPassWithFixes:
		return 1
	default:
		return 2
	}
}

// Finding is one evidence-backed observation. Evidence is a file:line
// reference or a concrete fact about the tree; it must never contain a
// secret value (secret findings are redacted at creation).
type Finding struct {
	ID          string   `json:"id"`
	Domain      string   `json:"domain"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation"`
	// Reproduction is the smallest command or probe that re-demonstrates
	// the finding. Every blocking check ships one: a finding the user
	// cannot reproduce is a finding they will bypass.
	Reproduction string `json:"reproduction"`
	Source       string `json:"source"`
	// Origin records how the finding was produced: "deterministic" for
	// engine checks, "model" for model-reported findings. Model findings
	// are capped by policy and can never upgrade a verdict.
	Origin string `json:"origin"`
	// Path is the slash-separated file the finding is about, when it
	// is about one file. Suppression path matching is a prefix match
	// against this field, never a substring search of the evidence.
	Path string `json:"path,omitempty"`
}

// ExceptedFinding is a finding suppressed by a project suppression with
// a recorded reason and expiry. Suppressed findings stay visible and are
// counted in the verdict; an expired suppression stops applying and the
// finding returns.
type ExceptedFinding struct {
	Finding Finding `json:"finding"`
	Reason  string  `json:"reason"`
	Owner   string  `json:"owner"`
	Expires string  `json:"expires"`
}

// Unknown is a check that could not run. UNKNOWN is never PASS: it
// blocks at the paid profile and downgrades PASS elsewhere.
type Unknown struct {
	CheckID string `json:"check_id"`
	Reason  string `json:"reason"`
}

// Report is the top-level JSON document emitted by `pqh check --json`.
type Report struct {
	SchemaVersion string `json:"schema_version"`
	Tool          string `json:"tool"`
	ToolVersion   string `json:"tool_version"`
	// GateVersion and CatalogueHash stamp exactly which gate produced
	// this verdict, so a PASS cannot silently change meaning when the
	// check catalogue evolves.
	GateVersion   string  `json:"gate_version"`
	CatalogueHash string  `json:"catalogue_hash"`
	Profile       Profile `json:"profile"`
	// ProfileSource: "flag", "config", "default", or
	// "default-floor" when config tried to lower strictness.
	ProfileSource string  `json:"profile_source"`
	Target        string  `json:"target"`
	Verdict       Verdict `json:"verdict"`
	Score         int     `json:"score"`
	// ScannedFiles counts files whose content was actually read and
	// scanned; FilesSeen counts every regular file encountered.
	ScannedFiles int `json:"scanned_files"`
	FilesSeen    int `json:"files_seen"`
	// SkippedDirs lists directories not content-scanned (dependency,
	// VCS, cache trees); dist/build/testdata are provider-scanned.
	// A skipped code directory (node_modules, vendor, target,
	// coverage, .venv, __pycache__) caps the verdict at PASS WITH
	// FIXES and the score at 94: unscanned code is never a clean
	// PASS. A skipped .git directory alone does not cap — every
	// real checkout has one and it holds no working-tree code.
	SkippedDirs []string `json:"skipped_dirs"`
	// UnscannedFiles counts known-safe binary assets (images, fonts,
	// media) that were not provider-pattern scanned because they
	// exceed the binary-scan size cap (those are also UNKNOWNs).
	// Binary assets within the cap are provider-scanned and count in
	// ScannedFiles. Text-like binaries are UNKNOWNs, never skipped.
	UnscannedFiles int               `json:"unscanned_files"`
	Counts         map[Severity]int  `json:"counts"`
	Findings       []Finding         `json:"findings"`
	Excepted       []ExceptedFinding `json:"excepted"`
	// SuppressedCount is len(Excepted), repeated for consumers that only
	// read the summary. A verdict with suppressions is never a clean PASS.
	SuppressedCount int       `json:"suppressed_count"`
	Unknowns        []Unknown `json:"unknowns"`
	// FindingsOmitted counts findings beyond the per-check emission
	// cap, by check ID. Counts above always include them.
	FindingsOmitted map[string]int `json:"findings_omitted,omitempty"`
	// UnknownsOmitted / ExceptedOmitted / BaselinedOmitted count
	// entries beyond the emission caps for those lists. The verdict,
	// score, SuppressedCount, and BaselinedCount always use the full
	// totals; only the emitted lists are capped, never silently.
	UnknownsOmitted  int `json:"unknowns_omitted,omitempty"`
	ExceptedOmitted  int `json:"excepted_omitted,omitempty"`
	BaselinedOmitted int `json:"baselined_omitted,omitempty"`
	// Baselined findings (additive, schema 1.0): pre-existing
	// findings recorded in .pqh/baseline.json. They do not block
	// (except critical secret/auth checks at paid, which are never
	// baselined), but they are listed with original severity,
	// counted, cap the score at 94, and prevent a clean PASS when
	// any is critical/high. Baseline is a ratchet, not forgiveness.
	Baselined []Finding `json:"baselined"`
	// BaselinedCount is len(Baselined), repeated for summary readers.
	BaselinedCount int `json:"baselined_count"`
	// BaselineApplied: a baseline file was read and applied.
	// BaselineWritten: this run wrote/refreshed the baseline file.
	BaselineApplied bool `json:"baseline_applied"`
	BaselineWritten bool `json:"baseline_written"`
}

// ScoreFor computes a 0-100 score. It is a summary signal only; the
// verdict, not the score, decides the gate.
//
// Formula (v0.2 calibration): each finding deducts by severity
// (critical 25, high 10, medium 4, low 1, info 0), but the total
// deduction from any single check ID is capped at 40. One noisy check
// firing 89 times therefore cannot zero the score on its own — the
// v0.1.0 behaviour, which made every real project score 0 and the
// score useless for discrimination. Distinct problems still add up:
// four different critical checks still reach 0.
func ScoreFor(findings []Finding) int {
	const perCheckCap = 40
	perCheck := map[string]int{}
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			perCheck[f.ID] += 25
		case SeverityHigh:
			perCheck[f.ID] += 10
		case SeverityMedium:
			perCheck[f.ID] += 4
		case SeverityLow:
			perCheck[f.ID] += 1
		}
	}
	score := 100
	for _, deduction := range perCheck {
		if deduction > perCheckCap {
			deduction = perCheckCap
		}
		score -= deduction
	}
	if score < 0 {
		return 0
	}
	return score
}

// VerdictFor computes the gate verdict from findings and profile.
// Info findings never affect the verdict.
func VerdictFor(findings []Finding, p Profile) Verdict {
	return VerdictForReport(findings, nil, 0, p)
}

// VerdictForReport folds suppressions and unknowns into the verdict:
//
//   - a blocking finding fails the gate;
//   - an UNKNOWN (check could not run) fails the paid profile and
//     downgrades PASS to PASS WITH FIXES elsewhere — skipped is never
//     silently passed;
//   - active suppressions downgrade a clean PASS to PASS WITH FIXES, so
//     "PASS with 3 suppressions" can never masquerade as a clean PASS;
//   - a skipped code directory (see HasSkippedCodeDir) likewise caps
//     the verdict at PASS WITH FIXES at every profile: code the scan
//     never read cannot be part of a clean PASS.
//
// skippedDirs is variadic so existing callers (probe) keep compiling
// unchanged; the tree scanner passes Report.SkippedDirs.
func VerdictForReport(findings []Finding, unknowns []Unknown, suppressed int, p Profile, skippedDirs ...[]string) Verdict {
	verdict := VerdictPass
	for _, f := range findings {
		if p.Blocking(f.Severity) {
			return VerdictFail
		}
		if f.Severity.Rank() >= SeverityLow.Rank() {
			verdict = VerdictPassWithFixes
		}
	}
	if len(unknowns) > 0 {
		if p == ProfilePaid {
			return VerdictFail
		}
		verdict = VerdictPassWithFixes
	}
	if suppressed > 0 && verdict == VerdictPass {
		verdict = VerdictPassWithFixes
	}
	if verdict == VerdictPass && hasSkippedCodeDir(skippedDirs) {
		verdict = VerdictPassWithFixes
	}
	return verdict
}

// HasSkippedCodeDir reports whether a skipped-directory list holds a
// code directory whose contents were not scanned. .git is excluded:
// it is version-control metadata present in every checkout, not
// working-tree code. Every other skipped directory (node_modules,
// vendor, target, coverage, .venv, __pycache__, ...) counts.
func HasSkippedCodeDir(skippedDirs []string) bool {
	for _, dir := range skippedDirs {
		base := dir
		if idx := strings.LastIndex(base, "/"); idx >= 0 {
			base = base[idx+1:]
		}
		if base != "" && base != ".git" {
			return true
		}
	}
	return false
}

func hasSkippedCodeDir(groups [][]string) bool {
	for _, g := range groups {
		if HasSkippedCodeDir(g) {
			return true
		}
	}
	return false
}

// ScoreForReport applies the documented caps on top of ScoreFor so a
// FAIL never displays 100 and incomplete coverage is visible in the
// score: unknowns cap at 89, active suppressions and skipped code
// directories cap at 94, and a FAIL verdict caps at 74.
func ScoreForReport(findings []Finding, unknowns []Unknown, suppressed int, verdict Verdict, skippedDirs ...[]string) int {
	score := ScoreFor(findings)
	if len(unknowns) > 0 && score > 89 {
		score = 89
	}
	if suppressed > 0 && score > 94 {
		score = 94
	}
	if hasSkippedCodeDir(skippedDirs) && score > 94 {
		score = 94
	}
	if verdict == VerdictFail && score > 74 {
		score = 74
	}
	return score
}
