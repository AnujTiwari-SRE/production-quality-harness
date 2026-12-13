package check

import (
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// Logic v10: provider-format tokens in test/fixture context whose
// value itself contains a dummy sequence marker (1234/abcd)
// downgrade to info. Tokens are built by concatenation so this
// source file never contains a full provider token (the self-gate
// scans it). Markerless tokens avoid accidental 1234/abcd.

func markerTokens() map[string]string {
	return map[string]string{
		"GitHub token":              "ghp_" + "1234" + strings.Repeat("Zx9Qw8", 4),
		"GitHub fine-grained token": "github_pat_" + "abcd" + strings.Repeat("Zx9Qw8_", 4),
		"Slack token":               "xoxb-" + "1234" + strings.Repeat("Zx9Q", 4),
		"Stripe live secret key":    "sk_live_" + "abcd" + strings.Repeat("Zx9Qw8", 3),
		"OpenAI API key":            "sk-" + "1234" + strings.Repeat("Zx9Qw8", 6),
	}
}

func TestDummyMarkerFixtureTokensDowngrade(t *testing.T) {
	for name, token := range markerTokens() {
		for _, rel := range []string{"internal/review/batchb_test.go", "internal/review/testdata/eval/settings.json"} {
			for _, profile := range []finding.Profile{finding.ProfilePublic, finding.ProfilePaid} {
				report := runSeed(t, map[string]string{
					rel: "const k = \"" + token + "\"\n",
				}, profile)
				if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
					t.Errorf("%s in %s (%s): must not be critical; got %+v", name, rel, profile, report.Findings)
				}
				found := false
				for _, f := range report.Findings {
					if f.ID == "PQH-SEC-001" && f.Severity == finding.SeverityInfo &&
						strings.Contains(f.Title, "dummy-marker value (downgraded, not blocking)") {
						found = true
					}
					if strings.Contains(f.Evidence, token) || strings.Contains(f.Title, token) {
						t.Errorf("%s: token value leaked into finding", name)
					}
				}
				if !found {
					t.Errorf("%s in %s (%s): want info dummy-marker finding; got %+v", name, rel, profile, report.Findings)
				}
			}
		}
	}
}

func TestDummyMarkerGuardrailsStayCritical(t *testing.T) {
	marker := "ghp_" + "1234" + strings.Repeat("Zx9Qw8", 4)
	markerless := "ghp_" + strings.Repeat("Zx9Qw8", 6)
	cases := map[string]map[string]string{
		"marker token in production go":   {"main.go": "package main\nconst k = \"" + marker + "\"\n"},
		"marker token in production js":   {"src/index.js": "const k = \"" + marker + "\";\n"},
		"markerless token in test file":   {"internal/review/verify_test.go": "const k = \"" + markerless + "\"\n"},
		"example comment beside real key": {"internal/review/x_test.go": "const k = \"" + markerless + "\" // example fake dummy\n"},
		"marker token in dist":            {"dist/bundle_test.js": "const k = \"" + marker + "\";\n"},
		"marker token in build":           {"build/out.js": "const k = \"" + marker + "\";\n"},
	}
	for name, files := range cases {
		for _, profile := range []finding.Profile{finding.ProfilePublic, finding.ProfilePaid} {
			report := runSeed(t, files, profile)
			if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) || report.Verdict != finding.VerdictFail {
				t.Errorf("%s (%s): must stay critical/FAIL; got %s %+v", name, profile, report.Verdict, report.Findings)
			}
		}
	}
	// Placeholder exemption unchanged: no SEC-001 finding at all.
	placeholder := "AKIA" + "IOSFODNN7EXAMPLE"
	report := runSeed(t, map[string]string{
		"main.go": "package main\nconst k = \"" + placeholder + "\"\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) ||
		hasSeverity(report, "PQH-SEC-001", finding.SeverityInfo) {
		t.Errorf("placeholder token must stay exempt; got %+v", report.Findings)
	}
}

func TestDummyMarkerFixtureRepoNoScoreCap(t *testing.T) {
	// LocalCI shape: several synthetic provider tokens, all in
	// fixtures. No critical SEC-001, so no -40 per-check cap.
	files := map[string]string{}
	i := 0
	for _, token := range markerTokens() {
		i++
		files["internal/review/fixture"+string(rune('a'+i))+"_test.go"] = "const k = \"" + token + "\"\n"
	}
	report := runSeed(t, files, finding.ProfilePublic)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Fatalf("fixture-only repo must have no critical SEC-001; got %+v", report.Findings)
	}
	if report.Score <= 60 {
		t.Errorf("score %d suggests the -40 SEC-001 cap still applied; findings %+v", report.Score, report.Findings)
	}
}
