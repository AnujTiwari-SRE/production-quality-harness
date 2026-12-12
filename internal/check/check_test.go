package check

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

func TestBadAppFailsEveryProfile(t *testing.T) {
	for _, profile := range []finding.Profile{finding.ProfilePrototype, finding.ProfilePublic, finding.ProfilePaid} {
		report, err := Run("../../testdata/badapp", profile)
		if err != nil {
			t.Fatalf("%s: %v", profile, err)
		}
		if report.Verdict != finding.VerdictFail {
			t.Errorf("%s: verdict = %s, want FAIL (findings: %+v)", profile, report.Verdict, report.Findings)
		}
		if report.Counts[finding.SeverityCritical] == 0 {
			t.Errorf("%s: expected critical findings for committed secret and .env", profile)
		}
	}
}

func TestGoodAppPasses(t *testing.T) {
	report, err := Run("../../testdata/goodapp", finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != finding.VerdictPass {
		t.Errorf("verdict = %s, want PASS (findings: %+v)", report.Verdict, report.Findings)
	}
}

func TestSecretValuesNeverAppearInReport(t *testing.T) {
	report, err := Run("../../testdata/badapp", finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	secret := "hunter2-" + "hunter2-hunter2"
	if strings.Contains(string(data), secret) {
		t.Error("report contains the secret value; evidence must be redacted")
	}
	if report.SchemaVersion != finding.SchemaVersion {
		t.Errorf("schema_version = %q, want %q", report.SchemaVersion, finding.SchemaVersion)
	}
}

func TestExceptionsRequireReason(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md", strings.Repeat("A documented fixture project. ", 20))
	write(".gitignore", ".env\nnode_modules/\n")
	write(".github/workflows/ci.yml", "name: ci\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps: [{run: go test ./...}]\n")
	write("main_test.go", "package main\n")

	// No CI finding exists here; use the missing-tests path instead:
	// remove the test file so PQH-COR-003 fires, then except it.
	if err := os.Remove(filepath.Join(dir, "main_test.go")); err != nil {
		t.Fatal(err)
	}
	write(".pqh/config.json", `{"profile":"public","exceptions":[{"id":"PQH-COR-003","reason":""}]}`)
	report, err := Run(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range report.Findings {
		found[f.ID] = true
	}
	if !found["PQH-COR-003"] || !found["PQH-CONFIG-002"] {
		t.Errorf("unexplained exception must not suppress the finding; got %+v", report.Findings)
	}

	expiry := time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	write(".pqh/config.json", `{"profile":"public","suppressions":[{"id":"PQH-COR-003","reason":"throwaway spike, deleted after demo","owner":"anuj","expires":"`+expiry+`"}]}`)
	report, err = Run(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Excepted) != 1 || report.Excepted[0].Reason == "" {
		t.Errorf("explained exception should be recorded; got %+v", report.Excepted)
	}
	for _, f := range report.Findings {
		if f.ID == "PQH-COR-003" {
			t.Error("excepted finding still present in findings")
		}
	}
}

func TestVerdictProfiles(t *testing.T) {
	medium := []finding.Finding{{Severity: finding.SeverityMedium}}
	high := []finding.Finding{{Severity: finding.SeverityHigh}}
	cases := []struct {
		findings []finding.Finding
		profile  finding.Profile
		want     finding.Verdict
	}{
		{nil, finding.ProfilePaid, finding.VerdictPass},
		{medium, finding.ProfilePrototype, finding.VerdictPassWithFixes},
		{medium, finding.ProfilePublic, finding.VerdictPassWithFixes},
		{medium, finding.ProfilePaid, finding.VerdictFail},
		{high, finding.ProfilePrototype, finding.VerdictPassWithFixes},
		{high, finding.ProfilePublic, finding.VerdictFail},
	}
	for _, c := range cases {
		if got := finding.VerdictFor(c.findings, c.profile); got != c.want {
			t.Errorf("VerdictFor(%v, %s) = %s, want %s", c.findings[0].Severity, c.profile, got, c.want)
		}
	}
}
