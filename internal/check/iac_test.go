package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// IaC fixtures: known answers. iac-good must PASS clean at paid (no
// false positives on pinned/encrypted/private IaC); iac-bad must
// FAIL with every IaC check represented.
func TestIaCFixtures(t *testing.T) {
	good, err := Run("../../testdata/iac-good", finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	if good.Verdict != finding.VerdictPass || len(good.Findings) != 0 {
		t.Errorf("iac-good: verdict %s findings %+v, want clean PASS", good.Verdict, good.Findings)
	}
	bad, err := Run("../../testdata/iac-bad", finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if bad.Verdict != finding.VerdictFail {
		t.Errorf("iac-bad verdict %s, want FAIL", bad.Verdict)
	}
	ids := findingIDs(bad)
	for _, want := range []string{
		"PQH-IAC-001", "PQH-IAC-002", "PQH-IAC-003", "PQH-IAC-004",
		"PQH-IAC-005", "PQH-IAC-006", "PQH-IAC-007", "PQH-IAC-008",
		"PQH-IAC-009", "PQH-IAC-010", "PQH-IAC-011", "PQH-IAC-013",
		"PQH-IAC-014", "PQH-IAC-015", "PQH-IAC-016",
	} {
		if !ids[want] {
			t.Errorf("iac-bad missing %s; findings %+v", want, bad.Findings)
		}
	}
	// Secret values never appear in any IaC evidence.
	for _, f := range bad.Findings {
		if strings.Contains(f.Evidence, "abc123") {
			t.Errorf("secret value leaked in evidence: %+v", f)
		}
	}
}

// Baseline ratchet: write, re-check blocks only on new findings;
// baselined critical/high prevents clean PASS and caps score;
// paid SEC-001 never baselines.
func TestBaselineRatchet(t *testing.T) {
	dir := seedTree(t, map[string]string{
		"docker-compose.yml": "services:\n  app:\n    image: app:latest\n    privileged: true\n    restart: unless-stopped\n",
	})
	r, err := RunWithOptions(dir, finding.ProfilePublic, Options{WriteBaseline: true})
	if err != nil {
		t.Fatal(err)
	}
	if !r.BaselineWritten || !r.BaselineApplied || r.BaselinedCount == 0 {
		t.Fatalf("baseline not written/applied: %+v", r)
	}
	if r.Verdict == finding.VerdictFail {
		t.Errorf("after write-baseline, pre-existing findings must not block; verdict %s findings %+v", r.Verdict, r.Findings)
	}
	if r.Verdict == finding.VerdictPass {
		t.Error("baselined critical must prevent clean PASS")
	}
	if r.Score > 94 {
		t.Errorf("baselined score %d, want cap 94", r.Score)
	}
	// Baseline file holds hashes, never secret values or line text.
	data, err := os.ReadFile(filepath.Join(dir, ".pqh", "baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "privileged") {
		t.Errorf("baseline file leaks line content: %s", data)
	}
	// A NEW finding after baselining blocks again.
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"),
		[]byte("FROM alpine:latest\nUSER app\nHEALTHCHECK CMD true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r2, err := Run(dir, finding.ProfilePaid) // medium blocks at paid; REL-006 is new
	if err != nil {
		t.Fatal(err)
	}
	if r2.Verdict != finding.VerdictFail || !findingIDs(r2)["PQH-REL-006"] {
		t.Errorf("new finding after baseline must block; verdict %s findings %+v", r2.Verdict, r2.Findings)
	}
}

func TestBaselinePaidSecretNeverUnblocks(t *testing.T) {
	awsKey := "AKIA" + "ZZZZ1111YYYY2222"
	dir := seedTree(t, map[string]string{"src/app.js": "const k = \"" + awsKey + "\";\n"})
	r, err := RunWithOptions(dir, finding.ProfilePaid, Options{WriteBaseline: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != finding.VerdictFail || !findingIDs(r)["PQH-SEC-001"] {
		t.Errorf("paid SEC-001 must not baseline away; verdict %s findings %+v baselined %+v",
			r.Verdict, r.Findings, r.Baselined)
	}
	// At public the same baseline does ratchet it (listed, counted).
	r2, err := Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Verdict == finding.VerdictFail || r2.BaselinedCount == 0 {
		t.Errorf("public baseline should ratchet SEC-001; verdict %s baselined %d", r2.Verdict, r2.BaselinedCount)
	}
}

func TestBaselineInvalidFailsClosed(t *testing.T) {
	dir := seedTree(t, map[string]string{
		".pqh/baseline.json": "{not json",
		"docker-compose.yml": "services:\n  app:\n    image: app:1.0\n    privileged: true\n    restart: unless-stopped\n",
	})
	r, err := Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if r.BaselineApplied || r.Verdict != finding.VerdictFail || !findingIDs(r)["PQH-CONFIG-001"] {
		t.Errorf("invalid baseline must fail closed with CONFIG finding; %+v", r)
	}
}

// pqh init: writes workflow/config/hook, never overwrites, idempotent.
func TestInitWritesAndSkips(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Written) != 3 {
		t.Fatalf("init wrote %v, want 3 files (skipped %v)", res.Written, res.Skipped)
	}
	hook := filepath.Join(dir, ".git", "hooks", "pre-push")
	info, err := os.Stat(hook)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0o111 == 0 {
		t.Error("pre-push hook is not executable")
	}
	wf, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "production-gate.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wf), "actions/checkout@11d5960a326750d5838078e36cf38b85af677262") {
		t.Error("init workflow actions are not SHA-pinned to the repo pins")
	}
	// Second run: everything skipped, existing content untouched.
	if err := os.WriteFile(filepath.Join(dir, ".pqh", "config.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res2, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Written) != 0 || len(res2.Skipped) != 3 {
		t.Errorf("second init: written %v skipped %v, want 0/3", res2.Written, res2.Skipped)
	}
	data, _ := os.ReadFile(filepath.Join(dir, ".pqh", "config.json"))
	if string(data) != "{}\n" {
		t.Error("init overwrote an existing config")
	}
	// No .git: hook skipped with reason, other files still written.
	dir2 := t.TempDir()
	res3, err := Init(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if len(res3.Written) != 2 || len(res3.Skipped) != 1 {
		t.Errorf("init without .git: written %v skipped %v, want 2/1", res3.Written, res3.Skipped)
	}
}
