package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// Seeded-fault tests: every blocking check must prove it fires on a
// planted fault, the same discipline the harness demands of projects
// that add checks after an incident. Fixtures are generated in temp
// dirs; secret-shaped strings are assembled at runtime so this repo
// never contains a credential-shaped literal.

func seedTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	// Baseline that passes on its own, so each test isolates one fault.
	base := map[string]string{
		"README.md":                strings.Repeat("A documented fixture project. ", 20),
		".gitignore":               ".env\n.env.*\n!.env.example\nnode_modules/\n",
		".env.example":             "PORT=\n",
		".github/workflows/ci.yml": "name: ci\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps: [{run: go test ./...}]\n",
		"main_test.go":             "package main\n",
	}
	for rel, content := range base {
		if _, overridden := files[rel]; !overridden {
			files[rel] = content
		}
	}
	for rel, content := range files {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func findingIDs(report *finding.Report) map[string]bool {
	ids := map[string]bool{}
	for _, f := range report.Findings {
		ids[f.ID] = true
	}
	return ids
}

func TestSeededFaultsFire(t *testing.T) {
	awsKey := "AKIA" + "ZZZZ1111YYYY2222" // assembled: never a literal in-tree
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"committed secret", map[string]string{"src/app.js": "const k = \"" + awsKey + "\";\n"}, "PQH-SEC-001"},
		{"committed env file with secret", map[string]string{".env": "API_SECRET=" + "s3cr3t-value-9f8e7d6c\n"}, "PQH-SEC-002"},
		{"gitignore misses env", map[string]string{".gitignore": "node_modules/\n", ".env": "API_SECRET=" + "s3cr3t-value-9f8e7d6c\n"}, "PQH-SEC-005"},
		{"no lockfile", map[string]string{"package.json": `{"name":"x","scripts":{"test":"node --test"}}`}, "PQH-REL-001"},
		{"placeholder test script", map[string]string{
			"package.json":      `{"name":"x","scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}`,
			"package-lock.json": "{}",
		}, "PQH-COR-002"},
		{"unparseable manifest", map[string]string{"package.json": "{not json"}, "PQH-COR-001"},
		{"supabase without RLS evidence", map[string]string{
			"package.json":      `{"name":"x","scripts":{"test":"node --test"},"dependencies":{"@supabase/supabase-js":"^2.0.0"}}`,
			"package-lock.json": "{}",
			"src/db.js":         "import { createClient } from '@supabase/supabase-js';\n",
		}, "PQH-SEC-007"},
		{"service role in client", map[string]string{
			"src/admin.tsx": "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n",
		}, "PQH-SEC-008"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			report, err := Run(seedTree(t, c.files), finding.ProfilePublic)
			if err != nil {
				t.Fatal(err)
			}
			if !findingIDs(report)[c.want] {
				t.Errorf("seeded fault %q did not fire %s; findings: %+v", c.name, c.want, report.Findings)
			}
			if report.Verdict != finding.VerdictFail {
				t.Errorf("seeded fault %q: verdict = %s, want FAIL at public profile", c.name, report.Verdict)
			}
		})
	}
}

func TestSuppressionExpiryAndCounting(t *testing.T) {
	dir := seedTree(t, map[string]string{})
	if err := os.Remove(filepath.Join(dir, "main_test.go")); err != nil {
		t.Fatal(err)
	}
	writeCfg := func(cfg string) {
		t.Helper()
		path := filepath.Join(dir, ".pqh", "config.json")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Expired suppression: finding returns, invalid-suppression reported.
	writeCfg(`{"profile":"public","suppressions":[{"id":"PQH-COR-003","reason":"spike","expires":"2000-01-01"}]}`)
	report, err := Run(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	ids := findingIDs(report)
	if !ids["PQH-COR-003"] || !ids["PQH-CONFIG-002"] {
		t.Errorf("expired suppression must return the finding; got %+v", report.Findings)
	}
	if report.SuppressedCount != 0 {
		t.Errorf("expired suppression counted: %d", report.SuppressedCount)
	}

	// Active suppression: counted, and verdict is never a clean PASS.
	expiry := time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	writeCfg(`{"profile":"public","suppressions":[{"id":"PQH-COR-003","reason":"spike, deleted after demo","owner":"anuj","expires":"` + expiry + `"}]}`)
	report, err = Run(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if report.SuppressedCount != 1 || len(report.Excepted) != 1 {
		t.Errorf("active suppression not counted; got %+v", report)
	}
	if report.Verdict == finding.VerdictPass {
		t.Error("verdict with an active suppression must not be a clean PASS")
	}
}

func TestUnknownBlocksPaidOnly(t *testing.T) {
	// A >1MiB text file cannot be secret-scanned: UNKNOWN, not PASS.
	big := strings.Repeat("a", (1<<20)+10)
	dir := seedTree(t, map[string]string{"assets/big.txt": big})
	paid, err := Run(dir, finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	if len(paid.Unknowns) == 0 {
		t.Fatal("oversized file must produce an UNKNOWN")
	}
	if paid.Verdict != finding.VerdictFail {
		t.Errorf("paid verdict with UNKNOWN = %s, want FAIL", paid.Verdict)
	}
	public, err := Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if public.Verdict == finding.VerdictPass {
		t.Error("public verdict with UNKNOWN must not be a clean PASS")
	}
}

func TestCatalogueCoversEmittedFindingsAndStampsVerdict(t *testing.T) {
	catalogue := map[string]bool{}
	for _, c := range Catalogue() {
		if catalogue[c.ID] {
			t.Errorf("duplicate catalogue id %s", c.ID)
		}
		catalogue[c.ID] = true
	}
	report, err := Run("../../testdata/badapp", finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if !catalogue[f.ID] {
			t.Errorf("finding %s not in catalogue", f.ID)
		}
		if f.Evidence == "" || f.Remediation == "" || f.Reproduction == "" || f.Source == "" {
			t.Errorf("finding %s missing evidence/fix/reproduction/source: %+v", f.ID, f)
		}
	}
	if report.GateVersion == "" || report.CatalogueHash != CatalogueHash() {
		t.Errorf("verdict not stamped with gate version + catalogue hash: %+v", report)
	}
}
