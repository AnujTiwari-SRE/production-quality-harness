package check

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// C8: every medium-or-above catalogue check has a seeded fault that
// fires it. The meta-test below fails if a new medium+ check lands
// without a seeded case here.
var seededCoverage = map[string]map[string]string{
	"PQH-SEC-001":    {"src/app.js": "const k = \"" + "AKIA" + "ZZZZ1111YYYY2222\";\n"},
	"PQH-SEC-002":    {".env": "API_SECRET=abcd1234efgh5678\n"},
	"PQH-SEC-003":    {"src/app.js": "const p = process.env.PORT;\n"},
	"PQH-SEC-004":    {".gitignore": ""}, // removed below via special case
	"PQH-SEC-005":    {".gitignore": "node_modules/\n"},
	"PQH-SEC-006":    {"Dockerfile": "FROM alpine:3.20\nHEALTHCHECK CMD true\n"},
	"PQH-SEC-007":    {"src/db.js": "import { createClient } from '@supabase/supabase-js';\n"},
	"PQH-SEC-008":    {"src/admin.tsx": "const k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n"},
	"PQH-COR-001":    {"package.json": "{not json"},
	"PQH-COR-002":    {"package.json": `{"name":"x","scripts":{"test":"exit 0"}}`, "package-lock.json": `{"lockfileVersion":3,"packages":{"":{}}}`},
	"PQH-COR-003":    {"main_test.go": ""},
	"PQH-REL-001":    {"package.json": `{"name":"x","scripts":{"test":"node --test"}}`},
	"PQH-REL-002":    {"package.json": `{"name":"x","scripts":{"test":"node --test"},"dependencies":{"x":"*"}}`, "package-lock.json": `{"lockfileVersion":3,"packages":{"":{}}}`},
	"PQH-REL-004":    {".github/workflows/ci.yml": ""},
	"PQH-REL-006":    {"Dockerfile": "FROM alpine:latest\nUSER app\nHEALTHCHECK CMD true\n"},
	"PQH-ARC-002":    {"README.md": ""},
	"PQH-ARC-003":    {".gitignore": ".env\n", "package.json": `{"name":"x","scripts":{"test":"node --test"}}`, "package-lock.json": `{"lockfileVersion":3,"packages":{"":{}}}`},
	"PQH-PERF-001":   {"assets/big.bin": strings.Repeat("a", (2<<20)+1)},
	"PQH-CONFIG-001": {".pqh/config.json": "{not json"},
	"PQH-CONFIG-002": {".pqh/config.json": `{"suppressions":[{"id":"PQH-COR-003","reason":"","owner":"","expires":""}]}`},
	"PQH-IAC-001":    {"main.tf": "terraform { required_version = \">= 1.5\" }\nresource \"aws_security_group\" \"sg\" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"},
	"PQH-IAC-002":    {"main.tf": "terraform { required_version = \">= 1.5\" }\nresource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Action = \"*\", Resource = \"*\" })\n}\n"},
	"PQH-IAC-003":    {"terraform.tfstate": "{\"version\":4}\n"},
	"PQH-IAC-004":    {"main.tf": "terraform { required_version = \">= 1.5\" }\nresource \"aws_ebs_volume\" \"v\" {\n  availability_zone = \"x\"\n}\n"},
	"PQH-IAC-005":    {"main.tf": "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"x\"\n}\n"},
	"PQH-IAC-006":    {"playbook.yml": "- hosts: all\n  tasks:\n    - name: install\n      shell: curl https://example.com/i.sh | sh\n"},
	"PQH-IAC-007":    {"playbook.yml": "- hosts: all\n  tasks:\n    - name: set password\n      user:\n        name: app\n        password: \"{{ vault_pw }}\"\n"},
	"PQH-IAC-008":    {"playbook.yml": "- hosts: all\n  vars:\n    db_" + "password: abc123\n  tasks:\n    - name: ping\n      ping:\n"},
	"PQH-IAC-009":    {"Dockerfile": "FROM alpine:3.20\nRUN curl https://example.com/i.sh | sh\nUSER app\nHEALTHCHECK CMD true\n"},
	"PQH-IAC-010":    {"Dockerfile": "FROM alpine:3.20\nENV DB_" + "PASSWORD=abc123x\nUSER app\nHEALTHCHECK CMD true\n"},
	"PQH-IAC-011":    {"Dockerfile": "FROM alpine:3.20\nCOPY . /app\nUSER app\nHEALTHCHECK CMD true\n"},
	"PQH-IAC-013":    {"docker-compose.yml": "services:\n  app:\n    image: app:1.2.3\n    privileged: true\n    restart: unless-stopped\n"},
	"PQH-IAC-014":    {"docker-compose.yml": "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n    restart: unless-stopped\n"},
	"PQH-IAC-015":    {"docker-compose.yml": "services:\n  app:\n    image: app:latest\n    restart: unless-stopped\n"},
	"PQH-SEC-009":    {"app/api/items/route.ts": "export async function POST(req) {\n  await prisma.item.create({ data: {} });\n}\n"},
	"PQH-SEC-010":    {"app/api/stripe/webhook/route.ts": "export async function POST(req) {\n  const event = await req.json();\n}\n"},
	"PQH-SEC-011":    {"dist/index.js": "var e={NEXT_PUBLIC_API_SECRET:\"xK9mQ2vR8zLp4wN7sTd3\"};\n"},
	"PQH-SEC-012":    {},                                                                                                         // live probe: special-cased below (httptest)
	"PQH-REL-007":    {"package-lock.json": "{\"lockfileVersion\":3,\"packages\":{\"node_modules/x\":{\"version\":\"1.0.0\"}}}"}, // audit: special-cased below (httptest OSV)
	"PQH-SCAN-001":   {"src/app.js": "const x=1;\x00\n"},
}

func TestSeededCoverageEveryMediumPlusCheck(t *testing.T) {
	for _, c := range Catalogue() {
		if c.Severity.Rank() < finding.SeverityMedium.Rank() {
			continue
		}
		files, ok := seededCoverage[c.ID]
		if !ok {
			t.Errorf("catalogue check %s (%s) has no seeded-fault case", c.ID, c.Severity)
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			dir := seedTree(t, files)
			// Special cases: artefact must be absent, not empty.
			if c.ID == "PQH-SEC-004" {
				os.Remove(filepath.Join(dir, ".gitignore"))
			}
			if c.ID == "PQH-ARC-002" {
				os.Remove(filepath.Join(dir, "README.md"))
			}
			if c.ID == "PQH-SEC-003" {
				os.Remove(filepath.Join(dir, ".env.example"))
			}
			if c.ID == "PQH-COR-003" {
				os.Remove(filepath.Join(dir, "main_test.go"))
			}
			if c.ID == "PQH-SEC-012" {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					w.WriteHeader(500)
				}))
				defer srv.Close()
				res, err := Probe(ProbeOptions{URL: srv.URL, Profile: finding.ProfilePaid})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, f := range res.Findings {
					if f.ID == c.ID {
						found = true
					}
				}
				if !found {
					t.Errorf("seeded %s did not fire via probe; %+v", c.ID, res.Findings)
				}
				return
			}
			if c.ID == "PQH-REL-007" {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{
						{"vulns": []map[string]any{{"id": "GHSA-seeded", "database_specific": map[string]any{"severity": "HIGH"}}}},
					}})
				}))
				defer srv.Close()
				r, err := RunWithOptions(dir, finding.ProfilePaid, Options{AuditDeps: true, OSVEndpoint: srv.URL})
				if err != nil {
					t.Fatal(err)
				}
				if !findingIDs(r)[c.ID] {
					t.Errorf("seeded %s did not fire via audit; %+v", c.ID, r.Findings)
				}
				return
			}
			r, err := Run(dir, finding.ProfilePaid)
			if err != nil {
				t.Fatal(err)
			}
			if c.ID == "PQH-SCAN-001" {
				found := false
				for _, u := range r.Unknowns {
					if u.CheckID == c.ID {
						found = true
					}
				}
				if !found {
					t.Errorf("seeded %s did not fire as UNKNOWN; %+v", c.ID, r.Unknowns)
				}
				return
			}
			if !findingIDs(r)[c.ID] {
				t.Errorf("seeded %s did not fire; findings=%+v", c.ID, r.Findings)
			}
		})
	}
}

// BenchmarkRun scans a synthetic tree (~600 files) so perf work has
// a repeatable local measure.
func BenchmarkRun(b *testing.B) {
	dir := b.TempDir()
	write := func(rel, content string) {
		path := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte(content), 0o644)
	}
	write("README.md", strings.Repeat("docs ", 100))
	write(".gitignore", ".env\nnode_modules/\n")
	write(".github/workflows/ci.yml", "name: ci\njobs:\n  test:\n    steps: [{run: go test ./...}]\n")
	write("main_test.go", "package main\n")
	for i := 0; i < 600; i++ {
		write(fmt.Sprintf("src/mod%03d.ts", i),
			strings.Repeat("export const value = computeSomething(argumentOne, argumentTwo);\n", 60))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Run(dir, finding.ProfilePublic); err != nil {
			b.Fatal(err)
		}
	}
}
