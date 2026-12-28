package check

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// Regression tests for audit pass 2 (logic v11). Secret-shaped strings
// are assembled at runtime, never literals in-tree.

var audit2Real = "xK9m" + "Q2vR8zLp4wN7sTd3"

func audit2Compose(body string) string {
	return "services:\n  app:\n    image: app:1.2.3\n    restart: unless-stopped\n" + body
}

// Fix 1: env files in provider-scan dirs get SEC-002 treatment.
func TestAudit2EnvInProviderDirs(t *testing.T) {
	for _, dir := range []string{"dist", "build", ".next", "testdata"} {
		r := runSeed(t, map[string]string{
			dir + "/.env": "API_SECRET=" + audit2Real + "\n",
		}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-SEC-002", finding.SeverityCritical) || r.Verdict != finding.VerdictFail {
			t.Errorf("%s/.env secret must be SEC-002 critical/FAIL; verdict=%s findings=%+v", dir, r.Verdict, r.Findings)
		}
	}
	// Assignment secrets in provider-dir config files too.
	r := runSeed(t, map[string]string{
		"dist/config.json": `{"api_key": "` + audit2Real + `"}` + "\n",
	}, finding.ProfilePublic)
	if !hasSeverity(r, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("dist/config.json assignment must be SEC-001 critical; %+v", r.Findings)
	}
	r = runSeed(t, map[string]string{
		"testdata/config.json": `{"api_key": "` + audit2Real + `"}` + "\n",
	}, finding.ProfilePublic)
	if hasSeverity(r, "PQH-SEC-001", finding.SeverityCritical) || !hasSeverity(r, "PQH-SEC-001", finding.SeverityInfo) {
		t.Errorf("testdata/config.json assignment must be SEC-001 info; %+v", r.Findings)
	}
	// Provider-format key under a non-secret key name in any env file.
	aws := "AKIA" + "ZZZZ1111YYYY2222"
	r = runSeed(t, map[string]string{".env": "FOO=" + aws + "\n"}, finding.ProfilePublic)
	if !hasSeverity(r, "PQH-SEC-002", finding.SeverityCritical) {
		t.Errorf("FOO=<provider key> in .env must be SEC-002 critical; %+v", r.Findings)
	}
}

// Fix 2: at paid, no critical check suppresses or baselines.
func TestAudit2PaidUnsuppressibleCritical(t *testing.T) {
	for _, c := range Catalogue() {
		if c.Severity == finding.SeverityCritical && !unsuppressableAtPaid[c.ID] {
			t.Errorf("catalogue critical %s missing from unsuppressableAtPaid", c.ID)
		}
	}
	files := map[string]string{"docker-compose.yml": audit2Compose("    privileged: true\n")}
	cfg := `{"suppressions":[{"id":"PQH-IAC-013","path":"docker-compose.yml","reason":"legacy","owner":"anuj","expires":"` + expiry30() + `"}]}`

	dir := seedTree(t, files)
	writeCfg(t, dir, cfg)
	r, err := Run(dir, finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	if r.SuppressedCount != 0 || !hasID(r, "PQH-IAC-013") || !hasID(r, "PQH-CONFIG-002") || r.Verdict != finding.VerdictFail {
		t.Errorf("paid IAC-013 suppression must be rejected; suppressed=%d verdict=%s findings=%+v", r.SuppressedCount, r.Verdict, r.Findings)
	}
	r, err = Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if r.SuppressedCount != 1 || r.Verdict != finding.VerdictPassWithFixes {
		t.Errorf("public IAC-013 suppression should apply as PASS WITH FIXES; suppressed=%d verdict=%s", r.SuppressedCount, r.Verdict)
	}

	// Baseline: paid never baselines it, public ratchets it.
	dir2 := seedTree(t, files)
	r, err = RunWithOptions(dir2, finding.ProfilePaid, Options{WriteBaseline: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.BaselinedCount != 0 || r.Verdict != finding.VerdictFail {
		t.Errorf("paid IAC-013 must not baseline; baselined=%d verdict=%s", r.BaselinedCount, r.Verdict)
	}
	dir3 := seedTree(t, files)
	r, err = RunWithOptions(dir3, finding.ProfilePublic, Options{WriteBaseline: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.BaselinedCount != 1 || r.Verdict != finding.VerdictPassWithFixes {
		t.Errorf("public IAC-013 should baseline as PASS WITH FIXES; baselined=%d verdict=%s findings=%+v", r.BaselinedCount, r.Verdict, r.Findings)
	}
}

// Fix 3: skipped code dirs cap verdict/score; .git alone does not.
func TestAudit2SkippedDirsCapVerdict(t *testing.T) {
	for _, dir := range []string{"node_modules", "vendor", "target", "coverage", ".venv", "__pycache__"} {
		r := runSeed(t, map[string]string{dir + "/pkg/index.js": "module.exports=1;\n"}, finding.ProfilePublic)
		if r.Verdict != finding.VerdictPassWithFixes || r.Score != 94 {
			t.Errorf("%s present: verdict=%s score=%d, want PASS WITH FIXES/94", dir, r.Verdict, r.Score)
		}
	}
	for _, profile := range []finding.Profile{finding.ProfilePrototype, finding.ProfilePublic, finding.ProfilePaid} {
		r := runSeed(t, map[string]string{"node_modules/pkg/index.js": "module.exports=1;\n"}, profile)
		if r.Verdict == finding.VerdictPass || r.Score > 94 {
			t.Errorf("node_modules at %s: verdict=%s score=%d, want capped", profile, r.Verdict, r.Score)
		}
	}
	r := runSeed(t, map[string]string{".git/config": "[core]\n"}, finding.ProfilePaid)
	if r.Verdict != finding.VerdictPass || r.Score != 100 {
		t.Errorf(".git alone must stay clean PASS 100; verdict=%s score=%d findings=%+v", r.Verdict, r.Score, r.Findings)
	}
}

// Fix 4: placeholder markers must dominate the value.
func TestAudit2PlaceholderDominance(t *testing.T) {
	for _, v := range []string{
		"replace-me-with-a-64-character-hex-string",
		"your-secret-here-please",
		"cafebabe" + "cafebabe" + "cafebabe" + "cafebabe",
		"example.com",
	} {
		if !placeholderishValue(v) {
			t.Errorf("placeholderishValue(%q) = false, want true", v)
		}
	}
	attacks := []string{
		"Xk9mQ2vR" + "example" + "8zLp4wN7sTd3Q7wE9rT",
		"your-" + "Xk9mQ2vR8zLp4wN7sTd3Q7wE9rT5yU",
		"deadbeef" + "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
		"example" + "Xk9mQ2vR8zLp4wN7sTd3Q7wE9rT5yU8i",
	}
	for _, v := range attacks {
		if placeholderishValue(v) || placeholderPrefixValue(v) || dummyValue(v) {
			t.Errorf("long value %q with embedded placeholder word must not downgrade", v)
		}
		r := runSeed(t, map[string]string{
			"src/config.js": "const api_key = \"" + v + "\";\n",
		}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-SEC-001", finding.SeverityCritical) {
			t.Errorf("assignment of %q must be SEC-001 critical; %+v", v, r.Findings)
		}
	}
	// Env URL passwords are judged by the password, not the host.
	for _, host := range []string{"evil.example", "db.example.com", "localhost.evil.example"} {
		r := runSeed(t, map[string]string{
			".env": "DATABASE_URL=postgres://app:" + "s3cr3tpass99" + "@" + host + "/db\n",
		}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-SEC-002", finding.SeverityCritical) {
			t.Errorf("URL password at %s must be SEC-002 critical; %+v", host, r.Findings)
		}
	}
	r := runSeed(t, map[string]string{
		".env": "DATABASE_URL=postgres://app:examplepass@example.com/db\n",
	}, finding.ProfilePublic)
	if hasSeverity(r, "PQH-SEC-002", finding.SeverityCritical) {
		t.Errorf("placeholder URL password at example.com must not be critical; %+v", r.Findings)
	}
}

// Fix 5: secret shapes that were missed.
func TestAudit2SecretShapes(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		id    string
	}{
		{"quoted JSON key", map[string]string{"config.json": `{"api_key": "` + audit2Real + `"}` + "\n"}, "PQH-SEC-001"},
		{"quoted YAML key", map[string]string{"config.yml": "'password': '" + audit2Real + "'\n"}, "PQH-SEC-001"},
		{"export in shell", map[string]string{"deploy.sh": "#!/bin/sh\nexport API_SECRET=" + audit2Real + "\n"}, "PQH-SEC-001"},
		{"unquoted in shell", map[string]string{"deploy.sh": "#!/bin/sh\nAPI_SECRET=" + audit2Real + "\n"}, "PQH-SEC-001"},
		{"uppercase .ENV", map[string]string{".ENV": "API_SECRET=" + audit2Real + "\n"}, "PQH-SEC-002"},
		{".envrc", map[string]string{".envrc": "export API_SECRET=" + audit2Real + "\n"}, "PQH-SEC-002"},
		{"quoted passphrase", map[string]string{"src/config.js": "const password = \"correct horse battery staple extra\";\n"}, "PQH-SEC-001"},
		{"env multiline quoted", map[string]string{".env": "API_SECRET=\"ab\n" + audit2Real + "\"\n"}, "PQH-SEC-002"},
		{"short VITE secret", map[string]string{"src/config.ts": "export const c = { VITE_API_SECRET: \"aB3xY9zQ\" };\n"}, "PQH-SEC-011"},
		{"short NEXT_PUBLIC secret", map[string]string{"src/config.ts": "export const c = { NEXT_PUBLIC_API_SECRET: \"xK9mQ2\" };\n"}, "PQH-SEC-011"},
		{"short VITE secret in env", map[string]string{".env": "VITE_API_SECRET=aB3xY9zQ\n"}, "PQH-SEC-002"},
	}
	for _, c := range cases {
		r := runSeed(t, c.files, finding.ProfilePublic)
		if !hasSeverity(r, c.id, finding.SeverityCritical) {
			t.Errorf("%s: want %s critical; findings=%+v", c.name, c.id, r.Findings)
		}
	}
	// Label guardrail stays: a UI label is not a passphrase.
	r := runSeed(t, map[string]string{
		"src/form.ts": "export const f = { password: 'Enter your password here' };\n",
	}, finding.ProfilePublic)
	if hasSeverity(r, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("human label must not be critical; %+v", r.Findings)
	}
}

// Fix 6: IaC evasions.
func TestAudit2ComposeEvasions(t *testing.T) {
	for _, body := range []string{
		"    privileged: True\n",
		"    privileged: \"true\"\n",
		"    privileged: yes\n",
		"    privileged: on\n",
		"    privileged:    true   # needed for now\n",
		"    deploy: {privileged: true}\n",
		"    volumes:\n      - /run/docker.sock:/run/docker.sock\n",
		"    volumes:\n      - /custom/path/docker.sock:/var/run/docker.sock\n",
	} {
		r := runSeed(t, map[string]string{"docker-compose.yml": audit2Compose(body)}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-IAC-013", finding.SeverityCritical) {
			t.Errorf("compose %q must be IAC-013 critical; %+v", body, r.Findings)
		}
	}
	for _, name := range []string{"compose.prod.yaml", "compose.override.yml", "docker-compose.prod.yml"} {
		r := runSeed(t, map[string]string{name: audit2Compose("    privileged: true\n")}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-IAC-013", finding.SeverityCritical) {
			t.Errorf("%s must be scanned as compose; %+v", name, r.Findings)
		}
	}
	r := runSeed(t, map[string]string{"mycompose.yml": audit2Compose("    privileged: true\n")}, finding.ProfilePublic)
	if hasID(r, "PQH-IAC-013") {
		t.Errorf("mycompose.yml is not a compose file; %+v", r.Findings)
	}
	r = runSeed(t, map[string]string{
		"docker-compose.yml": audit2Compose("    cap_add: [SYS_ADMIN]\n"),
	}, finding.ProfilePublic)
	if !hasSeverity(r, "PQH-IAC-014", finding.SeverityHigh) {
		t.Errorf("cap_add flow [SYS_ADMIN] must be IAC-014 high; %+v", r.Findings)
	}
	r = runSeed(t, map[string]string{
		"docker-compose.yml": audit2Compose("    ports:\n      - target: 5432\n        published: 5432\n"),
	}, finding.ProfilePublic)
	if !hasSeverity(r, "PQH-IAC-014", finding.SeverityHigh) {
		t.Errorf("long-syntax published 5432 must be IAC-014 high; %+v", r.Findings)
	}
	r = runSeed(t, map[string]string{
		"docker-compose.yml": audit2Compose("    ports:\n      - target: 5432\n        published: 5432\n        host_ip: 127.0.0.1\n"),
	}, finding.ProfilePublic)
	if hasID(r, "PQH-IAC-014") {
		t.Errorf("loopback host_ip published port must not fire IAC-014; %+v", r.Findings)
	}
}

func TestAudit2TerraformEvasions(t *testing.T) {
	for _, port := range []int{5432, 3306, 6379, 27017, 9200, 2375} {
		tf := fmt.Sprintf("resource \"aws_security_group\" \"db\" {\n  ingress {\n    from_port = %d\n    to_port = %d\n    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n", port, port)
		r := runSeed(t, map[string]string{"main.tf": tf}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-IAC-001", finding.SeverityCritical) {
			t.Errorf("public ingress to %d must be IAC-001 critical; %+v", port, r.Findings)
		}
	}
	private := "resource \"aws_security_group\" \"db\" {\n  ingress {\n    from_port = 5432\n    to_port = 5432\n    protocol = \"tcp\"\n    cidr_blocks = [\"10.0.0.0/8\"]\n  }\n}\n"
	r := runSeed(t, map[string]string{"main.tf": private}, finding.ProfilePublic)
	if hasID(r, "PQH-IAC-001") {
		t.Errorf("private ingress must not fire IAC-001; %+v", r.Findings)
	}
	iamCases := map[string]string{
		"policy document lists": "data \"aws_iam_policy_document\" \"x\" {\n  statement {\n    actions = [\"*\"]\n    resources = [\"*\"]\n  }\n}\n",
		"service wildcard":      "resource \"aws_iam_policy\" \"x\" {\n  policy = jsonencode({ Statement = [{ Action = \"s3:*\", Resource = \"*\" }] })\n}\n",
		"multiline list":        "data \"aws_iam_policy_document\" \"x\" {\n  statement {\n    actions = [\n      \"s3:GetObject\",\n      \"s3:*\",\n    ]\n    resources = [\"*\"]\n  }\n}\n",
		"json policy":           "resource \"aws_iam_policy\" \"x\" {\n  policy = <<-EOT\n  {\"Statement\": [{\"Action\": [\"*\"], \"Resource\": [\"*\"]}]}\n  EOT\n}\n",
	}
	for name, tf := range iamCases {
		r := runSeed(t, map[string]string{"main.tf": tf}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-IAC-002", finding.SeverityCritical) {
			t.Errorf("%s must be IAC-002 critical; %+v", name, r.Findings)
		}
	}
	scoped := "data \"aws_iam_policy_document\" \"x\" {\n  statement {\n    actions = [\"s3:GetObject\"]\n    resources = [\"arn:aws:s3:::bucket/*\"]\n  }\n}\n"
	r = runSeed(t, map[string]string{"main.tf": scoped}, finding.ProfilePublic)
	if hasID(r, "PQH-IAC-002") {
		t.Errorf("scoped IAM must not fire IAC-002; %+v", r.Findings)
	}
	s3Cases := map[string]string{
		"principal star":   "resource \"aws_s3_bucket_policy\" \"b\" {\n  policy = jsonencode({ Statement = [{ Principal = \"*\", Action = \"s3:GetObject\" }] })\n}\n",
		"identifiers star": "resource \"aws_s3_bucket_policy\" \"b\" {\n  bucket = \"x\"\n}\ndata \"aws_iam_policy_document\" \"b\" {\n  statement {\n    principals {\n      type = \"AWS\"\n      identifiers = [\"*\"]\n    }\n  }\n}\n",
	}
	for name, tf := range s3Cases {
		r := runSeed(t, map[string]string{"main.tf": tf}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-IAC-001", finding.SeverityCritical) {
			t.Errorf("%s must be IAC-001 critical; %+v", name, r.Findings)
		}
	}
}

func TestAudit2DockerfileNamesAndContinuation(t *testing.T) {
	body := "FROM alpine:3.20\nRUN curl -fsSL https://example.com/i.sh \\\n  | sh\nUSER app\nHEALTHCHECK CMD true\n"
	for _, name := range []string{"dockerfile", "Containerfile", "api.Dockerfile", "Dockerfile.prod"} {
		r := runSeed(t, map[string]string{name: body}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-IAC-009", finding.SeverityHigh) {
			t.Errorf("%s curl continuation pipe sh must be IAC-009 high; %+v", name, r.Findings)
		}
	}
	playbook := "- hosts: all\n  tasks:\n    - name: install\n      shell: curl -fsSL https://example.com/i.sh \\\n        | sh\n"
	r := runSeed(t, map[string]string{"playbook.yml": playbook}, finding.ProfilePublic)
	if !hasSeverity(r, "PQH-IAC-006", finding.SeverityHigh) {
		t.Errorf("ansible curl continuation pipe sh must be IAC-006 high; %+v", r.Findings)
	}
}

// Fix 7: .gitignore must cover .env itself.
func TestAudit2GitignoreEnvCoverage(t *testing.T) {
	for _, pat := range []string{".envrc", ".env.local", ".env.*.local", ".env.*"} {
		r := runSeed(t, map[string]string{".gitignore": pat + "\nnode_modules/\n"}, finding.ProfilePublic)
		if !hasID(r, "PQH-SEC-005") {
			t.Errorf("gitignore with only %q must fire SEC-005; %+v", pat, r.Findings)
		}
	}
	for _, pat := range []string{".env", ".env*", "*.env", "**/.env", "/.env"} {
		r := runSeed(t, map[string]string{".gitignore": pat + "\nnode_modules/\n"}, finding.ProfilePublic)
		if hasID(r, "PQH-SEC-005") {
			t.Errorf("gitignore with %q must satisfy SEC-005; %+v", pat, r.Findings)
		}
	}
}

// Fix 8: config load, suppression boundary/screening, sanitization.
func TestAudit2ConfigLoadHardening(t *testing.T) {
	// Trailing garbage and duplicate keys are CONFIG-001.
	for name, cfg := range map[string]string{
		"trailing":   `{"profile":"public"} garbage`,
		"duplicate":  `{"profile":"public","profile":"paid"}`,
		"dup nested": `{"suppressions":[{"id":"PQH-REL-004","id":"PQH-REL-004","reason":"x","owner":"a","expires":"` + expiry30() + `"}]}`,
	} {
		dir := seedTree(t, map[string]string{})
		writeCfg(t, dir, cfg)
		r, err := Run(dir, finding.ProfilePublic)
		if err != nil {
			t.Fatal(err)
		}
		if !hasID(r, "PQH-CONFIG-001") {
			t.Errorf("%s config must be CONFIG-001; %+v", name, r.Findings)
		}
	}
	// Symlinked config is refused, not followed.
	dir := seedTree(t, map[string]string{})
	outside := filepath.Join(t.TempDir(), "cfg.json")
	if err := os.WriteFile(outside, []byte(`{"profile":"paid"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".pqh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, ".pqh", "config.json")); err == nil {
		r, err := Run(dir, finding.ProfilePublic)
		if err != nil {
			t.Fatal(err)
		}
		if !hasID(r, "PQH-CONFIG-001") {
			t.Errorf("symlinked config must be CONFIG-001; %+v", r.Findings)
		}
	}
	// FIFO config must not hang: refused by Lstat before open.
	dir2 := seedTree(t, map[string]string{})
	if err := os.MkdirAll(filepath.Join(dir2, ".pqh"), 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir2, ".pqh", "config.json")
	if err := exec.Command("mkfifo", fifo).Run(); err == nil {
		r, err := Run(dir2, finding.ProfilePublic)
		if err != nil {
			t.Fatal(err)
		}
		if !hasID(r, "PQH-CONFIG-001") {
			t.Errorf("FIFO config must be CONFIG-001; %+v", r.Findings)
		}
	}
}

func TestAudit2SuppressionBoundaryAndScreening(t *testing.T) {
	files := map[string]string{"src-evil/app.js": "const api_key = \"" + audit2Real + "\";\n"}
	dir := seedTree(t, files)
	writeCfg(t, dir, `{"suppressions":[{"id":"PQH-SEC-001","path":"src","reason":"known","owner":"anuj","expires":"`+expiry30()+`"}]}`)
	r, err := Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if r.SuppressedCount != 0 {
		t.Errorf("path src must not suppress src-evil/; suppressed=%d", r.SuppressedCount)
	}
	writeCfg(t, dir, `{"suppressions":[{"id":"PQH-SEC-001","path":"src-evil","reason":"known","owner":"anuj","expires":"`+expiry30()+`"}]}`)
	r, err = Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if r.SuppressedCount != 1 {
		t.Errorf("path src-evil should suppress src-evil/app.js; suppressed=%d findings=%+v", r.SuppressedCount, r.Findings)
	}

	// Secret-like reason/owner invalidates and is never echoed.
	aws := "AKIA" + "ZZZZ1111YYYY2222"
	dir2 := seedTree(t, map[string]string{})
	writeCfg(t, dir2, `{"suppressions":[{"id":"PQH-REL-004","reason":"key is `+aws+`","owner":"anuj","expires":"`+expiry30()+`"}]}`)
	r, err = Run(dir2, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if !hasID(r, "PQH-CONFIG-002") || r.SuppressedCount != 0 {
		t.Errorf("secret-like reason must invalidate suppression; %+v", r.Findings)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence+f.Title+f.Path, aws) {
			t.Errorf("secret from suppression reason echoed in finding: %+v", f)
		}
	}
}

func TestAudit2EvidenceSanitization(t *testing.T) {
	aws := "AKIA" + "ZZZZ1111YYYY2222"
	dir := seedTree(t, map[string]string{
		aws + ".js":       "const api_key = \"" + audit2Real + "\";\n",
		"\x1b[31mevil.js": "const api_key = \"" + audit2Real + "\";\n",
		"src/normal.js":   "const api_key = \"" + audit2Real + "\";\n",
	})
	r, err := Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence+f.Title+f.Path+f.Reproduction, aws) {
			t.Errorf("provider token in filename echoed: %+v", f)
		}
		if strings.Contains(f.Evidence+f.Title+f.Path, "\x1b") {
			t.Errorf("ANSI escape in filename echoed: %+v", f)
		}
	}
	// Baseline persists the redacted path consistently: a written
	// baseline still matches on the next run.
	dir2 := seedTree(t, map[string]string{
		aws + ".js": "const api_key = \"" + audit2Real + "\";\n",
	})
	r, err = RunWithOptions(dir2, finding.ProfilePublic, Options{WriteBaseline: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.BaselinedCount == 0 {
		t.Fatalf("baseline write run should baseline the finding; %+v", r.Findings)
	}
	r, err = Run(dir2, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if r.BaselinedCount == 0 || hasSeverity(r, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("redacted-path baseline must match next run; baselined=%d findings=%+v", r.BaselinedCount, r.Findings)
	}
	for _, f := range r.Baselined {
		if strings.Contains(f.Path, aws) {
			t.Errorf("baseline path not redacted: %+v", f)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir2, ".pqh", "baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), aws) {
		t.Errorf("baseline file contains the token filename")
	}
}

// Fix 9: DoS bounds.
func TestAudit2DoSBounds(t *testing.T) {
	// Oversize lockfile (>64 MiB): UNKNOWN, not silent, not unbounded.
	dir := seedTree(t, map[string]string{
		"package.json": `{"name":"x","scripts":{"test":"node --test"}}`,
	})
	lockPath := filepath.Join(dir, "package-lock.json")
	f, err := os.Create(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(65 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	r, err := Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range r.Unknowns {
		if strings.Contains(u.Reason, "64 MiB") || strings.Contains(u.Reason, "content-scan limit") {
			found = true
		}
	}
	if !found {
		t.Errorf("oversize lockfile must be UNKNOWN; unknowns=%+v", r.Unknowns)
	}

	// Reported-token cap in a large lockfile.
	var b strings.Builder
	b.WriteString(strings.Repeat("{\"resolved\":\"https://registry.example.invalid/pkg.tgz\"}\n", 30000))
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&b, "{\"k\":\"AKIA%016d\"}\n", i)
	}
	r = runSeed(t, map[string]string{
		"package.json":      `{"name":"x","scripts":{"test":"node --test"}}`,
		"package-lock.json": b.String(),
	}, finding.ProfilePublic)
	if r.Counts[finding.SeverityCritical] > maxLockfileReportedToken {
		t.Errorf("lockfile reported tokens not capped: critical=%d", r.Counts[finding.SeverityCritical])
	}
	found = false
	for _, u := range r.Unknowns {
		if strings.Contains(u.Reason, "reporting cap") {
			found = true
		}
	}
	if !found {
		t.Errorf("token cap overflow must be UNKNOWN; unknowns=%+v", r.Unknowns)
	}

	// Scanner cache byte cap: not retained beyond cap, still correct.
	dir2 := seedTree(t, map[string]string{"a.txt": "hello\n"})
	s := &scanner{root: dir2, byRel: map[string]bool{}, fileSizes: map[string]int64{}, cache: map[string]cachedRead{}, cacheBytes: maxCacheBytes}
	content, ok := s.read("a.txt")
	if !ok || content != "hello\n" {
		t.Errorf("uncached read must still work; ok=%v content=%q", ok, content)
	}
	if _, retained := s.cache["a.txt"]; retained {
		t.Errorf("cache retained beyond byte cap")
	}
	content, ok = s.read("a.txt")
	if !ok || content != "hello\n" {
		t.Errorf("re-read must still work; ok=%v content=%q", ok, content)
	}

	// Unknowns emission cap with truthful omitted count.
	files := map[string]string{}
	for i := 0; i < 210; i++ {
		files[fmt.Sprintf("src/f%03d.js", i)] = "const x = 1;\x00\x01\n"
	}
	r = runSeed(t, files, finding.ProfilePaid)
	if len(r.Unknowns) != maxEmittedUnknowns || r.UnknownsOmitted < 10 {
		t.Errorf("unknowns cap: emitted=%d omitted=%d", len(r.Unknowns), r.UnknownsOmitted)
	}
	if r.Verdict != finding.VerdictFail {
		t.Errorf("unknowns at paid must FAIL; verdict=%s", r.Verdict)
	}
	// Excepted/baselined caps (unit).
	excepted := make([]finding.ExceptedFinding, 250)
	if emitted, omitted := capExcepted(excepted, maxEmittedExcepted); len(emitted) != 200 || omitted != 50 {
		t.Errorf("capExcepted: emitted=%d omitted=%d", len(emitted), omitted)
	}
	baselined := make([]finding.Finding, 250)
	if emitted, omitted := capBaselined(baselined, maxEmittedBaselined); len(emitted) != 200 || omitted != 50 {
		t.Errorf("capBaselined: emitted=%d omitted=%d", len(emitted), omitted)
	}
}

// Fix 10: binary assets are provider-scanned; oversize is UNKNOWN.
func TestAudit2BinaryAssetScan(t *testing.T) {
	aws := "AKIA" + "ZZZZ1111YYYY2222"
	for _, name := range []string{"assets/logo.png", "assets/app.wasm", "assets/bundle.zip"} {
		r := runSeed(t, map[string]string{name: "\x89PNG\x00\x01" + aws + "\x00"}, finding.ProfilePublic)
		if !hasSeverity(r, "PQH-SEC-001", finding.SeverityCritical) {
			t.Errorf("token inside %s must be SEC-001 critical; %+v", name, r.Findings)
		}
	}
	r := runSeed(t, map[string]string{"assets/logo.png": "\x89PNG\x00\x01\x02"}, finding.ProfilePaid)
	if r.UnscannedFiles != 0 || len(r.Unknowns) != 0 {
		t.Errorf("clean png must scan clean; unscanned=%d unknowns=%+v", r.UnscannedFiles, r.Unknowns)
	}
	dir := seedTree(t, map[string]string{})
	big := filepath.Join(dir, "assets", "big.png")
	if err := os.MkdirAll(filepath.Dir(big), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxBinaryScanBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	r, err = Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range r.Unknowns {
		if strings.Contains(u.Reason, "binary asset") {
			found = true
		}
	}
	if !found || r.UnscannedFiles < 1 {
		t.Errorf("oversize binary must be UNKNOWN + unscanned; unknowns=%+v unscanned=%d", r.Unknowns, r.UnscannedFiles)
	}
}

// Fix 11: framework gaming via string literals / comments.
func TestAudit2FrameworkGaming(t *testing.T) {
	route := "const hint = \"requireAuth getServerSession\";\n" +
		"export async function POST(req) {\n  const body = await req.json();\n  await prisma.item.create({ data: body });\n  return Response.json({ ok: true });\n}\n"
	r := runSeed(t, map[string]string{"app/api/items/route.ts": route}, finding.ProfilePublic)
	if !hasID(r, "PQH-SEC-009") {
		t.Errorf("guard name in string literal must not clear SEC-009; %+v", r.Findings)
	}
	webhook := "const hint = \"constructEvent validateWebhookSignature\";\n" +
		"export async function POST(req) {\n  const event = await req.json();\n  await markPaid(event);\n  return Response.json({ ok: true });\n}\n"
	r = runSeed(t, map[string]string{"app/api/stripe/webhook/route.ts": webhook}, finding.ProfilePublic)
	if !hasID(r, "PQH-SEC-010") {
		t.Errorf("signature name in string literal must not clear SEC-010; %+v", r.Findings)
	}
	supabase := map[string]string{
		"package.json":                `{"name":"x","scripts":{"test":"node --test"},"dependencies":{"@supabase/supabase-js":"^2.0.0"}}`,
		"package-lock.json":           `{"lockfileVersion":3,"packages":{"":{}}}`,
		"src/db.js":                   "import { createClient } from '@supabase/supabase-js';\n",
		"supabase/migrations/001.sql": "-- enable row level security\n-- create policy later\ncreate table t (id int);\n",
	}
	r = runSeed(t, supabase, finding.ProfilePublic)
	if !hasID(r, "PQH-SEC-007") {
		t.Errorf("comment-only RLS must not clear SEC-007; %+v", r.Findings)
	}
	supabase["supabase/migrations/001.sql"] = "create table t (id int);\nalter table t enable row level security;\n"
	r = runSeed(t, supabase, finding.ProfilePublic)
	if hasID(r, "PQH-SEC-007") {
		t.Errorf("real RLS statement must clear SEC-007; %+v", r.Findings)
	}
}

// Fix 12: REL presence plausibility.
func TestAudit2RelPresence(t *testing.T) {
	r := runSeed(t, map[string]string{
		"package.json":      `{"name":"x","scripts":{"test":"node --test"}}`,
		"package-lock.json": "{ }",
	}, finding.ProfilePublic)
	if !hasID(r, "PQH-REL-001") {
		t.Errorf("{ } lockfile must fire REL-001; %+v", r.Findings)
	}
	r = runSeed(t, map[string]string{
		"package.json":      `{"name":"x","scripts":{"test":"node --test"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{}}}`,
	}, finding.ProfilePublic)
	if hasID(r, "PQH-REL-001") {
		t.Errorf("plausible lockfile must not fire REL-001; %+v", r.Findings)
	}
	r = runSeed(t, map[string]string{
		".github/workflows/ci.yml": "name: ci\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
	}, finding.ProfilePublic)
	if !hasID(r, "PQH-REL-004") {
		t.Errorf("CI with jobs but no steps must fire REL-004; %+v", r.Findings)
	}
	r = runSeed(t, map[string]string{
		"package.json":      `{"name":"x","scripts":{"test":"echo ok && true"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{}}}`,
	}, finding.ProfilePublic)
	if !hasID(r, "PQH-COR-002") {
		t.Errorf("echo ok && true test script must fire COR-002; %+v", r.Findings)
	}
	r = runSeed(t, map[string]string{
		"package.json":      `{"name":"x","scripts":{"test":"echo starting && node --test"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{}}}`,
	}, finding.ProfilePublic)
	if hasID(r, "PQH-COR-002") {
		t.Errorf("real test script with echo must not fire COR-002; %+v", r.Findings)
	}
}
