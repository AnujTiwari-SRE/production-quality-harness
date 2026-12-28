package check

// Round-3 regression tests: every fix proves the fault fires at full
// severity and the benign neighbour does not. Secret-shaped strings
// are assembled at runtime.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

func round3Tokens() map[string]string {
	return map[string]string{
		"supabase secret": "sb_secret_" + "Ab3dEf6hJk9mNp2qRs5tUv",
		"supabase pat":    "sbp_" + "Ab3dEf6hJk9mNp2qRs5tUv7w",
		"gitlab pat":      "glpat-" + "Ab3dEf6hJk9mNp2qRs5tUv",
		"npm token":       "npm_" + "Ab3dEf6hJk9mNp2qRs5tUv7wXy1zA4bC6dE8",
	}
}

func TestRound3ProviderPatterns(t *testing.T) {
	for name, token := range round3Tokens() {
		for _, rel := range []string{"src/app.js", "dist/app.js"} {
			report := runSeed(t, map[string]string{
				rel: "const innocent = \"" + token + "\";\n",
			}, finding.ProfilePublic)
			if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) || report.Verdict != finding.VerdictFail {
				t.Errorf("%s in %s must be critical/FAIL; got %s %+v", name, rel, report.Verdict, report.Findings)
			}
		}
		// Innocent env key name.
		report := runSeed(t, map[string]string{
			".env": "FOO=" + token + "\n",
		}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-SEC-002", finding.SeverityCritical) {
			t.Errorf("%s in .env under innocent name must be SEC-002 critical; got %+v", name, report.Findings)
		}
		// Binary asset (PNG with appended token).
		report = runSeed(t, map[string]string{
			"assets/logo.png": "\x89PNG\r\n\x1a\n\x00\x00" + token,
		}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
			t.Errorf("%s in PNG must be critical; got %+v", name, report.Findings)
		}
	}
	// Dummy-marker handling consistent: marker token in test context
	// downgrades to info; the same token in dist stays critical.
	marker := "sb_secret_" + "1234Ab3dEf6hJk9mNp2q"
	report := runSeed(t, map[string]string{
		"src/app.test.js": "const k = \"" + marker + "\";\n",
	}, finding.ProfilePublic)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) ||
		!hasSeverity(report, "PQH-SEC-001", finding.SeverityInfo) {
		t.Errorf("dummy-marker token in test must be info; got %+v", report.Findings)
	}
	report = runSeed(t, map[string]string{
		"dist/app.js": "const k = \"" + marker + "\";\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("dummy-marker token in dist must stay critical; got %+v", report.Findings)
	}
}

func TestRound3TerraformFlatAndCloud(t *testing.T) {
	cases := map[string]string{
		"flat sg rule trailing comments": `resource "aws_security_group_rule" "ssh" {
  type = "ingress"
  from_port = 22 # ssh
  to_port = 22 // ssh
  protocol = "tcp" # web
  cidr_blocks = ["0.0.0.0/0"]
}
`,
		"vpc ingress rule v6 k8s": `resource "aws_vpc_security_group_ingress_rule" "k8s" {
  cidr_ipv6 = "::/0"
  ip_protocol = "tcp"
  from_port = 6443
  to_port = 6443
}
`,
		"split cidr": `resource "aws_security_group" "sg" {
  ingress {
    from_port = 2379
    to_port = 2379
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"]
  }
}
`,
		"gcp firewall": `resource "google_compute_firewall" "ssh" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports = ["22"]
  }
}
`,
		"azure nsg rule": `resource "azurerm_network_security_rule" "rdp" {
  direction = "Inbound"
  access = "Allow"
  protocol = "Tcp"
  source_address_prefix = "*"
  destination_port_range = "3389"
}
`,
		"vault port": `resource "aws_vpc_security_group_ingress_rule" "vault" {
  cidr_ipv4 = "0.0.0.0/0"
  ip_protocol = "tcp"
  from_port = 8200
  to_port = 8200
}
`,
	}
	for name, tf := range cases {
		report := runSeed(t, map[string]string{"main.tf": tf}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-IAC-001", finding.SeverityCritical) {
			t.Errorf("%s must be IAC-001 critical; got %+v", name, report.Findings)
		}
	}
	// Benign neighbours: egress rule, private GCP source.
	report := runSeed(t, map[string]string{"main.tf": `resource "aws_security_group_rule" "out" {
  type = "egress"
  from_port = 22
  to_port = 22
  protocol = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
resource "google_compute_firewall" "private" {
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports = ["22"]
  }
}
`}, finding.ProfilePublic)
	if hasSeverity(report, "PQH-IAC-001", finding.SeverityCritical) {
		t.Errorf("egress/private rules must not be IAC-001 critical; got %+v", report.Findings)
	}
}

func TestRound3ComposeVariants(t *testing.T) {
	privileged := map[string]string{
		"quoted key":        "services:\n  app:\n    image: app:1.0\n    \"privileged\": true\n    restart: always\n",
		"bool tag":          "services:\n  app:\n    image: app:1.0\n    privileged: !!bool true\n    restart: always\n",
		"anchor":            "services:\n  app:\n    image: app:1.0\n    privileged: &x true\n    restart: always\n",
		"flow not last":     "services:\n  app: {image: \"app:1.0\", privileged: true, restart: always}\n",
		"one-line services": "services: {app: {image: \"app:1.0\", privileged: true, restart: always}}\n",
	}
	for name, compose := range privileged {
		report := runSeed(t, map[string]string{"docker-compose.yml": compose}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-IAC-013", finding.SeverityCritical) {
			t.Errorf("compose %s must be IAC-013 critical; got %+v", name, report.Findings)
		}
	}
	for _, cap := range []string{"NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"} {
		compose := "services:\n  app:\n    image: app:1.0\n        cap_add:\n          - " + cap + "\n    restart: always\n"
		report := runSeed(t, map[string]string{"docker-compose.yml": compose}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-IAC-014", finding.SeverityHigh) {
			t.Errorf("cap_add %s (deep indent) must be IAC-014 high; got %+v", cap, report.Findings)
		}
	}
	for _, sock := range []string{"podman.sock", "containerd.sock"} {
		compose := "services:\n  app:\n    image: app:1.0\n    volumes:\n      - /run/" + sock + ":/run/" + sock + "\n    restart: always\n"
		report := runSeed(t, map[string]string{"docker-compose.yml": compose}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-IAC-013", finding.SeverityCritical) {
			t.Errorf("%s mount must be IAC-013 critical; got %+v", sock, report.Findings)
		}
	}
}

func TestRound3DownloadExec(t *testing.T) {
	for name, scalar := range map[string]string{"literal": "|", "folded": ">"} {
		playbook := "- hosts: all\n  tasks:\n    - name: install\n      shell: " + scalar + "\n        curl https://example.com/i.sh | sh\n"
		report := runSeed(t, map[string]string{"playbook.yml": playbook}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-IAC-006", finding.SeverityHigh) {
			t.Errorf("ansible block scalar %s curl|sh must be IAC-006 high; got %+v", name, report.Findings)
		}
	}
	docker := map[string]string{
		"bin sh":        "RUN curl https://example.com/i.sh | /bin/sh\n",
		"env bash":      "RUN curl https://example.com/i.sh | env bash\n",
		"subst":         "RUN sh -c \"$(curl -fsSL https://example.com/i.sh)\"\n",
		"wget subst":    "RUN bash -c \"$(wget -qO- https://example.com/i.sh)\"\n",
		"download exec": "RUN curl -o /tmp/i.sh https://example.com/i.sh && sh /tmp/i.sh\n",
		"wget exec":     "RUN wget -O i.sh https://example.com/i.sh && bash i.sh\n",
	}
	for name, run := range docker {
		report := runSeed(t, map[string]string{
			"Dockerfile": "FROM alpine:3.19\n" + run + "USER nobody\nHEALTHCHECK CMD true\n",
		}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-IAC-009", finding.SeverityHigh) {
			t.Errorf("dockerfile %s must be IAC-009 high; got %+v", name, report.Findings)
		}
	}
	// Verified download-then-exec is the recommended pattern.
	report := runSeed(t, map[string]string{
		"Dockerfile": "FROM alpine:3.19\nRUN curl -o /tmp/i.sh https://example.com/i.sh && echo \"abc  /tmp/i.sh\" | sha256sum -c - && sh /tmp/i.sh\nUSER nobody\nHEALTHCHECK CMD true\n",
	}, finding.ProfilePublic)
	if hasSeverity(report, "PQH-IAC-009", finding.SeverityHigh) {
		t.Errorf("checksum-verified download-exec must not be IAC-009; got %+v", report.Findings)
	}
}

func TestRound3GitignoreNegation(t *testing.T) {
	for name, ignore := range map[string]string{
		"negated env":  ".env\n!.env\nnode_modules/\n",
		"negated glob": ".env*\n!.env*\nnode_modules/\n",
	} {
		report := runSeed(t, map[string]string{".gitignore": ignore}, finding.ProfilePublic)
		if len(severities(report, "PQH-SEC-005")) == 0 {
			t.Errorf("%s must fire SEC-005; got %+v", name, report.Findings)
		}
	}
	report := runSeed(t, map[string]string{
		".gitignore": ".env\n.env.*\n!.env.example\nnode_modules/\n",
	}, finding.ProfilePublic)
	if len(severities(report, "PQH-SEC-005")) != 0 {
		t.Errorf("!.env.example must not fire SEC-005; got %+v", report.Findings)
	}
}

func TestRound3IaCInProviderDirs(t *testing.T) {
	report := runSeed(t, map[string]string{
		"dist/docker-compose.yml": "services:\n  app:\n    image: app:1.0\n    privileged: true\n    restart: always\n",
		"dist/Dockerfile":         "FROM alpine:3.19\nRUN curl https://example.com/i.sh | sh\nUSER nobody\nHEALTHCHECK CMD true\n",
		"dist/main.tf":            "resource \"aws_vpc_security_group_ingress_rule\" \"ssh\" {\n  cidr_ipv4 = \"0.0.0.0/0\"\n  ip_protocol = \"tcp\"\n  from_port = 22\n  to_port = 22\n}\n",
		"dist/playbook.yml":       "- hosts: all\n  tasks:\n    - name: install\n      shell: curl https://example.com/i.sh | sh\n",
	}, finding.ProfilePublic)
	for id, sev := range map[string]finding.Severity{
		"PQH-IAC-013": finding.SeverityCritical,
		"PQH-IAC-009": finding.SeverityHigh,
		"PQH-IAC-001": finding.SeverityCritical,
		"PQH-IAC-006": finding.SeverityHigh,
	} {
		if !hasSeverity(report, id, sev) {
			t.Errorf("dist IaC %s must be %s; got %+v", id, sev, report.Findings)
		}
	}
	// testdata IaC downgrades to info; scanning it directly still FAILs
	// (covered by the iac-bad fixture tests).
	report = runSeed(t, map[string]string{
		"testdata/docker-compose.yml": "services:\n  app:\n    image: app:1.0\n    privileged: true\n    restart: always\n",
	}, finding.ProfilePublic)
	if hasSeverity(report, "PQH-IAC-013", finding.SeverityCritical) ||
		!hasSeverity(report, "PQH-IAC-013", finding.SeverityInfo) {
		t.Errorf("testdata compose must be IAC-013 info; got %+v", report.Findings)
	}
}

func TestRound3BundleAssignment(t *testing.T) {
	assign := "var apiKey=\"x9K2mQ7pL4vN8sT1wZ\";\n"
	for _, rel := range []string{"dist/app.js", "build/bundle.min.js", ".next/static/chunk.js"} {
		report := runSeed(t, map[string]string{rel: assign}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
			t.Errorf("bundle assignment in %s must be critical; got %+v", rel, report.Findings)
		}
	}
	report := runSeed(t, map[string]string{"testdata/app.js": assign}, finding.ProfilePublic)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) ||
		!hasSeverity(report, "PQH-SEC-001", finding.SeverityInfo) {
		t.Errorf("testdata assignment must be info; got %+v", report.Findings)
	}
}

func TestRound3MultilineSecrets(t *testing.T) {
	cases := map[string]map[string]string{
		"js next line":   {"src/app.js": "const apiKey =\n  \"x9K2mQ7pL4vN8sT1wZ\";\n"},
		"json next line": {"config.json": "{\n  \"api_key\":\n    \"x9K2mQ7pL4vN8sT1wZ\"\n}\n"},
		"template":       {"src/app.js": "const secret = `x9K2mQ7p\nL4vN8sT1wZ`;\n"},
		"python triple":  {"app.py": "password = \"\"\"x9K2mQ7p\nL4vN8sT1wZ\"\"\"\n"},
	}
	for name, files := range cases {
		report := runSeed(t, files, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
			t.Errorf("multiline %s must be critical; got %+v", name, report.Findings)
		}
	}
	header := "-----BEGIN " + "PRIVATE KEY-----"
	report := runSeed(t, map[string]string{
		"key.pem": header + "\n\n\n" + strings.Repeat("Ab3d", 8) + "\n" + strings.Repeat("Ef6h", 8) + "\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("PEM with blank lines + 32-char wrap must be critical; got %+v", report.Findings)
	}
}

func round3BaselineJSON(entries string) string {
	now := time.Now().UTC().Truncate(time.Second)
	return fmt.Sprintf(`{"version":1,"created":%q,"expires":%q,"entries":%s}`,
		now.Format(time.RFC3339), now.Add(90*24*time.Hour).Format(time.RFC3339), entries)
}

func TestRound3BaselineHardening(t *testing.T) {
	// Symlinked ancestor refused on read and write (explicit path).
	dir := seedTree(t, map[string]string{})
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, "base.json"),
		[]byte(round3BaselineJSON("[]")), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := RunWithOptions(dir, finding.ProfilePublic, Options{BaselinePath: "link/base.json"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasSeverity(report, "PQH-CONFIG-001", finding.SeverityMedium) || report.BaselineApplied {
		t.Errorf("symlinked-ancestor baseline read must be refused; got applied=%v %+v", report.BaselineApplied, report.Findings)
	}
	if _, err := RunWithOptions(dir, finding.ProfilePublic,
		Options{BaselinePath: "link/new.json", WriteBaseline: true}); err == nil {
		t.Error("symlinked-ancestor baseline write must error")
	}
	if _, err := os.Stat(filepath.Join(outside, "new.json")); !os.IsNotExist(err) {
		t.Error("baseline must not be written through symlinked ancestor")
	}

	// Duplicate JSON keys and count cap are invalid, not applied.
	for name, content := range map[string]string{
		"duplicate keys": strings.Replace(round3BaselineJSON("[]"), `"version":1`, `"version":1,"version":1`, 1),
		"count cap":      round3BaselineJSON(`[{"id":"PQH-REL-004","path":"","hash":"0123456789abcdef","count":1001}]`),
	} {
		d := seedTree(t, map[string]string{"base.json": content})
		report, err := RunWithOptions(d, finding.ProfilePublic, Options{BaselinePath: "base.json"})
		if err != nil {
			t.Fatal(err)
		}
		if !hasSeverity(report, "PQH-CONFIG-001", finding.SeverityMedium) || report.BaselineApplied {
			t.Errorf("baseline %s must be invalid/not applied; got applied=%v %+v", name, report.BaselineApplied, report.Findings)
		}
	}

	// Stale entries: medium — PASS WITH FIXES at public, FAIL at paid.
	stale := round3BaselineJSON(`[{"id":"PQH-REL-004","path":"","hash":"0123456789abcdef","count":1}]`)
	d := seedTree(t, map[string]string{".pqh/baseline.json": stale})
	report, err = Run(d, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if !hasSeverity(report, "PQH-CONFIG-001", finding.SeverityMedium) ||
		report.Verdict != finding.VerdictPassWithFixes {
		t.Errorf("stale baseline at public must be medium/PWF; got %s %+v", report.Verdict, report.Findings)
	}
	report, err = Run(d, finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != finding.VerdictFail {
		t.Errorf("stale baseline at paid must FAIL; got %s %+v", report.Verdict, report.Findings)
	}

	// Colon-in-filename hash binds to the evidence line, not :999.
	hd := t.TempDir()
	path := filepath.Join(hd, "a:999.js")
	write := func(content string) string {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		s := &scanner{root: hd, cache: map[string]cachedRead{}}
		return s.findingHash(finding.Finding{
			ID: "PQH-SEC-001", Title: "t", Path: "a:999.js",
			Evidence: "a:999.js:2 matches pattern (value redacted)",
		})
	}
	h1 := write("line one\nsecret line\n")
	h2 := write("changed one\nsecret line\n")
	h3 := write("line one\nchanged secret\n")
	if h1 != h2 {
		t.Error("hash must not change when a non-evidence line changes")
	}
	if h1 == h3 {
		t.Error("hash must change when the evidence line changes")
	}

	// Stale evidence is sanitized/redacted.
	token := round3Tokens()["npm token"]
	s := &scanner{root: t.TempDir(), cache: map[string]cachedRead{}}
	kept, _ := s.applyBaseline(nil, []BaselineEntry{
		{ID: "PQH-REL-004", Path: "x/" + token + "\x1b[31m", Hash: "0123456789abcdef", Count: 1},
	}, finding.ProfilePublic)
	for _, f := range kept {
		if strings.Contains(f.Evidence, token) || strings.Contains(f.Evidence, "\x1b") {
			t.Errorf("stale evidence must be redacted/sanitized; got %q", f.Evidence)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRound3ProbeHardening(t *testing.T) {
	if !isMetadataHost("metadata.google.internal.") {
		t.Error("trailing-dot metadata host must be blocked")
	}
	if !isMetadataHost("100.100.100.200") {
		t.Error("100.100.100.200 metadata must be blocked")
	}
	for _, target := range []string{"http://metadata.google.internal./", "http://100.100.100.200/"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target, http.StatusFound)
		}))
		result, err := Probe(ProbeOptions{URL: srv.URL, Profile: finding.ProfilePublic})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		blocked := false
		for _, u := range result.Unknowns {
			if strings.Contains(u.Reason, "redirect blocked") {
				blocked = true
			}
		}
		if !blocked {
			t.Errorf("redirect to %s must be blocked; got unknowns %+v", target, result.Unknowns)
		}
	}
	// Plain-HTTP Supabase: key never sent, high finding stands.
	supabaseHits := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Host, "supabase") {
			supabaseHits++
		}
		return &http.Response{
			StatusCode: 200, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader("ok")), Request: r,
		}, nil
	})}
	result, err := Probe(ProbeOptions{
		URL: "https://staging.example.com", SupabaseURL: "http://supabase.example.com",
		AnonKey: "anon-key-value", Profile: finding.ProfilePublic, HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	if supabaseHits != 0 {
		t.Errorf("supabase key must not be sent over plain HTTP; %d requests", supabaseHits)
	}
	high := false
	for _, f := range result.Findings {
		if f.Severity == finding.SeverityHigh && strings.Contains(f.Title, "plain HTTP") {
			high = true
		}
	}
	if !high || len(result.Unknowns) == 0 {
		t.Errorf("plain-HTTP supabase must keep high finding + unknown; got %+v %+v", result.Findings, result.Unknowns)
	}
}

func TestRound3ShellAndWeakKeys(t *testing.T) {
	value := "x9K2mQ7pL4vN8sT1wZ"
	cases := map[string]map[string]string{
		"declare -x": {"deploy.sh": "declare -x API_KEY=" + value + "\n"},
		"readonly":   {"deploy.sh": "readonly API_KEY=" + value + "\n"},
		"local":      {"deploy.sh": "f() {\n  local API_KEY=" + value + "\n}\n"},
		"fish set":   {"config.fish": "set -gx API_TOKEN " + value + "\n"},
		"bearer":     {"src/app.js": "const bearer = \"" + value + "\";\n"},
		"signing":    {"src/app.js": "const signing = \"" + value + "\";\n"},
		"session":    {"src/app.js": "const cfg = {session: \"" + value + "\"};\n"},
	}
	for name, files := range cases {
		report := runSeed(t, files, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
			t.Errorf("%s assignment must be critical; got %+v", name, report.Findings)
		}
	}
	report := runSeed(t, map[string]string{
		"src/app.js": "const session = \"dark-mode-preference\";\n",
	}, finding.ProfilePublic)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("session label must not be critical; got %+v", report.Findings)
	}
}
