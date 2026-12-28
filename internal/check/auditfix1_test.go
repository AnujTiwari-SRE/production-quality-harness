package check

// Audit-fix regression tests (fixes 1-8, 11): symlink/FIFO safety,
// baseline authority, probe secret/redirect safety, audit bounds,
// feedback secret guard. Secret-shaped strings are assembled at
// runtime so this repo never contains a credential-shaped literal.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

func mustFIFO(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("mkfifo", path).CombinedOutput(); err != nil {
		t.Skipf("mkfifo unavailable: %v %s", err, out)
	}
}

// Fix 1: init refuses every symlinked component and leaf.
func TestAuditFixInitSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
		rel   string // file that must be refused/skipped
	}{
		{".github symlink", func(t *testing.T, dir string) {
			mustSymlink(t, outside, filepath.Join(dir, ".github"))
		}, ".github/workflows/production-gate.yml"},
		{".github/workflows symlink", func(t *testing.T, dir string) {
			os.MkdirAll(filepath.Join(dir, ".github"), 0o755)
			mustSymlink(t, outside, filepath.Join(dir, ".github", "workflows"))
		}, ".github/workflows/production-gate.yml"},
		{".pqh symlink", func(t *testing.T, dir string) {
			mustSymlink(t, outside, filepath.Join(dir, ".pqh"))
		}, ".pqh/config.json"},
		{".git symlink", func(t *testing.T, dir string) {
			mustSymlink(t, outside, filepath.Join(dir, ".git"))
		}, ".git/hooks/pre-push"},
		{".git/hooks symlink", func(t *testing.T, dir string) {
			os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
			mustSymlink(t, outside, filepath.Join(dir, ".git", "hooks"))
		}, ".git/hooks/pre-push"},
		{"leaf symlink", func(t *testing.T, dir string) {
			os.MkdirAll(filepath.Join(dir, ".pqh"), 0o755)
			mustSymlink(t, victim, filepath.Join(dir, ".pqh", "config.json"))
		}, ".pqh/config.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(t, dir)
			res, err := Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range res.Written {
				if w == tc.rel {
					t.Errorf("init wrote through symlink: %v", res.Written)
				}
			}
			found := false
			for _, sk := range res.Skipped {
				if strings.HasPrefix(sk, tc.rel) && strings.Contains(sk, "refused") {
					found = true
				}
			}
			if !found {
				t.Errorf("want refused skip for %s, got skipped=%v written=%v", tc.rel, res.Skipped, res.Written)
			}
			// Nothing landed outside.
			entries, _ := os.ReadDir(outside)
			for _, e := range entries {
				if e.Name() != "victim.txt" {
					t.Errorf("init wrote outside the tree: %s", e.Name())
				}
			}
			data, _ := os.ReadFile(victim)
			if string(data) != "untouched\n" {
				t.Errorf("victim file modified: %q", data)
			}
		})
	}
	// Generated workflow: current pins + persist-credentials false.
	dir := t.TempDir()
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	wf, _ := os.ReadFile(filepath.Join(dir, ".github", "workflows", "production-gate.yml"))
	for _, want := range []string{
		"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
		"actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
		"persist-credentials: false", "contents: read",
	} {
		if !strings.Contains(string(wf), want) {
			t.Errorf("init workflow missing %q", want)
		}
	}
}

// Fixes 2+3: baseline/feedback symlink and FIFO safety.
func TestAuditFixBaselineFeedbackSymlinkFIFO(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.json")
	os.WriteFile(victim, []byte("untouched\n"), 0o644)
	entries := []BaselineEntry{{ID: "PQH-SEC-001", Path: "a.js", Hash: "0123456789abcdef", Count: 1}}

	// Symlinked .pqh dir: baseline write refused.
	dir := t.TempDir()
	mustSymlink(t, outside, filepath.Join(dir, ".pqh"))
	if err := writeBaselineFile(filepath.Join(dir, ".pqh", "baseline.json"), entries); err == nil {
		t.Error("baseline write through symlinked .pqh must be refused")
	}
	if _, err := RecordFeedback(dir, "PQH-SEC-001", true, "ok"); err == nil {
		t.Error("feedback append through symlinked .pqh must be refused")
	}
	if _, err := LoadFeedbackStats(dir); err == nil {
		t.Error("feedback stats through symlinked .pqh must be refused")
	}

	// Symlinked leaf: refused, target untouched.
	dir2 := t.TempDir()
	os.MkdirAll(filepath.Join(dir2, ".pqh"), 0o755)
	mustSymlink(t, victim, filepath.Join(dir2, ".pqh", "baseline.json"))
	if err := writeBaselineFile(filepath.Join(dir2, ".pqh", "baseline.json"), entries); err == nil {
		t.Error("baseline write onto symlinked leaf must be refused")
	}
	if _, err := loadBaselineFile(filepath.Join(dir2, ".pqh", "baseline.json")); err == nil {
		t.Error("baseline load of symlinked leaf must be refused")
	}
	mustSymlink(t, victim, filepath.Join(dir2, ".pqh", "feedback.jsonl"))
	if _, err := RecordFeedback(dir2, "PQH-SEC-001", true, "ok"); err == nil {
		t.Error("feedback append onto symlinked leaf must be refused")
	}
	if _, err := LoadFeedbackStats(dir2); err == nil {
		t.Error("feedback stats of symlinked leaf must be refused")
	}
	if data, _ := os.ReadFile(victim); string(data) != "untouched\n" {
		t.Errorf("symlink target modified: %q", data)
	}

	// FIFO leaves: clean error, never a hang (the test completing
	// at all is the assertion; a hang would time out the suite).
	dir3 := t.TempDir()
	os.MkdirAll(filepath.Join(dir3, ".pqh"), 0o755)
	mustFIFO(t, filepath.Join(dir3, ".pqh", "baseline.json"))
	if _, err := loadBaselineFile(filepath.Join(dir3, ".pqh", "baseline.json")); err == nil {
		t.Error("baseline load of FIFO must error")
	}
	if err := writeBaselineFile(filepath.Join(dir3, ".pqh", "baseline.json"), entries); err == nil {
		t.Error("baseline write onto FIFO must be refused")
	}
	mustFIFO(t, filepath.Join(dir3, ".pqh", "feedback.jsonl"))
	if _, err := RecordFeedback(dir3, "PQH-SEC-001", true, "ok"); err == nil {
		t.Error("feedback append onto FIFO must error")
	}
	if _, err := LoadFeedbackStats(dir3); err == nil {
		t.Error("feedback stats of FIFO must error")
	}

	// Overwriting an existing regular baseline still works and
	// stamps created/expires ~90 days apart.
	dir4 := t.TempDir()
	path := filepath.Join(dir4, ".pqh", "baseline.json")
	if err := writeBaselineFile(path, entries); err != nil {
		t.Fatal(err)
	}
	if err := writeBaselineFile(path, entries); err != nil {
		t.Fatalf("overwrite of regular baseline must work: %v", err)
	}
	data, _ := os.ReadFile(path)
	var bf baselineFile
	if err := json.Unmarshal(data, &bf); err != nil {
		t.Fatal(err)
	}
	created, _ := time.Parse(time.RFC3339, bf.Created)
	expires, _ := time.Parse(time.RFC3339, bf.Expires)
	if bf.Created == "" || expires.Sub(created) != baselineMaxAge {
		t.Errorf("baseline stamps created=%q expires=%q, want 90-day window", bf.Created, bf.Expires)
	}
	if _, err := loadBaselineFile(path); err != nil {
		t.Errorf("fresh baseline must load: %v", err)
	}
}

// Fix 4: baseline expiry, count binding, stale reporting, no-line
// content-hash binding.
func TestAuditFixBaselineAuthority(t *testing.T) {
	compose := "services:\n  app:\n    image: app:1.0\n    privileged: true\n    restart: unless-stopped\n"

	// Expired baseline: invalid, CONFIG-001, findings block again.
	dir := seedTree(t, map[string]string{"docker-compose.yml": compose})
	if _, err := RunWithOptions(dir, finding.ProfilePublic, Options{WriteBaseline: true}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".pqh", "baseline.json")
	data, _ := os.ReadFile(path)
	var bf baselineFile
	json.Unmarshal(data, &bf)
	bf.Created = time.Now().Add(-100 * 24 * time.Hour).UTC().Format(time.RFC3339)
	bf.Expires = time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)
	out, _ := json.Marshal(bf)
	os.WriteFile(path, out, 0o644)
	r, err := Run(dir, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if r.BaselineApplied || !findingIDs(r)["PQH-CONFIG-001"] || r.Verdict != finding.VerdictFail {
		t.Errorf("expired baseline must fail closed; applied=%v verdict=%s findings=%+v",
			r.BaselineApplied, r.Verdict, r.Findings)
	}

	// Old-format baseline (no dates, no count): invalid, not applied.
	dir2 := seedTree(t, map[string]string{
		"docker-compose.yml":  compose,
		".pqh/baseline.json":  `{"version":1,"entries":[{"id":"PQH-IAC-013","path":"docker-compose.yml","hash":"0123456789abcdef"}]}`,
		".pqh/config.json":    `{"profile":"public","suppressions":[]}`,
		"README.md":           strings.Repeat("doc ", 100),
		".github/workflows/x": "x",
	})
	r2, err := Run(dir2, finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	if r2.BaselineApplied || !findingIDs(r2)["PQH-CONFIG-001"] {
		t.Errorf("undated/countless baseline must fail closed; applied=%v findings=%+v", r2.BaselineApplied, r2.Findings)
	}

	// Duplicate counting: generation counts, apply consumes.
	s := &scanner{root: t.TempDir(), cache: map[string]cachedRead{}}
	dup := finding.Finding{ID: "PQH-SEC-001", Title: "t", Path: "", Evidence: "x"}
	got := s.baselineEntries([]finding.Finding{dup, dup, dup})
	if len(got) != 1 || got[0].Count != 3 {
		t.Fatalf("baselineEntries duplicates = %+v, want one entry count 3", got)
	}
	one := []BaselineEntry{{ID: dup.ID, Path: dup.Path, Hash: got[0].Hash, Count: 1}}
	kept, baselined := s.applyBaseline([]finding.Finding{dup, dup}, one, finding.ProfilePublic)
	if len(baselined) != 1 || len(kept) != 1 {
		t.Errorf("count=1 must ratchet exactly one duplicate; kept=%d baselined=%d", len(kept), len(baselined))
	}

	// Stale entries are reported as medium (round 3), not silently kept.
	stale := []BaselineEntry{{ID: "PQH-REL-004", Path: "", Hash: "0123456789abcdef", Count: 2}}
	kept, _ = s.applyBaseline(nil, stale, finding.ProfilePublic)
	found := false
	for _, f := range kept {
		if f.ID == "PQH-CONFIG-001" && f.Severity == finding.SeverityMedium &&
			strings.Contains(f.Title, "stale") {
			found = true
		}
	}
	if !found {
		t.Errorf("stale baseline entries must be reported; kept=%+v", kept)
	}

	// No-line findings bind to whole-file content: editing the
	// file changes the hash even though the title is unchanged.
	dir3 := t.TempDir()
	os.WriteFile(filepath.Join(dir3, "app.js"), []byte("const a = 1;\n"), 0o644)
	s3 := &scanner{root: dir3, cache: map[string]cachedRead{}}
	f := finding.Finding{ID: "PQH-SEC-007", Title: "no RLS evidence", Path: "app.js", Evidence: "app.js"}
	h1 := s3.findingHash(f)
	os.WriteFile(filepath.Join(dir3, "app.js"), []byte("const a = 2;\n"), 0o644)
	s3.cache = map[string]cachedRead{}
	if h2 := s3.findingHash(f); h2 == h1 {
		t.Error("no-line finding hash must change when file content changes")
	}
	// Fix 11: split lines are cached per file in the hasher.
	hasher := newBaselineHasher(s3)
	lineFinding := finding.Finding{ID: "PQH-SEC-001", Title: "t", Path: "app.js",
		Evidence: "app.js:1"}
	hasher.hash(lineFinding)
	firstSplit := &hasher.lines["app.js"][0]
	for i := 0; i < 50; i++ {
		hasher.hash(lineFinding)
	}
	if len(hasher.lines) != 1 {
		t.Errorf("hasher cached %d files, want 1", len(hasher.lines))
	}
	if &hasher.lines["app.js"][0] != firstSplit {
		t.Error("hasher re-split the file instead of reusing the cached lines")
	}
}

// Fixes 5+6: probe URL redaction, error classification, key shape.
func TestAuditFixProbeSecretSafety(t *testing.T) {
	secret := "sb_secret_" + "abcdefgh12345678"
	raw := "https://user:" + "hunter2pass" + "@staging.example.com/health/" + secret +
		"/0123456789abcdef0123456789abcdef?api_key=" + secret + "#frag-" + secret
	got := safeURL(raw)
	for _, leak := range []string{"hunter2pass", secret, "api_key", "frag-", "0123456789abcdef0123456789abcdef"} {
		if strings.Contains(got, leak) {
			t.Errorf("safeURL leaked %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "staging.example.com/health/redacted") {
		t.Errorf("safeURL mangled normal path: %s", got)
	}
	if got := safeURL("https://staging.example.com/health-check-v2/status"); got != "https://staging.example.com/health-check-v2/status" {
		t.Errorf("safeURL changed a normal URL: %s", got)
	}

	// Classified errors never echo the URL/query.
	urlErr := &url.Error{Op: "Get", URL: "https://x.example/?api_key=" + secret,
		Err: fmt.Errorf("dial tcp: connection refused")}
	if c := classifyProbeError(urlErr); strings.Contains(c, secret) || c != "connection refused" {
		t.Errorf("classifyProbeError = %q, want refused without secret", c)
	}
	for in, want := range map[string]string{
		"dial tcp: lookup nope.invalid: no such host":    "DNS lookup failed",
		"tls: failed to verify certificate: x509: bad":   "TLS",
		"Client.Timeout exceeded while awaiting headers": "timed out",
	} {
		if c := classifyProbeError(fmt.Errorf("%s", in)); !strings.Contains(c, want) {
			t.Errorf("classifyProbeError(%q) = %q, want containing %q", in, c, want)
		}
	}

	// Service-role shape: sb_secret_ and JWT role claim; anon passes.
	jwt := func(role string) string {
		enc := func(s string) string {
			return base64.RawURLEncoding.EncodeToString([]byte(s))
		}
		return enc(`{"alg":"HS256"}`) + "." + enc(`{"role":"`+role+`"}`) + "." + enc("sig")
	}
	if !serviceRoleShapedKey(secret) || !serviceRoleShapedKey(jwt("service_role")) {
		t.Error("service-role-shaped keys must be detected")
	}
	if serviceRoleShapedKey(jwt("anon")) || serviceRoleShapedKey("anon-key-plain") {
		t.Error("anon keys must not be flagged service-role")
	}

	// Plain-HTTP Supabase + service-role key are high findings and
	// the key never appears in the report.
	client := &http.Client{Transport: fakeTransport{status: 200}}
	res, err := Probe(ProbeOptions{
		URL: "https://staging.example.com/health", Profile: finding.ProfilePaid,
		SupabaseURL: "http://db.example.com", AnonKey: secret, HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	highs := map[string]bool{}
	for _, f := range res.Findings {
		if f.Severity == finding.SeverityHigh {
			highs[f.Title] = true
		}
	}
	if !highs["Supabase URL is plain HTTP"] || !highs["Probe key is service-role shaped, not an anon key"] {
		t.Errorf("want plain-HTTP + service-role high findings; %+v", res.Findings)
	}
	blob, _ := json.Marshal(res)
	if strings.Contains(string(blob), secret) {
		t.Error("service-role key leaked into probe report")
	}
}

type redirectTransport struct {
	location string
	calls    int
}

func (rt *redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.calls++
	h := http.Header{}
	h.Set("Location", rt.location)
	return &http.Response{
		StatusCode: http.StatusFound, Header: h,
		Body: io.NopCloser(strings.NewReader("")), Request: req,
	}, nil
}

// Fix 6: redirect policy — metadata bounce blocked, hop cap,
// cross-host credential stripping, target host noted.
func TestAuditFixProbeRedirects(t *testing.T) {
	// Bounce to cloud metadata: blocked before the second request.
	rt := &redirectTransport{location: "http://169.254.169.254/latest/meta-data/"}
	res, err := Probe(ProbeOptions{
		URL: "https://staging.example.com/health", Profile: finding.ProfilePaid,
		HTTPClient: &http.Client{Transport: rt},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rt.calls != 1 {
		t.Errorf("metadata redirect was followed (%d requests)", rt.calls)
	}
	if len(res.Unknowns) == 0 || !strings.Contains(res.Unknowns[0].Reason, "redirect") {
		t.Errorf("blocked redirect must be UNKNOWN naming the redirect; %+v", res.Unknowns)
	}
	if isMetadataHost("example.com") || !isMetadataHost("169.254.169.254") ||
		!isMetadataHost("fe80::1") || !isMetadataHost("fd00:ec2::254") ||
		!isMetadataHost("metadata.google.internal") {
		t.Error("isMetadataHost misclassifies")
	}

	// Redirect loop: capped at probeMaxRedirects hops.
	loop := &redirectTransport{location: "/health"}
	res, err = Probe(ProbeOptions{
		URL: "https://staging.example.com/health", Profile: finding.ProfilePaid,
		HTTPClient: &http.Client{Transport: loop},
	})
	if err != nil {
		t.Fatal(err)
	}
	if loop.calls > probeMaxRedirects+1 {
		t.Errorf("redirect loop made %d requests, want <= %d", loop.calls, probeMaxRedirects+1)
	}
	if len(res.Unknowns) == 0 {
		t.Error("redirect loop must be UNKNOWN, never PASS")
	}

	// Cross-host redirect strips apikey/Authorization and notes host.
	var gotKey, gotAuth string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("apikey")
		gotAuth = r.Header.Get("Authorization")
		json.NewEncoder(w).Encode(map[string]any{"paths": map[string]any{}})
	}))
	defer other.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		allSecurityHeaders(w)
		if r.URL.Path == "/rest/v1/" {
			http.Redirect(w, r, other.URL+"/rest/v1/", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res, err = Probe(ProbeOptions{
		URL: srv.URL, SupabaseURL: srv.URL, AnonKey: "anon-key-plain",
		Profile: finding.ProfilePaid,
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotKey != "" || gotAuth != "" {
		t.Errorf("credentials forwarded cross-host: apikey=%q auth=%q", gotKey, gotAuth)
	}
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "redirect:") {
		t.Errorf("redirect target host not noted; notes=%v", res.Notes)
	}
}

// Fix 6: global probe deadline bounds a hanging target even when
// the per-request timeout is generous.
func TestAuditFixProbeGlobalDeadline(t *testing.T) {
	old := probeGlobalTimeout
	probeGlobalTimeout = 100 * time.Millisecond
	defer func() { probeGlobalTimeout = old }()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	start := time.Now()
	res, err := Probe(ProbeOptions{
		URL: srv.URL, Profile: finding.ProfilePaid, Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("probe took %v, global deadline not enforced", elapsed)
	}
	if len(res.Unknowns) == 0 || res.Verdict == finding.VerdictPass {
		t.Errorf("hanging target must be UNKNOWN, never PASS; %+v", res)
	}
}

// Fix 7 (audit side): ID sanitization/caps, dep cap, redirect
// refusal, global deadline.
func TestAuditFixAuditBounds(t *testing.T) {
	if got := cleanOSVID("GHSA-abcd-1234\x1b[31m\nFAKE"); strings.ContainsAny(got, "\x1b\n ") {
		t.Errorf("cleanOSVID kept control chars: %q", got)
	}
	if got := cleanOSVID(strings.Repeat("A", 500)); len(got) > maxOSVVulnIDLen+1 {
		t.Errorf("cleanOSVID not capped: %d chars", len(got))
	}

	// Dep cap: 20005 unique deps -> 20000 kept + overflow problem.
	var lock strings.Builder
	lock.WriteString(`{"lockfileVersion":3,"packages":{`)
	for i := 0; i < maxAuditDeps+5; i++ {
		if i > 0 {
			lock.WriteString(",")
		}
		fmt.Fprintf(&lock, `"node_modules/pkg-%d":{"version":"1.0.0"}`, i)
	}
	lock.WriteString("}}")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock.String()), 0o644)
	s := &scanner{root: dir, files: []fileInfo{{rel: "package-lock.json"}}}
	deps, problems := s.collectDeps()
	if len(deps) != maxAuditDeps {
		t.Errorf("collectDeps kept %d, want cap %d", len(deps), maxAuditDeps)
	}
	if !strings.Contains(strings.Join(problems, " "), "not audited") {
		t.Errorf("dep overflow must be reported, problems=%v", problems)
	}

	// OSV cross-host redirect refused; inventory not bounced.
	hitOther := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitOther = true
		json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
	}))
	defer other.Close()
	r := auditRun(t, func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, other.URL+"/v1/querybatch", http.StatusTemporaryRedirect)
	}, Options{})
	if hitOther {
		t.Error("OSV query was redirected cross-host")
	}
	foundUnknown := false
	for _, u := range r.Unknowns {
		if u.CheckID == "PQH-REL-007" {
			foundUnknown = true
		}
	}
	if !foundUnknown || r.Verdict != finding.VerdictFail {
		t.Errorf("refused OSV redirect must be UNKNOWN blocking paid; verdict=%s unknowns=%+v", r.Verdict, r.Unknowns)
	}

	// Vuln ID count/length caps + sanitization in evidence.
	vulns := make([]map[string]any, 30)
	for i := range vulns {
		vulns[i] = map[string]any{"id": fmt.Sprintf("GHSA-%04d\x1b[31m\n%s", i, strings.Repeat("x", 200))}
	}
	r = auditRun(t, osvVulnHandler(vulns), Options{})
	for _, f := range r.Findings {
		if f.ID != "PQH-REL-007" {
			continue
		}
		if strings.ContainsAny(f.Evidence, "\x1b\n") {
			t.Errorf("evidence contains control chars: %q", f.Evidence)
		}
		if !strings.Contains(f.Evidence, "(+10 more)") {
			t.Errorf("evidence must cap ID count with +N more: %q", f.Evidence)
		}
		if len(f.Evidence) > 2000 {
			t.Errorf("evidence unbounded: %d chars", len(f.Evidence))
		}
	}

	// Global audit deadline: hanging OSV + generous per-request
	// timeout still finishes as UNKNOWN quickly.
	old := auditGlobalTimeout
	auditGlobalTimeout = 100 * time.Millisecond
	defer func() { auditGlobalTimeout = old }()
	start := time.Now()
	r = auditRun(t, func(w http.ResponseWriter, req *http.Request) {
		// Fallback so httptest Close does not wait on a POST body
		// the handler never read; the client-side elapsed assert
		// below is what proves the deadline.
		select {
		case <-req.Context().Done():
		case <-time.After(time.Second):
		}
	}, Options{AuditTimeout: 30 * time.Second})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("audit took %v, global deadline not enforced", elapsed)
	}
	if len(r.Unknowns) == 0 {
		t.Error("hanging OSV must be UNKNOWN")
	}
}

// Fix 8: feedback secret guard extensions.
func TestAuditFixFeedbackSecretGuard(t *testing.T) {
	reject := []string{
		"key was sb_secret_" + "abcdefgh12345678",
		"token sbp_" + strings.Repeat("a1", 20),
		"pat glpat-" + strings.Repeat("Ab1-", 5),
		"npm token npm_" + strings.Repeat("aB1", 12),
		"see https://x.example/cb?api_key=abc12345 done",
		"url https://x.example/?token=Zx9Qw8Er7Ty",
		"header Basic " + base64.StdEncoding.EncodeToString([]byte("user:hunter2pass")),
		"header Bearer abcdef1234567890",
		"password = hunter2",
		"the password: Tr0ub4dor&3 was in code",
		"secret=abc123xyz",
	}
	for _, reason := range reject {
		if !secretLikeReason(reason) {
			t.Errorf("secretLikeReason(%q) = false, want reject", reason)
		}
	}
	allow := []string{
		"fixture key, already rotated",
		"password = required for login flow",
		"secret = rotated after the incident",
		"token expired before the check ran",
		"see https://x.example/cb?token=expired for details",
		"basic auth is missing on this route",
		"Basic authentication is missing on this route",
		"Bearer authentication is not checked here",
		"the check fired on a test fixture",
		"password reset route has no rate limit",
	}
	for _, reason := range allow {
		if secretLikeReason(reason) {
			t.Errorf("secretLikeReason(%q) = true, want allow", reason)
		}
	}
}
