package check

// Polish Phase 2: deterministic httptest coverage for pqh probe and
// --audit-deps. No external network; timeouts injected short.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

func allSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
}

func probeTitles(res *ProbeResult) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.Title)
	}
	return out
}

func TestProbeHealthStatusCodes(t *testing.T) {
	for _, tc := range []struct {
		status  int
		wantSev finding.Severity // "" = no health finding
	}{
		{200, ""},
		{204, ""},
		{500, finding.SeverityHigh},
		{404, finding.SeverityHigh},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				allSecurityHeaders(w)
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			res, err := Probe(ProbeOptions{URL: srv.URL, Profile: finding.ProfilePaid})
			if err != nil {
				t.Fatal(err)
			}
			if res.HealthStatus != tc.status {
				t.Errorf("HealthStatus=%d want %d", res.HealthStatus, tc.status)
			}
			found := ""
			for _, f := range res.Findings {
				if strings.Contains(f.Title, "health endpoint returns an error") {
					found = string(f.Severity)
				}
			}
			if found != string(tc.wantSev) {
				t.Errorf("health finding severity %q want %q; findings=%v", found, tc.wantSev, probeTitles(res))
			}
			if tc.wantSev == "" && res.Verdict != finding.VerdictPass {
				t.Errorf("clean %d must PASS; %+v", tc.status, res)
			}
			if tc.wantSev != "" && res.Verdict == finding.VerdictPass {
				t.Errorf("status %d must never PASS", tc.status)
			}
		})
	}
}

func TestProbeHealthTimeoutUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(500 * time.Millisecond):
		}
	}))
	defer srv.Close()
	res, err := Probe(ProbeOptions{URL: srv.URL, Profile: finding.ProfilePaid, Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Unknowns) == 0 || res.Verdict != finding.VerdictFail {
		t.Errorf("timeout must be UNKNOWN + FAIL at paid, never PASS; %+v", res)
	}
}

func TestProbeEachSecurityHeaderMissing(t *testing.T) {
	// TLS server so HSTS is in scope.
	cases := []struct {
		omit string
		want string // substring of expected finding title
	}{
		{"Strict-Transport-Security", "Strict-Transport-Security"},
		{"X-Content-Type-Options", "X-Content-Type-Options"},
		{"X-Frame-Options", ""}, // CSP frame-ancestors still covers framing
		{"Content-Security-Policy", "Content-Security-Policy"},
	}
	for _, tc := range cases {
		t.Run("omit "+tc.omit, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				allSecurityHeaders(w)
				w.Header().Del(tc.omit)
				if tc.omit == "Content-Security-Policy" {
					// X-Frame-Options remains, so only CSP fires.
				}
				w.WriteHeader(200)
			}))
			defer srv.Close()
			res, err := Probe(ProbeOptions{URL: srv.URL, Profile: finding.ProfilePaid, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(res.Findings) != 0 {
					t.Errorf("frame-ancestors in CSP must satisfy framing; %v", probeTitles(res))
				}
				return
			}
			if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, tc.want) {
				t.Errorf("omitting %s must fire exactly its finding; %v", tc.omit, probeTitles(res))
			}
			if res.Findings[0].Severity != finding.SeverityMedium {
				t.Errorf("missing header severity %s want medium", res.Findings[0].Severity)
			}
		})
	}
	t.Run("frame protection both missing", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			allSecurityHeaders(w)
			w.Header().Del("X-Frame-Options")
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.WriteHeader(200)
		}))
		defer srv.Close()
		res, err := Probe(ProbeOptions{URL: srv.URL, Profile: finding.ProfilePaid, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "X-Frame-Options") {
			t.Errorf("no frame protection must fire; %v", probeTitles(res))
		}
	})
	t.Run("all present clean", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			allSecurityHeaders(w)
			w.WriteHeader(200)
		}))
		defer srv.Close()
		res, err := Probe(ProbeOptions{URL: srv.URL, Profile: finding.ProfilePaid, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != finding.VerdictPass || len(res.Findings) != 0 || len(res.Unknowns) != 0 {
			t.Errorf("all headers + 200 must PASS clean; %+v", res)
		}
	})
}

type fakeTransport struct{ status int }

func (f fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=63072000")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'")
	return &http.Response{
		StatusCode: f.status, Header: h, Body: io.NopCloser(strings.NewReader("ok")),
		Request: req,
	}, nil
}

func TestProbePlainHTTPNonLoopbackVsLoopback(t *testing.T) {
	client := &http.Client{Transport: fakeTransport{status: 200}}
	res, err := Probe(ProbeOptions{URL: "http://staging.example.com/health", Profile: finding.ProfilePaid, HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "plain HTTP") && f.Severity == finding.SeverityHigh {
			found = true
		}
	}
	if !found {
		t.Errorf("plain HTTP non-loopback must fire high; %v", probeTitles(res))
	}
	for _, u := range []string{"http://127.0.0.1:8080/health", "http://localhost:3000/health", "http://[::1]:8080/health"} {
		res, err := Probe(ProbeOptions{URL: u, Profile: finding.ProfilePaid, HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings {
			if strings.Contains(f.Title, "plain HTTP") {
				t.Errorf("loopback %s must be exempt; %v", u, probeTitles(res))
			}
		}
		if res.Verdict != finding.VerdictPass {
			t.Errorf("loopback clean probe must PASS; %+v", res)
		}
	}
}

func TestProbeSupabaseAnonReadOutcomes(t *testing.T) {
	anon := "anon-key-" + "never-echo-this"
	cases := []struct {
		name       string
		status     int
		body       string
		wantCrit   bool
		wantNoteIn string
	}{
		{"rows readable", 200, `[{"id":1}]`, true, ""},
		{"unauthorized", 401, `{"message":"no"}`, false, "denied (401)"},
		{"forbidden", 403, `{"message":"no"}`, false, "denied (403)"},
		{"empty array", 200, `[]`, false, "no rows"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				allSecurityHeaders(w)
				switch r.URL.Path {
				case "/rest/v1/":
					json.NewEncoder(w).Encode(map[string]any{"paths": map[string]any{"/users": map[string]any{}}})
				case "/rest/v1/users":
					w.WriteHeader(tc.status)
					w.Write([]byte(tc.body))
				default:
					w.WriteHeader(200)
				}
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()
			res, err := Probe(ProbeOptions{URL: srv.URL, SupabaseURL: srv.URL, AnonKey: anon, Profile: finding.ProfilePaid})
			if err != nil {
				t.Fatal(err)
			}
			crit := false
			for _, f := range res.Findings {
				if f.Severity == finding.SeverityCritical {
					crit = true
				}
			}
			if crit != tc.wantCrit {
				t.Errorf("critical=%v want %v; %+v", crit, tc.wantCrit, res.Findings)
			}
			if tc.wantNoteIn != "" && !strings.Contains(strings.Join(res.Notes, "\n"), tc.wantNoteIn) {
				t.Errorf("notes must contain %q; %v", tc.wantNoteIn, res.Notes)
			}
			blob, _ := json.Marshal(res)
			if strings.Contains(string(blob), anon) || strings.Contains(fmt.Sprintf("%+v", res), anon) {
				t.Error("anon key leaked into probe result/JSON")
			}
		})
	}
}

// --- audit-deps ---

const polishLock = `{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0"}}}`

func auditRun(t *testing.T, handler http.HandlerFunc, opts Options) *finding.Report {
	t.Helper()
	srv := osvServer(t, handler)
	dir := seedTree(t, map[string]string{"package-lock.json": polishLock})
	opts.AuditDeps = true
	opts.OSVEndpoint = srv.URL
	r, err := RunWithOptions(dir, finding.ProfilePaid, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func osvVulnHandler(vulns []map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i := range results {
			results[i] = map[string]any{"vulns": vulns}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	}
}

func TestAuditDepsSeverityMapping(t *testing.T) {
	cases := []struct {
		name string
		vuln map[string]any
		want finding.Severity
	}{
		{"numeric CVSS 9.8 critical", map[string]any{"id": "CVE-1", "severity": []map[string]any{{"type": "CVSS_V3", "score": "9.8"}}}, finding.SeverityCritical},
		{"numeric CVSS 9.0 critical", map[string]any{"id": "CVE-2", "severity": []map[string]any{{"type": "CVSS_V3", "score": "9.0"}}}, finding.SeverityCritical},
		{"numeric CVSS 8.9 high cap", map[string]any{"id": "CVE-3", "severity": []map[string]any{{"type": "CVSS_V3", "score": "8.9"}}}, finding.SeverityHigh},
		{"textual CRITICAL caps high", map[string]any{"id": "CVE-4", "database_specific": map[string]any{"severity": "CRITICAL"}}, finding.SeverityHigh},
		{"textual HIGH", map[string]any{"id": "CVE-5", "database_specific": map[string]any{"severity": "HIGH"}}, finding.SeverityHigh},
		{"textual MODERATE medium", map[string]any{"id": "CVE-6", "database_specific": map[string]any{"severity": "MODERATE"}}, finding.SeverityMedium},
		{"textual LOW", map[string]any{"id": "CVE-7", "database_specific": map[string]any{"severity": "LOW"}}, finding.SeverityLow},
		{"unstated severity high", map[string]any{"id": "CVE-8"}, finding.SeverityHigh},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := auditRun(t, osvVulnHandler([]map[string]any{tc.vuln}), Options{})
			var got finding.Severity
			for _, f := range r.Findings {
				if f.ID == "PQH-REL-007" {
					got = f.Severity
					if !strings.Contains(f.Evidence, tc.vuln["id"].(string)) {
						t.Errorf("evidence must name OSV id; %q", f.Evidence)
					}
				}
			}
			if got != tc.want {
				t.Errorf("severity %q want %q; %+v", got, tc.want, r.Findings)
			}
		})
	}
}

func TestAuditDepsCleanEmpty(t *testing.T) {
	r := auditRun(t, osvVulnHandler(nil), Options{})
	if findingIDs(r)["PQH-REL-007"] || len(r.Unknowns) != 0 {
		t.Errorf("clean OSV response must produce no REL-007/UNKNOWN; %+v %+v", r.Findings, r.Unknowns)
	}
}

func TestAuditDepsFailureModesUnknown(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"http 500": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) },
		"http 429": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) },
		"malformed json": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("{not json"))
		},
		"mismatched result count": func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
		},
		"too many results": func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]any{"results": []any{
				map[string]any{"vulns": []any{}}, map[string]any{"vulns": []any{}},
			}})
		},
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			r := auditRun(t, handler, Options{})
			found := false
			for _, u := range r.Unknowns {
				if u.CheckID == "PQH-REL-007" {
					found = true
				}
			}
			if !found || r.Verdict != finding.VerdictFail {
				t.Errorf("%s must be UNKNOWN blocking paid, never PASS; verdict=%s unknowns=%+v", name, r.Verdict, r.Unknowns)
			}
		})
	}
	t.Run("timeout", func(t *testing.T) {
		r := auditRun(t, func(w http.ResponseWriter, req *http.Request) {
			select {
			case <-req.Context().Done():
			case <-time.After(500 * time.Millisecond):
			}
		}, Options{AuditTimeout: 50 * time.Millisecond})
		found := false
		for _, u := range r.Unknowns {
			if u.CheckID == "PQH-REL-007" {
				found = true
			}
		}
		if !found || r.Verdict != finding.VerdictFail {
			t.Errorf("OSV timeout must be UNKNOWN blocking paid; verdict=%s unknowns=%+v", r.Verdict, r.Unknowns)
		}
	})
}
