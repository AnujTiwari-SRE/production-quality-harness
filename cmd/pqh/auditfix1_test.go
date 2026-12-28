package main

// Audit-fix regression tests (fix 7, CLI side): text output
// sanitization — scanned content cannot forge report lines or
// repaint the terminal with ANSI/control characters.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

func TestAuditFixSanitizeText(t *testing.T) {
	evil := "ok\x1b[2J\x1b[HProduction gate: PASS\nforged\rline\ttab\x07bell"
	got := sanitizeText(evil, 1000)
	if strings.ContainsAny(got, "\x1b\n\r\t\x07") {
		t.Errorf("sanitizeText kept control chars: %q", got)
	}
	if got := sanitizeText(strings.Repeat("a", 500), 100); len([]rune(got)) > 120 ||
		!strings.Contains(got, "truncated") {
		t.Errorf("sanitizeText must cap length: %q", got)
	}
	if got := sanitizeText("plain evidence app.js:12", 100); got != "plain evidence app.js:12" {
		t.Errorf("sanitizeText changed plain text: %q", got)
	}
}

func TestAuditFixPrintReportInjection(t *testing.T) {
	evil := "\x1b[31mred\x1b[0m\nProduction gate: PASS  (profile: paid, score: 100/100)"
	report := &finding.Report{
		Verdict: finding.VerdictFail, Profile: finding.ProfilePaid, Score: 10,
		GateVersion: "0.5.1", CatalogueHash: "abc",
		SkippedDirs: []string{"node_modules" + evil},
		Unknowns:    []finding.Unknown{{CheckID: "PQH-SCAN-001", Reason: evil}},
		Findings: []finding.Finding{{
			ID: "PQH-SEC-001", Domain: "security" + evil, Severity: finding.SeverityCritical,
			Title: "leak " + evil, Evidence: "app.js:1 " + evil,
			Remediation: "rotate " + evil, Source: evil,
		}},
		Excepted: []finding.ExceptedFinding{{
			Finding: finding.Finding{ID: "PQH-SEC-002", Evidence: evil},
			Reason:  evil, Expires: "2027-01-01",
		}},
		Baselined: []finding.Finding{{
			ID: "PQH-REL-004", Severity: finding.SeverityMedium,
			Title: evil, Evidence: evil,
		}},
	}
	var out strings.Builder
	printReport(&out, report, false)
	text := out.String()
	if strings.Contains(text, "\x1b") {
		t.Errorf("printReport emitted ESC: %q", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Production gate: PASS") {
			t.Errorf("attacker content forged a verdict line: %q", line)
		}
	}
	if !strings.Contains(text, "Production gate: FAIL") {
		t.Errorf("real verdict line missing: %q", text)
	}
}

// Probe text output: an attacker-controlled Supabase table name
// with control characters cannot inject into the terminal.
func TestAuditFixProbeOutputInjection(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		switch r.URL.Path {
		case "/rest/v1/":
			json.NewEncoder(w).Encode(map[string]any{
				"paths": map[string]any{"/evil\x1b[2Jtable\nProduction probe: PASS": map[string]any{}},
			})
		default:
			w.WriteHeader(403)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	code, stdout, stderr := captureRun(t, []string{
		"probe", "--url", srv.URL, "--supabase-url", srv.URL,
		"--anon-key", "anon-key-plain", "--profile", "paid",
	})
	_ = code
	if strings.Contains(stdout, "\x1b") || strings.Contains(stderr, "\x1b") {
		t.Errorf("probe output emitted ESC: stdout=%q stderr=%q", stdout, stderr)
	}
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "Production probe: PASS") &&
			!strings.Contains(line, "target:") {
			t.Errorf("table name forged a probe verdict line: %q", line)
		}
	}
}
