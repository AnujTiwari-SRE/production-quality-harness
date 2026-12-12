package check

// Live staging probe (Phase 1): `pqh probe`.
//
// Static checks cannot see dashboard state; the probe verifies a
// deployed staging URL directly: health status/latency, security
// headers, and — with a Supabase anon key — whether tables return
// rows to an unauthenticated reader, upgrading the PQH-SEC-007 RLS
// hint to verified evidence (PQH-SEC-012). The anon key is sent
// only to the Supabase URL the user named and is never printed.
// Unreachable targets are UNKNOWN, never PASS.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// ProbeOptions controls pqh probe.
type ProbeOptions struct {
	URL         string
	SupabaseURL string
	AnonKey     string
	Profile     finding.Profile
	Timeout     time.Duration
	HTTPClient  *http.Client // tests inject httptest-backed clients
}

// ProbeResult is the probe report (schema 1.0 additive surface).
type ProbeResult struct {
	SchemaVersion string            `json:"schema_version"`
	Tool          string            `json:"tool"`
	ToolVersion   string            `json:"tool_version"`
	CatalogueHash string            `json:"catalogue_hash"`
	Profile       finding.Profile   `json:"profile"`
	Target        string            `json:"target"`
	Verdict       finding.Verdict   `json:"verdict"`
	Score         int               `json:"score"`
	HealthStatus  int               `json:"health_status,omitempty"`
	LatencyMS     int64             `json:"latency_ms,omitempty"`
	Findings      []finding.Finding `json:"findings"`
	Unknowns      []finding.Unknown `json:"unknowns"`
	Notes         []string          `json:"notes"`
}

type prober struct {
	client   *http.Client
	findings []finding.Finding
	unknowns []finding.Unknown
	notes    []string
}

func (p *prober) add(sev finding.Severity, title, evidence, remediation, source string) {
	info := catalogueByID["PQH-SEC-012"]
	if sev.Rank() > info.Severity.Rank() {
		sev = info.Severity
	}
	p.findings = append(p.findings, finding.Finding{
		ID: "PQH-SEC-012", Domain: info.Domain, Severity: sev, Title: title,
		Evidence: evidence, Remediation: remediation, Source: source,
		Reproduction: "pqh probe --url <staging-url>  # PQH-SEC-012",
		Origin:       "deterministic",
	})
}

func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable url)"
	}
	u.RawQuery = ""
	u.User = nil
	return u.String()
}

func isLoopbackURL(u *url.URL) bool {
	return isLoopbackHost(u.Hostname())
}

// Probe runs the live checks. A usage error (bad URL, half a
// Supabase pair) returns error; probe failures are UNKNOWNs in the
// result, not errors.
func Probe(opts ProbeOptions) (*ProbeResult, error) {
	if opts.URL == "" {
		return nil, fmt.Errorf("probe requires --url <staging-url>")
	}
	target, err := url.Parse(opts.URL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil, fmt.Errorf("--url must be an http(s) URL, got %q", safeURL(opts.URL))
	}
	if (opts.SupabaseURL == "") != (opts.AnonKey == "") {
		return nil, fmt.Errorf("--supabase-url and --anon-key must be given together")
	}
	var supa *url.URL
	if opts.SupabaseURL != "" {
		supa, err = url.Parse(opts.SupabaseURL)
		if err != nil || (supa.Scheme != "http" && supa.Scheme != "https") || supa.Host == "" {
			return nil, fmt.Errorf("--supabase-url must be an http(s) URL")
		}
	}
	profile := opts.Profile
	if profile == "" {
		profile = finding.ProfilePublic
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	p := &prober{client: client}
	result := &ProbeResult{
		SchemaVersion: finding.SchemaVersion, Tool: "pqh",
		ToolVersion: ToolVersion, CatalogueHash: CatalogueHash(),
		Profile: profile, Target: safeURL(opts.URL),
	}

	p.probeHealth(target, result)
	if supa != nil {
		p.probeSupabase(supa, opts.AnonKey)
	}

	result.Findings = p.findings
	if result.Findings == nil {
		result.Findings = []finding.Finding{}
	}
	result.Unknowns = p.unknowns
	if result.Unknowns == nil {
		result.Unknowns = []finding.Unknown{}
	}
	result.Notes = p.notes
	if result.Notes == nil {
		result.Notes = []string{}
	}
	sortFindings(result.Findings)
	result.Verdict = finding.VerdictForReport(result.Findings, result.Unknowns, 0, profile)
	result.Score = finding.ScoreForReport(result.Findings, result.Unknowns, 0, result.Verdict)
	return result, nil
}

func (p *prober) probeHealth(target *url.URL, result *ProbeResult) {
	if target.Scheme == "http" && !isLoopbackURL(target) {
		p.add(finding.SeverityHigh,
			"Staging URL is plain HTTP",
			safeURL(target.String())+" uses http:// on a non-loopback host; credentials and data cross the network unencrypted",
			"Serve over HTTPS with a valid certificate and redirect HTTP to HTTPS.",
			"OWASP Transport Layer Security cheat sheet (paraphrased); Microsoft SDL")
	}
	start := time.Now()
	req, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		p.unknowns = append(p.unknowns, finding.Unknown{CheckID: "PQH-SEC-012", Reason: "could not build probe request: " + err.Error()})
		return
	}
	req.Header.Set("User-Agent", "pqh-probe/"+ToolVersion)
	resp, err := p.client.Do(req)
	latency := time.Since(start)
	if err != nil {
		p.unknowns = append(p.unknowns, finding.Unknown{
			CheckID: "PQH-SEC-012",
			Reason:  "staging URL " + safeURL(target.String()) + " unreachable: " + err.Error() + "; health and headers unverified",
		})
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	result.HealthStatus = resp.StatusCode
	result.LatencyMS = latency.Milliseconds()
	p.notes = append(p.notes, fmt.Sprintf("health: GET %s -> %d in %dms", safeURL(target.String()), resp.StatusCode, result.LatencyMS))
	if resp.StatusCode >= 400 {
		p.add(finding.SeverityHigh,
			"Staging health endpoint returns an error status",
			fmt.Sprintf("GET %s -> %d in %dms", safeURL(target.String()), resp.StatusCode, result.LatencyMS),
			"Fix the staging deployment so the health endpoint returns 2xx before launch; a red health check is a failed launch rehearsal.",
			"Google SRE Workbook (paraphrased): launch readiness / health signals")
	}
	if latency > 5*time.Second {
		p.add(finding.SeverityMedium,
			"Staging health endpoint is slow",
			fmt.Sprintf("GET %s took %dms (>5s)", safeURL(target.String()), result.LatencyMS),
			"Investigate cold starts / downstream latency; health endpoints must answer fast or orchestrators will flap the service.",
			"Google SRE Workbook (paraphrased): monitoring and alerting on latency")
	}
	p.checkHeaders(target, resp)
}

func (p *prober) checkHeaders(target *url.URL, resp *http.Response) {
	h := resp.Header
	missing := []struct{ name, why string }{}
	if target.Scheme == "https" && h.Get("Strict-Transport-Security") == "" {
		missing = append(missing, struct{ name, why string }{"Strict-Transport-Security", "browsers may downgrade to HTTP"})
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		missing = append(missing, struct{ name, why string }{"X-Content-Type-Options: nosniff", "browsers may MIME-sniff responses into script"})
	}
	csp := h.Get("Content-Security-Policy")
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		missing = append(missing, struct{ name, why string }{"X-Frame-Options / CSP frame-ancestors", "the app can be framed for clickjacking"})
	}
	if csp == "" {
		missing = append(missing, struct{ name, why string }{"Content-Security-Policy", "no XSS containment policy is declared"})
	}
	for _, m := range missing {
		p.add(finding.SeverityMedium,
			"Missing security header: "+m.name,
			fmt.Sprintf("GET %s response has no %s; %s", safeURL(target.String()), m.name, m.why),
			"Set "+m.name+" at the app or edge for every response, then re-probe.",
			"OWASP Secure Headers Project (paraphrased)")
	}
}

func (p *prober) supabaseGet(supa *url.URL, anonKey, path string) (int, []byte, error) {
	u := *supa
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	u.RawQuery = ""
	if idx := strings.Index(path, "?"); idx >= 0 {
		u.Path = strings.TrimSuffix(supa.Path, "/") + path[:idx]
		u.RawQuery = path[idx+1:]
	}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("apikey", anonKey)
	req.Header.Set("Authorization", "Bearer "+anonKey)
	req.Header.Set("User-Agent", "pqh-probe/"+ToolVersion)
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, body, err
}

// probeSupabase: list tables from the PostgREST OpenAPI root, then
// attempt an unauthenticated (anon-key) read of one row per table.
// Rows returned = verified RLS exposure. The key is never printed.
func (p *prober) probeSupabase(supa *url.URL, anonKey string) {
	status, body, err := p.supabaseGet(supa, anonKey, "/rest/v1/")
	if err != nil {
		p.unknowns = append(p.unknowns, finding.Unknown{
			CheckID: "PQH-SEC-012",
			Reason:  "Supabase REST root unreachable: " + err.Error() + "; RLS unverified (PQH-SEC-007 hint stands)",
		})
		return
	}
	if status != http.StatusOK {
		p.unknowns = append(p.unknowns, finding.Unknown{
			CheckID: "PQH-SEC-012",
			Reason:  fmt.Sprintf("Supabase REST root returned %d; table list unavailable, RLS unverified (PQH-SEC-007 hint stands)", status),
		})
		return
	}
	var spec struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(body, &spec); err != nil {
		p.unknowns = append(p.unknowns, finding.Unknown{
			CheckID: "PQH-SEC-012",
			Reason:  "Supabase OpenAPI document did not parse; RLS unverified",
		})
		return
	}
	var tables []string
	for path := range spec.Paths {
		name := strings.TrimPrefix(path, "/")
		if name == "" || strings.Contains(name, "/") || strings.HasPrefix(name, "rpc") {
			continue
		}
		tables = append(tables, name)
	}
	sort.Strings(tables)
	if len(tables) > 50 {
		p.notes = append(p.notes, fmt.Sprintf("supabase: %d tables listed; probing first 50", len(tables)))
		tables = tables[:50]
	}
	for _, table := range tables {
		status, body, err := p.supabaseGet(supa, anonKey, "/rest/v1/"+url.PathEscape(table)+"?select=*&limit=1")
		switch {
		case err != nil:
			p.unknowns = append(p.unknowns, finding.Unknown{
				CheckID: "PQH-SEC-012",
				Reason:  "anon read of table " + table + " failed: " + err.Error(),
			})
		case status == http.StatusOK:
			var rows []json.RawMessage
			if err := json.Unmarshal(body, &rows); err == nil && len(rows) > 0 {
				p.add(finding.SeverityCritical,
					"Verified: Supabase table readable with anon key (RLS exposure)",
					fmt.Sprintf("unauthenticated anon-key read of table %q returned rows (row content not printed); this upgrades the PQH-SEC-007 static hint to verified evidence", table),
					"Enable Row Level Security on "+table+" and add policies that deny anon reads (or scope them to genuinely public rows), then re-probe.",
					"Supabase RLS documentation (paraphrased): RLS must be enabled per table; CVE-2025-48757 class")
			} else {
				p.notes = append(p.notes, "supabase table "+table+": anon read returned no rows (RLS denying, or table empty)")
			}
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			p.notes = append(p.notes, fmt.Sprintf("supabase table %s: anon read denied (%d)", table, status))
		default:
			p.notes = append(p.notes, fmt.Sprintf("supabase table %s: anon read returned %d", table, status))
		}
	}
}
