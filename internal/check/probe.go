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
//
// Secret/SSRF safety (audit fixes): displayed URLs strip userinfo,
// query, fragment, and secret-shaped path segments; transport
// errors are classified (timeout/DNS/TLS/refused/…) and never echo
// the raw error, which embeds the URL; redirects are capped,
// credential headers are stripped on cross-host or https→http
// hops, and redirects to cloud metadata/link-local addresses are
// blocked unless the user named that host themselves. A
// service-role-shaped "anon" key and plain-HTTP Supabase URLs are
// high findings. The whole probe has a global deadline.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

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

// probeGlobalTimeout bounds the whole probe (health + every table
// read), independent of the per-request client timeout.
var probeGlobalTimeout = 60 * time.Second

const probeMaxRedirects = 5

type prober struct {
	client   *http.Client
	ctx      context.Context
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

// secretLikeSegment reports whether one URL path segment looks like
// a credential (provider prefix, JWT, long hex/base64, UUID-shaped
// tenant id) rather than a route name.
func secretLikeSegment(seg string) bool {
	if seg == "" {
		return false
	}
	lower := strings.ToLower(seg)
	for _, prefix := range []string{
		"sb_secret_", "sbp_", "glpat-", "npm_", "sk-", "sk_live", "rk_live",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "akia",
		"xoxb-", "xoxp-", "eyj", "AIza",
	} {
		if strings.HasPrefix(lower, strings.ToLower(prefix)) && len(seg) >= 12 {
			return true
		}
	}
	if len(seg) < 20 {
		return false
	}
	var digit, upper, lowerC, hexOnly, uuidShape = false, false, false, true, len(seg) == 36
	for i, r := range seg {
		switch {
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsUpper(r):
			upper = true
			hexOnly = hexOnly && r <= 'F'
		case unicode.IsLower(r):
			lowerC = true
			hexOnly = hexOnly && r <= 'f'
		default:
			hexOnly = false
		}
		if uuidShape {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				uuidShape = r == '-'
			} else if !unicode.IsDigit(r) && !(r >= 'a' && r <= 'f') && !(r >= 'A' && r <= 'F') {
				uuidShape = false
			}
		}
	}
	switch {
	case uuidShape && digit:
		return true
	case hexOnly && len(seg) >= 32:
		return true
	case len(seg) >= 40:
		return true
	case digit && upper && lowerC:
		return true
	}
	return false
}

// safeURL renders a URL for display: userinfo, query, and fragment
// are stripped and secret-shaped path segments are redacted, so a
// credential pasted into a URL never reaches a report.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "(unparseable url)"
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	if u.Path != "" {
		parts := strings.Split(u.Path, "/")
		for i, part := range parts {
			if secretLikeSegment(part) {
				parts[i] = "redacted"
			}
		}
		u.Path = strings.Join(parts, "/")
		u.RawPath = ""
	}
	return u.String()
}

// sanitizeProbeText strips control characters (including ESC and
// newlines) from attacker-controlled strings (table names, hosts)
// before they enter notes/evidence, and caps the length.
func sanitizeProbeText(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || r == 0x7f {
			b.WriteRune(' ')
			continue
		}
		b.WriteRune(r)
	}
	return truncateRunes(strings.TrimSpace(b.String()), max)
}

var errProbeRedirectBlocked = errors.New("redirect blocked by probe policy")

// classifyProbeError turns a transport error into a short reason
// that never echoes the raw error (which embeds the full URL,
// query string included).
func classifyProbeError(err error) string {
	if errors.Is(err, errProbeRedirectBlocked) {
		return "redirect blocked by probe policy (metadata/link-local target or too many redirects)"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out (global probe deadline)"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timed out"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "DNS lookup failed"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "redirect"):
		return "redirect refused by policy"
	case strings.Contains(msg, "certificate") || strings.Contains(msg, "tls:") ||
		strings.Contains(msg, "x509"):
		return "TLS handshake/certificate verification failed"
	case strings.Contains(msg, "connection refused"):
		return "connection refused"
	case strings.Contains(msg, "no such host"):
		return "DNS lookup failed"
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return "timed out"
	case strings.Contains(msg, "connection reset"):
		return "connection reset by peer"
	default:
		return "connection failed"
	}
}

func isLoopbackURL(u *url.URL) bool {
	return isLoopbackHost(u.Hostname())
}

// isMetadataHost reports whether a redirect target host is a cloud
// metadata / link-local address the probe must not be bounced to.
func isMetadataHost(host string) bool {
	// Trailing-dot FQDNs (metadata.google.internal.) resolve to the
	// same host; strip dots before comparing.
	host = strings.TrimRight(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "metadata.google.internal" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return (ip4[0] == 169 && ip4[1] == 254) || // 169.254.0.0/16
			ip4.String() == "100.100.100.200" // Alibaba Cloud metadata
	}
	if ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	// fe80::/10 link-local.
	return len(ip) == net.IPv6len && ip[0] == 0xfe && ip[1]&0xc0 == 0x80
}

// redirectPolicy wraps any caller-supplied CheckRedirect with the
// probe's rules: at most 5 hops, no non-http(s) scheme, no bounce
// to metadata/link-local hosts (unless the original target was
// that host), and credential headers stripped on cross-host or
// https→http hops. Redirect target hosts are noted (sanitized).
func (p *prober) redirectPolicy(next func(req *http.Request, via []*http.Request) error) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= probeMaxRedirects {
			return errProbeRedirectBlocked
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return errProbeRedirectBlocked
		}
		orig := via[0].URL
		if isMetadataHost(req.URL.Hostname()) &&
			!strings.EqualFold(strings.TrimRight(orig.Hostname(), "."), strings.TrimRight(req.URL.Hostname(), ".")) {
			return errProbeRedirectBlocked
		}
		prev := via[len(via)-1].URL
		crossHost := !strings.EqualFold(prev.Host, req.URL.Host)
		downgrade := prev.Scheme == "https" && req.URL.Scheme == "http"
		if crossHost || downgrade {
			req.Header.Del("Apikey")
			req.Header.Del("Authorization")
		}
		if len(p.notes) < 100 {
			p.notes = append(p.notes, "redirect: "+sanitizeProbeText(prev.Host, 120)+
				" -> "+sanitizeProbeText(req.URL.Host, 120))
		}
		if next != nil {
			return next(req, via)
		}
		return nil
	}
}

// serviceRoleShapedKey reports whether the "anon" key is actually a
// privileged Supabase key: an sb_secret_ key, or a JWT whose
// payload claims role=service_role. Only the payload claim is
// decoded; the key itself is never printed.
func serviceRoleShapedKey(key string) bool {
	if strings.HasPrefix(key, "sb_secret_") {
		return true
	}
	parts := strings.Split(key, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Tolerate padded encodings.
		padded := parts[1]
		for len(padded)%4 != 0 {
			padded += "="
		}
		payload, err = base64.URLEncoding.DecodeString(padded)
		if err != nil {
			return false
		}
	}
	var claims struct {
		Role string `json:"role"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return false
	}
	return claims.Role == "service_role"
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
	ctx, cancel := context.WithTimeout(context.Background(), probeGlobalTimeout)
	defer cancel()
	p := &prober{ctx: ctx}
	base := opts.HTTPClient
	if base == nil {
		base = &http.Client{Timeout: timeout}
	}
	// Clone so wrapping CheckRedirect never mutates a caller's client.
	client := *base
	client.CheckRedirect = p.redirectPolicy(base.CheckRedirect)
	p.client = &client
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
	reqURL := *target
	reqURL.Fragment = ""
	reqURL.RawFragment = ""
	req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		p.unknowns = append(p.unknowns, finding.Unknown{CheckID: "PQH-SEC-012", Reason: "could not build probe request"})
		return
	}
	req.Header.Set("User-Agent", "pqh-probe/"+ToolVersion)
	resp, err := p.client.Do(req)
	latency := time.Since(start)
	if err != nil {
		p.unknowns = append(p.unknowns, finding.Unknown{
			CheckID: "PQH-SEC-012",
			Reason:  "staging URL " + safeURL(target.String()) + " unreachable: " + classifyProbeError(err) + "; health and headers unverified",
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
	// The base URL is operator input: never forward embedded
	// userinfo/fragment/query credentials to the endpoint.
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	u.RawQuery = ""
	u.ForceQuery = false
	if idx := strings.Index(path, "?"); idx >= 0 {
		u.Path = strings.TrimSuffix(supa.Path, "/") + path[:idx]
		u.RawQuery = path[idx+1:]
	}
	u.RawPath = ""
	req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, u.String(), nil)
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
	if serviceRoleShapedKey(anonKey) {
		p.add(finding.SeverityHigh,
			"Probe key is service-role shaped, not an anon key",
			"the key passed as --anon-key is a privileged Supabase key (sb_secret_ or JWT role=service_role; value not printed); it bypasses Row Level Security, so this probe cannot verify anon exposure and the key must be treated as a server secret",
			"Re-run with the project's anon/publishable key. If the service-role key was shared or committed anywhere, rotate it.",
			"Supabase API keys documentation (paraphrased): service-role keys bypass RLS and must never ship to clients")
	}
	if supa.Scheme == "http" && !isLoopbackURL(supa) {
		p.add(finding.SeverityHigh,
			"Supabase URL is plain HTTP",
			safeURL(supa.String())+" uses http:// on a non-loopback host; the anon key and any returned rows would cross the network unencrypted, so no Supabase request was sent",
			"Use the https:// Supabase project URL; never send API keys over plain HTTP.",
			"OWASP Transport Layer Security cheat sheet (paraphrased); Microsoft SDL")
		// Never send the key over plain HTTP: skip every Supabase
		// request. RLS stays unverified (UNKNOWN, never PASS).
		p.unknowns = append(p.unknowns, finding.Unknown{
			CheckID: "PQH-SEC-012",
			Reason:  "Supabase probe skipped: plain-HTTP non-loopback URL, key not sent; RLS unverified (PQH-SEC-007 hint stands)",
		})
		return
	}
	status, body, err := p.supabaseGet(supa, anonKey, "/rest/v1/")
	if err != nil {
		p.unknowns = append(p.unknowns, finding.Unknown{
			CheckID: "PQH-SEC-012",
			Reason:  "Supabase REST root unreachable: " + classifyProbeError(err) + "; RLS unverified (PQH-SEC-007 hint stands)",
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
		shown := sanitizeProbeText(table, 120)
		status, body, err := p.supabaseGet(supa, anonKey, "/rest/v1/"+url.PathEscape(table)+"?select=*&limit=1")
		switch {
		case err != nil:
			p.unknowns = append(p.unknowns, finding.Unknown{
				CheckID: "PQH-SEC-012",
				Reason:  "anon read of table " + shown + " failed: " + classifyProbeError(err),
			})
		case status == http.StatusOK:
			var rows []json.RawMessage
			if err := json.Unmarshal(body, &rows); err == nil && len(rows) > 0 {
				p.add(finding.SeverityCritical,
					"Verified: Supabase table readable with anon key (RLS exposure)",
					fmt.Sprintf("unauthenticated anon-key read of table %q returned rows (row content not printed); this upgrades the PQH-SEC-007 static hint to verified evidence", shown),
					"Enable Row Level Security on "+shown+" and add policies that deny anon reads (or scope them to genuinely public rows), then re-probe.",
					"Supabase RLS documentation (paraphrased): RLS must be enabled per table; CVE-2025-48757 class")
			} else {
				p.notes = append(p.notes, "supabase table "+shown+": anon read returned no rows (RLS denying, or table empty)")
			}
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			p.notes = append(p.notes, fmt.Sprintf("supabase table %s: anon read denied (%d)", shown, status))
		default:
			p.notes = append(p.notes, fmt.Sprintf("supabase table %s: anon read returned %d", shown, status))
		}
	}
}
