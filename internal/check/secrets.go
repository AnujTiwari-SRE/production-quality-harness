package check

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// SEC-001 calibration (v0.2.0) + audit hardening (v0.3.0).
//
// Two classes, as before:
//   - Provider-format keys (AWS, GitHub, Slack, Stripe live, Google
//     API, OpenAI/Anthropic, JWT shape, GCP service-account marker,
//     URL-with-password, real private-key blocks) are critical in
//     every context: tests, CI, comments, generated/minified files,
//     dist/build output, nested testdata. Placeholder words elsewhere
//     on the line ("// example") never disable provider scanning;
//     only a matched token that is itself a documented placeholder
//     (AKIA…EXAMPLE) is exempt. One narrow exception (logic v10,
//     first real-world run on LocalCI, a secret-scanning product
//     whose tests must contain secret-shaped strings): a provider
//     token in test/fixture context whose value ITSELF contains a
//     dummy sequence marker ("1234" or "abcd") downgrades to info —
//     visible and counted, never silent. Provider tokens are
//     randomly generated and cannot be crafted to contain a marker;
//     the chance a random alphanumeric token contains a specific
//     4-char sequence at a given position is ~(1/62)^4 ≈ 1.7e-7,
//     times ~40 positions ≈ 7e-6 per marker, and the downgrade
//     additionally requires a test/fixture path. Shipping trees
//     (dist/build/.next) never downgrade: those ship. Markerless
//     tokens in tests, and marker tokens in production code, stay
//     critical.
//   - Credential assignments are context-sensitive: test/fixture/CI/
//     generated context or dummy values downgrade to info (visible,
//     counted). Public-by-design and constant-name values are not
//     findings, with length ceilings so the exemptions cannot hide a
//     long real secret.
//
// Residual limits (documented in README): novel provider formats,
// split/obfuscated secrets, and secrets in git history or in
// known-safe binary assets are out of scope for static scanning.

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var providerPatterns = []secretPattern{
	{"AWS access key id", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"GitHub token", regexp.MustCompile(`(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}`)},
	{"GitHub fine-grained token", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`)},
	{"Slack token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"Stripe live secret key", regexp.MustCompile(`[sr]k_live_[A-Za-z0-9]{16,}`)},
	{"Google API key", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
	{"Anthropic API key", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`)},
	{"OpenAI API key", regexp.MustCompile(`sk-(proj-)?[A-Za-z0-9_-]{32,}`)},
	{"JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
}

var (
	assignmentRe = regexp.MustCompile("(?i)([A-Za-z0-9_.\\-]*(?:api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token|token|private[_-]?key|credential|dsn|connection[_-]?string)[A-Za-z0-9_.\\-]*)\\s*[:=]\\s*[\"'`]([^\"'`\\s]{8,})[\"'`]")
	// Unquoted YAML/TOML/INI values: name: value / name = value.
	unquotedAssignRe   = regexp.MustCompile(`(?i)^\s*"?([A-Za-z0-9_.\-]*(?:api[_-]?key|secret|password|passwd|token|private[_-]?key|credential|dsn|connection[_-]?string)[A-Za-z0-9_.\-]*)"?\s*[:=]\s*([^\s"'#]{8,})\s*(?:#.*)?$`)
	privateKeyHeaderRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	base64LineRe       = regexp.MustCompile(`^[A-Za-z0-9+/=\\n\s]+$`)
	gcpServiceAcctRe   = regexp.MustCompile(`"type"\s*:\s*"service_account"`)
	urlPasswordScanRe  = regexp.MustCompile(`([a-z][a-z0-9+.-]*)://([^/\s:@]+):([^/\s@]+)@([^/\s:]+)`)
	hex32Re            = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	envNameValueRe     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,}$`)
	kebabNameRe        = regexp.MustCompile(`^[a-z]+(-[a-z]+)+$`)
	lettersOnlyRe      = regexp.MustCompile(`^[A-Za-z]+$`)
	identValueRe       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	publicEnvAssignRe  = regexp.MustCompile("(?i)\\b((?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Za-z0-9_]*)\\s*[:=]\\s*[\"'`]([^\"'`\\s]{8,})[\"'`]")
	passwordWordRe     = regexp.MustCompile(`^(password|passwd|secret|letmein)[0-9!@#$%^&*._-]*$`)
)

// placeholderValueRe applies to an assignment VALUE only, never to a
// whole line (that was the S1 bypass: a real key plus "// example").
var placeholderValueRe = regexp.MustCompile(`(?i)^(example|changeme|placeholder|your[-_]|xxxx|dummy|sample|redacted)`)

// secretKeywords gate the expensive regexes: a line with none of these
// (lowercased once) cannot contain a credential finding.
var secretKeywords = []string{
	"akia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xox",
	"sk_live", "rk_live", "aiza", "sk-ant-", "sk-proj-", "sk-", "eyj",
	"private key", "service_account", "://",
	"api_key", "apikey", "api-key", "secret", "password", "passwd",
	"token", "private_key", "private-key", "credential", "dsn",
	"connection_string", "connection-string",
	"next_public_", "vite_", "react_app_", "service_role",
}

func lineMayContainSecret(lower string) bool {
	for _, kw := range secretKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func (s *scanner) checkSecretsAndContent() {
	for _, f := range s.files {
		s.scanFileContent(f, false)
	}
	// dist/build/nested testdata: provider patterns only (S4) — these
	// trees ship or seed fixtures, and a real key there is leaked.
	for _, f := range s.providerFiles {
		s.scanFileContent(f, true)
	}
}

func (s *scanner) scanFileContent(f fileInfo, providerOnly bool) {
	if isEnvFile(f.rel) {
		return // checkEnvFiles; values never in evidence
	}
	content, state := s.readState(f.rel)
	switch state {
	case readOK:
		s.scanned++
	case readBinary:
		if isSafeAssetExt(f.rel) {
			s.unscanned++
		} else {
			s.unknowns = append(s.unknowns, finding.Unknown{
				CheckID: "PQH-SCAN-001",
				Reason:  f.rel + " is binary (NUL byte) but has a text-like name; secret scan could not cover it",
			})
		}
		return
	case readTooLarge:
		if isLockfileName(f.rel) && s.scanLargeLockfile(f) {
			// Provider-scanned by streaming (bounded memory); a
			// >1 MiB lockfile is normal in monorepos, not UNKNOWN.
			s.scanned++
			return
		}
		if isSafeAssetExt(f.rel) {
			s.unscanned++
		} else {
			s.unknowns = append(s.unknowns, finding.Unknown{
				CheckID: "PQH-SCAN-001",
				Reason:  f.rel + " exceeds the 1 MiB content-scan limit; secret scan did not cover it",
			})
		}
		return
	default: // unreadable / non-regular / symlink handled in walk
		s.unknowns = append(s.unknowns, finding.Unknown{
			CheckID: "PQH-SCAN-001",
			Reason:  f.rel + " could not be read; secret scan did not cover it",
		})
		return
	}
	if !providerOnly {
		s.todo += countTodoMarkers(content)
		if envRefRe.MatchString(content) {
			s.envRefs = true
		}
	}
	generated := isGeneratedFile(f.rel, content)
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		lower := strings.ToLower(line)
		if !lineMayContainSecret(lower) {
			continue
		}
		s.scanLineForSecrets(f.rel, lines, i, line, lower, generated, providerOnly)
	}
}

func (s *scanner) scanLineForSecrets(rel string, lines []string, i int, line, lower string, generated, providerOnly bool) {
	// Provider-format keys: critical in every context, including
	// generated files and lines that also say "example".
	for _, p := range providerPatterns {
		for _, loc := range p.re.FindAllStringIndex(line, -1) {
			token := line[loc[0]:loc[1]]
			if isPlaceholderToken(token) || !hasTokenBoundary(line, loc) {
				continue
			}
			sev, title := finding.SeverityCritical, "Possible committed secret ("+p.name+")"
			// Dummy-marker fixture tokens (logic v10): ALL of
			// test/fixture path, marker inside the token itself
			// (never elsewhere on the line — S1), and not a
			// shipping tree (dist/build/.next stay critical).
			// testdata/ is fixture context and does downgrade,
			// even though it is provider-scanned.
			if isTestContext(rel) && !inShippingTree(rel) && hasDummyMarker(token) {
				sev, title = finding.SeverityInfo, p.name+" in test/fixture context with dummy-marker value (downgraded, not blocking)"
			}
			// JWTs in test/fixture context are test fixtures signed
			// with test keys (Hono/PocketBase suites carry hundreds);
			// a JWT in production code is a bearer credential.
			if p.name == "JWT" && (isTestContext(rel) || isCommentLine(line)) {
				sev, title = finding.SeverityInfo, "JWT in test/fixture context (downgraded, not blocking)"
			}
			if p.name == "JWT" && isSupabaseDemoJWT(token) {
				// Supabase local-dev demo keys (iss=supabase-demo)
				// are documented public defaults for the local
				// stack, shipped in every starter's .env.development.
				sev, title = finding.SeverityInfo, "Supabase local demo JWT (downgraded, not blocking)"
			}
			s.addPath("PQH-SEC-001", sev,
				title, rel,
				fmt.Sprintf("%s:%d matches %s pattern (value redacted)", rel, i+1, p.name),
				"Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager.",
				"Microsoft SDL / Engineering Playbook: credential scanning")
			return
		}
	}
	if privateKeyHeaderRe.MatchString(line) && hasKeyMaterial(lines, i) {
		// A test-certificate private key under integration/test/
		// sample paths (nest's tcp-tls privkey.pem) is a fixture:
		// info. Everywhere else — docs included — a private key
		// block stays critical.
		sev, title := finding.SeverityCritical, "Possible committed secret (private key block)"
		if isDowngradeContext(rel) {
			sev, title = finding.SeverityInfo, "Private key block in test/integration context (downgraded, not blocking)"
		}
		s.addPath("PQH-SEC-001", sev,
			title, rel,
			fmt.Sprintf("%s:%d contains a private key block (value redacted)", rel, i+1),
			"Remove the key, rotate it (it is compromised once committed), and load it from a secret manager. Test certificates must never be reused outside tests.",
			"Microsoft SDL / Engineering Playbook: credential scanning")
		return
	}
	if gcpServiceAcctRe.MatchString(line) && strings.Contains(strings.Join(lines[max(0, i-3):min(len(lines), i+4)], "\n"), "private_key") {
		s.addPath("PQH-SEC-001", finding.SeverityCritical,
			"Possible committed secret (GCP service-account key)", rel,
			fmt.Sprintf("%s:%d is a GCP service-account JSON key (value redacted)", rel, i+1),
			"Remove the key file, revoke the key in GCP IAM, and use workload identity or a secret manager.",
			"Microsoft SDL / Engineering Playbook: credential scanning")
		return
	}
	if m := urlPasswordScanRe.FindStringSubmatch(line); m != nil {
		host, pass := m[4], m[3]
		if !isLoopbackHost(host) && !dummyValue(pass) && !placeholderValueRe.MatchString(pass) &&
			!placeholderishValue(pass) && !strings.ContainsAny(pass, "[]<>{}") &&
			!strings.Contains(pass, "${") && len(pass) >= 8 {
			// Docs/example/test URLs and .env.sample/.example
			// placeholders are info; a URL password in production
			// code/config stays critical. Bracketed placeholders
			// (protocol://[user]:[password]@host) are not findings.
			sev, title := finding.SeverityCritical, "Possible committed secret (URL with embedded password)"
			if isDocsContext(rel) || isDowngradeContext(rel) {
				sev, title = finding.SeverityInfo, "URL with embedded password in docs/test/example context (downgraded, not blocking)"
			}
			s.addPath("PQH-SEC-001", sev,
				title, rel,
				fmt.Sprintf("%s:%d embeds a password in a %s URL (value redacted)", rel, i+1, m[1]),
				"Remove the credential from the URL, rotate it, and build the URL from environment variables at runtime.",
				"Microsoft SDL / Engineering Playbook: credential scanning")
			return
		}
	}
	// Sensitive public client env vars (SEC-011): NEXT_PUBLIC_/
	// VITE_/REACT_APP_ values ship to every browser, in source and
	// in built bundles (dist/build/.next provider scan). A secret-
	// named one with a real-looking value is a leaked credential,
	// not public-by-design. Anon/publishable keys are exempt.
	if m := publicEnvAssignRe.FindStringSubmatch(line); m != nil {
		name, value := m[1], m[2]
		upper := strings.ToUpper(name)
		sensitive := false
		for _, marker := range []string{"SERVICE_ROLE", "SECRET", "PRIVATE", "TOKEN", "PASSWORD", "API_KEY"} {
			if strings.Contains(upper, marker) {
				sensitive = true
			}
		}
		exempt := strings.Contains(upper, "ANON") || strings.Contains(upper, "PUBLISHABLE") ||
			strings.HasPrefix(value, "pk_live_") || strings.HasPrefix(value, "pk_test_")
		if sensitive && !exempt && len(value) >= 12 && !dummyValue(value) &&
			!placeholderValueRe.MatchString(value) && !strings.Contains(value, "${") {
			sev, title := finding.SeverityCritical, "Sensitive secret in public client env var"
			if isDowngradeContext(rel) {
				sev, title = finding.SeverityInfo, "Sensitive public env var in test/fixture context (downgraded, not blocking)"
			}
			s.addPath("PQH-SEC-011", sev, title, rel,
				fmt.Sprintf("%s:%d assigns a real-looking value to %s (value redacted); public-prefixed env vars are inlined into the client bundle", rel, i+1, name),
				"Remove the secret from the public env var, rotate it (it shipped to browsers), and keep it server-only without the public prefix.",
				"Next.js/Vite env documentation (paraphrased): public-prefixed vars are exposed to the browser; OWASP secrets management")
			return
		}
	}
	if providerOnly {
		return
	}
	// Assignment findings (context-sensitive).
	m := assignmentRe.FindStringSubmatch(line)
	if m == nil && isUnquotedConfigFile(rel) {
		m = unquotedAssignRe.FindStringSubmatch(line)
	}
	if m == nil {
		return
	}
	key, value := m[1], m[2]
	if strings.Contains(value, "${") || strings.HasPrefix(value, "$") {
		return // interpolation reference, not a literal secret
	}
	if strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://") {
		return // a URL (tokenUrl etc.), not a credential; URL passwords are provider-scanned above
	}
	if strings.HasPrefix(value, "/") {
		return // a route path (passwordReset: '/auth/password-reset'), not a credential
	}
	if strings.ContainsAny(value, "[](){}*+?|\\") {
		return // regex/pattern literal, not a credential value
	}
	if strings.EqualFold(key, "credentials") &&
		(value == "include" || value == "same-origin" || value == "omit") {
		return // fetch() credentials mode enum, not a secret
	}
	if humanLabelValue(key, value) {
		return // i18n label / name restatement, not a credential
	}
	if uuidValueRe.MatchString(value) && !credentialExactKey(key) {
		// Public identifiers in UUID form (WebAuthn AAGUIDs like
		// GooglePasswordManager = "ea9b8d66-…", brand/platform IDs)
		// are not credentials. A UUID assigned to an exact
		// secret/password/token key still blocks below.
		return
	}
	if publicByDesign(key, value, lines, i) || constantNameValue(key, value, line) {
		return
	}
	sev, why := classifyAssignment(rel, line, value, generated)
	title := "Possible committed secret (hardcoded credential assignment)"
	remediation := "Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager."
	if sev == finding.SeverityInfo {
		title = "Credential assignment in " + why + " (downgraded, not blocking)"
		remediation = "No action required if this is genuinely a dummy/test value. If it is a real credential, rotate it and load it from the environment; provider-format keys block even in tests unless the value itself carries a dummy marker (1234/abcd) in test/fixture context."
	}
	s.addPath("PQH-SEC-001", sev, title, rel,
		fmt.Sprintf("%s:%d matches hardcoded credential assignment pattern (value redacted)", rel, i+1),
		remediation,
		"Microsoft SDL / Engineering Playbook: credential scanning")
}

// isSupabaseDemoJWT: the JWT payload issuer is supabase-demo — the
// documented public local-development keys. A real project JWT has a
// different issuer and stays critical.
func isSupabaseDemoJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	return json.Unmarshal(payload, &claims) == nil && claims.Iss == "supabase-demo"
}

// isPlaceholderToken: the matched token itself is a documented
// placeholder (AWS's AKIA…EXAMPLE documentation key, XXXX padding).
func isPlaceholderToken(token string) bool {
	upper := strings.ToUpper(token)
	return strings.Contains(upper, "EXAMPLE") || strings.Contains(upper, "XXXX") ||
		strings.Contains(upper, "PLACEHOLDER") || strings.Contains(upper, "CHANGEME")
}

// hasDummyMarker: the token value itself contains a dummy sequence
// marker ("1234" or "abcd", case-insensitive). Only these two —
// words like fake/dummy/sample are not markers, and a marker
// elsewhere on the line never counts (S1 bypass).
func hasDummyMarker(token string) bool {
	lower := strings.ToLower(token)
	return strings.Contains(lower, "1234") || strings.Contains(lower, "abcd")
}

// inShippingTree: dist/build/.next segments — built output that
// ships to users. Provider tokens there stay critical even with
// dummy markers and test-looking names.
func inShippingTree(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, seg := range parts[:len(parts)-1] {
		if seg == "dist" || seg == "build" || seg == ".next" {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	return host == "localhost" || host == "127.0.0.1" || host == "::1" ||
		strings.HasSuffix(host, ".localhost")
}

// urlHostLoopback parses a URL value properly; the old substring
// check ("@localhost" anywhere) was bypassable with
// postgres://u:p@localhost.evil.example/ or @localhost in a path.
func urlHostLoopback(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

func hasTokenBoundary(line string, loc []int) bool {
	// '=' is an assignment delimiter (KEY=sk_live_… in an env file),
	// not part of the token; base64 blobs are still excluded by the
	// run characters on the other side.
	isRun := func(b byte) bool {
		return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
			b == '+' || b == '/' || b == '_'
	}
	if loc[0] > 0 && isRun(line[loc[0]-1]) {
		return false
	}
	if loc[1] < len(line) && isRun(line[loc[1]]) {
		return false
	}
	return true
}

func hasKeyMaterial(lines []string, i int) bool {
	line := lines[i]
	if idx := privateKeyHeaderRe.FindStringIndex(line); idx != nil {
		rest := strings.TrimSpace(line[idx[1]:])
		rest = strings.TrimPrefix(rest, `\n`)
		if len(rest) >= 40 && base64LineRe.MatchString(rest) {
			return true
		}
	}
	for j := i + 1; j < len(lines) && j <= i+2; j++ {
		next := strings.TrimSpace(lines[j])
		if next == "" {
			continue
		}
		return len(next) >= 40 && base64LineRe.MatchString(next)
	}
	return false
}

func classifyAssignment(rel, line, value string, generated bool) (finding.Severity, string) {
	if dummyValue(value) || placeholderishValue(value) {
		return finding.SeverityInfo, "dummy/placeholder value"
	}
	if generated {
		return finding.SeverityInfo, "generated file"
	}
	if isDocsContext(rel) {
		return finding.SeverityInfo, "documentation"
	}
	if isDowngradeContext(rel) {
		return finding.SeverityInfo, "test/fixture/example context"
	}
	if isCIContext(rel) {
		return finding.SeverityInfo, "CI workflow context"
	}
	if isCommentLine(line) {
		return finding.SeverityInfo, "code comment/example"
	}
	return finding.SeverityCritical, ""
}

// dummyValue: documented denylist + structural tells, with length
// ceilings (S9): a 32-character "test-…" value is not dummy just
// because of its prefix.
func dummyValue(v string) bool {
	lower := strings.ToLower(v)
	exact := map[string]bool{
		"password": true, "passwd": true, "secret": true, "changeme": true,
		"letmein": true, "admin": true, "test": true, "testing": true,
		"example": true, "placeholder": true, "dummy": true, "fake": true,
		"sample": true, "localhost": true, "default": true, "none": true,
		"null": true, "undefined": true, "redacted": true,
	}
	if exact[lower] {
		return true
	}
	if strings.Contains(v, "...") {
		return true // "...token..." documentation placeholder
	}
	if len(v) <= 24 {
		for _, prefix := range []string{"your-", "your_", "example", "dummy", "fake-", "fake_", "sample-", "sample_", "test-", "test_", "changeme", "placeholder"} {
			if strings.HasPrefix(lower, prefix) {
				return true
			}
		}
	}
	if len(v) <= 32 {
		for _, word := range []string{"placeholder", "changeme", "dummy", "example.com"} {
			if strings.Contains(lower, word) {
				return true
			}
		}
	}
	unique := map[rune]bool{}
	digitsOnly := true
	for _, r := range v {
		unique[r] = true
		if r < '0' || r > '9' {
			digitsOnly = false
		}
	}
	if len(unique) <= 2 {
		return true
	}
	if digitsOnly {
		return true
	}
	if strings.Contains(lower, "123456") && len(v) <= 12 {
		return true
	}
	if passwordWordRe.MatchString(lower) {
		return true
	}
	if len(v) <= 20 && lettersOnlyRe.MatchString(v) &&
		(strings.Contains(lower, "password") || strings.Contains(lower, "passwd")) {
		return true
	}
	return false
}

var publicPrefixes = []string{"NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_"}

func hasPublicPrefix(upperKey string) bool {
	for _, prefix := range publicPrefixes {
		if strings.HasPrefix(upperKey, prefix) {
			return true
		}
	}
	return false
}

func publicByDesign(key, value string, lines []string, i int) bool {
	upperKey := strings.ToUpper(key)
	if strings.HasPrefix(value, "pk_live_") || strings.HasPrefix(value, "pk_test_") {
		return true
	}
	if strings.Contains(upperKey, "PUBLISHABLE") || strings.Contains(upperKey, "_ANON_") || strings.HasSuffix(upperKey, "_ANON_KEY") {
		return true
	}
	if hasPublicPrefix(upperKey) {
		return true
	}
	// Algolia search-only keys ship in browser/docs config, but the
	// exemption is tight (S9): algolia context nearby AND the
	// search-key shape (32 hex chars, as Excalidraw's docs key) or
	// an explicit "search" mention nearby.
	if strings.EqualFold(key, "apiKey") {
		algolia, search := false, false
		for j := i - 5; j <= i+2; j++ {
			if j < 0 || j >= len(lines) {
				continue
			}
			l := strings.ToLower(lines[j])
			if strings.Contains(l, "algolia") {
				algolia = true
			}
			if strings.Contains(l, "search") {
				search = true
			}
		}
		if algolia && (hex32Re.MatchString(value) || search) {
			return true
		}
	}
	return false
}

// constantNameValue: value is a name, not a secret — with a length
// ceiling (S9) so a long token cannot hide behind a name shape.
func constantNameValue(key, value, line string) bool {
	if len(value) > 40 {
		return false
	}
	if envNameValueRe.MatchString(value) {
		return true
	}
	if kebabNameRe.MatchString(value) {
		parts := strings.Split(value, "-")
		switch parts[len(parts)-1] {
		case "key", "token", "secret":
			return true
		}
	}
	if strings.Contains(strings.ToUpper(key), "PREFIX") && (strings.HasSuffix(value, "_") || strings.HasSuffix(value, "-")) {
		return true
	}
	if strings.HasPrefix(strings.TrimSpace(line), "type ") {
		return true
	}
	if len(value) >= 4 && lettersOnlyRe.MatchString(value) &&
		strings.Contains(strings.ToLower(key), strings.ToLower(value)) {
		return true
	}
	// Storage-key constant: LAST_FILE_TOKEN_KEY = "pbLastFileToken"
	// restates its own name as an identifier.
	if identValueRe.MatchString(value) && !strings.ContainsAny(value, "-_") &&
		strings.HasSuffix(strings.ToUpper(key), "_KEY") {
		lowerVal := strings.ToLower(value)
		for _, word := range []string{"token", "secret", "key", "password"} {
			if strings.Contains(lowerVal, word) && strings.Contains(strings.ToLower(key), word) {
				return true
			}
		}
	}
	// Identifier constants: *_TOKEN_IDENTIFIER / *_JOB_DEFINITION_ID
	// name a thing; the value is that name, not a credential.
	upperKey := strings.ToUpper(key)
	if (strings.HasSuffix(upperKey, "_IDENTIFIER") || strings.HasSuffix(upperKey, "_ID") ||
		strings.Contains(upperKey, "IDENTIFIER")) && dottedIdentRe.MatchString(value) {
		return true
	}
	lowerKey := strings.ToLower(key)
	for _, marker := range []string{"type", "name", "template", "method", "field", "kind", "middlewareid", "identifier"} {
		if strings.Contains(lowerKey, marker) && identValueRe.MatchString(value) {
			return true
		}
	}
	return false
}

func isTestContext(rel string) bool {
	base := filepath.Base(rel)
	if strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasSuffix(base, "_test.go") ||
		strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py") ||
		strings.HasSuffix(base, ".setup.ts") && strings.Contains(rel, "playwright") {
		return true
	}
	for _, seg := range strings.Split(rel, "/") {
		switch seg {
		case "test", "tests", "__tests__", "fixtures", "__fixtures__",
			"e2e", "playwright", "runtime-tests", "examples", "example",
			"testdata", "spec", "specs", "__mocks__":
			return true
		}
	}
	return false
}

func isCIContext(rel string) bool {
	return strings.HasPrefix(rel, ".github/workflows/") ||
		rel == ".gitlab-ci.yml" || rel == "bitbucket-pipelines.yml"
}

func isCommentLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*")
}

func isUnquotedConfigFile(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".yml", ".yaml", ".toml", ".ini", ".conf", ".properties":
		return true
	}
	return false
}

// isGeneratedFile: generated status downgrades assignments to info;
// it never suppresses provider/private-key findings (S2).
func isGeneratedFile(rel, content string) bool {
	base := filepath.Base(rel)
	switch base {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
		"go.sum", "Cargo.lock", "composer.lock", "poetry.lock":
		return true
	}
	for _, suffix := range []string{".min.js", ".min.css", ".map", ".snap"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	// Marker must be in the first lines (a header), not merely
	// mentioned later in the file (e.g. in a test for this rule).
	head := content
	lines := strings.SplitN(content, "\n", 6)
	if len(lines) > 5 {
		head = strings.Join(lines[:5], "\n")
	}
	lower := strings.ToLower(head)
	return strings.Contains(lower, "@generated") ||
		strings.Contains(lower, "code generated") && strings.Contains(lower, "do not edit") ||
		strings.Contains(lower, "auto-generated") || strings.Contains(lower, "autogenerated")
}

var dottedIdentRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z][A-Za-z0-9_-]*)*$`)

// placeholderishValue: a value that announces itself as a placeholder
// (replace-me / change-me / example / your-…, or the cafebabe /
// deadbeef hex placeholders). Such values are info at most, never
// critical — in IaC, assignments, and env files alike.
func placeholderishValue(v string) bool {
	lower := strings.ToLower(v)
	// example.com is a host, not a placeholder value: a real URL
	// password at db.example.com must stay critical.
	for _, host := range []string{"example.com", "example.org", "example.net"} {
		lower = strings.ReplaceAll(lower, host, "")
	}
	for _, marker := range []string{
		"replace-me", "replace_me", "change-me", "change_me",
		"example", "your-", "your_", "cafebabe", "deadbeef", "feedface",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func pathSegmentsLower(rel string) []string {
	return strings.Split(strings.ToLower(rel), "/")
}

// isDocsContext: documentation paths and markdown files. Assignment
// and URL-password findings there are info; provider-format keys and
// private keys in docs stay critical.
func isDocsContext(rel string) bool {
	lower := strings.ToLower(rel)
	if strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".mdx") ||
		strings.HasSuffix(lower, ".markdown") {
		return true
	}
	for _, seg := range pathSegmentsLower(rel) {
		if seg == "docs" || seg == "doc" || seg == "documentation" ||
			strings.HasPrefix(seg, "docs_") || strings.HasPrefix(seg, "docs-") ||
			strings.HasSuffix(seg, "-docs") {
			return true
		}
	}
	return false
}

// isDowngradeContext: test/testing/sample/example/integration/fixture
// paths (including .spec. files and .sample/.example/.template file
// suffixes). Credential assignments, URL passwords, test-certificate
// private keys, and service-role references there are info;
// provider-format keys stay critical everywhere except the
// narrow dummy-marker test/fixture downgrade in scanLineForSecrets.
func isDowngradeContext(rel string) bool {
	if isTestContext(rel) {
		return true
	}
	base := strings.ToLower(filepath.Base(rel))
	for _, suffix := range []string{".sample", ".example", ".template"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	for _, seg := range pathSegmentsLower(rel) {
		switch seg {
		case "testing", "sample", "samples", "integration", "integrations", "fixture":
			return true
		}
	}
	return false
}

// humanLabelValue: the assigned value is a human/i18n label or a
// restatement of the key's own name, not a credential — e.g.
// password: 'label.password', 'auth.password.label', a value with
// spaces, access_token: 'access_token', AUTH_TOKEN = 'auth.token',
// or a canonical-mapping value that restates its dotted key.
// Provider-format keys are scanned before this and never exempted.
var uuidValueRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// credentialExactKey: the key itself names a credential (ends in
// secret/password/token/api_key/credential), as opposed to merely
// containing the word (GooglePasswordManager, passwordResetUrl).
func credentialExactKey(key string) bool {
	k := strings.ToLower(key)
	for _, suf := range []string{"secret", "password", "passwd", "token", "api_key", "apikey", "api-key", "credential", "private_key", "privatekey"} {
		if k == suf || strings.HasSuffix(k, "_"+suf) || strings.HasSuffix(k, "-"+suf) || strings.HasSuffix(k, "."+suf) {
			return true
		}
	}
	return false
}

func humanLabelValue(key, value string) bool {
	if strings.Contains(value, " ") {
		return true
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "label.") || strings.HasPrefix(lower, "labels.") ||
		strings.Contains(lower, ".label.") || strings.HasSuffix(lower, ".label") {
		return true
	}
	if strings.Contains(value, ".") && dottedIdentRe.MatchString(value) {
		parts := strings.Split(lower, ".")
		switch parts[0] {
		case "label", "labels", "message", "messages", "i18n", "translation", "translations":
			return true
		}
		switch parts[len(parts)-1] {
		case "label", "title", "name", "placeholder", "hint", "description", "text", "message", "auth", "session", "cookie":
			return true
		}
	}
	// Value restates the key name (normalised): equal, or a
	// name-shaped substring of it. The reverse (key word inside a
	// longer value, e.g. password inside a real password) is NOT
	// exempt.
	if len(value) <= 64 && dottedIdentRe.MatchString(value) {
		norm := func(s string) string {
			var b strings.Builder
			for _, r := range strings.ToLower(s) {
				if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
					b.WriteRune(r)
				}
			}
			return b.String()
		}
		nv, nk := norm(value), norm(key)
		if len(nv) >= 8 && strings.Contains(nk, nv) {
			return true
		}
	}
	return false
}

// contentHasProviderSecret reports whether content contains a
// provider-format credential (the SEC-002 template guardrail).
// Assignment-shaped values do not count; provider formats do.
func contentHasProviderSecret(content string) bool {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		for _, p := range providerPatterns {
			for _, loc := range p.re.FindAllStringIndex(line, -1) {
				token := line[loc[0]:loc[1]]
				if !isPlaceholderToken(token) && hasTokenBoundary(line, loc) && !isSupabaseDemoJWT(token) {
					return true
				}
			}
		}
		if privateKeyHeaderRe.MatchString(line) && hasKeyMaterial(lines, i) {
			return true
		}
	}
	return gcpServiceAcctRe.MatchString(content) && strings.Contains(content, "private_key")
}

// scanLargeLockfile provider-scans a lockfile over the content cap by
// streaming fixed chunks with overlap, so a real key in a 1.17 MB
// package-lock.json still blocks and the file is not UNKNOWN.
// Returns false when the file cannot be read (caller reports
// UNKNOWN as before).
func (s *scanner) scanLargeLockfile(f fileInfo) bool {
	file, err := os.Open(filepath.Join(s.root, filepath.FromSlash(f.rel)))
	if err != nil {
		return false
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 64<<10)
	reported := map[string]bool{}
	var tail string
	buf := make([]byte, 64<<10)
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			text := tail + string(buf[:n])
			for _, p := range providerPatterns {
				for _, loc := range p.re.FindAllStringIndex(text, -1) {
					token := text[loc[0]:loc[1]]
					if isPlaceholderToken(token) || !hasTokenBoundary(text, loc) || reported[token] {
						continue
					}
					reported[token] = true
					s.addPath("PQH-SEC-001", finding.SeverityCritical,
						"Possible committed secret ("+p.name+")", f.rel,
						fmt.Sprintf("%s matches %s pattern in large lockfile (value redacted)", f.rel, p.name),
						"Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager.",
						"Microsoft SDL / Engineering Playbook: credential scanning")
				}
			}
			if privateKeyHeaderRe.MatchString(text) && !reported["private-key"] {
				if idx := privateKeyHeaderRe.FindStringIndex(text); idx != nil {
					rest := strings.TrimSpace(text[idx[1]:])
					if len(rest) >= 40 && base64LineRe.MatchString(strings.Fields(rest)[0]) {
						reported["private-key"] = true
						sev, title := finding.SeverityCritical, "Possible committed secret (private key block)"
						if isDowngradeContext(f.rel) {
							sev, title = finding.SeverityInfo, "Private key block in test/integration context (downgraded, not blocking)"
						}
						s.addPath("PQH-SEC-001", sev, title, f.rel,
							f.rel+" contains a private key block in large lockfile (value redacted)",
							"Remove the key, rotate it, and load it from a secret manager.",
							"Microsoft SDL / Engineering Playbook: credential scanning")
					}
				}
			}
			if len(text) > 512 {
				tail = text[len(text)-512:]
			} else {
				tail = text
			}
		}
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
	}
}

// countTodoMarkers counts TODO/FIXME/XXX/HACK word occurrences
// without regex allocations.
func countTodoMarkers(content string) int {
	count := 0
	for _, marker := range []string{"TODO", "FIXME", "XXX", "HACK"} {
		for idx := 0; ; {
			j := strings.Index(content[idx:], marker)
			if j < 0 {
				break
			}
			pos := idx + j
			beforeOK := pos == 0 || !isWordByte(content[pos-1])
			after := pos + len(marker)
			// A marker is TODO:/FIXME( style, not the word TODO in
			// prose or in this check's own title.
			afterOK := after < len(content) && (content[after] == ':' || content[after] == '(')
			if beforeOK && afterOK {
				count++
			}
			idx = pos + len(marker)
		}
	}
	return count
}

func isWordByte(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_'
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
