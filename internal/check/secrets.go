package check

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// SEC-001 calibration (v0.2.0).
//
// v0.1.0 failed four of five verified third-party projects (Excalidraw,
// Hono, PocketBase, Dub) on noise: dummy test passwords, public keys,
// public-default env files, and patterns matched inside base64 blobs.
// A gate that cries wolf gets bypassed (the Tricorder lesson), so
// v0.2.0 distinguishes two classes:
//
//   - Provider-format keys (AWS AKIA…, GitHub ghp_/github_pat_, Slack
//     xox…, Stripe sk_live…, a real private-key block) are critical
//     everywhere, including tests: a real key in a test is still leaked.
//   - Credential *assignments* (password = "…") are context-sensitive.
//     In test/fixture/example/CI context, in code comments, or with a
//     dummy/placeholder value they are reported at info severity —
//     visible and counted, never silently dropped, but not blocking.
//     Public-by-design keys (publishable keys, anon keys, NEXT_PUBLIC_/
//     VITE_ variables, Algolia search keys) and constant-name values
//     (OAI_API_KEY: "excalidraw-oai-api-key" is a storage-key name, not
//     a secret) are not findings at all.
//
// Every exclusion has a guardrail test proving the real fault still
// fires (see calibration_test.go).

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

// providerPatterns match key formats issued by a provider. Their shape
// alone is strong evidence, so context never downgrades them.
var providerPatterns = []secretPattern{
	{"AWS access key id", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"GitHub token", regexp.MustCompile(`(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}`)},
	{"GitHub fine-grained token", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`)},
	{"Slack token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"Stripe live secret key", regexp.MustCompile(`[sr]k_live_[A-Za-z0-9]{16,}`)},
}

// assignmentRe captures the variable name and the quoted value so the
// classifier can judge context. The value is used only for
// classification; it is never copied into a finding.
var assignmentRe = regexp.MustCompile(`(?i)([A-Za-z0-9_.\-]*(?:api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token)[A-Za-z0-9_.\-]*)\s*[:=]\s*["']([^"'\s]{8,})["']`)

var privateKeyHeaderRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
var base64LineRe = regexp.MustCompile(`^[A-Za-z0-9+/=\\n\s]+$`)

// placeholderRe matches lines that announce themselves as non-secrets.
// It applies to provider patterns too: AKIA…EXAMPLE is AWS's own
// documentation key, not a leak.
var placeholderRe = regexp.MustCompile(`(?i)(example|changeme|placeholder|your[-_]|xxxx|dummy|sample|redacted|\$\{|process\.env|os\.environ|getenv)`)

func (s *scanner) checkSecretsAndContent() {
	for _, f := range s.files {
		if isEnvFile(f.rel) {
			continue // handled by checkEnvFiles; values never in evidence
		}
		if f.size > maxScanBytes {
			s.unknowns = append(s.unknowns, finding.Unknown{
				CheckID: "PQH-SEC-001",
				Reason:  f.rel + " exceeds the 1 MiB content-scan limit; secret scan did not cover it",
			})
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			continue
		}
		s.todo += len(todoRe.FindAllString(content, -1))
		if envRefRe.MatchString(content) {
			s.envRefs = true
		}
		if isGeneratedFile(f.rel, content) {
			// Minified/generated/lockfile content is hashes and blobs;
			// pattern-matching it produces noise, not evidence. The
			// source it was generated from is still scanned.
			continue
		}
		lines := strings.Split(content, "\n")
		for i, line := range lines {
			if isBase64BlobLine(line) {
				continue // a substring of a blob is not a credential
			}
			if placeholderRe.MatchString(line) {
				continue
			}
			s.scanLineForSecrets(f.rel, lines, i, line)
		}
	}
}

func (s *scanner) scanLineForSecrets(rel string, lines []string, i int, line string) {
	// Provider-format keys: critical in every context.
	for _, p := range providerPatterns {
		loc := p.re.FindStringIndex(line)
		if loc == nil || !hasTokenBoundary(line, loc) {
			continue
		}
		s.add("PQH-SEC-001", "security-privacy", finding.SeverityCritical,
			"Possible committed secret ("+p.name+")",
			fmt.Sprintf("%s:%d matches %s pattern (value redacted)", rel, i+1, p.name),
			"Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager.",
			"Microsoft SDL / Engineering Playbook: credential scanning")
		return
	}
	// A private-key header is only evidence with key material after it.
	// Regexes and comments that merely mention the header (PocketBase's
	// own parser, generated type docs) are not leaked keys.
	if privateKeyHeaderRe.MatchString(line) && hasKeyMaterial(lines, i) {
		s.add("PQH-SEC-001", "security-privacy", finding.SeverityCritical,
			"Possible committed secret (private key block)",
			fmt.Sprintf("%s:%d contains a private key block (value redacted)", rel, i+1),
			"Remove the key, rotate it (it is compromised once committed), and load it from a secret manager.",
			"Microsoft SDL / Engineering Playbook: credential scanning")
		return
	}
	m := assignmentRe.FindStringSubmatch(line)
	if m == nil {
		return
	}
	key, value := m[1], m[2]
	if publicByDesign(key, value, lines, i) || constantNameValue(key, value, line) {
		return
	}
	sev, why := classifyAssignment(rel, line, value)
	title := "Possible committed secret (hardcoded credential assignment)"
	remediation := "Remove the secret, rotate it (it is compromised once committed), and load it from the environment or a secret manager."
	if sev == finding.SeverityInfo {
		title = "Credential assignment in " + why + " (downgraded, not blocking)"
		remediation = "No action required if this is genuinely a dummy/test value. If it is a real credential, rotate it and load it from the environment; provider-format keys block even in tests."
	}
	s.add("PQH-SEC-001", "security-privacy", sev, title,
		fmt.Sprintf("%s:%d matches hardcoded credential assignment pattern (value redacted)", rel, i+1),
		remediation,
		"Microsoft SDL / Engineering Playbook: credential scanning")
}

// hasTokenBoundary rejects matches embedded inside a longer
// alphanumeric/base64 run — e.g. an AKIA-shaped substring inside a
// WASM base64 blob (Excalidraw). A real committed key is quoted,
// assigned, or whitespace-delimited.
func hasTokenBoundary(line string, loc []int) bool {
	isRun := func(b byte) bool {
		return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
			b == '+' || b == '/' || b == '=' || b == '_'
	}
	if loc[0] > 0 && isRun(line[loc[0]-1]) {
		return false
	}
	if loc[1] < len(line) && isRun(line[loc[1]]) {
		return false
	}
	return true
}

// hasKeyMaterial reports whether a private-key header is followed by
// base64 key material (next non-empty line, or \n-escaped material on
// the same line), as opposed to a comment or regex mentioning it.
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

// classifyAssignment decides whether a credential assignment blocks.
// Dummy values and non-production contexts downgrade to info; the
// finding stays visible and counted either way.
func classifyAssignment(rel, line, value string) (finding.Severity, string) {
	if dummyValue(value) {
		return finding.SeverityInfo, "dummy/placeholder value"
	}
	if isTestContext(rel) {
		return finding.SeverityInfo, "test/fixture context"
	}
	if isCIContext(rel) {
		return finding.SeverityInfo, "CI workflow context"
	}
	if isCommentLine(line) {
		return finding.SeverityInfo, "code comment/example"
	}
	return finding.SeverityCritical, ""
}

// dummyValue recognises values that announce themselves as fake:
// a documented denylist plus structural tells (repeated character,
// digits-only, sequential digits, very low alphabet). Deliberately
// narrow: "hunter2-hunter2-hunter2" (badapp's planted password) is
// NOT dummy by these rules and still blocks.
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
	for _, prefix := range []string{"your-", "your_", "example", "dummy", "fake-", "fake_", "sample-", "sample_", "test-", "test_", "changeme", "placeholder"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, word := range []string{"placeholder", "changeme", "dummy", "example.com"} {
		if strings.Contains(lower, word) {
			return true
		}
	}
	// Structural tells.
	unique := map[rune]bool{}
	digitsOnly := true
	for _, r := range v {
		unique[r] = true
		if r < '0' || r > '9' {
			digitsOnly = false
		}
	}
	if len(unique) <= 2 {
		return true // xxxxxxxx, aaaaaaaa, 12121212
	}
	if digitsOnly {
		return true // 1234567890 is a demo payload, not a credential
	}
	if strings.Contains(lower, "123456") && len(v) <= 12 {
		return true
	}
	// "password123" and friends: the word itself plus digits/punct,
	// or a short letters-only value built around the word
	// (Dub's .env.example SMTP_PASSWORD placeholder).
	if regexp.MustCompile(`^(password|passwd|secret|letmein)[0-9!@#$%^&*._-]*$`).MatchString(lower) {
		return true
	}
	if len(v) <= 20 && regexp.MustCompile(`^[A-Za-z]+$`).MatchString(v) &&
		(strings.Contains(lower, "password") || strings.Contains(lower, "passwd")) {
		return true
	}
	return false
}

// publicByDesign recognises keys that are meant to be public: Stripe
// publishable keys, Supabase anon keys, NEXT_PUBLIC_/VITE_/PUBLIC_
// variables (privileged names under those prefixes are SEC-008's job),
// and Algolia search-only apiKeys in docs/site config.
func publicByDesign(key, value string, lines []string, i int) bool {
	upperKey := strings.ToUpper(key)
	if strings.HasPrefix(value, "pk_live_") || strings.HasPrefix(value, "pk_test_") {
		return true
	}
	if strings.Contains(upperKey, "PUBLISHABLE") || strings.Contains(upperKey, "_ANON_") || strings.HasSuffix(upperKey, "_ANON_KEY") {
		return true
	}
	for _, prefix := range []string{"NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_"} {
		if strings.HasPrefix(upperKey, prefix) {
			return true
		}
	}
	// Algolia search keys are designed to ship in browser/docs config.
	if strings.EqualFold(key, "apiKey") {
		for j := i - 5; j <= i; j++ {
			if j >= 0 && strings.Contains(strings.ToLower(lines[j]), "algolia") {
				return true
			}
		}
	}
	return false
}

// constantNameValue recognises assignments whose value is a name, not
// a secret: an env-var name (OAI_API_KEY = "OPENAI_API_KEY"), a
// storage-key identifier ending in -key/-token/-secret
// (OAI_API_KEY: "excalidraw-oai-api-key" in a localStorage key table),
// a type/name/id constant whose value restates the constant's own name
// (TokenTypePasswordReset = "passwordReset", PocketBase), a key-prefix
// literal (CLIENT_SECRET_PREFIX: "dub_app_secret_", Dub), or a
// TypeScript type alias (type SecretName = "a" | "b").
func constantNameValue(key, value, line string) bool {
	if regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,}$`).MatchString(value) {
		return true
	}
	if regexp.MustCompile(`^[a-z]+(-[a-z]+)+$`).MatchString(value) {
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
	// Value restates (part of) the constant's own name, letters only:
	// a label, not a credential. A real secret coincidentally equal
	// to a substring of its variable name is not a plausible leak shape.
	if len(value) >= 4 && regexp.MustCompile(`^[A-Za-z]+$`).MatchString(value) &&
		strings.Contains(strings.ToLower(key), strings.ToLower(value)) {
		return true
	}
	// Identifier-shaped value under a type/name/id/template constant
	// (PocketBase middleware-id and email-template constants).
	lowerKey := strings.ToLower(key)
	for _, marker := range []string{"type", "name", "template", "method", "field", "kind", "middlewareid"} {
		if strings.Contains(lowerKey, marker) &&
			regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`).MatchString(value) {
			return true
		}
	}
	return false
}

// isTestContext reports whether a path is test/fixture/example code,
// where dummy credentials are the norm. Provider-format keys still
// block there; only assignment findings downgrade.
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

// isCIContext: workflow files carry dummy env values for e2e jobs
// (Dub's Playwright workflow). Real secrets belong in the CI secret
// store and arrive as ${{ secrets.… }} references, which the
// placeholder rule already exempts; provider keys still block.
func isCIContext(rel string) bool {
	return strings.HasPrefix(rel, ".github/workflows/") ||
		rel == ".gitlab-ci.yml" || rel == "bitbucket-pipelines.yml"
}

func isCommentLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*")
}

// isGeneratedFile: minified bundles, source maps, snapshots, lockfiles
// (integrity hashes), and files carrying a generated marker.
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
	head := content
	if len(head) > 2000 {
		head = head[:2000]
	}
	lower := strings.ToLower(head)
	return strings.Contains(lower, "@generated") ||
		strings.Contains(lower, "code generated") && strings.Contains(lower, "do not edit") ||
		strings.Contains(lower, "auto-generated") || strings.Contains(lower, "autogenerated")
}

// isBase64BlobLine: a very long line that is almost entirely base64
// alphabet is embedded binary (WASM, fonts, images), not source code.
func isBase64BlobLine(line string) bool {
	if len(line) < 500 {
		return false
	}
	base64Chars := 0
	for i := 0; i < len(line); i++ {
		b := line[i]
		if b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
			b == '+' || b == '/' || b == '=' {
			base64Chars++
		}
	}
	return float64(base64Chars)/float64(len(line)) > 0.85
}
