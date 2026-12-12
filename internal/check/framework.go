package check

// Framework-aware heuristics (Phase 1, warn-first).
//
// PQH-SEC-009: mutation route performing a DB write with no
// recognizable auth guard in the file. This is a HEURISTIC, labelled
// as such in title and evidence, capped at medium until calibrated
// on real repos (Phase 5): auth may live in middleware/proxy files
// this scan cannot attribute, so it warns, never blocks public.
// Exclusions (public by design): webhook routes (covered by
// PQH-SEC-010), health endpoints, /public paths, auth callbacks
// (nextauth, /auth/callback), test/example trees.
//
// PQH-SEC-010: payment webhook handler parsing a request body with
// no signature verification. High: an unverified webhook lets anyone
// forge "payment succeeded" events.
//
// Both are line/regex heuristics over JS/TS + Python, stdlib only.
// Dynamic routing, decorators defined elsewhere, and guards applied
// at router-mount time in another file can evade or false-fire;
// evidence names the route and write so a human can adjudicate.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

var (
	nextRouteRe = regexp.MustCompile(`(?m)^\s*export\s+(?:async\s+function|const|function)\s+(POST|PUT|PATCH|DELETE)\b`)
	expressRe   = regexp.MustCompile(`\b(?:app|router|fastify|server)\.(post|put|patch|delete)\s*\(`)
	pyRouteRe   = regexp.MustCompile(`@(?:app|router|bp|blueprint|api)\.(post|put|patch|delete)\b`)
	pyMethodsRe = regexp.MustCompile(`@(?:app|router|bp|blueprint|api)\.route\s*\([^)]*methods\s*=\s*\[([^\]]*)\]`)
	pyMethodRe  = regexp.MustCompile(`(?i)["'](POST|PUT|PATCH|DELETE)["']`)

	dbWriteRe = regexp.MustCompile(`(?i)(prisma\.\w+\.(create|update|upsert|delete|createMany|updateMany|deleteMany)\b|db\.(insert|update|delete|execute|query)\b|supabase\.from\([^)]*\)\s*\.\s*(insert|update|upsert|delete)\b|\.(insert|upsert|updateOne|updateMany|deleteOne|deleteMany|findOneAndUpdate|findOneAndDelete)\s*\(|\.save\s*\(|session\.(add|commit|delete|merge)\b|db\.session\.(add|commit|delete)\b|execute\s*\(\s*["'` + "`" + `]?\s*(INSERT|UPDATE|DELETE)\b|\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|Model\.(create|update|destroy)\b|\.create\s*\()`)

	authGuardRe   = regexp.MustCompile(`(?i)(getServerSession|requireAuth|verifyToken|verifyJwt|verify_jwt|login_required|jwt_required|get_current_user|current_user|passport|authMiddleware|withAuth|checkAuth|isAuthenticated|ensureAuthenticated|requireLogin|authenticate|clerk|supabase\.auth\.getUser|auth\.getUser|decode_token|Depends\s*\([^)]*(user|auth|token)|\bauth\s*\()`)
	sessionWordRe = regexp.MustCompile(`(?i)\bsession\b`)

	webhookBodyRe = regexp.MustCompile(`(?i)(req\.body|request\.body|await\s+req\.(text|json)\s*\(|request\.json|request\.data|request\.get_json|payload\s*=|event\s*=\s*json|json\.loads\s*\(\s*request|req\.rawBody|rawBody)`)
	signatureRe   = regexp.MustCompile(`(?i)(constructEvent|validateWebhookSignature|validate_signature|verify_signature|verifyWebhook|verify_webhook|timingSafeEqual|compare_digest|hmac\.new|hmac\.verify|utility\.validate|webhooks\.construct)`)
	hmacRe        = regexp.MustCompile(`(?i)createHmac`)
)

func isFrameworkFile(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py":
		return true
	}
	return false
}

// publicByDesignPath: routes that are unauthenticated on purpose.
// Webhooks are excluded here because PQH-SEC-010 covers them with
// the right question (signature, not session).
func publicByDesignPath(rel string) bool {
	lower := "/" + strings.ToLower(rel)
	for _, marker := range []string{
		"webhook", "/health", "/public/", "/public.", "nextauth",
		"auth/callback", "/callback/", "callback/route",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isNextRouteFile(rel string) bool {
	base := filepath.Base(rel)
	if !strings.HasPrefix(base, "route.") {
		return false
	}
	return strings.Contains("/"+rel, "/app/api/") || strings.HasPrefix(rel, "app/api/")
}

// hasAuthGuard: recognizable guard in file. Bare "session" counts
// (task spec) except DB-session usage (session.add/commit/...),
// which is the write itself, not a guard.
func hasAuthGuard(content string) bool {
	if authGuardRe.MatchString(content) {
		return true
	}
	for _, loc := range sessionWordRe.FindAllStringIndex(content, -1) {
		rest := content[loc[1]:]
		if strings.HasPrefix(rest, ".add") || strings.HasPrefix(rest, ".commit") ||
			strings.HasPrefix(rest, ".delete") || strings.HasPrefix(rest, ".query") ||
			strings.HasPrefix(rest, ".rollback") || strings.HasPrefix(rest, ".merge") ||
			strings.HasPrefix(rest, ".flush") || strings.HasPrefix(rest, ".execute") {
			continue
		}
		return true
	}
	return false
}

func lineOf(content string, idx int) int {
	return strings.Count(content[:idx], "\n") + 1
}

// mutationRoute returns (method, byte index) of the first mutation
// route declaration, or ("", -1).
func mutationRoute(rel, content string) (string, int) {
	if isNextRouteFile(rel) {
		if m := nextRouteRe.FindStringSubmatchIndex(content); m != nil {
			return content[m[2]:m[3]], m[0]
		}
	}
	if m := expressRe.FindStringSubmatchIndex(content); m != nil {
		return strings.ToUpper(content[m[2]:m[3]]), m[0]
	}
	if m := pyRouteRe.FindStringSubmatchIndex(content); m != nil {
		return strings.ToUpper(content[m[2]:m[3]]), m[0]
	}
	if m := pyMethodsRe.FindStringSubmatchIndex(content); m != nil {
		methods := content[m[2]:m[3]]
		if mm := pyMethodRe.FindStringSubmatch(methods); mm != nil {
			return strings.ToUpper(mm[1]), m[0]
		}
	}
	return "", -1
}

func (s *scanner) checkFrameworkRoutes() {
	for _, f := range s.files {
		if !isFrameworkFile(f.rel) || isTestContext(f.rel) {
			continue
		}
		content, ok := s.read(f.rel)
		if !ok {
			continue // unreadable already UNKNOWN via secret scan
		}
		lower := strings.ToLower(content)
		s.checkWebhookSignature(f.rel, content, lower)
		if publicByDesignPath(f.rel) {
			continue
		}
		method, idx := mutationRoute(f.rel, content)
		if method == "" {
			continue
		}
		write := dbWriteRe.FindStringIndex(content)
		if write == nil {
			continue
		}
		if hasAuthGuard(content) {
			continue
		}
		s.addPath("PQH-SEC-009", finding.SeverityMedium,
			"Heuristic: mutation route writes to DB with no recognizable auth guard",
			f.rel,
			fmt.Sprintf("%s:%d declares a %s mutation route and %s:%d performs a database write, with no auth/session/middleware guard recognized in the file (heuristic, warn-first: auth in separate middleware will false-fire — verify before acting)",
				f.rel, lineOf(content, idx), method, f.rel, lineOf(content, write[0])),
			"Add an auth/session check (or auth middleware) before the write and verify the caller owns the resource being mutated. If auth is enforced in middleware this scan cannot see, suppress with reason+owner+expiry naming that middleware.",
			"OWASP API Security (paraphrased): broken object-level/function-level authorization; Microsoft SDL: authorization on every mutation")
	}
}

func (s *scanner) checkWebhookSignature(rel, content, lower string) {
	isWebhook := strings.Contains(strings.ToLower(rel), "webhook") || strings.Contains(lower, "webhook")
	haystack := lower + " " + strings.ToLower(rel)
	payment := strings.Contains(haystack, "stripe") || strings.Contains(haystack, "razorpay") ||
		strings.Contains(haystack, "payment") || strings.Contains(haystack, "billing") ||
		strings.Contains(haystack, "checkout")
	if !isWebhook || !payment {
		return
	}
	body := webhookBodyRe.FindStringIndex(content)
	if body == nil {
		return
	}
	if signatureRe.MatchString(content) {
		return
	}
	// createHmac alone is not verification; with a constant-time
	// compare it is (timingSafeEqual covered above).
	_ = hmacRe
	s.addPath("PQH-SEC-010", finding.SeverityHigh,
		"Heuristic: payment webhook handler parses body without signature verification",
		rel,
		fmt.Sprintf("%s:%d is a payment webhook handler parsing the request body with no signature verification recognized (constructEvent / validateWebhookSignature / HMAC + constant-time compare) — heuristic, verify before acting",
			rel, lineOf(content, body[0])),
		"Verify the provider signature over the raw body before trusting any field (Stripe constructEvent, Razorpay validateWebhookSignature, or HMAC with timingSafeEqual/compare_digest), and reject on mismatch.",
		"Stripe/Razorpay webhook documentation (paraphrased): verify signatures before processing events; OWASP: webhook authenticity")
}
