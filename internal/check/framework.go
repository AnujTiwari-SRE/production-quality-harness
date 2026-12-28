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
	expressRe   = regexp.MustCompile("\\b(?:app|router|fastify|server)\\.(post|put|patch|delete)\\s*\\(\\s*[\"'`]")
	pyRouteRe   = regexp.MustCompile(`@(?:app|router|bp|blueprint|api)\.(post|put|patch|delete)\b`)
	pyMethodsRe = regexp.MustCompile(`@(?:app|router|bp|blueprint|api)\.route\s*\([^)]*methods\s*=\s*\[([^\]]*)\]`)
	pyMethodRe  = regexp.MustCompile(`(?i)["'](POST|PUT|PATCH|DELETE)["']`)

	dbWriteRe = regexp.MustCompile(`(?i)(prisma\.\w+\.(create|update|upsert|delete|createMany|updateMany|deleteMany)\b|db\.(insert|update|delete|execute|query)\b|supabase\.from\([^)]*\)\s*\.\s*(insert|update|upsert|delete)\b|\.(insert|upsert|updateOne|updateMany|deleteOne|deleteMany|findOneAndUpdate|findOneAndDelete)\s*\(|\.save\s*\(|session\.(add|commit|delete|merge)\b|db\.session\.(add|commit|delete)\b|execute\s*\(\s*["'` + "`" + `]?\s*(INSERT|UPDATE|DELETE)\b|\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|Model\.(create|update|destroy)\b|\.create\s*\()`)

	// Recognized guards include wrapper HOFs (withWorkspace/
	// withSession/withAuth…), request parsers that enforce auth
	// options (parseRequest), session/user getters, and password/
	// TOTP/token verification helpers — the shapes real apps
	// (Dub, Umami) actually use. Bare verify* is not enough:
	// verifyDomain/verifyFolderAccess are not auth guards.
	authGuardRe = regexp.MustCompile(`(?i)(getServerSession|requireAuth|requireUser|verifyToken|verifyJwt|verify_jwt|verifyTotp|verifyBackupCode|verifyUnsubscribeToken|verifySession|verifyAuth|verifyUser|verifyPassword|verifyOtp|verifySignature|login_required|jwt_required|get_current_user|getCurrentUser|current_user|passport|authMiddleware|withAuth|withSession|withWorkspace|withAdmin|withPermission|withRole|withGuard|withProtected|withLogin|withApiKey|checkAuth|checkPassword|isAuthenticated|ensureAuthenticated|requireLogin|authenticate|clerk|supabase\.auth\.getUser|auth\.getUser|\bgetUser\s*\(|\bgetSession\s*\(|\bparseRequest\s*\(|decode_token|Depends\s*\([^)]*(user|auth|token)|\bauth\s*\()`)
	// export const POST = withX(…) wrapper exports, where X names an
	// auth/session/workspace/permission wrapper (withCors/withAxiom
	// logging wrappers do not count).
	wrapperExportRe = regexp.MustCompile(`(?m)^\s*export\s+const\s+(?:POST|PUT|PATCH|DELETE)\s*=\s*with\w*(?:Auth|Session|Workspace|User|Admin|Permission|Role|Guard|Protected|Login|ApiKey|Token)\w*\s*\(`)
	sessionWordRe   = regexp.MustCompile(`(?i)\bsession\b`)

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

// stripStringLiterals blanks the contents of ', ", and ` string
// literals (preserving length and newlines), so a guard or signature
// name that only appears inside a string — const hint = "requireAuth"
// — cannot clear SEC-009/SEC-010. Route/write/body detection keeps
// the original text (execute("INSERT ...") needs its string).
func stripStringLiterals(content string) string {
	out := []byte(content)
	i := 0
	for i < len(content) {
		c := content[i]
		if c != '"' && c != '\'' && c != '`' {
			i++
			continue
		}
		j := i + 1
		for j < len(content) {
			if content[j] == '\\' {
				j += 2
				continue
			}
			if content[j] == c {
				j++
				break
			}
			if content[j] == '\n' && c != '`' {
				break
			}
			j++
		}
		if j > len(content) {
			j = len(content)
		}
		for k := i + 1; k < j-1 && k < len(out); k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
		i = j
	}
	return string(out)
}

// hasAuthGuard: recognizable guard in file, outside string literals.
// Bare "session" counts (task spec) except DB-session usage
// (session.add/commit/...), which is the write itself, not a guard.
func hasAuthGuard(content string) bool {
	content = stripStringLiterals(content)
	if authGuardRe.MatchString(content) || wrapperExportRe.MatchString(content) {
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

// stripComments removes //, /* */, and (for Python) # comments while
// respecting string literals, so JSDoc examples in library internals
// (Hono's src/request.ts documents app.post(...) in comments) and
// commented-out guards/writes never count as routes, writes, or
// signature verification.
func stripComments(rel, content string) string {
	py := strings.HasSuffix(strings.ToLower(rel), ".py")
	var b strings.Builder
	b.Grow(len(content))
	i := 0
	for i < len(content) {
		c := content[i]
		switch {
		case c == '"' || c == '\'' || c == '`':
			// Copy the string literal verbatim.
			j := i + 1
			for j < len(content) {
				if content[j] == '\\' {
					j += 2
					continue
				}
				if content[j] == c {
					j++
					break
				}
				if content[j] == '\n' && c != '`' {
					break
				}
				j++
			}
			if j > len(content) {
				j = len(content)
			}
			b.WriteString(content[i:j])
			i = j
		case !py && c == '/' && i+1 < len(content) && content[i+1] == '/':
			for i < len(content) && content[i] != '\n' {
				i++
			}
		case !py && c == '/' && i+1 < len(content) && content[i+1] == '*':
			i += 2
			for i+1 < len(content) && !(content[i] == '*' && content[i+1] == '/') {
				if content[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			i += 2
			if i > len(content) {
				i = len(content)
			}
		case py && c == '#':
			for i < len(content) && content[i] != '\n' {
				i++
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// routeIshPath: app/api, routes/, api/, controllers/, handlers/,
// endpoints/, blueprints/, or a server/main/app/index/routes entry
// file. Plain library internals (src/request.ts class methods) are
// not routes even when their docs show registration examples.
func routeIshPath(rel string) bool {
	if isNextRouteFile(rel) {
		return true
	}
	for _, seg := range pathSegmentsLower(rel) {
		switch seg {
		case "routes", "api", "controllers", "handlers", "endpoints", "blueprints":
			return true
		}
	}
	base := strings.ToLower(filepath.Base(rel))
	name := strings.TrimSuffix(base, filepath.Ext(base))
	switch name {
	case "server", "main", "app", "index", "routes", "router", "handlers", "views", "api":
		return true
	}
	return strings.Contains(name, "route")
}

// firstDBWrite finds the first database-write match, skipping
// Object.create (library internals, not a DB write).
func firstDBWrite(content string) []int {
	for _, loc := range dbWriteRe.FindAllStringIndex(content, -1) {
		start := loc[0] - len("Object")
		if start >= 0 && content[start:loc[0]] == "Object" {
			continue
		}
		return loc
	}
	return nil
}

// mutationRoute returns (method, byte index) of the first mutation
// route declaration, or ("", -1).
func mutationRoute(rel, content string) (string, int) {
	if isNextRouteFile(rel) {
		if m := nextRouteRe.FindStringSubmatchIndex(content); m != nil {
			return content[m[2]:m[3]], m[0]
		}
	}
	if !routeIshPath(rel) {
		return "", -1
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
		content = stripComments(f.rel, content)
		lower := strings.ToLower(content)
		s.checkWebhookSignature(f.rel, content, lower)
		if publicByDesignPath(f.rel) {
			continue
		}
		method, idx := mutationRoute(f.rel, content)
		if method == "" {
			continue
		}
		write := firstDBWrite(content)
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

// checkWebhookSignature (SEC-010 calibration): only payment
// webhooks, only in route-handler entry files. The path/name must
// name a payment provider/flow (stripe, razorpay, payment,
// checkout, billing, paddle, lemon…); lib/ helpers, scripts/, and
// process/transform helper modules are not handlers, and
// non-payment webhooks (hubspot, plain callbacks) are out of scope.
func (s *scanner) checkWebhookSignature(rel, content, lower string) {
	lowerRel := strings.ToLower(rel)
	payment := false
	for _, marker := range []string{"stripe", "razorpay", "payment", "checkout", "billing", "paddle", "lemon"} {
		if strings.Contains(lowerRel, marker) {
			payment = true
		}
	}
	isWebhook := strings.Contains(lowerRel, "webhook") || strings.Contains(lower, "webhook")
	if !isWebhook || !payment || !isWebhookHandlerEntry(rel, content) {
		return
	}
	body := webhookBodyRe.FindStringIndex(content)
	if body == nil {
		return
	}
	// Signature verification must be code, not a string literal
	// naming constructEvent.
	if signatureRe.MatchString(stripStringLiterals(content)) {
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

// isWebhookHandlerEntry: a Next.js route.* handler, an
// Express/Fastify/Python route registration, or a webhook-named
// module exporting a handler. Helper modules that a handler calls
// (checkout-session-completed.ts, transform.ts) are not entries —
// signature verification belongs in, and is checked in, the entry.
func isWebhookHandlerEntry(rel, content string) bool {
	for _, seg := range pathSegmentsLower(rel) {
		if seg == "lib" || seg == "scripts" || seg == "script" {
			return false
		}
	}
	base := strings.ToLower(filepath.Base(rel))
	if strings.HasPrefix(base, "route.") {
		return true
	}
	if expressRe.MatchString(content) || pyRouteRe.MatchString(content) || pyMethodsRe.MatchString(content) {
		return true
	}
	if strings.Contains(base, "webhook") &&
		(regexp.MustCompile(`(?m)^\s*export\s+(?:async\s+function|const|function|default)\s+(?:POST|handler|default)\b`).MatchString(content) ||
			strings.Contains(content, "exports.handler")) {
		return true
	}
	return false
}
