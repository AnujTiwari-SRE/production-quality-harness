package check

import (
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// Calibration round 2 (17 real repos): every false-positive class
// proves both directions — the benign pattern no longer blocks, and
// the real fault still fires at full severity. Provider-format keys
// and private keys stay critical everywhere except the one explicit
// exception: a test-certificate private key in integration/test
// paths is info. Secret-shaped strings are assembled at runtime.

func TestCal2LogicVersionBumped(t *testing.T) {
	if LogicVersion != "10" {
		t.Errorf("LogicVersion = %s, want 10 (detection behaviour changed)", LogicVersion)
	}
	if CatalogueHash() == "" {
		t.Error("catalogue hash must be stamped")
	}
}

func TestCal2LockfileBySizeNotContent(t *testing.T) {
	// Documenso: 1.17 MB root package-lock.json, 17 nested manifests
	// all flagged REL-001 because the lockfile exceeded the content
	// cap. Existence/size from the walk fixes it; the large lockfile
	// is provider-scanned by streaming, not UNKNOWN.
	bigLock := strings.Repeat("{\"resolved\":\"https://registry.example.invalid/pkg.tgz\"}\n", 30000) // >1 MiB
	report := runSeed(t, map[string]string{
		"package.json":              `{"name":"root","scripts":{"test":"node --test"}}`,
		"apps/web/package.json":     `{"name":"web","scripts":{"test":"node --test"}}`,
		"packages/lib/package.json": `{"name":"lib","scripts":{"test":"node --test"}}`,
		"package-lock.json":         bigLock,
	}, finding.ProfilePaid)
	if len(severities(report, "PQH-REL-001")) > 0 {
		t.Errorf("large root lockfile must satisfy nested manifests; got %+v", report.Findings)
	}
	for _, u := range report.Unknowns {
		if strings.Contains(u.Reason, "package-lock.json") {
			t.Errorf("large lockfile must not be UNKNOWN: %s", u.Reason)
		}
	}
	// Guardrail: a provider key inside the large lockfile still blocks.
	awsKey := "AKIA" + "ZZZZ1111YYYY2222"
	report = runSeed(t, map[string]string{
		"package.json":      `{"name":"root","scripts":{"test":"node --test"}}`,
		"package-lock.json": bigLock + "\"k\":\"" + awsKey + "\"\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Error("provider key in large lockfile must stay critical")
	}
	// Guardrails: empty / "{}" lockfiles do not count.
	for name, lock := range map[string]string{"empty": "", "empty object": "{}"} {
		report = runSeed(t, map[string]string{
			"package.json":      `{"name":"x","scripts":{"test":"node --test"}}`,
			"package-lock.json": lock,
		}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-REL-001", finding.SeverityHigh) {
			t.Errorf("%s lockfile must still fire REL-001 high", name)
		}
	}
}

func TestCal2SecretAssignmentDocsTestAndLabels(t *testing.T) {
	assign := "const password = \"correct-horse-battery\";\n"
	urlSecret := "const url = \"postgres://app:" + "s3cr3tpass99" + "@db.internal/app\";\n"
	benign := map[string]map[string]string{
		"docs md":        {"docs/guide.md": "# Guide\n\n```js\n" + assign + "```\n"},
		"mdx page":       {"content/auth.mdx": assign},
		"docs_src":       {"docs_src/security/tutorial.py": "password = \"correct-horse-battery\"\n"},
		"sample path":    {"sample/config.ts": assign},
		"integration":    {"integration/auth.ts": assign},
		"spec url":       {"packages/common/test/logger.service.spec.ts": urlSecret},
		"env.sample url": {"podman/env.sample": "DATABASE_URL=postgres://app:" + "s3cr3tpass99" + "@db.internal/app\n"},
		"i18n labels": {"src/components/messages.ts": "export const m = {\n" +
			"  password: 'label.password',\n" +
			"  changePassword: 'label.change-password',\n" +
			"  apiKeys: 'label.api-keys',\n" +
			"  passwordHint: 'auth.password.label',\n};\n"},
		"human label": {"src/form.ts": "export const f = { password: 'Enter your password here' };\n"},
		"key restated": {"src/constants.ts": "export const c = { access_token: 'access_token' };\n" +
			"export const AUTH_TOKEN = 'auth.token';\n" +
			"export const SESSION_TOKEN = 'myapp.auth';\n"},
		"canonical mapping": {"scripts/canonical-mapping.yaml": "auth.sign_in.reset_password_for_email: auth.sign_in.reset_password\n"},
		"identifier constants": {"packages/lib/constants.ts": "export const USER_TOKEN_IDENTIFIER = 'confirm-email-token';\n" +
			"export const SEND_PASSWORD_RESET_JOB_DEFINITION_ID = 'send.password.reset';\n"},
	}
	for name, files := range benign {
		t.Run("benign/"+name, func(t *testing.T) {
			report := runSeed(t, files, finding.ProfilePaid)
			if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
				t.Errorf("%s must not be critical; got %+v", name, report.Findings)
			}
		})
	}
	if !humanLabelValue("password", "Enter your password") {
		t.Error("value with spaces is a human label")
	}
	if humanLabelValue("password", "correct-horse-battery") {
		t.Error("real password shape must not classify as a label")
	}
	// Docs/test assignments stay visible at info.
	report := runSeed(t, map[string]string{"docs/guide.md": assign}, finding.ProfilePaid)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityInfo) {
		t.Error("docs assignment should be info, not silent")
	}
	// Guardrails: provider keys and private keys stay critical in
	// docs and tests; production assignment/URL stay critical.
	awsKey := "AKIA" + "ZZZZ1111YYYY2222"
	material := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", 2)
	privKey := "-----BEGIN PRIVATE KEY-----\n" + material + "\n-----END PRIVATE KEY-----\n"
	guardrails := map[string]map[string]string{
		"provider in docs":        {"docs/guide.md": "const k = \"" + awsKey + "\";\n"},
		"provider in integration": {"integration/auth.test.ts": "const k = \"" + awsKey + "\";\n"},
		"private key in docs":     {"docs/key.pem": privKey},
		"private key in src":      {"src/key.pem": privKey},
		"assignment in src":       {"src/auth.ts": assign},
		"url password in src":     {"src/config.ts": urlSecret},
	}
	for name, files := range guardrails {
		t.Run("guardrail/"+name, func(t *testing.T) {
			report := runSeed(t, files, finding.ProfilePublic)
			if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) || report.Verdict != finding.VerdictFail {
				t.Errorf("%s must stay critical/FAIL; got %s %+v", name, report.Verdict, report.Findings)
			}
		})
	}
	// The one explicit exception: test-certificate private key in
	// integration/test paths is info.
	report = runSeed(t, map[string]string{
		"integration/microservices/src/tcp-tls/privkey.pem": privKey,
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) ||
		!hasSeverity(report, "PQH-SEC-001", finding.SeverityInfo) {
		t.Errorf("integration test-cert private key should be info only; got %+v", report.Findings)
	}
}

func TestCal2EnvTemplateAndTestFiles(t *testing.T) {
	for _, name := range []string{".env.example", ".env.sample", ".env.template", ".env.test"} {
		report := runSeed(t, map[string]string{
			name: "API_SECRET=" + "s3cr3t-value-9f8e7d6c\nDATABASE_URL=postgres://app:" + "s3cr3tpass99" + "@db.internal/app\n",
		}, finding.ProfilePaid)
		if hasSeverity(report, "PQH-SEC-002", finding.SeverityCritical) {
			t.Errorf("%s secret-like values must be info, not critical; got %+v", name, report.Findings)
		}
		if !hasSeverity(report, "PQH-SEC-002", finding.SeverityInfo) {
			t.Errorf("%s secret-like values should stay visible at info", name)
		}
	}
	// Guardrail: provider-format key in a template/test file blocks.
	stripe := "sk_live_" + "1234567890abcdefghij"
	for _, name := range []string{".env.example", ".env.test"} {
		report := runSeed(t, map[string]string{
			name: "STRIPE_SECRET_KEY=" + stripe + "\n",
		}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-SEC-002", finding.SeverityCritical) || report.Verdict != finding.VerdictFail {
			t.Errorf("provider key in %s must stay critical/FAIL; got %s %+v", name, report.Verdict, report.Findings)
		}
	}
}

func TestCal2PrivilegedKeyReferencePaths(t *testing.T) {
	serviceRole := "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n"
	// Public-by-design NEXT_PUBLIC_ names: no finding at all.
	report := runSeed(t, map[string]string{
		"src/components/signup.tsx": "const siteKey = env('NEXT_PUBLIC_TURNSTILE_SITE_KEY');\n" +
			"const terms = NEXT_PUBLIC_TERMS_OF_SERVICE_URL();\n" +
			"const mail = env('NEXT_PUBLIC_SUPPORT_EMAIL');\n" +
			"const apiKey = env('NEXT_PUBLIC_API_KEY');\n" +
			"const flag = env('NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP');\n" +
			"const expiry = env('NEXT_PUBLIC_TOKEN_EXPIRY');\n",
		"packages/tsconfig/process-env.d.ts": "interface Env { NEXT_PUBLIC_API_SECRET?: string; SUPABASE_SERVICE_ROLE_KEY?: string }\n",
	}, finding.ProfilePaid)
	if len(severities(report, "PQH-SEC-008")) > 0 {
		t.Errorf("public NEXT_PUBLIC_ names and .d.ts must not fire SEC-008; got %+v", report.Findings)
	}
	infoPaths := []string{
		"utils/supabase/admin.ts", "lib/admin.ts", "src/lib/types.ts",
		"packages/core/auth-js/src/GoTrueAdminApi.ts",
		"packages/core/auth-js/test/clients.ts", "app/api/admin/route.ts",
	}
	for _, path := range infoPaths {
		report = runSeed(t, map[string]string{path: serviceRole}, finding.ProfilePaid)
		if hasSeverity(report, "PQH-SEC-008", finding.SeverityCritical) ||
			!hasSeverity(report, "PQH-SEC-008", finding.SeverityInfo) {
			t.Errorf("service-role in %s should be info only; got %+v", path, report.Findings)
		}
	}
	criticalPaths := []string{
		"src/components/Admin.tsx", "components/Admin.ts", "pages/admin.tsx",
		"app/admin/page.tsx", "public/admin.js", "src/admin.tsx",
	}
	for _, path := range criticalPaths {
		report = runSeed(t, map[string]string{path: serviceRole}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-SEC-008", finding.SeverityCritical) {
			t.Errorf("service-role in client path %s must stay critical; got %+v", path, report.Findings)
		}
	}
	// Privileged NEXT_PUBLIC_ name is critical even in lib/.
	report = runSeed(t, map[string]string{
		"lib/constants.ts": "export const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-008", finding.SeverityCritical) {
		t.Error("NEXT_PUBLIC_ service-role name must stay critical")
	}
	report = runSeed(t, map[string]string{
		"src/config.ts": "export const k = process.env.NEXT_PUBLIC_API_SECRET;\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-008", finding.SeverityCritical) {
		t.Error("NEXT_PUBLIC_ secret name must stay critical")
	}
}

func TestCal2MutationRouteGuards(t *testing.T) {
	write := "await prisma.item.create({ data: {} });\n"
	good := map[string]map[string]string{
		"withWorkspace wrapper": {"app/api/items/route.ts": "export const POST = withWorkspace(async (req) => {\n" + write + "});\n"},
		"withSession wrapper":   {"app/api/items/route.ts": "export const POST = withSession(async (req) => {\n" + write + "});\n"},
		"withAuth wrapper":      {"app/api/items/route.ts": "export const POST = withAuth(async (req) => {\n" + write + "});\n"},
		"parseRequest":          {"app/api/items/route.ts": "export async function POST(req) {\n  const { user } = await parseRequest(req, schema);\n" + write + "}\n"},
		"getUser":               {"app/api/items/route.ts": "export async function POST(req) {\n  const user = await getUser(req);\n" + write + "}\n"},
		"getSession":            {"app/api/items/route.ts": "export async function POST(req) {\n  const session = await getSession(req);\n" + write + "}\n"},
		"getCurrentUser":        {"app/api/items/route.ts": "export async function POST(req) {\n  const user = await getCurrentUser(req);\n" + write + "}\n"},
		"checkPassword":         {"app/api/2fa/route.ts": "export async function POST(req) {\n  await checkPassword(user, password);\n" + write + "}\n"},
		"verifyTotp":            {"app/api/2fa/route.ts": "export async function POST(req) {\n  await verifyTotp(user, code);\n" + write + "}\n"},
		"requireUser":           {"app/api/items/route.ts": "export async function POST(req) {\n  const user = await requireUser(req);\n" + write + "}\n"},
		"library internals": {"src/request.ts": "export class HonoRequest {\n" +
			"  /**\n   * app.post('/', async (c) => { await prisma.item.create({}); })\n   */\n" +
			"  parse() { return Object.create(null); }\n}\n"},
		"library class method": {"src/service.ts": "export class ItemService {\n  async post() {\n" + write + "  }\n}\n"},
	}
	for name, files := range good {
		t.Run("quiet/"+name, func(t *testing.T) {
			if report := runSeed(t, files, finding.ProfilePaid); findingIDs(report)["PQH-SEC-009"] {
				t.Errorf("%s must not fire SEC-009; got %+v", name, report.Findings)
			}
		})
	}
	bad := map[string]map[string]string{
		"unguarded next route": {"app/api/items/route.ts": "export async function POST(req) {\n" + write + "}\n"},
		"cors wrapper only":    {"app/api/items/route.ts": "export const POST = withCorsHeaders(async (req) => {\n" + write + "});\n"},
		"verify domain only":   {"app/api/items/route.ts": "export async function POST(req) {\n  await verifyDomainAccess(req);\n" + write + "}\n"},
		"unguarded express":    {"src/server.js": "app.post('/items', async (req, res) => {\n  await db.insert('items', req.body);\n});\n"},
	}
	for name, files := range bad {
		t.Run("fires/"+name, func(t *testing.T) {
			report := runSeed(t, files, finding.ProfilePaid)
			if !hasSeverity(report, "PQH-SEC-009", finding.SeverityMedium) {
				t.Errorf("%s must still fire SEC-009 medium; got %+v", name, report.Findings)
			}
		})
	}
}

func TestCal2PaymentWebhookScope(t *testing.T) {
	body := "export async function POST(req) {\n  const event = await req.json();\n  await markPaid(event);\n}\n"
	bad := map[string]map[string]string{
		"stripe route":   {"app/api/stripe/webhook/route.ts": body},
		"razorpay route": {"app/api/razorpay/webhook/route.ts": body},
		"express entry":  {"src/payment-webhook.js": "app.post('/payment/webhook', async (req, res) => {\n  const event = req.body;\n});\n"},
	}
	for name, files := range bad {
		t.Run("fires/"+name, func(t *testing.T) {
			report := runSeed(t, files, finding.ProfilePaid)
			if !hasSeverity(report, "PQH-SEC-010", finding.SeverityHigh) {
				t.Errorf("%s must still fire SEC-010 high; got %+v", name, report.Findings)
			}
		})
	}
	good := map[string]map[string]string{
		"hubspot webhook":      {"app/api/hubspot/webhook/process/route.ts": "// payment webhook\n" + body},
		"plain callback":       {"app/api/callback/plain/workspace/route.ts": "// payment webhook\n" + body},
		"lib transform":        {"lib/webhook/transform.ts": "// stripe webhook\nexport function transform(req) {\n  const payload = req.body;\n  return payload;\n}\n"},
		"script":               {"scripts/simulate-stripe-webhook.ts": "// stripe webhook\nconst payload = req.body;\n"},
		"process helper":       {"app/api/stripe/integration/webhook/checkout-session-completed.ts": "export async function checkoutSessionCompleted(event) {\n  const payload = event.data;\n  return payload;\n}\n"},
		"transform helper":     {"app/api/stripe/webhook/process/transform.ts": "export function transform(event) {\n  const payload = event.data;\n  return payload;\n}\n"},
		"billing route":        {"app/api/workspaces/billing/payment-methods/route.ts": body},
		"verified stripe":      {"app/api/stripe/webhook/route.ts": "export async function POST(req) {\n  const text = await req.text();\n  const event = stripe.webhooks.constructEvent(text, sig, secret);\n}\n"},
		"signature in comment": {"app/api/stripe/webhook/route.ts": "// constructEvent verifies this\n" + body},
	}
	for name, files := range good {
		t.Run("quiet/"+name, func(t *testing.T) {
			report := runSeed(t, files, finding.ProfilePaid)
			fires := hasSeverity(report, "PQH-SEC-010", finding.SeverityHigh)
			if name == "signature in comment" {
				// A comment naming the verifier is not verification.
				if !fires {
					t.Errorf("commented signature check must still fire SEC-010; got %+v", report.Findings)
				}
				return
			}
			if fires {
				t.Errorf("%s must not fire SEC-010; got %+v", name, report.Findings)
			}
		})
	}
}

func TestCal2IaCPlaceholderAndContext(t *testing.T) {
	compose := func(env string) string {
		return "services:\n  app:\n    image: app:1.0\n    privileged: true\n    restart: unless-stopped\n" +
			"    ports:\n      - \"5432:5432\"\n    environment:\n      APP_ENCRYPTION_KEY: " + env + "\n"
	}
	// Placeholder value in prod compose: info at most.
	report := runSeed(t, map[string]string{
		"docker-compose.yml": "services:\n  app:\n    image: app:1.0\n    restart: unless-stopped\n" +
			"    environment:\n      TWO_FACTOR_ENCRYPTION_KEY: replace-me-with-a-64-character-hex-string\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-IAC-010", finding.SeverityCritical) ||
		!hasSeverity(report, "PQH-IAC-010", finding.SeverityInfo) {
		t.Errorf("replace-me compose value should be IAC-010 info only; got %+v", report.Findings)
	}
	// Placeholder Dockerfile ARG (cafebabe hex placeholder): info.
	report = runSeed(t, map[string]string{
		"docker/Dockerfile": "FROM alpine:3.20\nARG NEXT_PRIVATE_ENCRYPTION_KEY=\"CAFEBABE\"\nUSER app\nHEALTHCHECK CMD true\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-IAC-010", finding.SeverityCritical) ||
		!hasSeverity(report, "PQH-IAC-010", finding.SeverityInfo) {
		t.Errorf("placeholder Dockerfile ARG should be IAC-010 info only; got %+v", report.Findings)
	}
	// Test/sample/integration stacks: 010/013/014 info, never blocking.
	for _, path := range []string{
		"sample/app/docker-compose.yml", "integration/docker-compose.yml",
		"docker/testing/compose.yml", "examples/demo/compose.yml",
	} {
		report = runSeed(t, map[string]string{path: compose("literal-value-123456")}, finding.ProfilePaid)
		for _, id := range []string{"PQH-IAC-010", "PQH-IAC-013", "PQH-IAC-014"} {
			if hasSeverity(report, id, finding.SeverityCritical) || hasSeverity(report, id, finding.SeverityHigh) {
				t.Errorf("%s %s must be info in fixture context; got %+v", path, id, report.Findings)
			}
			if !hasSeverity(report, id, finding.SeverityInfo) {
				t.Errorf("%s %s should stay visible at info; got %+v", path, id, report.Findings)
			}
		}
	}
	report = runSeed(t, map[string]string{
		"sample/Dockerfile": "FROM alpine:3.20\nENV DB_PASSWORD=literal-value-123456\nUSER app\nHEALTHCHECK CMD true\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-IAC-010", finding.SeverityCritical) ||
		!hasSeverity(report, "PQH-IAC-010", finding.SeverityInfo) {
		t.Errorf("sample Dockerfile secret should be IAC-010 info only; got %+v", report.Findings)
	}
	// Guardrail: root/prod compose literal secret + privileged +
	// public DB port keep full severity; awesome-compose-style
	// defaults at a non-example path stay critical too.
	for _, path := range []string{"docker-compose.yml", "nextcloud-postgres/compose.yaml"} {
		report = runSeed(t, map[string]string{path: compose("literal-value-123456")}, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-IAC-010", finding.SeverityCritical) ||
			!hasSeverity(report, "PQH-IAC-013", finding.SeverityCritical) ||
			!hasSeverity(report, "PQH-IAC-014", finding.SeverityHigh) {
			t.Errorf("prod compose %s must keep IAC-010/013 critical and IAC-014 high; got %+v", path, report.Findings)
		}
	}
}

// Outline calibration: WebAuthn AAGUIDs are public UUID identifiers
// (GooglePasswordManager = "ea9b8d66-…"), not credentials. A UUID
// assigned to an exact credential key still blocks.
func TestCalibrationUUIDIdentifiers(t *testing.T) {
	report := runSeed(t, map[string]string{
		"shared/utils/passkeys.ts": "export enum PasskeyBrand {\n  GooglePasswordManager = \"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4\",\n}\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("AAGUID identifier must not be SEC-001 critical; got %+v", report.Findings)
	}
	report = runSeed(t, map[string]string{
		"src/config.ts": "export const api_secret = \"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4\";\n",
	}, finding.ProfilePaid)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("UUID assigned to exact credential key must stay critical; got %+v", report.Findings)
	}
}
