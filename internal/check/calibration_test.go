package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// Calibration tests (v0.2.0): every false-positive exclusion must prove
// both directions — the benign pattern no longer blocks, and the real
// fault still fires at full severity. Cases are drawn from the five
// verified third-party projects pqh v0.1.0 failed on noise
// (Excalidraw, Hono, PocketBase, Dub; ai-chatbot passed).

func severities(report *finding.Report, id string) []finding.Severity {
	var out []finding.Severity
	for _, f := range report.Findings {
		if f.ID == id {
			out = append(out, f.Severity)
		}
	}
	return out
}

func hasSeverity(report *finding.Report, id string, sev finding.Severity) bool {
	for _, s := range severities(report, id) {
		if s == sev {
			return true
		}
	}
	return false
}

func runSeed(t *testing.T, files map[string]string, profile finding.Profile) *finding.Report {
	t.Helper()
	report, err := Run(seedTree(t, files), profile)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestCalibrationTestContextDowngradesAssignmentNotProviderKey(t *testing.T) {
	// Hono: 86 dummy test passwords were critical. Now info, visible.
	report := runSeed(t, map[string]string{
		"src/auth.test.ts": "const password = \"correct-horse-battery\";\n",
	}, finding.ProfilePaid)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityInfo) {
		t.Errorf("test-context assignment should be info; got %+v", report.Findings)
	}
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Error("test-context assignment must not be critical")
	}
	// Guardrail: a provider-format key in a test is still leaked.
	awsKey := "AKIA" + "ZZZZ1111YYYY2222"
	report = runSeed(t, map[string]string{
		"src/auth.test.ts": "const k = \"" + awsKey + "\";\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) || report.Verdict != finding.VerdictFail {
		t.Errorf("provider key in test must stay critical/FAIL; got %s %+v", report.Verdict, report.Findings)
	}
	// Guardrail: same assignment in production source stays critical.
	report = runSeed(t, map[string]string{
		"src/auth.ts": "const password = \"correct-horse-battery\";\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Error("production assignment must stay critical")
	}
}

func TestCalibrationDummyAndPublicKeys(t *testing.T) {
	benign := map[string]string{
		"src/a.js": "const password = \"changeme-please\";\n",
		"src/b.js": "const apiKey = \"pk_live_1234567890abcdef\";\n",
		"src/c.js": "const SUPABASE_ANON_KEY = \"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\";\n",
		"src/d.js": "const NEXT_PUBLIC_API_KEY = \"public-value-123456\";\n",
		// Excalidraw: storage-key name, not a secret.
		"src/e.ts": "export const KEYS = { OAI_API_KEY: \"excalidraw-oai-api-key\" };\n",
		// PocketBase: field-name constant.
		"core/field.go": "package core\nconst FieldNamePassword = \"password\"\n",
		// Excalidraw docs: Algolia search-only key.
		"dev-docs/docusaurus.config.js": "module.exports = { algolia: {\n  apiKey: \"0123456789abcdef0123456789abcdef\",\n} };\n",
		// PocketBase/Dub: type/name/prefix constants, not credentials.
		"core/tokens.go":         "package core\nconst TokenTypePasswordReset = \"passwordReset\"\n",
		"lib/oauth/constants.ts": "export const PREFIXES = { CLIENT_SECRET_PREFIX: \"dub_app_secret_\" };\n",
		"lib/secrets.ts":         "type SecretName = \"stripeSecretKey\" | \"webhookSecret\";\n",
	}
	report := runSeed(t, benign, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("public/dummy/constant-name values must not be critical; got %+v", report.Findings)
	}
	// Guardrail: Stripe live secret key still critical anywhere.
	stripe := "sk_live_" + "1234567890abcdefghij"
	report = runSeed(t, map[string]string{"src/pay.js": "const k = \"" + stripe + "\";\n"}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Error("Stripe live secret key must be critical")
	}
	// Guardrail: badapp's planted password shape is not "dummy".
	if dummyValue("hunter2-hunter2-hunter2") {
		t.Error("hunter2-style password must not classify as dummy")
	}
}

func TestCalibrationBase64AndGeneratedAndComments(t *testing.T) {
	blob := strings.Repeat("QUJDREVGR0hJSg==", 60) + "AKIA" + "ZZZZ1111YYYY2222" + strings.Repeat("S0xNTg==", 60)
	report := runSeed(t, map[string]string{
		"src/wasm.ts":    "export default __toBinary(`" + blob + "`);\n",
		"src/app.min.js": "var password=\"correct-horse-battery\";\n",
		// Hono: JSDoc example in source.
		"src/auth.ts": "/**\n * app.use(basicAuth({ password: 'correct-horse' }))\n */\nexport {};\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("blob/generated/comment patterns must not be critical; got %+v", report.Findings)
	}
	// Guardrail: the same AWS key quoted in source is critical.
	awsKey := "AKIA" + "ZZZZ1111YYYY2222"
	report = runSeed(t, map[string]string{"src/wasm.ts": "const k = \"" + awsKey + "\";\n"}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Error("quoted AWS key must be critical")
	}
}

func TestCalibrationPrivateKeyBlockNeedsMaterial(t *testing.T) {
	// PocketBase: regex + comment mentioning the header.
	report := runSeed(t, map[string]string{
		"forms/apple.go": "package forms\n// Usually wrapped within -----BEGIN PRIVATE KEY----- X -----END PRIVATE KEY-----.\nvar re = \"BEGIN [A-Z ]*PRIVATE KEY\"\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("mentioning a private-key header is not a leaked key; got %+v", report.Findings)
	}
	// Guardrail: header + base64 material is a real block.
	material := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", 2)
	report = runSeed(t, map[string]string{
		"src/key.pem": "-----BEGIN PRIVATE KEY-----\n" + material + "\n-----END PRIVATE KEY-----\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Error("real private key block must be critical")
	}
}

func TestCalibrationCIWorkflowDummySecrets(t *testing.T) {
	// Dub: Playwright workflow dummy env values.
	report := runSeed(t, map[string]string{
		".github/workflows/e2e.yml": "env:\n  NEXTAUTH_SECRET: \"test-nextauth-secret-value-1234\"\n  SMTP_PASSWORD: \"mailhog-password\"\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("CI dummy assignments must not be critical; got %+v", report.Findings)
	}
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityInfo) {
		t.Error("CI assignments should stay visible at info")
	}
	// Guardrail: provider key in a workflow is still critical.
	awsKey := "AKIA" + "ZZZZ1111YYYY2222"
	report = runSeed(t, map[string]string{
		".github/workflows/e2e.yml": "env:\n  AWS_KEY: \"" + awsKey + "\"\n",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Error("provider key in workflow must be critical")
	}
}

func TestCalibrationEnvFilesParsed(t *testing.T) {
	// Excalidraw/PocketBase public defaults: info, not FAIL.
	report := runSeed(t, map[string]string{
		".env.development": "VITE_APP_PORT=3000\nVITE_APP_WS_SERVER_URL=http://localhost:3002\nMODE=development\n",
		"ui/.env":          "PB_BACKEND_URL=http://127.0.0.1:8090\nPB_DOCS_URL=https://example.org/docs\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-002", finding.SeverityCritical) {
		t.Errorf("public-default env files must not be critical; got %+v", report.Findings)
	}
	if !hasSeverity(report, "PQH-SEC-002", finding.SeverityInfo) {
		t.Error("public-default env files should be reported at info")
	}
	// Dub .env.example: loopback URL credentials + dummy SMTP password.
	report = runSeed(t, map[string]string{
		".env.example": "DATABASE_URL=mysql://root:rootpass@localhost:3306/app\nSMTP_PASSWORD=password1234\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-002", finding.SeverityCritical) {
		t.Errorf("loopback/dummy template values must not be critical; got %+v", report.Findings)
	}
	// Guardrails: secret-like value and URL password in a real env
	// file stay critical. (Template/test env files are info unless
	// provider-format — see calibration2_test.go.)
	for name, files := range map[string]map[string]string{
		"secret value": {".env": "STRIPE_SECRET_KEY=" + "sk_live_" + "1234567890abcdefghij\n"},
		"url password": {".env": "DATABASE_URL=postgres://app:" + "s3cr3tpass99" + "@db.example.com/app\n"},
	} {
		report = runSeed(t, files, finding.ProfilePublic)
		if !hasSeverity(report, "PQH-SEC-002", finding.SeverityCritical) || report.Verdict != finding.VerdictFail {
			t.Errorf("%s: must stay critical/FAIL; got %s %+v", name, report.Verdict, report.Findings)
		}
	}
}

func TestCalibrationEnvDocumentation(t *testing.T) {
	// Hono: library (publishes exports, no app script/framework).
	library := map[string]string{
		"package.json":      `{"name":"lib","main":"dist/index.js","exports":{".":"./dist/index.js"},"scripts":{"test":"node --test","build":"tsc"}}`,
		"package-lock.json": "{}",
		"src/index.ts":      "export const port = process.env.PORT;\n",
	}
	dir := seedTree(t, library)
	if err := os.Remove(filepath.Join(dir, ".env.example")); err != nil {
		t.Fatal(err)
	}
	report, err := Run(dir, finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	if len(severities(report, "PQH-SEC-003")) > 0 {
		t.Errorf("library must not get SEC-003; got %+v", report.Findings)
	}
	// Guardrail: same shape plus a Next.js dep is an app again.
	app := map[string]string{
		"package.json":      `{"name":"app","main":"dist/index.js","exports":{".":"./dist/index.js"},"scripts":{"test":"node --test","dev":"next dev"},"dependencies":{"next":"^15.0.0"}}`,
		"package-lock.json": "{}",
		"src/index.ts":      "export const port = process.env.PORT;\n",
	}
	dir = seedTree(t, app)
	if err := os.Remove(filepath.Join(dir, ".env.example")); err != nil {
		t.Fatal(err)
	}
	report, err = Run(dir, finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	if !hasSeverity(report, "PQH-SEC-003", finding.SeverityMedium) {
		t.Errorf("app without .env.example must keep SEC-003 medium; got %+v", report.Findings)
	}
	// Dub: nested monorepo .env.example downgrades to info.
	dir = seedTree(t, map[string]string{
		"apps/web/.env.example": "DATABASE_URL=\n",
		"apps/web/src/index.ts": "export const url = process.env.DATABASE_URL;\n",
	})
	if err := os.Remove(filepath.Join(dir, ".env.example")); err != nil {
		t.Fatal(err)
	}
	report, err = Run(dir, finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	if !hasSeverity(report, "PQH-SEC-003", finding.SeverityInfo) || hasSeverity(report, "PQH-SEC-003", finding.SeverityMedium) {
		t.Errorf("nested .env.example should downgrade SEC-003 to info; got %+v", report.Findings)
	}
}

func TestCalibrationSupabaseMentionVsUse(t *testing.T) {
	// Dub: logo/guide mentions only.
	report := runSeed(t, map[string]string{
		"ui/guides/integrations.ts": "import { Supabase } from \"@/ui/guides/icons/supabase\";\nexport const guides = [{ id: \"supabase\", title: \"Supabase\" }];\n",
		"ui/placeholders/logos.tsx": "export const logos = [\"supabase\", \"vercel\"];\n",
	}, finding.ProfilePaid)
	if len(severities(report, "PQH-SEC-007")) > 0 {
		t.Errorf("Supabase mentions must not fire SEC-007; got %+v", report.Findings)
	}
	// Guardrail: real dependency still fires the hint.
	report = runSeed(t, map[string]string{
		"package.json":      `{"name":"x","scripts":{"test":"node --test"},"dependencies":{"@supabase/supabase-js":"^2.0.0"}}`,
		"package-lock.json": "{}",
	}, finding.ProfilePublic)
	if !hasSeverity(report, "PQH-SEC-007", finding.SeverityHigh) {
		t.Error("real Supabase dependency without RLS evidence must fire SEC-007 high")
	}
}

func TestCalibrationScoringCapAndProfiles(t *testing.T) {
	// One noisy check cannot zero the score.
	var many []finding.Finding
	for i := 0; i < 89; i++ {
		many = append(many, finding.Finding{ID: "PQH-SEC-001", Severity: finding.SeverityCritical})
	}
	if got := finding.ScoreFor(many); got != 60 {
		t.Errorf("per-check cap: score = %d, want 60 (100-40 cap)", got)
	}
	// Distinct critical checks still add up to 0.
	distinct := []finding.Finding{
		{ID: "A", Severity: finding.SeverityCritical}, {ID: "B", Severity: finding.SeverityCritical},
		{ID: "C", Severity: finding.SeverityCritical}, {ID: "D", Severity: finding.SeverityCritical},
	}
	if got := finding.ScoreFor(distinct); got != 0 {
		t.Errorf("four distinct criticals: score = %d, want 0", got)
	}
	// Medium-only tree: profiles must actually differ.
	mediumOnly := map[string]string{"Dockerfile": "FROM node:20\nHEALTHCHECK CMD true\n"}
	if r := runSeed(t, mediumOnly, finding.ProfilePrototype); r.Verdict != finding.VerdictPassWithFixes {
		t.Errorf("prototype medium-only verdict = %s, want PASS WITH FIXES", r.Verdict)
	}
	if r := runSeed(t, mediumOnly, finding.ProfilePublic); r.Verdict != finding.VerdictPassWithFixes {
		t.Errorf("public medium-only verdict = %s, want PASS WITH FIXES", r.Verdict)
	}
	if r := runSeed(t, mediumOnly, finding.ProfilePaid); r.Verdict != finding.VerdictFail {
		t.Errorf("paid medium-only verdict = %s, want FAIL", r.Verdict)
	}
}
