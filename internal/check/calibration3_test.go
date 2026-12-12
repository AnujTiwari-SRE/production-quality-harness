package check

import (
	"encoding/base64"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// Calibration round 3 (indie/AI-built repos): Makerkit lite and
// adrianhajdin/saas-app false positives, both directions each.

func demoJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc([]byte(`{"iss":"supabase-demo","role":"service_role","exp":1983812996}`)) + "." +
		enc([]byte("local-demo-signature-bytes"))
}

func realJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc([]byte(`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"service_role"}`)) + "." +
		enc([]byte("real-project-signature-bytes"))
}

func TestCal3RoutePathAssignmentNotSecret(t *testing.T) {
	report := runSeed(t, map[string]string{
		"config/paths.config.ts": "export const paths = {\n  passwordReset: '/auth/password-reset',\n  passwordUpdate: '/settings/password',\n};\n",
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Errorf("route paths must not be credential findings: %+v", report.Findings)
	}
	report = runSeed(t, map[string]string{
		"src/config.ts": "const password = \"correct-horse-battery-staple\";\n",
	}, finding.ProfilePaid)
	if !hasSeverity(report, "PQH-SEC-001", finding.SeverityCritical) {
		t.Error("real hardcoded password must stay critical")
	}
}

func TestCal3SupabaseDemoJWTInfoRealJWTcritical(t *testing.T) {
	report := runSeed(t, map[string]string{
		".env.development":   "SUPABASE_SERVICE_ROLE_KEY=" + demoJWT() + "\n",
		".env.test":          "SUPABASE_SERVICE_ROLE_KEY=" + demoJWT() + "\n",
		"tooling/checks.mjs": "const local = '" + demoJWT() + "';\n",
	}, finding.ProfilePaid)
	for _, id := range []string{"PQH-SEC-001", "PQH-SEC-002"} {
		if hasSeverity(report, id, finding.SeverityCritical) {
			t.Errorf("supabase-demo JWT must not be critical %s: %+v", id, report.Findings)
		}
	}
	report = runSeed(t, map[string]string{
		".env.test": "SUPABASE_SERVICE_ROLE_KEY=" + realJWT() + "\n",
	}, finding.ProfilePaid)
	if !hasSeverity(report, "PQH-SEC-002", finding.SeverityCritical) {
		t.Error("real project service-role JWT in .env.test must stay critical")
	}
}

func TestCal3BooleanFlagAndWebTokenNotPrivileged(t *testing.T) {
	report := runSeed(t, map[string]string{
		".env":              "NEXT_PUBLIC_AUTH_PASSWORD=true\n",
		"config/auth.ts":    "export const auth = { password: process.env.NEXT_PUBLIC_AUTH_PASSWORD === 'true' };\n",
		"lib/vapi.sdk.ts":   "const token = process.env.NEXT_PUBLIC_VAPI_WEB_TOKEN;\n",
		"package.json":      `{"name":"x","scripts":{"test":"node --test"}}`,
		"package-lock.json": `{"name":"x","lockfileVersion":3,"packages":{}}`,
	}, finding.ProfilePaid)
	if hasSeverity(report, "PQH-SEC-008", finding.SeverityCritical) {
		t.Errorf("boolean flag / web token must not be SEC-008 critical: %+v", report.Findings)
	}
	report = runSeed(t, map[string]string{
		"lib/client.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n",
	}, finding.ProfilePaid)
	if !hasSeverity(report, "PQH-SEC-008", finding.SeverityCritical) {
		t.Error("NEXT_PUBLIC service-role key must stay critical")
	}
	report = runSeed(t, map[string]string{
		".env": "NEXT_PUBLIC_AUTH_PASSWORD=some-real-password-value\n",
	}, finding.ProfilePaid)
	if !hasSeverity(report, "PQH-SEC-008", finding.SeverityCritical) {
		t.Error("NEXT_PUBLIC_AUTH_PASSWORD with a real value must stay critical")
	}
}
