package check

// Phase 1 seeded tests: framework heuristics, bundle/public-env
// scan, OSV audit (httptest, no real network), live probe
// (httptest). Secret-shaped strings assembled at runtime.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

func runSeeded(t *testing.T, files map[string]string) *finding.Report {
	t.Helper()
	r, err := Run(seedTree(t, files), finding.ProfilePaid)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUnauthMutationHeuristic(t *testing.T) {
	bad := map[string]map[string]string{
		"next":     {"app/api/items/route.ts": "export async function POST(req) {\n  const body = await req.json();\n  await prisma.item.create({ data: body });\n  return Response.json({ ok: true });\n}\n"},
		"express":  {"src/server.js": "app.post('/items', async (req, res) => {\n  await db.insert('items', req.body);\n  res.json({ ok: true });\n});\n"},
		"fastify":  {"src/server.js": "fastify.delete('/items/:id', async (req) => {\n  await Item.deleteOne({ _id: req.params.id });\n});\n"},
		"fastapi":  {"main.py": "@app.post('/items')\ndef create(item):\n    session.add(item)\n    session.commit()\n    return item\n"},
		"flask":    {"main.py": "@app.route('/items', methods=['POST'])\ndef create():\n    db.session.add(item)\n    db.session.commit()\n"},
		"supabase": {"app/api/notes/route.ts": "export async function PUT(req) {\n  await supabase.from('notes').update({ x: 1 });\n}\n"},
	}
	for name, files := range bad {
		t.Run("fires/"+name, func(t *testing.T) {
			r := runSeeded(t, files)
			if !findingIDs(r)["PQH-SEC-009"] {
				t.Errorf("SEC-009 did not fire; %+v", r.Findings)
			}
			for _, f := range r.Findings {
				if f.ID == "PQH-SEC-009" && f.Severity != finding.SeverityMedium {
					t.Errorf("heuristic must cap at medium, got %s", f.Severity)
				}
			}
		})
	}
	good := map[string]map[string]string{
		"next auth":     {"app/api/items/route.ts": "export async function POST(req) {\n  const session = await auth();\n  if (!session) return new Response('no', { status: 401 });\n  await prisma.item.create({ data: {} });\n}\n"},
		"express guard": {"src/server.js": "app.post('/items', requireAuth, async (req, res) => {\n  await db.insert('items', req.body);\n});\n"},
		"fastapi dep":   {"main.py": "@app.post('/items')\ndef create(item, user=Depends(get_current_user)):\n    session.add(item)\n    session.commit()\n"},
		"flask login":   {"main.py": "@app.route('/items', methods=['POST'])\n@login_required\ndef create():\n    db.session.add(item)\n"},
		"read only":     {"app/api/items/route.ts": "export async function GET() {\n  return Response.json(await prisma.item.findMany());\n}\n"},
		"health public": {"app/api/health/route.ts": "export async function POST() {\n  await prisma.ping.create({ data: {} });\n}\n"},
		"webhook excl":  {"app/api/webhook/route.ts": "export async function POST(req) {\n  await prisma.event.create({ data: {} });\n}\n"},
	}
	for name, files := range good {
		t.Run("quiet/"+name, func(t *testing.T) {
			r := runSeeded(t, files)
			if findingIDs(r)["PQH-SEC-009"] {
				t.Errorf("SEC-009 false-fired; %+v", r.Findings)
			}
		})
	}
}

func TestWebhookSignatureHeuristic(t *testing.T) {
	bad := map[string]string{
		"app/api/stripe/webhook/route.ts": "export async function POST(req) {\n  const event = await req.json();\n  if (event.type === 'checkout.session.completed') { await markPaid(event); }\n}\n",
	}
	if r := runSeeded(t, bad); !findingIDs(r)["PQH-SEC-010"] {
		t.Errorf("SEC-010 did not fire; %+v", r.Findings)
	}
	good := map[string]map[string]string{
		"stripe constructEvent": {"app/api/stripe/webhook/route.ts": "export async function POST(req) {\n  const body = await req.text();\n  const event = stripe.webhooks.constructEvent(body, sig, secret);\n}\n"},
		"razorpay validate":     {"src/webhook.js": "app.post('/razorpay/webhook', (req, res) => {\n  const ok = validateWebhookSignature(JSON.stringify(req.body), sig, secret);\n});\n"},
		"hmac compare":          {"src/payment-webhook.js": "app.post('/payment/webhook', (req, res) => {\n  const expected = crypto.createHmac('sha256', secret).update(req.rawBody).digest();\n  if (!crypto.timingSafeEqual(expected, given)) return res.sendStatus(400);\n  const event = req.body;\n});\n"},
	}
	for name, files := range good {
		t.Run(name, func(t *testing.T) {
			if r := runSeeded(t, files); findingIDs(r)["PQH-SEC-010"] {
				t.Errorf("SEC-010 false-fired; %+v", r.Findings)
			}
		})
	}
}

func TestPublicEnvSecretScan(t *testing.T) {
	val := "xK9mQ2" + "vR8zLp4" + "wN7sTd3"
	bad := map[string]map[string]string{
		"source":             {"src/config.ts": "export const k = { NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY: \"" + val + "\" };\n"},
		"bundle":             {"dist/assets/index.js": "var e={VITE_API_SECRET:\"" + val + "\"};\n"},
		"next":               {".next/static/chunk.js": "self.x={REACT_APP_PRIVATE_TOKEN:\"" + val + "\"};\n"},
		"build":              {"build/main.js": "var e={NEXT_PUBLIC_PAYMENT_SECRET:\"" + val + "\"};\n"},
		"provider in bundle": {"dist/assets/index.js": "var k=\"" + "AKIA" + "ZZZZ1111YYYY2222\";\n"},
	}
	for name, files := range bad {
		t.Run("fires/"+name, func(t *testing.T) {
			r := runSeeded(t, files)
			want := "PQH-SEC-011"
			if name == "provider in bundle" {
				want = "PQH-SEC-001"
			}
			if !findingIDs(r)[want] {
				t.Errorf("%s did not fire; %+v", want, r.Findings)
			}
			blob, _ := json.Marshal(r)
			if strings.Contains(string(blob), val) {
				t.Error("secret value leaked into report")
			}
		})
	}
	good := map[string]map[string]string{
		"anon key":    {"src/config.ts": "export const k = { NEXT_PUBLIC_SUPABASE_ANON_KEY: \"" + val + "\" };\n"},
		"publishable": {"src/config.ts": "export const k = { NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY: \"pk_live_" + val + "\" };\n"},
		"public url":  {"src/config.ts": "export const u = { NEXT_PUBLIC_API_URL: \"https://api.example.com\" };\n"},
		"placeholder": {"src/config.ts": "export const k = { NEXT_PUBLIC_API_SECRET: \"your-secret-here-please\" };\n"},
	}
	for name, files := range good {
		t.Run("quiet/"+name, func(t *testing.T) {
			if r := runSeeded(t, files); findingIDs(r)["PQH-SEC-011"] {
				t.Errorf("SEC-011 false-fired; %+v", r.Findings)
			}
		})
	}
}

func osvServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func TestAuditDepsOSV(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/left-pad":{"version":"1.0.0"},"node_modules/@scope/pkg":{"version":"2.0.0"}}}`
	srv := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "left-pad" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "GHSA-test-0001", "summary": "bad",
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	dir := seedTree(t, map[string]string{"package-lock.json": lock})
	r, err := RunWithOptions(dir, finding.ProfilePaid, Options{AuditDeps: true, OSVEndpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !findingIDs(r)["PQH-REL-007"] {
		t.Errorf("REL-007 did not fire; %+v unknowns=%+v", r.Findings, r.Unknowns)
	}
	// Without the flag: zero network, no finding, no unknown.
	r2, err := RunWithOptions(dir, finding.ProfilePaid, Options{OSVEndpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if findingIDs(r2)["PQH-REL-007"] || len(r2.Unknowns) != 0 {
		t.Errorf("audit ran without --audit-deps; %+v %+v", r2.Findings, r2.Unknowns)
	}
}

func TestAuditDepsUnknownOnFailure(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0"}}}`
	for name, handler := range map[string]http.HandlerFunc{
		"rate limited": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) },
		"garbage":      func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("not json")) },
	} {
		t.Run(name, func(t *testing.T) {
			srv := osvServer(t, handler)
			dir := seedTree(t, map[string]string{"package-lock.json": lock})
			r, err := RunWithOptions(dir, finding.ProfilePaid, Options{AuditDeps: true, OSVEndpoint: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, u := range r.Unknowns {
				if u.CheckID == "PQH-REL-007" {
					found = true
				}
			}
			if !found || r.Verdict != finding.VerdictFail {
				t.Errorf("audit failure must be UNKNOWN blocking paid; verdict=%s unknowns=%+v", r.Verdict, r.Unknowns)
			}
		})
	}
	t.Run("offline", func(t *testing.T) {
		dir := seedTree(t, map[string]string{"package-lock.json": lock})
		r, err := RunWithOptions(dir, finding.ProfilePublic, Options{AuditDeps: true, OSVEndpoint: "http://127.0.0.1:1/querybatch"})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Unknowns) == 0 || r.Verdict == finding.VerdictPass {
			t.Errorf("offline audit must UNKNOWN, never PASS; verdict=%s", r.Verdict)
		}
	})
	t.Run("no deps", func(t *testing.T) {
		dir := seedTree(t, map[string]string{})
		r, err := RunWithOptions(dir, finding.ProfilePaid, Options{AuditDeps: true, OSVEndpoint: "http://127.0.0.1:1/"})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Unknowns) == 0 {
			t.Error("audit with no lockfiles must UNKNOWN")
		}
	})
}

func TestDepParsers(t *testing.T) {
	goDeps := parseGoMod("module x\n\ngo 1.26\n\nrequire github.com/foo/bar v1.2.3\n\nrequire (\n\tgithub.com/baz/qux v0.1.0 // indirect\n)\n")
	if len(goDeps) != 2 || goDeps[0].Ecosystem != "Go" {
		t.Errorf("go.mod parse: %+v", goDeps)
	}
	pyDeps := parseRequirements("# comment\nrequests==2.31.0\nflask>=3\nuvicorn[standard]==0.30.0 ; python_version>'3.8'\n")
	if len(pyDeps) != 2 || pyDeps[1].Name != "uvicorn" {
		t.Errorf("requirements parse: %+v", pyDeps)
	}
}

func TestProbeHealthAndHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	res, err := Probe(ProbeOptions{URL: srv.URL, Profile: finding.ProfilePaid})
	if err != nil {
		t.Fatal(err)
	}
	if res.HealthStatus != 200 || len(res.Findings) == 0 {
		t.Errorf("missing headers must fire; %+v", res)
	}
	for _, f := range res.Findings {
		if f.ID != "PQH-SEC-012" {
			t.Errorf("probe finding ID %s", f.ID)
		}
	}
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.WriteHeader(200)
	}))
	defer good.Close()
	res, err = Probe(ProbeOptions{URL: good.URL, Profile: finding.ProfilePaid})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != finding.VerdictPass {
		t.Errorf("good staging must PASS probe; %+v", res)
	}
}

func TestProbeSupabaseRLS(t *testing.T) {
	anon := "anon-key-" + "do-not-print-me"
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/v1/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apikey") != anon {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/rest/v1/":
			json.NewEncoder(w).Encode(map[string]any{"paths": map[string]any{"/users": map[string]any{}, "/secrets": map[string]any{}}})
		case "/rest/v1/users":
			json.NewEncoder(w).Encode([]map[string]any{{"id": 1, "email": "a@b.c"}})
		default:
			w.WriteHeader(403)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res, err := Probe(ProbeOptions{URL: srv.URL, SupabaseURL: srv.URL, AnonKey: anon, Profile: finding.ProfilePaid})
	if err != nil {
		t.Fatal(err)
	}
	critical := false
	for _, f := range res.Findings {
		if f.Severity == finding.SeverityCritical && strings.Contains(f.Evidence, "users") {
			critical = true
		}
	}
	if !critical || res.Verdict != finding.VerdictFail {
		t.Errorf("readable table must be critical FAIL; %+v", res)
	}
	blob, _ := json.Marshal(res)
	if strings.Contains(string(blob), anon) || strings.Contains(string(blob), "a@b.c") {
		t.Error("anon key or row content leaked into probe report")
	}
	if _, err := Probe(ProbeOptions{URL: srv.URL, SupabaseURL: srv.URL}); err == nil {
		t.Error("half a Supabase pair must error")
	}
}

func TestProbeUnreachableUnknown(t *testing.T) {
	res, err := Probe(ProbeOptions{URL: "http://127.0.0.1:1/health", Profile: finding.ProfilePaid})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Unknowns) == 0 || res.Verdict != finding.VerdictFail {
		t.Errorf("unreachable must UNKNOWN + FAIL at paid; %+v", res)
	}
}
