package check

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// Polish phase 1: UTF-16 BOM decoding (SCAN-001) and pnpm/yarn/
// uv/poetry lockfile parsers (REL-007). Secret-shaped strings are
// assembled at runtime, never literals in-tree.

func utf16Bytes(s string, bigEndian bool) string {
	units := utf16.Encode([]rune(s))
	var b strings.Builder
	if bigEndian {
		b.WriteString("\xfe\xff")
		for _, u := range units {
			b.WriteByte(byte(u >> 8))
			b.WriteByte(byte(u))
		}
	} else {
		b.WriteString("\xff\xfe")
		for _, u := range units {
			b.WriteByte(byte(u))
			b.WriteByte(byte(u >> 8))
		}
	}
	return b.String()
}

func TestUTF16CleanFilesScanned(t *testing.T) {
	for name, content := range map[string]string{
		"le": utf16Bytes("export type Database = { public: { Tables: {} } }\n// café 𝄞 surrogate pair\n", false),
		"be": utf16Bytes("export type Database = { public: { Tables: {} } }\n", true),
	} {
		dir := seedTree(t, map[string]string{"src/types_db.ts": content})
		r, err := Run(dir, finding.ProfilePaid)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range r.Unknowns {
			if u.CheckID == "PQH-SCAN-001" {
				t.Errorf("%s: UTF-16 text must be scanned, not UNKNOWN: %+v", name, u)
			}
		}
	}
}

func TestUTF16SecretCaught(t *testing.T) {
	aws := "AKIA" + "ZZZZ1111YYYY2222"
	for name, content := range map[string]string{
		"le": utf16Bytes("const k = \""+aws+"\";\n", false),
		"be": utf16Bytes("const k = \""+aws+"\";\n", true),
	} {
		dir := seedTree(t, map[string]string{"src/types_db.ts": content})
		r, _ := Run(dir, finding.ProfilePaid)
		found := false
		for _, f := range r.Findings {
			if f.ID == "PQH-SEC-001" && f.Severity == finding.SeverityCritical {
				found = true
				if strings.Contains(f.Evidence+f.Title, aws) {
					t.Errorf("%s: secret value leaked in finding: %+v", name, f)
				}
			}
		}
		if !found || r.Verdict != finding.VerdictFail {
			t.Errorf("%s: secret inside UTF-16 file must FAIL critical; verdict=%s findings=%+v", name, r.Verdict, r.Findings)
		}
	}
}

func TestUTF16GarbageStillUnknown(t *testing.T) {
	cases := map[string]string{
		"binary ts":     "const x = 1;\x00\x01\x02\x03\n",
		"bom + nul":     "\xff\xfe" + "a\x00\x00\x00b\x00\x00\x00",
		"bom + control": "\xff\xfe" + strings.Repeat("\x01\x00\x02\x00\x03\x00", 20),
		"utf32 bom":     "\xff\xfe\x00\x00a\x00\x00\x00",
	}
	for name, content := range cases {
		dir := seedTree(t, map[string]string{"src/types_db.ts": content})
		r, _ := Run(dir, finding.ProfilePaid)
		found := false
		for _, u := range r.Unknowns {
			if u.CheckID == "PQH-SCAN-001" {
				found = true
			}
		}
		if !found || r.Verdict != finding.VerdictFail {
			t.Errorf("%s: must stay UNKNOWN+FAIL paid; unknowns=%+v verdict=%s", name, r.Unknowns, r.Verdict)
		}
	}
	// Odd trailing byte: truncated final unit dropped, still scanned.
	dir := seedTree(t, map[string]string{"src/types_db.ts": utf16Bytes("export const x = 1;\n", false) + "\x41"})
	r, _ := Run(dir, finding.ProfilePaid)
	for _, u := range r.Unknowns {
		if u.CheckID == "PQH-SCAN-001" {
			t.Errorf("odd trailing byte must not UNKNOWN: %+v", u)
		}
	}
}

func depSet(deps []depRef) map[string]bool {
	out := map[string]bool{}
	for _, d := range deps {
		out[d.Ecosystem+"|"+d.Name+"|"+d.Version] = true
	}
	return out
}

func TestPnpmLockParser(t *testing.T) {
	v9 := "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      react:\n        specifier: ^18.0.0\n        version: 18.3.1\n      local-pkg:\n        specifier: workspace:*\n        version: link:packages/local\n\npackages:\n  '@scope/pkg@2.0.0':\n    resolution: {integrity: sha512-x}\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-y}\n  react@18.3.1:\n    resolution: {integrity: sha512-z}\n\nsnapshots:\n  '@scope/pkg@2.0.0':\n    dependencies:\n      left-pad: 1.3.0\n  left-pad@1.3.0: {}\n"
	got := depSet(parsePnpmLock(v9))
	for _, want := range []string{"npm|@scope/pkg|2.0.0", "npm|left-pad|1.3.0", "npm|react|18.3.1"} {
		if !got[want] {
			t.Errorf("pnpm v9 missing %s; got %v", want, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("pnpm v9: want 3 unique, got %v", got)
	}
	v6 := "lockfileVersion: '6.0'\n\npackages:\n  /@scope/pkg@2.0.0:\n    resolution: {integrity: sha512-x}\n  /left-pad@1.3.0:\n    dev: false\n  /react-dom@18.3.1(react@18.3.1):\n    peerDependencies:\n      react: ^18.0.0\n"
	got = depSet(parsePnpmLock(v6))
	for _, want := range []string{"npm|@scope/pkg|2.0.0", "npm|left-pad|1.3.0", "npm|react-dom|18.3.1"} {
		if !got[want] {
			t.Errorf("pnpm v6 missing %s; got %v", want, got)
		}
	}
}

func TestYarnLockParser(t *testing.T) {
	v1 := "# yarn lockfile v1\n\n\"@scope/pkg@^2.0.0\", \"@scope/pkg@~2.0.1\":\n  version \"2.0.3\"\n  resolved \"https://registry.yarnpkg.com/@scope/pkg/-/pkg-2.0.3.tgz\"\n\nleft-pad@^1.3.0:\n  version \"1.3.0\"\n\nlocal-pkg@file:packages/local:\n  version \"0.0.0\"\n"
	got := depSet(parseYarnLock(v1))
	for _, want := range []string{"npm|@scope/pkg|2.0.3", "npm|left-pad|1.3.0"} {
		if !got[want] {
			t.Errorf("yarn v1 missing %s; got %v", want, got)
		}
	}
	if got["npm|local-pkg|0.0.0"] {
		t.Errorf("yarn v1 file: dep must be skipped; got %v", got)
	}
	berry := "__metadata:\n  version: 8\n  cacheKey: 10\n\n\"@scope/pkg@npm:^2.0.0\":\n  version: 2.0.3\n  resolution: \"@scope/pkg@npm:2.0.3\"\n  checksum: abc\n\n\"left-pad@npm:^1.3.0\":\n  version: 1.3.0\n  resolution: \"left-pad@npm:1.3.0\"\n\n\"my-app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"my-app@workspace:.\"\n"
	got = depSet(parseYarnLock(berry))
	for _, want := range []string{"npm|@scope/pkg|2.0.3", "npm|left-pad|1.3.0"} {
		if !got[want] {
			t.Errorf("yarn berry missing %s; got %v", want, got)
		}
	}
	if len(got) != 2 {
		t.Errorf("yarn berry: workspace root must be skipped; got %v", got)
	}
}

func TestTOMLLockParser(t *testing.T) {
	uv := "version = 1\n\n[[package]]\nname = \"my-app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"local-lib\"\nversion = \"0.2.0\"\nsource = { editable = \"packages/local\" }\n"
	got := depSet(parseTOMLLock(uv))
	if !got["PyPI|requests|2.31.0"] || len(got) != 1 {
		t.Errorf("uv.lock: want only requests; got %v", got)
	}
	poetry := "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\ndescription = \"x\"\n\n[package.dependencies]\nurllib3 = \">=1.21.1\"\n\n[[package]]\nname = \"git-pkg\"\nversion = \"1.0.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://github.com/x/y\"\n"
	got = depSet(parseTOMLLock(poetry))
	if !got["PyPI|requests|2.31.0"] || len(got) != 1 {
		t.Errorf("poetry.lock: want only requests; got %v", got)
	}
}

func TestAuditDepsNewLockfiles(t *testing.T) {
	locks := map[string]string{
		"pnpm-lock.yaml": "lockfileVersion: '9.0'\n\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-y}\n  '@scope/pkg@2.0.0':\n    resolution: {integrity: sha512-x}\n",
		"yarn.lock":      "left-pad@^1.3.0:\n  version \"1.3.0\"\n\n\"@scope/pkg@^2.0.0\":\n  version \"2.0.3\"\n",
		"uv.lock":        "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
		"poetry.lock":    "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n",
	}
	for file, content := range locks {
		t.Run(file, func(t *testing.T) {
			var queried []osvQuery
			srv := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Queries []osvQuery `json:"queries"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
				}
				queried = req.Queries
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					results[i] = map[string]any{"vulns": []any{}}
					if q.Package.Name == "left-pad" || q.Package.Name == "requests" {
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "GHSA-test-0002", "summary": "bad",
							"database_specific": map[string]any{"severity": "HIGH"},
						}}}
					}
				}
				json.NewEncoder(w).Encode(map[string]any{"results": results})
			})
			dir := seedTree(t, map[string]string{file: content})
			r, err := RunWithOptions(dir, finding.ProfilePaid, Options{AuditDeps: true, OSVEndpoint: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			if !findingIDs(r)["PQH-REL-007"] {
				t.Errorf("%s: REL-007 did not fire; queried=%+v findings=%+v unknowns=%+v", file, queried, r.Findings, r.Unknowns)
			}
			for _, u := range r.Unknowns {
				if u.CheckID == "PQH-REL-007" {
					t.Errorf("%s: parse must not UNKNOWN: %+v", file, u)
				}
			}
		})
	}
}
