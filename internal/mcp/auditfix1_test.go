package mcp

// Audit-fix regression tests (fix 9): PQH_MCP_ROOT allowlist,
// unknown argument rejection, local-trust boundary in tool
// descriptions/schemas.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditFixUnknownArgsRejected(t *testing.T) {
	dir := t.TempDir()
	replies := drive(t,
		callMsg(1, "pqh_check", `{"path":`+quote(dir)+`,"profil":"paid"}`),
		callMsg(2, "pqh_init", `{"path":`+quote(dir)+`,"force":true}`),
		callMsg(3, "pqh_catalogue", `{"verbose":true}`),
		callMsg(4, "pqh_catalogue", `{}`),
		callMsg(5, "pqh_check", `{"path":`+quote(dir)+`}`),
	)
	for i := 0; i < 3; i++ {
		if got := result(t, replies[i])["isError"]; got != true {
			t.Errorf("reply %d: unknown argument must be an error, isError=%v", i, got)
		}
	}
	for i := 3; i < 5; i++ {
		if got := result(t, replies[i])["isError"]; got != false {
			t.Errorf("reply %d: valid arguments must succeed, isError=%v", i, got)
		}
	}
}

func TestAuditFixMCPRootAllowlist(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "proj")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	t.Setenv("PQH_MCP_ROOT", root)

	replies := drive(t,
		callMsg(1, "pqh_check", `{"path":`+quote(inside)+`}`),
		callMsg(2, "pqh_check", `{"path":`+quote(outside)+`}`),
		callMsg(3, "pqh_init", `{"path":`+quote(outside)+`}`),
		callMsg(4, "pqh_init", `{"path":`+quote(inside)+`}`),
		callMsg(5, "pqh_catalogue", `{}`),
	)
	wantErr := []bool{false, true, true, false, false}
	for i, want := range wantErr {
		if got := result(t, replies[i])["isError"]; got != want {
			t.Errorf("reply %d isError=%v, want %v", i, got, want)
		}
	}
	// pqh_init outside the root wrote nothing.
	if _, err := os.Stat(filepath.Join(outside, ".pqh", "config.json")); !os.IsNotExist(err) {
		t.Error("pqh_init wrote outside PQH_MCP_ROOT")
	}

	// A symlink inside the root pointing out is refused
	// (paths are symlink-resolved before the prefix check).
	link := filepath.Join(root, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	replies = drive(t, callMsg(1, "pqh_check", `{"path":`+quote(link)+`}`))
	if got := result(t, replies[0])["isError"]; got != true {
		t.Errorf("symlink escape from PQH_MCP_ROOT must be refused, isError=%v", got)
	}

	// Set-but-invalid root refuses every path (fail closed).
	t.Setenv("PQH_MCP_ROOT", filepath.Join(root, "does-not-exist"))
	replies = drive(t, callMsg(1, "pqh_check", `{"path":`+quote(inside)+`}`))
	if got := result(t, replies[0])["isError"]; got != true {
		t.Errorf("invalid PQH_MCP_ROOT must refuse paths, isError=%v", got)
	}
}

func TestAuditFixToolDescriptionsTrustBoundary(t *testing.T) {
	replies := drive(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools, _ := result(t, replies[0])["tools"].([]any)
	if len(tools) != 3 {
		t.Fatalf("want 3 tools, got %d", len(tools))
	}
	for _, raw := range tools {
		tool, _ := raw.(map[string]any)
		desc, _ := tool["description"].(string)
		if tool["name"] == "pqh_check" || tool["name"] == "pqh_init" {
			if !strings.Contains(desc, "PQH_MCP_ROOT") || !strings.Contains(desc, "local-trust") {
				t.Errorf("tool %v description lacks trust boundary: %q", tool["name"], desc)
			}
		}
		schema, _ := tool["inputSchema"].(map[string]any)
		if schema["additionalProperties"] != false {
			t.Errorf("tool %v schema must set additionalProperties:false, got %v", tool["name"], schema)
		}
	}
}
