package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// --print-config: stdout is pure JSON (parseable, pasteable),
// instructions go to stderr, unknown host is a usage error.
func TestMCPPrintConfigCLI(t *testing.T) {
	for _, host := range []string{"claude", "cursor", "vscode"} {
		var stdout, stderr bytes.Buffer
		if code := runMCP([]string{"--print-config", host}, &stdout, &stderr); code != 0 {
			t.Fatalf("%s: exit %d, stderr %q", host, code, stderr.String())
		}
		var decoded map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
			t.Fatalf("%s: stdout is not pure JSON: %v\n%s", host, err, stdout.String())
		}
		if !strings.Contains(stdout.String(), `"mcp"`) {
			t.Errorf("%s: snippet missing mcp arg:\n%s", host, stdout.String())
		}
		if stderr.Len() == 0 {
			t.Errorf("%s: paste instruction must go to stderr", host)
		}
	}
	// No host defaults to the claude shape.
	var stdout, stderr bytes.Buffer
	if code := runMCP([]string{"--print-config"}, &stdout, &stderr); code != 0 {
		t.Fatalf("default host: exit %d", code)
	}
	if !strings.Contains(stdout.String(), `"mcpServers"`) {
		t.Errorf("default host should use mcpServers shape:\n%s", stdout.String())
	}
	// Unknown host and stray args are usage errors.
	for _, args := range [][]string{
		{"--print-config", "emacs"},
		{"--print-config", "claude", "extra"},
		{"--bogus"},
	} {
		var out, errBuf bytes.Buffer
		if code := runMCP(args, &out, &errBuf); code != 2 {
			t.Errorf("args %v: exit %d, want 2", args, code)
		}
		if out.Len() != 0 {
			t.Errorf("args %v: stdout must stay empty on error, got %q", args, out.String())
		}
	}
}
