package mcp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPrintConfigHosts(t *testing.T) {
	const exe = "/opt/pqh/bin/pqh"
	cases := []struct {
		host string
		key  string
	}{
		{"", "mcpServers"},
		{"claude", "mcpServers"},
		{"cursor", "mcpServers"},
		{"vscode", "servers"},
	}
	for _, tc := range cases {
		snippet, instruction, err := PrintConfig(exe, tc.host)
		if err != nil {
			t.Fatalf("host %q: %v", tc.host, err)
		}
		if instruction == "" || !strings.Contains(instruction, "Nothing was written") {
			t.Errorf("host %q: instruction must say where to paste and that nothing was written, got %q", tc.host, instruction)
		}
		// Stdout contract: the snippet alone must be pure JSON.
		var decoded map[string]map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
			Type    string   `json:"type"`
		}
		if err := json.Unmarshal(snippet, &decoded); err != nil {
			t.Fatalf("host %q: snippet is not pure JSON: %v\n%s", tc.host, err, snippet)
		}
		server, ok := decoded[tc.key]["production-quality-harness"]
		if !ok {
			t.Fatalf("host %q: missing %s.production-quality-harness in %s", tc.host, tc.key, snippet)
		}
		if server.Command != exe {
			t.Errorf("host %q: command = %q, want %q", tc.host, server.Command, exe)
		}
		if len(server.Args) != 1 || server.Args[0] != "mcp" {
			t.Errorf("host %q: args = %v, want [mcp]", tc.host, server.Args)
		}
		if tc.host == "vscode" && server.Type != "stdio" {
			t.Errorf("vscode: type = %q, want stdio", server.Type)
		}
	}
}

func TestPrintConfigUnknownHost(t *testing.T) {
	if _, _, err := PrintConfig("/opt/pqh", "emacs"); err == nil {
		t.Fatal("unknown host must error")
	}
}

func TestExecutablePathAbsolute(t *testing.T) {
	exe, err := ExecutablePath()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(exe, "/") {
		t.Errorf("executable path %q is not absolute", exe)
	}
}
