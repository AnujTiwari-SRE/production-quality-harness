package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// PrintConfig builds a ready-to-paste MCP host config snippet that
// launches this pqh binary as the stdio MCP server. It only builds
// the snippet; nothing is written to any user config file.
//
// Host shapes: claude and cursor nest under "mcpServers"; VS Code
// nests under "servers" and wants an explicit stdio type. An empty
// host means the claude shape. The returned instruction says where
// to paste; callers print it to stderr so stdout stays pure JSON.
func PrintConfig(exePath, host string) (snippet []byte, instruction string, err error) {
	server := map[string]any{
		"command": exePath,
		"args":    []string{"mcp"},
	}
	var root map[string]any
	switch host {
	case "", "claude":
		root = map[string]any{"mcpServers": map[string]any{"production-quality-harness": server}}
		instruction = "Paste into claude_desktop_config.json (merge into \"mcpServers\" if it exists), then restart Claude Desktop. Nothing was written for you."
	case "cursor":
		root = map[string]any{"mcpServers": map[string]any{"production-quality-harness": server}}
		instruction = "Paste into .cursor/mcp.json in your project (or Cursor's global MCP settings), then restart Cursor. Nothing was written for you."
	case "vscode":
		server["type"] = "stdio"
		root = map[string]any{"servers": map[string]any{"production-quality-harness": server}}
		instruction = "Paste into .vscode/mcp.json in your workspace, then restart VS Code. Nothing was written for you."
	default:
		return nil, "", fmt.Errorf("unknown host %q (want claude, cursor, or vscode)", host)
	}
	snippet, err = json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return append(snippet, '\n'), instruction, nil
}

// ExecutablePath resolves the running binary's absolute path,
// following symlinks best-effort, for use in printed configs.
func ExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	return exe, nil
}
