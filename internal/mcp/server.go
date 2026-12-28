// Package mcp exposes the deterministic gate over the Model Context
// Protocol stdio transport: newline-delimited JSON-RPC 2.0 on
// stdin/stdout, standard library only.
//
// Trust rules carry over unchanged from the CLI: deterministic checks
// decide the verdict, findings carry evidence, secret values are
// redacted by the engine before they reach this package, UNKNOWN
// never becomes PASS, and a FAIL verdict is a tool result, not a
// tool error — the model explains and fixes, it cannot upgrade it.
// Stdout carries protocol messages only; nothing here logs.
//
// Local-trust boundary: this server runs with the user's own
// filesystem permissions and the calling host/model is trusted to
// name local paths. Set PQH_MCP_ROOT to confine pqh_check/pqh_init
// paths to one directory tree (symlink-resolved); without it, any
// local directory the user can read can be checked, and pqh_init
// can write gate wiring into any writable directory. Unknown tool
// argument keys are rejected, never ignored.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/check"
	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// protocolVersions are the MCP revisions this server speaks. The
// client's requested version is echoed when supported; otherwise the
// oldest supported version is returned and the client decides.
var protocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

const defaultProtocolVersion = "2024-11-05"

// JSON-RPC 2.0 error codes used by this server.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Serve runs the MCP server until EOF on r. It is factored over
// io.Reader/io.Writer so tests can drive it with in-memory buffers.
func Serve(r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	// Tool arguments are small, but a host may send long paths or
	// large initialize payloads; allow generous lines.
	sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		resp := handle([]byte(line))
		if resp == nil {
			continue // notification: no reply, ever
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

// handle processes one message. A nil return means "no reply"
// (notifications). Malformed input yields a parse error and the
// server keeps serving subsequent messages.
func handle(line []byte) *response {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return &response{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &rpcError{codeParseError, "parse error: " + err.Error()}}
	}
	if strings.HasPrefix(req.Method, "notifications/") {
		return nil
	}
	id := req.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	fail := func(code int, msg string) *response {
		return &response{JSONRPC: "2.0", ID: id, Error: &rpcError{code, msg}}
	}
	if req.Method == "" {
		return fail(codeInvalidRequest, "invalid request: missing method")
	}
	switch req.Method {
	case "initialize":
		return &response{JSONRPC: "2.0", ID: id, Result: initializeResult(req.Params)}
	case "ping":
		return &response{JSONRPC: "2.0", ID: id, Result: map[string]any{}}
	case "tools/list":
		return &response{JSONRPC: "2.0", ID: id, Result: map[string]any{"tools": toolList()}}
	case "tools/call":
		result, rpcErr := callTool(req.Params)
		if rpcErr != nil {
			return &response{JSONRPC: "2.0", ID: id, Error: rpcErr}
		}
		return &response{JSONRPC: "2.0", ID: id, Result: result}
	default:
		return fail(codeMethodNotFound, "method not found: "+req.Method)
	}
}

func initializeResult(params json.RawMessage) map[string]any {
	version := defaultProtocolVersion
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(params) > 0 && json.Unmarshal(params, &p) == nil && protocolVersions[p.ProtocolVersion] {
		version = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "pqh", "version": check.ToolVersion},
		"instructions": "Deterministic production gate. pqh_check decides PASS / PASS WITH FIXES / FAIL " +
			"from evidence; a FAIL is a result to fix, not an error to argue with. " +
			"Secret values are always redacted. UNKNOWN never becomes PASS. " +
			"Local-trust boundary: tools act on local paths with the user's permissions; " +
			"set PQH_MCP_ROOT in the server environment to confine paths to one tree.",
	}
}

func toolList() []map[string]any {
	str := func(desc string) map[string]any {
		return map[string]any{"type": "string", "description": desc}
	}
	boolean := func(desc string) map[string]any {
		return map[string]any{"type": "boolean", "description": desc}
	}
	return []map[string]any{
		{
			"name":        "pqh_check",
			"description": "Run the deterministic production gate on a local directory (local-trust boundary: runs with the user's filesystem permissions; confined to PQH_MCP_ROOT when that env var is set). Returns the JSON findings report (schema 1.0) with verdict and exit_code. FAIL is a normal result (isError=false), not a tool error.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"path":     str("Directory to check (required). Must exist and be a directory."),
					"profile":  map[string]any{"type": "string", "enum": []string{"prototype", "public", "paid"}, "description": "Gate strictness. Defaults to public; project config may only raise it."},
					"quiet":    boolean("Only include findings that block at the profile (verdict and counts unchanged)."),
					"baseline": boolean("Apply .pqh/baseline.json ratchet if present (default true). False disables baseline auto-detection. Critical secret/auth checks never baseline away at paid."),
				},
				"required": []string{"path"},
			},
		},
		{
			"name":        "pqh_init",
			"description": "Wire the gate into a local project directory (local-trust boundary: writes with the user's filesystem permissions; confined to PQH_MCP_ROOT when that env var is set): writes the CI workflow, pre-push hook, and .pqh/config.json. Idempotent; never overwrites existing files or writes through symlinks.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"path": str("Project directory (required). Must exist and be a directory."),
				},
				"required": []string{"path"},
			},
		},
		{
			"name":        "pqh_catalogue",
			"description": "List every gate check with domain and severity ceiling, plus gate version and catalogue hash stamped on verdicts. Reads no local paths.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
		},
	}
}

// toolResult is the MCP tools/call result shape.
type toolResult struct {
	Content           []map[string]any `json:"content"`
	StructuredContent any              `json:"structuredContent,omitempty"`
	IsError           bool             `json:"isError"`
}

func textResult(text string, structured any) *toolResult {
	return &toolResult{
		Content:           []map[string]any{{"type": "text", "text": text}},
		StructuredContent: structured,
		IsError:           false,
	}
}

func errorResult(format string, args ...any) *toolResult {
	return &toolResult{
		Content: []map[string]any{{"type": "text", "text": fmt.Sprintf(format, args...)}},
		IsError: true,
	}
}

func callTool(params json.RawMessage) (*toolResult, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(params) == 0 || json.Unmarshal(params, &p) != nil || p.Name == "" {
		return nil, &rpcError{codeInvalidParams, "invalid params: tools/call requires a tool name"}
	}
	switch p.Name {
	case "pqh_check":
		return callCheck(p.Arguments), nil
	case "pqh_init":
		return callInit(p.Arguments), nil
	case "pqh_catalogue":
		return callCatalogue(p.Arguments), nil
	default:
		return nil, &rpcError{codeInvalidParams, "invalid params: unknown tool " + p.Name}
	}
}

// decodeArgs strictly decodes tool arguments: unknown keys are an
// error, never silently ignored (a mistyped "profil" must not run
// at the default profile while the caller believes otherwise).
func decodeArgs(args json.RawMessage, v any) error {
	if len(args) == 0 {
		return fmt.Errorf("missing arguments")
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing data in arguments")
	}
	return nil
}

// requireDir validates a tool path argument. The server never shells
// out; paths go only to the in-process engine. When PQH_MCP_ROOT is
// set, the symlink-resolved path must be that directory or inside
// it; a set-but-invalid root refuses every path (fail closed).
func requireDir(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("path is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("path %q: %v", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("path %q is not a directory", path)
	}
	root := os.Getenv("PQH_MCP_ROOT")
	if root == "" {
		return nil
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("PQH_MCP_ROOT is set but cannot be resolved; refusing all paths")
	}
	if info, err := os.Stat(resolvedRoot); err != nil || !info.IsDir() {
		return fmt.Errorf("PQH_MCP_ROOT is set but is not a directory; refusing all paths")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("path %q: %v", path, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("path %q: %v", path, err)
	}
	if resolved != resolvedRoot &&
		!strings.HasPrefix(resolved, resolvedRoot+string(filepath.Separator)) {
		return fmt.Errorf("path %q is outside PQH_MCP_ROOT; refused", path)
	}
	return nil
}

func callCheck(args json.RawMessage) *toolResult {
	var a struct {
		Path     string `json:"path"`
		Profile  string `json:"profile"`
		Quiet    bool   `json:"quiet"`
		Baseline *bool  `json:"baseline"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return errorResult("pqh_check: invalid arguments (want {path, profile?, quiet?, baseline?}; unknown keys are rejected): %v", err)
	}
	if err := requireDir(a.Path); err != nil {
		return errorResult("pqh_check: %v", err)
	}
	var profile finding.Profile
	if a.Profile != "" {
		p, err := finding.ParseProfile(a.Profile)
		if err != nil {
			return errorResult("pqh_check: %v", err)
		}
		profile = p
	}
	opts := check.Options{}
	if a.Baseline != nil && !*a.Baseline {
		opts.NoBaseline = true
	}
	report, err := check.RunWithOptions(a.Path, profile, opts)
	if err != nil {
		return errorResult("pqh_check: %v", err)
	}
	if a.Quiet {
		// Mirror CLI --quiet: only blocking findings are listed;
		// verdict, score, and counts are untouched.
		kept := report.Findings[:0]
		for _, f := range report.Findings {
			if report.Profile.Blocking(f.Severity) {
				kept = append(kept, f)
			}
		}
		report.Findings = kept
	}
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return errorResult("pqh_check: encoding report: %v", err)
	}
	structured := map[string]any{
		"verdict":        string(report.Verdict),
		"exit_code":      report.Verdict.ExitCode(),
		"score":          report.Score,
		"profile":        string(report.Profile),
		"gate_version":   report.GateVersion,
		"catalogue_hash": report.CatalogueHash,
		"report":         report,
	}
	// FAIL is a verdict, not a tool error: isError stays false.
	return textResult(string(body), structured)
}

func callInit(args json.RawMessage) *toolResult {
	var a struct {
		Path string `json:"path"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return errorResult("pqh_init: invalid arguments (want {path}; unknown keys are rejected): %v", err)
	}
	if err := requireDir(a.Path); err != nil {
		return errorResult("pqh_init: %v", err)
	}
	res, err := check.Init(a.Path)
	if err != nil {
		return errorResult("pqh_init: %v", err)
	}
	structured := map[string]any{
		"written": orEmpty(res.Written),
		"skipped": orEmpty(res.Skipped),
	}
	body, _ := json.MarshalIndent(structured, "", "  ")
	return textResult(string(body), structured)
}

func callCatalogue(args json.RawMessage) *toolResult {
	if len(args) > 0 {
		var a struct{}
		if err := decodeArgs(args, &a); err != nil {
			return errorResult("pqh_catalogue: invalid arguments (want {}; unknown keys are rejected): %v", err)
		}
	}
	type entry struct {
		ID       string `json:"id"`
		Domain   string `json:"domain"`
		Severity string `json:"severity"`
		Title    string `json:"title"`
	}
	checks := []entry{}
	for _, c := range check.Catalogue() {
		checks = append(checks, entry{c.ID, c.Domain, string(c.Severity), c.Title})
	}
	structured := map[string]any{
		"gate_version":   check.ToolVersion,
		"catalogue_hash": check.CatalogueHash(),
		"checks":         checks,
	}
	body, _ := json.MarshalIndent(structured, "", "  ")
	return textResult(string(body), structured)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
