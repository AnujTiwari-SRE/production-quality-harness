package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// drive feeds newline-delimited messages through Serve and returns
// the decoded replies, one per line.
func drive(t *testing.T, msgs ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := Serve(strings.NewReader(strings.Join(msgs, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	var replies []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("reply is not JSON: %q (%v)", line, err)
		}
		replies = append(replies, m)
	}
	return replies
}

func result(t *testing.T, reply map[string]any) map[string]any {
	t.Helper()
	if e, ok := reply["error"]; ok {
		t.Fatalf("unexpected JSON-RPC error: %v", e)
	}
	r, ok := reply["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result object in %v", reply)
	}
	return r
}

func TestInitialize(t *testing.T) {
	replies := drive(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`)
	if len(replies) != 1 {
		t.Fatalf("want 1 reply, got %d", len(replies))
	}
	r := result(t, replies[0])
	if r["protocolVersion"] != "2025-03-26" {
		t.Errorf("protocolVersion = %v, want echoed 2025-03-26", r["protocolVersion"])
	}
	info, _ := r["serverInfo"].(map[string]any)
	if info["name"] != "pqh" || info["version"] == "" || info["version"] == nil {
		t.Errorf("serverInfo = %v, want name pqh with a version", info)
	}
	caps, _ := r["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Errorf("capabilities = %v, want tools", caps)
	}
	// Unknown client version falls back to the default.
	replies = drive(t, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	if got := result(t, replies[0])["protocolVersion"]; got != defaultProtocolVersion {
		t.Errorf("fallback protocolVersion = %v, want %s", got, defaultProtocolVersion)
	}
}

func TestNotificationGetsNoReply(t *testing.T) {
	replies := drive(t,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":7,"method":"ping"}`,
	)
	if len(replies) != 1 {
		t.Fatalf("want exactly 1 reply (ping only), got %d: %v", len(replies), replies)
	}
	if replies[0]["id"] != float64(7) {
		t.Errorf("reply id = %v, want 7", replies[0]["id"])
	}
}

func TestToolsList(t *testing.T) {
	replies := drive(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools, _ := result(t, replies[0])["tools"].([]any)
	if len(tools) != 3 {
		t.Fatalf("want 3 tools, got %d", len(tools))
	}
	names := map[string]bool{}
	for _, raw := range tools {
		tool, _ := raw.(map[string]any)
		names[tool["name"].(string)] = true
		schema, _ := tool["inputSchema"].(map[string]any)
		if schema["type"] != "object" {
			t.Errorf("tool %v inputSchema = %v, want object schema", tool["name"], schema)
		}
		if tool["description"] == "" {
			t.Errorf("tool %v has no description", tool["name"])
		}
	}
	for _, want := range []string{"pqh_check", "pqh_init", "pqh_catalogue"} {
		if !names[want] {
			t.Errorf("tools/list missing %s (have %v)", want, names)
		}
	}
}

func callMsg(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

func TestToolsCallCheckGoodAndBad(t *testing.T) {
	good := filepath.Join("..", "..", "testdata", "goodapp")
	bad := filepath.Join("..", "..", "testdata", "badapp")
	replies := drive(t,
		callMsg(1, "pqh_check", `{"path":`+quote(good)+`,"profile":"paid"}`),
		callMsg(2, "pqh_check", `{"path":`+quote(bad)+`,"profile":"paid"}`),
	)
	if len(replies) != 2 {
		t.Fatalf("want 2 replies, got %d", len(replies))
	}
	goodRes := result(t, replies[0])
	if goodRes["isError"] != false {
		t.Errorf("goodapp isError = %v, want false", goodRes["isError"])
	}
	sc, _ := goodRes["structuredContent"].(map[string]any)
	if sc["verdict"] != "PASS" || sc["exit_code"] != float64(0) {
		t.Errorf("goodapp structured = verdict %v exit %v, want PASS/0", sc["verdict"], sc["exit_code"])
	}
	// Content text is the JSON report itself.
	content, _ := goodRes["content"].([]any)
	text, _ := content[0].(map[string]any)["text"].(string)
	var report map[string]any
	if err := json.Unmarshal([]byte(text), &report); err != nil {
		t.Fatalf("content text is not the JSON report: %v", err)
	}
	if report["verdict"] != "PASS" || report["catalogue_hash"] == "" {
		t.Errorf("report verdict/hash = %v/%v", report["verdict"], report["catalogue_hash"])
	}

	badRes := result(t, replies[1])
	// FAIL is a verdict, not a tool error.
	if badRes["isError"] != false {
		t.Errorf("badapp isError = %v, want false (FAIL is a result)", badRes["isError"])
	}
	sc, _ = badRes["structuredContent"].(map[string]any)
	if sc["verdict"] != "FAIL" || sc["exit_code"] != float64(2) {
		t.Errorf("badapp structured = verdict %v exit %v, want FAIL/2", sc["verdict"], sc["exit_code"])
	}
}

func TestToolsCallCheckBadPathAndProfile(t *testing.T) {
	replies := drive(t,
		callMsg(1, "pqh_check", `{"path":"/nonexistent/pqh-mcp-test"}`),
		callMsg(2, "pqh_check", `{"path":"." ,"profile":"enterprise"}`),
		callMsg(3, "pqh_check", `{}`),
	)
	for i, reply := range replies {
		if got := result(t, reply)["isError"]; got != true {
			t.Errorf("reply %d isError = %v, want true", i, got)
		}
	}
}

func TestToolsCallCatalogue(t *testing.T) {
	replies := drive(t, callMsg(1, "pqh_catalogue", `{}`))
	sc, _ := result(t, replies[0])["structuredContent"].(map[string]any)
	if sc["catalogue_hash"] == "" || sc["catalogue_hash"] == nil {
		t.Errorf("catalogue_hash missing in %v", sc)
	}
	checks, _ := sc["checks"].([]any)
	if len(checks) == 0 {
		t.Fatal("catalogue returned no checks")
	}
	first, _ := checks[0].(map[string]any)
	for _, k := range []string{"id", "domain", "severity", "title"} {
		if first[k] == "" || first[k] == nil {
			t.Errorf("catalogue entry missing %s: %v", k, first)
		}
	}
}

func TestToolsCallInitIdempotent(t *testing.T) {
	dir := t.TempDir()
	replies := drive(t,
		callMsg(1, "pqh_init", `{"path":`+quote(dir)+`}`),
		callMsg(2, "pqh_init", `{"path":`+quote(dir)+`}`),
	)
	first, _ := result(t, replies[0])["structuredContent"].(map[string]any)
	if written, _ := first["written"].([]any); len(written) == 0 {
		t.Errorf("first pqh_init wrote nothing: %v", first)
	}
	second, _ := result(t, replies[1])["structuredContent"].(map[string]any)
	if written, _ := second["written"].([]any); len(written) != 0 {
		t.Errorf("second pqh_init wrote %v, want idempotent no-op", written)
	}
	if skipped, _ := second["skipped"].([]any); len(skipped) == 0 {
		t.Errorf("second pqh_init skipped nothing: %v", second)
	}
}

func TestMalformedJSONKeepsServing(t *testing.T) {
	replies := drive(t,
		`this is not json`,
		`{"jsonrpc":"2.0","id":9,"method":"ping"}`,
	)
	if len(replies) != 2 {
		t.Fatalf("want 2 replies, got %d", len(replies))
	}
	errObj, _ := replies[0]["error"].(map[string]any)
	if errObj["code"] != float64(codeParseError) {
		t.Errorf("malformed error code = %v, want %d", errObj["code"], codeParseError)
	}
	if replies[0]["id"] != nil {
		t.Errorf("parse error id = %v, want null", replies[0]["id"])
	}
	if replies[1]["id"] != float64(9) {
		t.Errorf("server did not keep serving after parse error: %v", replies[1])
	}
}

func TestUnknownMethodAndTool(t *testing.T) {
	replies := drive(t,
		`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`,
		callMsg(2, "pqh_nope", `{}`),
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}`,
	)
	want := []int{codeMethodNotFound, codeInvalidParams, codeInvalidParams}
	for i, reply := range replies {
		errObj, _ := reply["error"].(map[string]any)
		if errObj["code"] != float64(want[i]) {
			t.Errorf("reply %d error code = %v, want %d", i, errObj["code"], want[i])
		}
	}
}

// quote quotes s as a JSON string.
func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
