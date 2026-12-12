package main

// Polish Phase 2: anon key must never reach stdout/stderr, human
// or JSON probe output.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func captureRun(t *testing.T, args []string) (code int, stdout, stderr string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, _ := os.Pipe()
	rErr, wErr, _ := os.Pipe()
	os.Stdout, os.Stderr = wOut, wErr
	code = run(args)
	wOut.Close()
	wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	out, _ := io.ReadAll(rOut)
	errb, _ := io.ReadAll(rErr)
	return code, string(out), string(errb)
}

func TestProbeCLINeverEchoesAnonKey(t *testing.T) {
	anon := "anon-key-" + "never-echo-this"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/v1/":
			json.NewEncoder(w).Encode(map[string]any{"paths": map[string]any{"/users": map[string]any{}}})
		case "/rest/v1/users":
			json.NewEncoder(w).Encode([]map[string]any{{"id": 1, "email": "a@b.c"}})
		default:
			w.WriteHeader(200)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, extra := range [][]string{{}, {"--json"}} {
		args := append([]string{"probe", "--url", srv.URL, "--supabase-url", srv.URL,
			"--anon-key", anon, "--profile", "paid"}, extra...)
		code, stdout, stderr := captureRun(t, args)
		if code != 2 {
			t.Errorf("readable table must exit 2, got %d (stdout=%s)", code, stdout)
		}
		if strings.Contains(stdout, anon) || strings.Contains(stderr, anon) {
			t.Errorf("anon key leaked to stdout/stderr (extra=%v)", extra)
		}
		if strings.Contains(stdout, "a@b.c") {
			t.Error("row content leaked to stdout")
		}
	}
}
