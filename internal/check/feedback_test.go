package check

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordFeedbackAppendAndValidate(t *testing.T) {
	dir := t.TempDir()
	e, err := RecordFeedback(dir, "PQH-SEC-001", false, "fixture key, already rotated")
	if err != nil {
		t.Fatal(err)
	}
	if e.Check != "PQH-SEC-001" || e.Useful || e.GateVersion != ToolVersion || e.CatalogueHash != CatalogueHash() || e.TS == "" {
		t.Fatalf("bad entry %+v", e)
	}
	if _, err := RecordFeedback(dir, "PQH-SEC-001", true, "caught a real leak"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, ".pqh", "feedback.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 JSONL lines, got %d", len(lines))
	}
	var decoded Feedback
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatal(err)
	}
}

func TestRecordFeedbackRejects(t *testing.T) {
	dir := t.TempDir()
	cases := []struct{ id, reason string }{
		{"PQH-NOPE-999", "x"},
		{"PQH-SEC-001", strings.Repeat("a", 501)},
		{"PQH-SEC-001", "key was " + "AKIA" + "IOSFODNN7EXAMPLE1"},
		{"PQH-SEC-001", "token " + "ghp_" + "1234567890abcdefghij1234"},
		{"PQH-SEC-001", "password = hunter2hunter2"},
		{"PQH-SEC-001", "value aB3dE5gH7jK9mN2pQ4sT6vX8zA1cE3gH"},
	}
	for _, c := range cases {
		if _, err := RecordFeedback(dir, c.id, true, c.reason); err == nil {
			t.Errorf("expected rejection for %q / %q", c.id, c.reason)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".pqh", "feedback.jsonl")); !os.IsNotExist(err) {
		t.Fatal("nothing must be written on rejection")
	}
}

func seedFeedback(t *testing.T, dir, id string, useful, notUseful int) {
	t.Helper()
	for i := 0; i < useful; i++ {
		if _, err := RecordFeedback(dir, id, true, ""); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < notUseful; i++ {
		if _, err := RecordFeedback(dir, id, false, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStatsThresholdsAndSampleGuard(t *testing.T) {
	dir := t.TempDir()
	seedFeedback(t, dir, "PQH-SEC-001", 9, 1)  // 10% -> probation
	seedFeedback(t, dir, "PQH-SEC-009", 7, 3)  // 30% -> human-review
	seedFeedback(t, dir, "PQH-ARC-004", 0, 3)  // 100% but <10 samples
	seedFeedback(t, dir, "PQH-REL-004", 19, 1) // 5% -> ok
	stats, err := LoadFeedbackStats(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"PQH-SEC-001": "probation",
		"PQH-SEC-009": "human-review",
		"PQH-ARC-004": "insufficient-data",
		"PQH-REL-004": "ok",
	}
	if stats.TotalEntries != 43 || stats.SkippedLines != 0 {
		t.Fatalf("totals %+v", stats)
	}
	for _, cs := range stats.Checks {
		if want[cs.Check] != cs.Status {
			t.Errorf("%s status %s want %s (rate %.2f total %d)", cs.Check, cs.Status, want[cs.Check], cs.NotUsefulRate, cs.Total)
		}
	}
	if !strings.Contains(stats.Note, "never auto-demote") {
		t.Fatal("anti-weakening note missing")
	}
}

func TestStatsMissingAndMalformed(t *testing.T) {
	dir := t.TempDir()
	stats, err := LoadFeedbackStats(dir)
	if err != nil || stats.TotalEntries != 0 || len(stats.Checks) != 0 {
		t.Fatalf("missing file: %+v %v", stats, err)
	}
	seedFeedback(t, dir, "PQH-SEC-001", 1, 0)
	f, _ := os.OpenFile(filepath.Join(dir, ".pqh", "feedback.jsonl"), os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString("not json\n{\"check\":\"PQH-XXX-1\",\"useful\":true}\n\n")
	f.Close()
	stats, err = LoadFeedbackStats(dir)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 1 || stats.SkippedLines != 2 {
		t.Fatalf("malformed handling %+v", stats)
	}
	out, err := json.Marshal(stats)
	if err != nil || !strings.Contains(string(out), `"not_useful_rate"`) {
		t.Fatalf("json shape %s %v", out, err)
	}
}
