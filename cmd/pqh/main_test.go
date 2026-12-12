package main

import (
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/check"
	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

// --quiet hides non-blocking findings in human output only; the
// verdict/exit contract and JSON are unchanged.
func TestQuietHidesNonBlocking(t *testing.T) {
	report, err := check.Run("../../testdata/iac-bad", finding.ProfilePublic)
	if err != nil {
		t.Fatal(err)
	}
	var full, quiet strings.Builder
	printReport(&full, report, false)
	printReport(&quiet, report, true)
	if !strings.Contains(full.String(), "PQH-IAC-015") {
		t.Fatal("full report should list medium findings")
	}
	if strings.Contains(quiet.String(), "PQH-IAC-015") {
		t.Error("quiet report must hide medium (non-blocking at public) findings")
	}
	if !strings.Contains(quiet.String(), "PQH-IAC-013") {
		t.Error("quiet report must still show blocking critical findings")
	}
	if !strings.Contains(quiet.String(), "non-blocking finding(s) hidden") {
		t.Error("quiet report must summarise hidden findings")
	}
	if report.Verdict.ExitCode() != 2 {
		t.Errorf("exit code changed under quiet: %d", report.Verdict.ExitCode())
	}
}

func TestFeedbackCLIValidation(t *testing.T) {
	dir := t.TempDir()
	if code := run([]string{"feedback", "--check", "PQH-SEC-001", "--useful", "--not-useful", "--path", dir}); code != 2 {
		t.Errorf("both flags: exit %d want 2", code)
	}
	if code := run([]string{"feedback", "--check", "PQH-SEC-001", "--path", dir}); code != 2 {
		t.Errorf("neither flag: exit %d want 2", code)
	}
	if code := run([]string{"feedback", "--useful", "--path", dir}); code != 2 {
		t.Errorf("no check: exit %d want 2", code)
	}
	if code := run([]string{"feedback", "--check", "PQH-SEC-001", "--not-useful", "--reason", "noise", "--path", dir}); code != 0 {
		t.Errorf("valid feedback: exit %d want 0", code)
	}
	if code := run([]string{"stats", "--path", dir}); code != 0 {
		t.Errorf("stats: exit %d want 0", code)
	}
	if code := run([]string{"stats", "--path", t.TempDir(), "--json"}); code != 0 {
		t.Errorf("stats missing file: exit %d want 0", code)
	}
}
