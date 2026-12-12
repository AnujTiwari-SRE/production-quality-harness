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
