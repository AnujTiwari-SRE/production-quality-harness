package main

import (
	"strings"
	"testing"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
)

func TestRound3TextReportUnknownsAndFailTail(t *testing.T) {
	report := &finding.Report{
		Verdict: finding.VerdictFail, Profile: finding.ProfilePaid,
		GateVersion: "0.5.1", CatalogueHash: "abc",
		Unknowns:        []finding.Unknown{{CheckID: "PQH-SCAN-001", Reason: "x"}},
		UnknownsOmitted: 7,
	}
	var out strings.Builder
	printReport(&out, report, false)
	text := out.String()
	if !strings.Contains(text, "unknowns: 8 (7 omitted from listing)") {
		t.Errorf("header must use total unknowns incl omitted; got:\n%s", text)
	}
	if strings.Contains(text, "No findings. Deterministic checks passed") {
		t.Errorf("FAIL verdict must not carry the passed tail; got:\n%s", text)
	}
	// Clean PASS keeps the tail.
	report.Verdict = finding.VerdictPass
	report.Unknowns = nil
	report.UnknownsOmitted = 0
	out.Reset()
	printReport(&out, report, false)
	if !strings.Contains(out.String(), "No findings. Deterministic checks passed") {
		t.Errorf("clean PASS must keep the passed tail; got:\n%s", out.String())
	}
}
