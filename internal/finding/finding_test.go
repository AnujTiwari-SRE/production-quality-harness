package finding

import "testing"

func TestScoreCapPerCheck(t *testing.T) {
	var many []Finding
	for i := 0; i < 89; i++ {
		many = append(many, Finding{ID: "PQH-SEC-001", Severity: SeverityCritical})
	}
	if got := ScoreFor(many); got != 60 {
		t.Errorf("89 same-check criticals: score=%d want 60 (cap 40)", got)
	}
	four := []Finding{
		{ID: "A", Severity: SeverityCritical}, {ID: "B", Severity: SeverityCritical},
		{ID: "C", Severity: SeverityCritical}, {ID: "D", Severity: SeverityCritical},
	}
	if got := ScoreFor(four); got != 0 {
		t.Errorf("four distinct criticals: score=%d want 0", got)
	}
	if got := ScoreFor([]Finding{{ID: "A", Severity: SeverityInfo}}); got != 100 {
		t.Errorf("info only: score=%d want 100", got)
	}
}

func TestScoreForReportCaps(t *testing.T) {
	if got := ScoreForReport(nil, []Unknown{{CheckID: "X"}}, 0, VerdictPassWithFixes); got != 89 {
		t.Errorf("unknown cap: %d want 89", got)
	}
	if got := ScoreForReport(nil, nil, 1, VerdictPassWithFixes); got != 94 {
		t.Errorf("suppression cap: %d want 94", got)
	}
	if got := ScoreForReport(nil, nil, 0, VerdictFail); got != 74 {
		t.Errorf("FAIL never shows 100: %d want 74", got)
	}
}

func TestVerdictRules(t *testing.T) {
	info := []Finding{{ID: "A", Severity: SeverityInfo}}
	if v := VerdictFor(info, ProfilePaid); v != VerdictPass {
		t.Errorf("info must not downgrade PASS; got %s", v)
	}
	if v := VerdictForReport(nil, []Unknown{{CheckID: "X"}}, 0, ProfilePaid); v != VerdictFail {
		t.Errorf("unknown at paid must FAIL; got %s", v)
	}
	if v := VerdictForReport(nil, nil, 1, ProfilePublic); v != VerdictPassWithFixes {
		t.Errorf("suppression must downgrade PASS; got %s", v)
	}
	medium := []Finding{{ID: "A", Severity: SeverityMedium}}
	if v := VerdictFor(medium, ProfilePublic); v != VerdictPassWithFixes {
		t.Errorf("medium at public: %s", v)
	}
	if v := VerdictFor(medium, ProfilePaid); v != VerdictFail {
		t.Errorf("medium at paid: %s", v)
	}
}
