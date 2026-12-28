package finding

import "testing"

// Skipped code directories cap verdict and score; .git alone does not.
func TestAudit2SkippedCodeDirCaps(t *testing.T) {
	for _, dir := range []string{"node_modules", "vendor", "target", "coverage", ".venv", "__pycache__", "apps/web/node_modules"} {
		if v := VerdictForReport(nil, nil, 0, ProfilePaid, []string{dir}); v != VerdictPassWithFixes {
			t.Errorf("skipped %s: verdict=%s, want PASS WITH FIXES", dir, v)
		}
		if s := ScoreForReport(nil, nil, 0, VerdictPassWithFixes, []string{dir}); s != 94 {
			t.Errorf("skipped %s: score=%d, want 94", dir, s)
		}
	}
	if v := VerdictForReport(nil, nil, 0, ProfilePaid, []string{".git"}); v != VerdictPass {
		t.Errorf("skipped .git alone: verdict=%s, want PASS", v)
	}
	if s := ScoreForReport(nil, nil, 0, VerdictPass, []string{".git"}); s != 100 {
		t.Errorf("skipped .git alone: score=%d, want 100", s)
	}
	// Existing callers without skipped dirs are unchanged.
	if v := VerdictForReport(nil, nil, 0, ProfilePaid); v != VerdictPass {
		t.Errorf("no skipped dirs: verdict=%s, want PASS", v)
	}
}
