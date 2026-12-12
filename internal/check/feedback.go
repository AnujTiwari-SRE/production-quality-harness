package check

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Feedback is one usefulness mark on a check, appended to
// .pqh/feedback.jsonl. It is measurement, never a gate input: stats
// can flag a check for probation/human review, but nothing here
// demotes, disables, or softens a check (anti-weakening). Demotion
// requires measured false-positive evidence, human approval, and an
// expiry, recorded like a suppression.
type Feedback struct {
	TS            string `json:"ts"`
	Check         string `json:"check"`
	Useful        bool   `json:"useful"`
	Reason        string `json:"reason,omitempty"`
	GateVersion   string `json:"gate_version"`
	CatalogueHash string `json:"catalogue_hash"`
}

const maxFeedbackReason = 500

// MinFeedbackSamples guards the Tricorder thresholds: below this a
// check is "insufficient data" and is never flagged.
const MinFeedbackSamples = 10

var longTokenRe = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9_\-+/=]{31,}`)

// secretLikeReason reports whether free text looks like it contains a
// secret value. Feedback files get committed and shared; a reason
// must describe the finding, never paste the credential.
func secretLikeReason(s string) bool {
	for _, p := range providerPatterns {
		if p.re.MatchString(s) {
			return true
		}
	}
	if privateKeyHeaderRe.MatchString(s) || gcpServiceAcctRe.MatchString(s) {
		return true
	}
	if m := urlPasswordScanRe.FindStringSubmatch(s); m != nil && !placeholderValueRe.MatchString(m[3]) {
		return true
	}
	if assignmentRe.MatchString(s) || unquotedAssignRe.MatchString(s) {
		return true
	}
	for _, tok := range longTokenRe.FindAllString(s, -1) {
		var digit, upper, lower bool
		for _, r := range tok {
			switch {
			case unicode.IsDigit(r):
				digit = true
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsLower(r):
				lower = true
			}
		}
		// Long mixed token: key-shaped. Plain words, check IDs, and
		// short hashes stay allowed.
		if digit && (upper || lower) {
			return true
		}
	}
	return false
}

// RecordFeedback validates and appends one entry to
// <path>/.pqh/feedback.jsonl (created if needed). Append-only:
// history is never rewritten. On any validation error nothing is
// written.
func RecordFeedback(path, checkID string, useful bool, reason string) (Feedback, error) {
	if _, ok := catalogueByID[checkID]; !ok {
		return Feedback{}, fmt.Errorf("unknown check ID %q (see pqh catalogue)", checkID)
	}
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) > maxFeedbackReason {
		return Feedback{}, fmt.Errorf("reason too long (%d chars, max %d)", len([]rune(reason)), maxFeedbackReason)
	}
	if secretLikeReason(reason) {
		return Feedback{}, fmt.Errorf("reason looks like it contains a secret value; describe the finding without pasting credentials (nothing written)")
	}
	if path == "" {
		path = "."
	}
	dir := filepath.Join(path, ".pqh")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Feedback{}, err
	}
	entry := Feedback{
		TS:            time.Now().UTC().Format(time.RFC3339),
		Check:         checkID,
		Useful:        useful,
		Reason:        reason,
		GateVersion:   ToolVersion,
		CatalogueHash: CatalogueHash(),
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return Feedback{}, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "feedback.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return Feedback{}, err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return Feedback{}, err
	}
	return entry, nil
}

// CheckStats is the per-check usefulness summary.
type CheckStats struct {
	Check         string  `json:"check"`
	Total         int     `json:"total"`
	Useful        int     `json:"useful"`
	NotUseful     int     `json:"not_useful"`
	NotUsefulRate float64 `json:"not_useful_rate"`
	// Status: ok | insufficient-data | probation | human-review.
	Status string `json:"status"`
}

// FeedbackStats is the pqh stats report.
type FeedbackStats struct {
	GateVersion   string       `json:"gate_version"`
	CatalogueHash string       `json:"catalogue_hash"`
	TotalEntries  int          `json:"total_entries"`
	SkippedLines  int          `json:"skipped_lines"`
	Checks        []CheckStats `json:"checks"`
	Note          string       `json:"note"`
}

const statsNote = "Stats never auto-demote or disable a check. Probation (>=10% not-useful) and human review (>25%) require measured false-positive evidence, human approval, and an expiry before any demotion (anti-weakening)."

// LoadFeedbackStats reads <path>/.pqh/feedback.jsonl. A missing file
// is a friendly zero report, not an error. Malformed lines (bad JSON,
// unknown check ID) are counted as skipped, never silently dropped.
func LoadFeedbackStats(path string) (FeedbackStats, error) {
	if path == "" {
		path = "."
	}
	stats := FeedbackStats{
		GateVersion:   ToolVersion,
		CatalogueHash: CatalogueHash(),
		Checks:        []CheckStats{},
		Note:          statsNote,
	}
	f, err := os.Open(filepath.Join(path, ".pqh", "feedback.jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			return stats, nil
		}
		return stats, err
	}
	defer f.Close()
	byCheck := map[string]*CheckStats{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Feedback
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			stats.SkippedLines++
			continue
		}
		if _, ok := catalogueByID[e.Check]; !ok {
			stats.SkippedLines++
			continue
		}
		cs := byCheck[e.Check]
		if cs == nil {
			cs = &CheckStats{Check: e.Check}
			byCheck[e.Check] = cs
		}
		cs.Total++
		if e.Useful {
			cs.Useful++
		} else {
			cs.NotUseful++
		}
		stats.TotalEntries++
	}
	if err := sc.Err(); err != nil {
		return stats, err
	}
	for _, cs := range byCheck {
		cs.NotUsefulRate = float64(cs.NotUseful) / float64(cs.Total)
		switch {
		case cs.Total < MinFeedbackSamples:
			cs.Status = "insufficient-data"
		case cs.NotUsefulRate > 0.25:
			cs.Status = "human-review"
		case cs.NotUsefulRate >= 0.10:
			cs.Status = "probation"
		default:
			cs.Status = "ok"
		}
		stats.Checks = append(stats.Checks, *cs)
	}
	sort.Slice(stats.Checks, func(i, j int) bool {
		if stats.Checks[i].NotUsefulRate != stats.Checks[j].NotUsefulRate {
			return stats.Checks[i].NotUsefulRate > stats.Checks[j].NotUsefulRate
		}
		return stats.Checks[i].Check < stats.Checks[j].Check
	})
	return stats, nil
}
