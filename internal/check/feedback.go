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

// Extra secret shapes the provider patterns do not cover yet
// (feedback reasons get committed/shared, so the guard is broad):
// Supabase secret/personal tokens, GitLab PATs, npm tokens,
// credential query parameters, and Authorization header values.
var feedbackSecretRes = []*regexp.Regexp{
	regexp.MustCompile(`sb_secret_[A-Za-z0-9_\-]{8,}`),
	regexp.MustCompile(`sbp_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`glpat-[A-Za-z0-9_\-]{16,}`),
	regexp.MustCompile(`npm_[A-Za-z0-9]{16,}`),
}

// Authorization header values, checked manually below so prose
// like "Basic authentication is missing" stays allowed: a real
// credential token carries a digit or symbol, not just letters.
var feedbackAuthHeaderRe = regexp.MustCompile(`(?i)\b(?:Basic|Bearer)\s+([A-Za-z0-9+/._\-]{12,}={0,2})`)

var feedbackQuerySecretRe = regexp.MustCompile(`(?i)[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password)=([^&\s'"]+)`)

// Short credential assignments the main patterns miss (they require
// quoted or whole-line values of 8+ chars): "password = hunter2".
var feedbackShortAssignRe = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\s*[:=]\s*['"]?([^\s'"]{4,})`)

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
	for _, re := range feedbackSecretRes {
		if re.MatchString(s) {
			return true
		}
	}
	for _, m := range feedbackAuthHeaderRe.FindAllStringSubmatch(s, -1) {
		if strings.ContainsAny(m[1], "0123456789+/=_-.") {
			return true
		}
	}
	for _, m := range feedbackQuerySecretRe.FindAllStringSubmatch(s, -1) {
		v := m[1]
		if placeholderValueRe.MatchString(v) || dummyValue(v) {
			continue
		}
		// Short plain words ("token=expired") are prose; a value
		// with a digit or real length is credential-shaped.
		if len(v) >= 8 || (len(v) >= 6 && strings.ContainsAny(v, "0123456789")) {
			return true
		}
	}
	for _, m := range feedbackShortAssignRe.FindAllStringSubmatch(s, -1) {
		v := strings.TrimRight(m[1], ".,;)")
		if placeholderValueRe.MatchString(v) || dummyValue(v) {
			continue
		}
		var digit, upper, lower, symbol bool
		for _, r := range v {
			switch {
			case unicode.IsDigit(r):
				digit = true
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsLower(r):
				lower = true
			default:
				symbol = true
			}
		}
		// "password = required" / "secret = rotated" stay allowed;
		// digit/symbol/mixed-case or long values do not.
		if len(v) >= 10 || (len(v) >= 6 && (digit || symbol || (upper && lower))) {
			return true
		}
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
	// Never append through a symlinked .pqh or onto a
	// symlinked/FIFO leaf: a hostile tree must not redirect or
	// hang feedback writes.
	if err := ensureRealDir(dir); err != nil {
		return Feedback{}, err
	}
	leafPath := filepath.Join(dir, "feedback.jsonl")
	leaf, leafErr := checkRegularLeaf(leafPath)
	if leafErr != nil && !os.IsNotExist(leafErr) {
		return Feedback{}, leafErr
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
	flags := os.O_APPEND | os.O_WRONLY
	if os.IsNotExist(leafErr) {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(leafPath, flags, 0o644)
	if err != nil && os.IsExist(err) && os.IsNotExist(leafErr) {
		// A concurrent first writer created it: re-check and append.
		leaf, leafErr = checkRegularLeaf(leafPath)
		if leafErr != nil {
			return Feedback{}, leafErr
		}
		f, err = os.OpenFile(leafPath, os.O_APPEND|os.O_WRONLY, 0o644)
	}
	if err != nil {
		return Feedback{}, err
	}
	defer f.Close()
	// Verify we opened the regular file we checked (or the fresh
	// one we just created), not a swapped-in symlink target.
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() ||
		(leaf != nil && !os.SameFile(leaf, info)) {
		return Feedback{}, fmt.Errorf("feedback file changed while opening; nothing written")
	}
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
	// Lstat before open: a symlinked .pqh/leaf is refused and a
	// FIFO/device leaf errors cleanly instead of hanging.
	dir := filepath.Join(path, ".pqh")
	if info, err := os.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return stats, fmt.Errorf("refusing to read feedback through symlinked .pqh directory")
	}
	leafPath := filepath.Join(dir, "feedback.jsonl")
	leaf, err := checkRegularLeaf(leafPath)
	if err != nil {
		if os.IsNotExist(err) {
			return stats, nil
		}
		return stats, err
	}
	if leaf.Size() > 64<<20 {
		return stats, fmt.Errorf("feedback file is implausibly large (%d bytes); refusing to read it", leaf.Size())
	}
	f, err := os.Open(leafPath)
	if err != nil {
		if os.IsNotExist(err) {
			return stats, nil
		}
		return stats, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || !os.SameFile(leaf, info) {
		return stats, fmt.Errorf("feedback file changed while opening; refusing to read it")
	}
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
