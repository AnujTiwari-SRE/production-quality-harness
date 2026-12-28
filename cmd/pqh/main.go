// Command pqh is the deterministic production-gate checker.
//
//	pqh check <path> [--profile prototype|public|paid] [--json]
//	pqh hosts
//	pqh version
//
// Exit codes: 0 PASS, 1 PASS WITH FIXES, 2 FAIL (or usage/runtime error
// reported on stderr with exit 2; distinguish by the absence of a report).
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/check"
	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
	"github.com/AnujTiwari-SRE/production-quality-harness/internal/mcp"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "check":
		return runCheck(args[1:])
	case "probe":
		return runProbe(args[1:])
	case "init":
		return runInit(args[1:])
	case "feedback":
		return runFeedback(args[1:])
	case "stats":
		return runStats(args[1:])
	case "mcp":
		return runMCP(args[1:], os.Stdout, os.Stderr)
	case "catalogue", "hosts", "version", "--version", "-v":
		if len(args) > 1 {
			fmt.Fprintf(os.Stderr, "pqh: %s takes no arguments\n", args[0])
			return 2
		}
		switch args[0] {
		case "catalogue":
			printCatalogue()
		case "hosts":
			printHosts()
		default:
			fmt.Printf("pqh %s (findings schema %s)\n", check.ToolVersion, finding.SchemaVersion)
		}
		return 0
	case "help", "--help", "-h":
		usage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "pqh: unknown command %q\n\n", args[0])
		usage(os.Stderr)
		return 2
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `pqh — production-quality gate checker

Usage:
  pqh check <path> [--profile prototype|public|paid] [--json] [--quiet]
                   [--baseline[=<path>]] [--write-baseline] [--audit-deps]
  pqh check -- <path-starting-with-dash>
  pqh probe --url <staging-url> [--supabase-url <url> --anon-key <key>]
            [--profile prototype|public|paid] [--json]
  pqh init [path]
  pqh feedback --check <ID> --useful|--not-useful [--reason "..."] [--path <dir>]
  pqh stats [--path <dir>] [--json]
  pqh mcp            MCP server over stdio (tools: pqh_check, pqh_init, pqh_catalogue)
  pqh mcp --print-config [claude|cursor|vscode]
                     print a ready-to-paste MCP config snippet (JSON to
                     stdout, paste instructions to stderr; writes nothing)
  pqh catalogue
  pqh hosts
  pqh version

Exit codes: 0 PASS, 1 PASS WITH FIXES, 2 FAIL.
The gate is decided by deterministic checks with evidence.
A model may explain and fix findings; it cannot upgrade a verdict.
`)
}

// runMCP runs the stdio MCP server, or with --print-config prints a
// ready-to-paste host config snippet. Print mode writes nothing:
// JSON goes to stdout (pure, parseable), paste instructions to stderr.
func runMCP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if err := mcp.Serve(os.Stdin, stdout); err != nil {
			fmt.Fprintln(stderr, "pqh mcp:", err)
			return 2
		}
		return 0
	}
	if args[0] != "--print-config" || len(args) > 2 {
		fmt.Fprintln(stderr, "pqh: usage: pqh mcp [--print-config [claude|cursor|vscode]]")
		return 2
	}
	host := ""
	if len(args) == 2 {
		host = args[1]
	}
	exe, err := mcp.ExecutablePath()
	if err != nil {
		fmt.Fprintln(stderr, "pqh mcp --print-config: cannot resolve executable path:", err)
		return 2
	}
	snippet, instruction, err := mcp.PrintConfig(exe, host)
	if err != nil {
		fmt.Fprintln(stderr, "pqh mcp --print-config:", err)
		return 2
	}
	fmt.Fprintln(stderr, instruction)
	fmt.Fprint(stdout, string(snippet))
	return 0
}

func runCheck(args []string) int {
	var path string
	var profile finding.Profile
	asJSON := false
	quiet := false
	opts := check.Options{}
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--":
			if path != "" || i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "pqh: -- must be followed by exactly one path")
				return 2
			}
			path = args[i+1]
			i++
		case args[i] == "--profile":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "pqh: --profile requires a value (prototype, public, or paid)")
				return 2
			}
			i++
			p, err := finding.ParseProfile(args[i])
			if err != nil {
				fmt.Fprintln(os.Stderr, "pqh:", err)
				return 2
			}
			profile = p
		case args[i] == "--json":
			asJSON = true
		case args[i] == "--quiet":
			quiet = true
		case args[i] == "--write-baseline":
			opts.WriteBaseline = true
		case args[i] == "--audit-deps":
			opts.AuditDeps = true
		case args[i] == "--baseline":
			// Optional value: consume the next arg only if it is
			// not a flag and a path was already given, so
			// `pqh check --baseline .` still treats . as the path
			// and auto-detects .pqh/baseline.json.
			if path != "" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				opts.BaselinePath = args[i]
			}
		case strings.HasPrefix(args[i], "--baseline="):
			opts.BaselinePath = strings.TrimPrefix(args[i], "--baseline=")
			if opts.BaselinePath == "" {
				fmt.Fprintln(os.Stderr, "pqh: --baseline= requires a path")
				return 2
			}
		case args[i] == "--no-baseline":
			opts.NoBaseline = true
		case strings.HasPrefix(args[i], "--profile="):
			p, err := finding.ParseProfile(strings.TrimPrefix(args[i], "--profile="))
			if err != nil {
				fmt.Fprintln(os.Stderr, "pqh:", err)
				return 2
			}
			profile = p
		case strings.HasPrefix(args[i], "-"):
			fmt.Fprintf(os.Stderr, "pqh: unknown flag %q\n", args[i])
			return 2
		case path == "":
			path = args[i]
		default:
			fmt.Fprintln(os.Stderr, "pqh: check takes exactly one path")
			return 2
		}
	}
	if path == "" {
		path = "."
	}
	report, err := check.RunWithOptions(path, profile, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqh:", err)
		return 2
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(os.Stderr, "pqh:", err)
			return 2
		}
	} else {
		printReport(os.Stdout, report, quiet)
	}
	return report.Verdict.ExitCode()
}

// sanitizeText makes an attacker-controlled string (file path,
// evidence, suppression reason, probe note…) safe for a terminal:
// ESC/control characters (including newlines inside a field, ANSI
// sequences, and bidi overrides) become spaces and the length is
// capped, so scanned content cannot forge report lines or repaint
// the verdict. JSON output is unchanged (encoding/json escapes).
func sanitizeText(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsControl(r) || r == 0x7f ||
			(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if runes := []rune(out); len(runes) > max {
		out = string(runes[:max]) + "…[truncated]"
	}
	return out
}

func printReport(w io.Writer, r *finding.Report, quiet bool) {
	fmt.Fprintf(w, "Production gate: %s  (profile: %s, score: %d/100, %d files scanned)\n",
		sanitizeText(string(r.Verdict), 40), sanitizeText(string(r.Profile), 40), r.Score, r.ScannedFiles)
	unknownsTotal := len(r.Unknowns) + r.UnknownsOmitted
	if r.UnknownsOmitted > 0 {
		fmt.Fprintf(w, "Gate version %s, catalogue %s, suppressions: %d, unknowns: %d (%d omitted from listing)\n",
			sanitizeText(r.GateVersion, 40), sanitizeText(r.CatalogueHash, 80), r.SuppressedCount, unknownsTotal, r.UnknownsOmitted)
	} else {
		fmt.Fprintf(w, "Gate version %s, catalogue %s, suppressions: %d, unknowns: %d\n",
			sanitizeText(r.GateVersion, 40), sanitizeText(r.CatalogueHash, 80), r.SuppressedCount, unknownsTotal)
	}
	fmt.Fprintf(w, "Coverage: %d files seen, %d content-scanned, %d unscanned binary assets, skipped dirs: %s\n",
		r.FilesSeen, r.ScannedFiles, r.UnscannedFiles, sanitizeText(strings.Join(r.SkippedDirs, ", "), 500))
	for id, n := range r.FindingsOmitted {
		fmt.Fprintf(w, "  note: %d further %s findings omitted from listing (counts include them)\n", n, sanitizeText(id, 80))
	}
	for _, u := range r.Unknowns {
		fmt.Fprintf(w, "  UNKNOWN %s: %s\n", sanitizeText(u.CheckID, 80), sanitizeText(u.Reason, 1000))
	}
	if len(r.Findings) == 0 && len(r.Baselined) == 0 && r.Verdict == finding.VerdictPass {
		// Only a clean PASS gets the passed tail: under FAIL (or
		// PASS WITH FIXES from unknowns/suppressions) it would
		// contradict the verdict.
		fmt.Fprintln(w, "No findings. Deterministic checks passed; run the five-angle verification before shipping.")
	}
	shown := r.Findings
	if quiet {
		shown = nil
		hidden := map[finding.Severity]int{}
		for _, f := range r.Findings {
			if r.Profile.Blocking(f.Severity) {
				shown = append(shown, f)
			} else {
				hidden[f.Severity]++
			}
		}
		total := 0
		var parts []string
		for _, sev := range []finding.Severity{finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow, finding.SeverityInfo} {
			if hidden[sev] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", hidden[sev], sev))
				total += hidden[sev]
			}
		}
		if total > 0 {
			fmt.Fprintf(w, "  quiet: %d non-blocking finding(s) hidden (%s); run without --quiet or with --json for the full list\n",
				total, strings.Join(parts, ", "))
		}
	}
	domains := map[string][]finding.Finding{}
	var order []string
	for _, f := range shown {
		if _, seen := domains[f.Domain]; !seen {
			order = append(order, f.Domain)
		}
		domains[f.Domain] = append(domains[f.Domain], f)
	}
	sort.Strings(order)
	for _, domain := range order {
		fmt.Fprintf(w, "\n[%s]\n", sanitizeText(domain, 80))
		for _, f := range domains[domain] {
			fmt.Fprintf(w, "  %-8s %s %s\n", sanitizeText(strings.ToUpper(string(f.Severity)), 20), sanitizeText(f.ID, 80), sanitizeText(f.Title, 300))
			fmt.Fprintf(w, "           evidence: %s\n", sanitizeText(f.Evidence, 1000))
			fmt.Fprintf(w, "           fix: %s\n", sanitizeText(f.Remediation, 1000))
			fmt.Fprintf(w, "           source: %s\n", sanitizeText(f.Source, 500))
		}
	}
	for _, ex := range r.Excepted {
		fmt.Fprintf(w, "\nSuppressed %s (%s) until %s: %s\n", sanitizeText(ex.Finding.ID, 80), sanitizeText(ex.Finding.Evidence, 1000), sanitizeText(ex.Expires, 40), sanitizeText(ex.Reason, 500))
	}
	if r.BaselineWritten {
		fmt.Fprintln(w, "\nBaseline written to .pqh/baseline.json (ratchet: only new findings block from now on).")
	}
	if len(r.Baselined) > 0 {
		critHigh := 0
		for _, f := range r.Baselined {
			if f.Severity.Rank() >= finding.SeverityHigh.Rank() {
				critHigh++
			}
		}
		fmt.Fprintf(w, "\nBaselined pre-existing findings: %d (%d critical/high) — listed, counted, not blocking (except critical secret/auth at paid). Baseline is a ratchet, not forgiveness: fix them and shrink .pqh/baseline.json.\n",
			len(r.Baselined), critHigh)
		if !quiet {
			for _, f := range r.Baselined {
				fmt.Fprintf(w, "  BASELINED %-8s %s %s\n", sanitizeText(strings.ToUpper(string(f.Severity)), 20), sanitizeText(f.ID, 80), sanitizeText(f.Title, 300))
				fmt.Fprintf(w, "           evidence: %s\n", sanitizeText(f.Evidence, 1000))
			}
		}
	}
}

func runProbe(args []string) int {
	opts := check.ProbeOptions{}
	asJSON := false
	for i := 0; i < len(args); i++ {
		next := func(flag string) (string, bool) {
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "pqh: %s requires a value\n", flag)
				return "", false
			}
			i++
			return args[i], true
		}
		var v string
		var ok bool
		switch {
		case args[i] == "--url":
			if v, ok = next("--url"); !ok {
				return 2
			}
			opts.URL = v
		case strings.HasPrefix(args[i], "--url="):
			opts.URL = strings.TrimPrefix(args[i], "--url=")
		case args[i] == "--supabase-url":
			if v, ok = next("--supabase-url"); !ok {
				return 2
			}
			opts.SupabaseURL = v
		case strings.HasPrefix(args[i], "--supabase-url="):
			opts.SupabaseURL = strings.TrimPrefix(args[i], "--supabase-url=")
		case args[i] == "--anon-key":
			if v, ok = next("--anon-key"); !ok {
				return 2
			}
			opts.AnonKey = v
		case strings.HasPrefix(args[i], "--anon-key="):
			opts.AnonKey = strings.TrimPrefix(args[i], "--anon-key=")
		case args[i] == "--profile":
			if v, ok = next("--profile"); !ok {
				return 2
			}
			p, err := finding.ParseProfile(v)
			if err != nil {
				fmt.Fprintln(os.Stderr, "pqh:", err)
				return 2
			}
			opts.Profile = p
		case strings.HasPrefix(args[i], "--profile="):
			p, err := finding.ParseProfile(strings.TrimPrefix(args[i], "--profile="))
			if err != nil {
				fmt.Fprintln(os.Stderr, "pqh:", err)
				return 2
			}
			opts.Profile = p
		case args[i] == "--json":
			asJSON = true
		default:
			fmt.Fprintf(os.Stderr, "pqh: unknown probe argument %q\n", args[i])
			return 2
		}
	}
	result, err := check.Probe(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqh:", err)
		return 2
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintln(os.Stderr, "pqh:", err)
			return 2
		}
		return result.Verdict.ExitCode()
	}
	fmt.Printf("Production probe: %s  (profile: %s, score: %d/100, target: %s)\n",
		sanitizeText(string(result.Verdict), 40), sanitizeText(string(result.Profile), 40), result.Score, sanitizeText(result.Target, 500))
	fmt.Printf("Gate version %s, catalogue %s, unknowns: %d\n", sanitizeText(result.ToolVersion, 40), sanitizeText(result.CatalogueHash, 80), len(result.Unknowns))
	for _, n := range result.Notes {
		fmt.Println("  note:", sanitizeText(n, 1000))
	}
	for _, u := range result.Unknowns {
		fmt.Printf("  UNKNOWN %s: %s\n", sanitizeText(u.CheckID, 80), sanitizeText(u.Reason, 1000))
	}
	for _, f := range result.Findings {
		fmt.Printf("\n  %-8s %s %s\n", sanitizeText(strings.ToUpper(string(f.Severity)), 20), sanitizeText(f.ID, 80), sanitizeText(f.Title, 300))
		fmt.Printf("           evidence: %s\n", sanitizeText(f.Evidence, 1000))
		fmt.Printf("           fix: %s\n", sanitizeText(f.Remediation, 1000))
		fmt.Printf("           source: %s\n", sanitizeText(f.Source, 500))
	}
	if len(result.Findings) == 0 && len(result.Unknowns) == 0 {
		fmt.Println("No probe findings. Live checks passed; static gate and five-angle verification still apply.")
	}
	return result.Verdict.ExitCode()
}

func runInit(args []string) int {
	path := "."
	if len(args) > 1 {
		fmt.Fprintln(os.Stderr, "pqh: init takes at most one path")
		return 2
	}
	if len(args) == 1 {
		if strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(os.Stderr, "pqh: unknown flag %q\n", args[0])
			return 2
		}
		path = args[0]
	}
	res, err := check.Init(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqh:", err)
		return 2
	}
	for _, f := range res.Written {
		fmt.Println("wrote  ", f)
	}
	for _, f := range res.Skipped {
		fmt.Println("skipped", f)
	}
	if len(res.Written) == 0 {
		fmt.Println("Nothing to do: gate wiring already present (existing files are never overwritten).")
	} else {
		fmt.Println("Gate wired in: CI fails only on FAIL; the pre-push hook blocks only on FAIL (PASS WITH FIXES never blocks).")
	}
	return 0
}

func printHosts() {
	fmt.Print(`Supported hosts and where the skills install:

CLI agents (full strength — engine + skills):
  claude    Claude Code        .claude/skills/
  codex     Muse            .agents/skills/
  gemini    Gemini CLI         .agents/skills/ (or .gemini/skills/)
  cursor    Cursor             .cursor/skills/
  copilot   GitHub Copilot     .github/skills/
  generic   Hermes and others  .agents/skills/

Desktop apps (full strength via MCP — run "pqh mcp", stdio;
configs in adapters/desktop/):
  Claude Desktop, Cursor, VS Code

Browser chats (advisory only — never a real PASS):
  Muse, ChatGPT, Gemini, Claude web
  Use adapters/browser/production-quality-harness-browser.md

Install skills with scripts/install.sh --agent <name> (or install.ps1).
`)
}

func printCatalogue() {
	fmt.Printf("Check catalogue (gate %s, hash %s)\n\n", check.ToolVersion, check.CatalogueHash())
	for _, c := range check.Catalogue() {
		fmt.Printf("  %-14s %-22s up to %-8s %s\n", c.ID, c.Domain, c.Severity, c.Title)
	}
	fmt.Println("\nBlocking: prototype=critical, public=critical+high, paid=critical+high+medium.")
	fmt.Println("UNKNOWN (check could not run) blocks at paid and downgrades PASS elsewhere.")
}

func runFeedback(args []string) int {
	var checkID, reason, path string
	useful, notUseful := false, false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--useful":
			useful = true
		case args[i] == "--not-useful":
			notUseful = true
		case args[i] == "--check" || args[i] == "--reason" || args[i] == "--path":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "pqh: %s requires a value\n", args[i])
				return 2
			}
			i++
			switch args[i-1] {
			case "--check":
				checkID = args[i]
			case "--reason":
				reason = args[i]
			case "--path":
				path = args[i]
			}
		case strings.HasPrefix(args[i], "--check="):
			checkID = strings.TrimPrefix(args[i], "--check=")
		case strings.HasPrefix(args[i], "--reason="):
			reason = strings.TrimPrefix(args[i], "--reason=")
		case strings.HasPrefix(args[i], "--path="):
			path = strings.TrimPrefix(args[i], "--path=")
		default:
			fmt.Fprintf(os.Stderr, "pqh: unknown argument %q\n", args[i])
			return 2
		}
	}
	if checkID == "" {
		fmt.Fprintln(os.Stderr, "pqh: feedback requires --check <ID>")
		return 2
	}
	if useful == notUseful {
		fmt.Fprintln(os.Stderr, "pqh: feedback requires exactly one of --useful or --not-useful")
		return 2
	}
	entry, err := check.RecordFeedback(path, checkID, useful, reason)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqh:", err)
		return 2
	}
	verdict := "not-useful"
	if entry.Useful {
		verdict = "useful"
	}
	fmt.Printf("Recorded %s feedback for %s in .pqh/feedback.jsonl\n", verdict, entry.Check)
	return 0
}

func runStats(args []string) int {
	var path string
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--json":
			asJSON = true
		case args[i] == "--path":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "pqh: --path requires a value")
				return 2
			}
			i++
			path = args[i]
		case strings.HasPrefix(args[i], "--path="):
			path = strings.TrimPrefix(args[i], "--path=")
		default:
			fmt.Fprintf(os.Stderr, "pqh: unknown argument %q\n", args[i])
			return 2
		}
	}
	stats, err := check.LoadFeedbackStats(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqh:", err)
		return 2
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(stats); err != nil {
			fmt.Fprintln(os.Stderr, "pqh:", err)
			return 2
		}
		return 0
	}
	fmt.Printf("Feedback stats (gate %s, catalogue %s): %d entries, %d skipped lines\n",
		stats.GateVersion, stats.CatalogueHash, stats.TotalEntries, stats.SkippedLines)
	if stats.TotalEntries == 0 {
		fmt.Println("No feedback yet. Mark findings with: pqh feedback --check <ID> --useful|--not-useful")
	}
	for _, cs := range stats.Checks {
		fmt.Printf("  %-16s total=%d useful=%d not-useful=%d rate=%.0f%% %s\n",
			cs.Check, cs.Total, cs.Useful, cs.NotUseful, cs.NotUsefulRate*100, cs.Status)
	}
	fmt.Println(stats.Note)
	return 0
}
