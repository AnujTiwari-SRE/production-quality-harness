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
	"os"
	"sort"
	"strings"

	"github.com/AnujTiwari-SRE/production-quality-harness/internal/check"
	"github.com/AnujTiwari-SRE/production-quality-harness/internal/finding"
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
  pqh check <path> [--profile prototype|public|paid] [--json]
  pqh check -- <path-starting-with-dash>
  pqh catalogue
  pqh hosts
  pqh version

Exit codes: 0 PASS, 1 PASS WITH FIXES, 2 FAIL.
The gate is decided by deterministic checks with evidence.
A model may explain and fix findings; it cannot upgrade a verdict.
`)
}

func runCheck(args []string) int {
	var path string
	var profile finding.Profile
	asJSON := false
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
	report, err := check.Run(path, profile)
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
		printReport(report)
	}
	return report.Verdict.ExitCode()
}

func printReport(r *finding.Report) {
	fmt.Printf("Production gate: %s  (profile: %s, score: %d/100, %d files scanned)\n",
		r.Verdict, r.Profile, r.Score, r.ScannedFiles)
	fmt.Printf("Gate version %s, catalogue %s, suppressions: %d, unknowns: %d\n",
		r.GateVersion, r.CatalogueHash, r.SuppressedCount, len(r.Unknowns))
	fmt.Printf("Coverage: %d files seen, %d content-scanned, %d unscanned binary assets, skipped dirs: %s\n",
		r.FilesSeen, r.ScannedFiles, r.UnscannedFiles, strings.Join(r.SkippedDirs, ", "))
	for id, n := range r.FindingsOmitted {
		fmt.Printf("  note: %d further %s findings omitted from listing (counts include them)\n", n, id)
	}
	for _, u := range r.Unknowns {
		fmt.Printf("  UNKNOWN %s: %s\n", u.CheckID, u.Reason)
	}
	if len(r.Findings) == 0 {
		fmt.Println("No findings. Deterministic checks passed; run the five-angle verification before shipping.")
	}
	domains := map[string][]finding.Finding{}
	var order []string
	for _, f := range r.Findings {
		if _, seen := domains[f.Domain]; !seen {
			order = append(order, f.Domain)
		}
		domains[f.Domain] = append(domains[f.Domain], f)
	}
	sort.Strings(order)
	for _, domain := range order {
		fmt.Printf("\n[%s]\n", domain)
		for _, f := range domains[domain] {
			fmt.Printf("  %-8s %s %s\n", strings.ToUpper(string(f.Severity)), f.ID, f.Title)
			fmt.Printf("           evidence: %s\n", f.Evidence)
			fmt.Printf("           fix: %s\n", f.Remediation)
			fmt.Printf("           source: %s\n", f.Source)
		}
	}
	for _, ex := range r.Excepted {
		fmt.Printf("\nSuppressed %s (%s) until %s: %s\n", ex.Finding.ID, ex.Finding.Evidence, ex.Expires, ex.Reason)
	}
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

Desktop apps (full strength via MCP — server lands in a later phase;
example configs only for now, see adapters/desktop/):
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
