# Monopoly lens
Score: 6 | Vote: FUND IF

## What is strong
- **A small market it can plausibly own first.** Not "code quality" (crowded: CodeRabbit, SonarQube, Semgrep, Snyk) but a narrower beachhead: the production launch gate that lives *inside the AI agent* for people shipping vibe-coded apps. Paid team tools review code for engineering orgs; prompt-only readiness skills cannot produce a deterministic verdict. An agent-native, deterministic gate for solo/indie shippers is a distinct, ownable niche.
- **Timing.** The pain is newly created by AI code generation itself: people now ship apps they cannot evaluate. The product exists because the category just appeared, which is when a small market can still be taken whole.
- **A real secret, stated plainly.** The insight is not "more checks" — it is that the model must never certify its own work, so deterministic evidence decides the verdict while the harness improves/heals the layer *around* whichever host agent is used. That framing (gate + host adaptation + 5-angle verification) is a coherent position competitors would have to re-architect to copy, not just add a feature.
- **Trust as brand, earned the hard way.** Free and Apache-2.0 removes adoption friction, and the evidence trail — calibration on five verified third-party projects, a 4-angle audit that found and fixed its own bypasses before release — is exactly the kind of public proof that becomes brand in open source. Brand is one of the few durable advantages available to a free product.
- **A potential compounding asset.** Every false-positive report and contributed check can make the catalogue better for the next user. If that loop actually runs, the check corpus plus calibration evidence becomes know-how a copycat starts without.

## What would kill it (top 3, most dangerous first)
1. **No distribution.** This lens's central warning: a good product with no way to reach users is not a business, and for a free product adoption *is* the business. Today distribution is "repos and communities" with no named channel, no presence in agent skill registries/marketplaces, no integration into the tools vibe coders already use (Lovable, v0, Replit, Cursor). If the first hundred users have no concrete path in, the niche gets taken by whoever shows up where the users already are.
2. **Copyability before the moat forms.** 25 static checks in a stdlib-only Go binary, Apache-2.0, is not proprietary technology ten times better than the next option — a competent team, or an incumbent adding an "agent mode," could reproduce the checker. The defensible parts (host adaptation, learning loop, live probes) are precisely the parts not yet built: MCP server absent, learning loop is templates, no live RLS/auth probing. The window between "idea proven" and "moat built" is where this dies.
3. **Solo-founder sustainability with zero revenue.** Free means no income to fund maintenance, and a security gate carries unusual trust obligations: stale checks, unpatched bypasses, or slow issue response destroy the brand asset that is the whole moat. If the founder's attention moves to the next product, the gate quietly becomes the thing it warns against — unverified. There is no stated maintenance commitment or succession/contributor path yet.

## The questions I would ask the founder
- Name the exact first hundred users: which community, registry, or tool surface do they come from, and what does reaching each one cost in time?
- Which single segment do you intend to dominate first (e.g. Claude Code users shipping paid apps), and what would "owning" it measurably look like?
- What stops CodeRabbit/Semgrep/Snyk — or Anthropic/OpenAI shipping a built-in production check — from absorbing this in month six, and what do you build before then that they cannot trivially copy?
- The learning loop is the claimed compounding asset, but there is no telemetry by design. How does false-positive/check feedback actually flow back and improve the catalogue, and who triages it?
- When does the MCP server and live probing (RLS/authz) ship — the parts that would make this ten times better than a prompt checklist rather than incrementally better?
- How many hours a week will you maintain this for the next two years with no revenue, and what is the plan if adoption succeeds faster than one person can support?

## If FUND IF: the conditions
1. **A named distribution wedge before new features:** get listed where agent users already look (skill registries/marketplaces for the supported agents) and pick one beachhead community to win first, with a concrete first-100-users path.
2. **Build the non-copyable layer next:** MCP server plus at least one live probe class (e.g. Supabase RLS/authz verification) so the product is categorically stronger than prompt-only skills and static incumbents in its niche.
3. **Make the compounding loop real without telemetry:** a first-class false-positive/check-contribution flow (templates exist — close the loop publicly: triage, fix, credit, changelog), so the catalogue and calibration evidence visibly improve with use.
4. **A written sustainability commitment:** maintenance cadence, security-response expectations, and a contributor path, so trust — the actual moat for a free gate — survives the founder's other projects.
