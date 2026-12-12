# Offers lens
Score: 7/10 | Vote: FUND IF

The product is free and open source (Apache-2.0, no paid tier, no accounts, no
telemetry), so this lens is applied to adoption value, not price: would a
person shipping an AI-built app feel stupid saying no to installing it? On the
value equation — dream outcome × perceived likelihood, divided by time and
effort — the offer is strong on outcome and price (zero), credible on proof,
and weakest on the effort still asked of the user after the verdict and on
being found at the moment of pain.

## What is strong

- **The market passes the first test.** The pain is real and specific: people
  shipping apps built with Lovable/v0/Cursor/Claude Code/Replit cannot tell
  whether what they built is production-safe, and the failure modes (leaked
  secrets, missing authorization, no rollback) are exactly the ones a
  non-expert cannot see. The audience is growing with AI-assisted building,
  and it congregates in findable places (the repos and communities around
  those tools). The "buyers have money" criterion is moot for a free product;
  the equivalent currency is attention and trust, and a zero price with no
  account and no telemetry removes the two most common reasons to refuse a
  security-adjacent tool.
- **Dream outcome is concrete, not vague.** Not "better code quality" but a
  launch verdict — PASS / PASS WITH FIXES / FAIL with exit codes — across
  code, backend, database, security, DevOps, and SRE, measured against named,
  published Google/Meta/Microsoft/Amazon/Netflix practices. A named standard
  beats an opinion, and it gives the user something to point at when they
  ship.
- **Perceived likelihood has actual proof, which is where most offers fail.**
  The checker was calibrated on five verified third-party projects (two clean
  passes, two pass-with-fixes on real findings, one fail on a single
  hardcoded key), then put through a four-angle audit that found and fixed
  gate bypasses before release. Deterministic checks decide the verdict; the
  model explains and fixes and never certifies its own work. That is a
  guarantee-shaped claim the product can actually keep: evidence for every
  finding, or no finding.
- **Time and effort to first result are low.** Binaries for
  Linux/macOS/Windows, `go install`, a skills installer for the major CLI
  agents, and a browser advisory pack. Install in minutes, runs locally or
  in CI, nothing leaves the machine. Against paid team tools (CodeRabbit,
  SonarQube, Semgrep, Snyk) and prompt-only readiness skills, "free, local,
  deterministic, inside the agent you already use" is a differentiated stack,
  not merely a cheaper one.
- **The stack is already built, not promised.** 25 checks, 8 skills, 5-angle
  final verification, suppressions with owner and expiry, branch protection,
  CI, CodeQL, and a release workflow — the problems on the way to the outcome
  (install, trust, false positives, CI integration, citing the project) each
  have a shipped answer, including CITATION.cff and a detailed README with
  diagrams.

## What would kill it (top 3, most dangerous first)

1. **Effort after the verdict.** The offer delivers a verdict cheaply, but the
   user's real cost is fixing what it finds — and the known limits (static
   checks only, no live probes, MCP server not built, learning loop is
   templates plus agent-run, browser mode advisory only) mean the hardest
   production questions still land back on the least-equipped person. If the
   first run produces a list the user cannot act on, the dream outcome
   collapses into homework and the tool gets uninstalled or, worse, its
   findings get suppressed into silence. The value equation dies in the
   denominator.
2. **Discovery at the moment of pain.** Free removes price friction, not
   attention friction. The user feels this pain at launch time, inside
   Lovable/Replit/Cursor — not while browsing GitHub. If distribution depends
   on people finding the repo, the best offer in the market still fails,
   because the market test that matters here is reachability at the decision
   moment, and that channel is not yet demonstrated.
3. **Commodity collapse against prompt-only skills.** "Free" is not a moat;
   anyone can ship a production-readiness prompt tomorrow, and the paid
   incumbents can add an agent-native launch check. The defensible part is
   the deterministic engine plus calibration evidence plus the trust rules —
   but if users cannot feel that difference in the first run, the offer reads
   as one more checklist and competes on price against free, which is the
   exact trap this lens warns about.

## The questions I would ask the founder

- Who exactly installs this first — which tool's users, in which community,
  and what is the one post, listing, or integration that puts it in front of
  them at launch time rather than after an incident?
- What does the first run feel like on a real vibe-coded app (not a verified
  open-source project): how many findings, how many can the agent fix
  unaided, and where does the user get stuck?
- What is the guarantee-equivalent you are willing to state publicly — for
  example, every blocking finding carries evidence and a fix recipe, and
  false positives are treated as bugs with a named response path?
- Why would a user believe the verdict enough to delay a launch on a FAIL —
  what proof asset (demo, before/after, named project) carries that weight?
- If a prompt-only skill copies the positioning next month, what does this
  offer do in the first five minutes that the copy cannot?
- What does sustainability look like for a solo founder giving this away —
  what adoption or reputation outcome makes the maintenance worth it, and
  what gets cut first if it does not arrive?

## If FUND IF: the conditions

1. **Prove the fix loop, not just the verdict:** publish one end-to-end run on
   a representative AI-built app showing findings → agent fixes → PASS, so the
   effort denominator is visibly small.
2. **One named distribution channel at the moment of pain** (a specific
   community, marketplace listing, or agent-tool integration) with the
   install reduced to one command or one prompt inside the host the user
   already has open.
3. **State the guarantee-shaped promise in the README's first screen:**
   deterministic evidence for every blocking finding, secret values never
   printed, browser mode never returns PASS, false positives treated as
   bugs — and keep the known limits (static-only, no MCP server yet) stated
   just as plainly, because for a free trust product honesty is the offer.
