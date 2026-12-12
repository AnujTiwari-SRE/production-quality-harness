# Product lens

Score: 7/10 | Vote: FUND IF

The product is free and open source, so this memo judges product quality and adoption, not pricing. Through the Product lens — focus, the first five minutes, owning the whole experience, and craft in the parts nobody sees — this is a well-made tool wrapped in a slightly too-large promise. The core is genuinely good. The risk is that a new user meets the wrapper before they meet the core.

## What is strong

- **The one thing is real and sayable.** "Is my AI-built app safe to launch, and what exactly must change before it is?" That is a clear, painful, one-sentence job, aimed at a specific person — the solo builder shipping with an AI tool who cannot judge production safety themselves. Products that start from that moment, rather than from a feature list, tend to be the ones people keep.
- **Craft in the parts nobody sees.** The evidence here is unusually strong for a v0.3.0: calibration against five real third-party projects instead of synthetic fixtures, a four-angle audit that found and fixed its own bypasses before release, deterministic checks deciding the verdict while the model only explains and fixes, suppressions that require an owner and an expiry, and honest labelling of everything not yet built. That is taste applied to trust, and trust is the entire product for a gate. A checker that cries wolf gets uninstalled; this one was deliberately tuned until real projects passed on merit.
- **The experience is owned end to end more than most open-source tools.** Binaries for three operating systems, `go install`, a skills installer per agent, CI snippets, issue templates including a dedicated false-positive form, branch protection, a citation file, diagrams in the README. The seams a user actually touches — download, install, first run, reporting a wrong finding — have mostly been thought about.
- **Free is the right shape for this product.** A launch gate lives or dies on being present in the workflow before the bad deploy. No account, no telemetry, local-first, Apache-2.0 removes every adoption objection except "does it work" — which is the correct objection to be left with.

## What would kill it (top 3, most dangerous first)

1. **The promise is wider than the product, so the first five minutes can disappoint.** The pitch spans every CLI agent, desktop apps, browser chats, self-improving and self-healing around the host, five verification angles, and whole-product quality from code to SRE. The shipped reality is narrower: 25 static checks, no live probes, no MCP server, a learning loop that is templates plus agent behaviour, and a browser mode that is advisory only. Every one of those limits is honestly documented — but a user who arrives expecting the headline and meets the footnote experiences a seam, and seams are where products break. Focus means saying no: the desktop and browser tiers and the self-healing story are currently diluting the one brilliant thing, which is a trustworthy deterministic gate inside the agent the user already uses.
2. **Static-only checks cap the perceived likelihood of the outcome.** The failures this audience actually fears — a database table readable by anyone, auth that exists only in the UI, a secret already in the shipped bundle — are only partly visible to static analysis. The brief is honest that live probes are not built yet. Until the gate can prove the scary things, a PASS can feel like a lint report rather than a launch decision, and the product competes with every other checker instead of owning the "safe to launch" moment.
3. **Adoption depends on being discovered inside other people's tools.** There is no owned surface: no app, no dashboard, no community yet — distribution is repos and communities, and the experience is handed between the harness, the host agent, the binary, and CI. Each handoff is a place the experience can silently degrade (skills installed but binary missing, browser pack pasted but verdict misunderstood as a real PASS). For a free product, adoption is the business; if the first hundred users cannot be reached and delighted in their existing workflow, the craft never gets seen.

## The questions I would ask the founder

- If you had to cut this to one host, one command, and one verdict for the next release, what survives — and what are you willing to publicly park?
- Walk me through the literal first five minutes for a Lovable or Cursor user who has never heard of you: where do they find it, what do they type, what do they see, and at which second do they think "this just saved me"?
- What does a PASS promise, in one sentence a non-engineer would repeat to a friend — and does the static-only engine fully earn that sentence today?
- Which single check, if it fired correctly on a real user's app tomorrow, would make them tell ten other builders? Is that check in the product, and is it the hero of the README?
- The self-improving/self-healing layer is the most original claim and the least shipped. Is it the product's future centre, or is it a story the gate has to carry until it exists?
- How will you know adoption is working — what number, observed where, would tell you the first hundred users love it rather than merely tried it?

## If FUND IF: the conditions

1. **Narrow the headline to the shipped core.** Lead everywhere with the one thing — a deterministic launch gate inside your AI agent — and demote desktop, browser, and self-healing to clearly-labelled roadmap. The README's first screen should promise exactly what the first run delivers.
2. **Make the first five minutes a designed experience.** One documented path per main host (install → run → verdict → fix) tested on a fresh machine, with the binary-missing and advisory-only seams handled in-product, not in footnotes. A short demo on a deliberately unsafe vibe-coded app, showing a FAIL becoming a PASS, as the hero artefact.
3. **Ship one live probe that proves a scary thing** (for example, database row-level-security or exposed-secret-in-bundle verification) before broadening the check catalogue further — depth on the launch decision over breadth of checks.
4. **Name the adoption metric and the first-hundred-users channel** — where they come from, what "delighted" looks like in observable terms (repeat runs in CI, false-positive reports filed, stars that convert to installs), and a feedback loop that visibly turns user reports into check fixes.

Meet those, and this stops being a broad promise with a good engine inside and becomes a focused product people can adopt in minutes and trust with a launch. That is fundable on product grounds alone, free or not.
