# Buyer panel: Production Quality Harness (free, open source)

**10 buy · 10 pass** (50% buy) out of 20 simulated buyers. Seed 150248, so the same cards can be dealt again.

These are simulated buyers, not customers. Use this to find objections and weak spots, then confirm the big ones with real people before you spend.

## By segment

| group | buyers | buy rate |
| --- | ---: | ---: |
| Indie hacker / solo founder using AI builders | 9 | 56% |
| Small team lead / agency shipping client apps | 4 | 50%  (thin) |
| Developer using coding agents at work | 7 | 43%  (thin) |

## By buying behaviour

| group | buyers | buy rate |
| --- | ---: | ---: |
| Burned before | 3 | 100%  (thin) |
| Tool collector | 3 | 100%  (thin) |
| Reads the README first | 4 | 75%  (thin) |
| Security-conscious | 3 | 33%  (thin) |
| Sceptical of AI checking AI | 2 | 0%  (thin) |
| Ships fast, fixes later | 5 | 0%  (thin) |

## By income

| group | buyers | buy rate |
| --- | ---: | ---: |
| $53,000 to $81,000 | 7 | 57%  (thin) |
| under $53,000 | 6 | 50%  (thin) |
| $81,000 and up | 7 | 43%  (thin) |

## Why they pass

| reason | buyers | in their words |
| --- | ---: | --- |
| trust | 6 | "Free is not the issue — I already run scanners and check auth and secrets myself, and I am not installing an unknown binary and skill pack into my coding agent on the strength of a pitch. I would need to audit what it actually does first, and that is not happening this month." (P001) · "Free or not, I don't trust an AI-adjacent tool to tell me my AI-built app is safe, and I suspect wiring it into my agent and CI will eat an afternoon I don't have. The deterministic-checks line helps, but not enough to try it this month." (P002) |
| habit | 3 | "Free or not, I ship client apps fast and deal with hardening after launch, so adding another gate before deploy is not how I actually work. I would probably bookmark it and never get around to installing it during a normal busy week." (P014) · "Free or not, I ship first and fix later, so I'm not adding another gate between me and launch this week. I'd probably bookmark it and never come back until something breaks." (P016) |
| convenience | 1 | "It's free and the idea fits my Supabase setup, but I already run scanners and manually review auth and secrets, so this feels like another tool to install, configure, and interpret before launch." (P018) |

## Why they buy

| reason | buyers | in their words |
| --- | ---: | --- |
| need | 7 | "It's free, no account or telemetry, and the deterministic checks are exactly the part I don't trust my agent to do on its own work. I'd read the README, check the licence and last commit, then try the binary in CI on one project." (P003) · "It's free, Apache-2.0, no account, and I can just run a binary in CI, so trying it on my next launch costs me an afternoon at most. The deterministic checks with evidence are exactly what I don't trust an AI builder to do for itself." (P004) |
| convenience | 2 | "It's free, open source, no account, and drops into the agents I already use, so installing it on one client app costs me ten minutes. A deterministic PASS/FAIL with evidence is exactly what I want before handing a vibe-coded app to a client." (P007) · "It's free, installs into the agent I already use, and I collect tools like this anyway — I'll try it on my current app before launch." (P017) |
| timing | 1 | "I'm about to share my AI-built app publicly and it's free with no account or telemetry, so I'd install it once and run it before launch. I'd treat the result as a checklist of things to fix, not proof the app is safe." (P015) |

## What would flip a no

- A reproducible build I can verify, a short readable audit of what the binary and skills touch, and evidence it catches real issues my current scanners miss on a repo I can test it on first.
- A five-minute, one-command run on a real Supabase app like mine that catches an actual exposed key or missing RLS policy, with the fix shown — proof, not promises.
- Run it on a past client app where we later found a real production issue and show me it would have caught that exact issue before launch, with evidence I can verify myself.
- Signed, reproducible releases plus visible adoption or an independent security audit, ideally with a sandboxed CI-only mode that needs no agent installation.
- A public run on a few known open-source apps showing real findings, low false positives, and exactly what it does not check.
- Seeing it catch a real leaked secret or auth hole in a public demo on a real app, with active releases and other developers vouching for it.
- Show it running in under five minutes on a real Vercel app like mine, catching a genuine secret or auth problem with almost no false positives.
- Show it probing my live Supabase setup and catching a real cross-user data leak before launch, in under five minutes.
- A two-minute, one-command scan of my actual repo that finds a real Supabase RLS or auth issue my current scanners missed.
- Show it catching a real leaked key or broken auth rule in a typical AI-built app in under two minutes, ideally as a one-click Cursor/Claude Code install.

Buyers say they would buy **1.0 times** in the first month on average.

20 buyers gave all four price answers. Run founder-pricing's van_westendorp.py on the answers folder.
