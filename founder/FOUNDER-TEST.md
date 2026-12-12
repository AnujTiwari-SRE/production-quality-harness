# Founder test — Production Quality Harness (free)

Date: 2026-12-12 · Method: founder-board (3 lenses) + founder-consumer
quick panel (20 simulated users, seed 150248). Simulated users overstate
adoption; treat rates as an upper bound, not proof.

## Board

3× FUND IF, average 6.7/10 (Offers 7, Monopoly 6, Product 7).
Full summary: `board.md`; memos in `board/`.

## Panel

**10 adopt · 10 pass (50%)** at price free. By segment: indie hackers
56%, team leads 50%, developers at work 43%. By behaviour: burned-before
100%, tool collectors 100%, README-readers 75%, security-conscious 33%,
sceptical-of-AI-checking-AI 0%, ships-fast 0%.

Why they pass: trust (6) — unknown binary/skills in their agent, AI
checking AI; habit (3) — ship first, bookmark and forget; convenience (1).
Why they adopt: need (7) — deterministic checks are what they don't trust
their agent to do on its own work; convenience (2); timing (1).

What flips a no, repeatedly: a 2–5 minute proof run on a real app
catching a real leaked key / Supabase RLS or auth hole with low false
positives, signed/reproducible releases, visible adoption or independent
audit, one-click install.

## Verdict

Free removes the price objection and exposes the real one: **trust**.
The product is fundable as a free adoption play if distribution, a
public proof demo, and one live probe come before more checks.
