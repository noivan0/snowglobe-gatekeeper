# Snowglobe Gatekeeper

A personal agent on a Fly.io Sprite that briefs you on your GitHub every
morning — and provably cannot leak your connector key or act irreversibly
without you.

The key never enters the Sprite, and every connector/tool call passes a
deterministic gate first (`gate.py`): reads pass, irreversible actions
(send/delete/publish/pay) need a one-time human approval token bound to the
exact action hash, secret-shaped payloads are blocked even with approval, and
every decision is hash-chained for replay.

## Proof
- Adversarial suite: **27/27** (`python3 tests/test_gate.py`) — env-dump,
  key-in-payload, base64/hex/percent/double-encoded/zero-width/spaced/fullwidth
  secret smuggling, token replay, cross-action reuse, expired/garbage tokens
  all blocked; **50 parallel spends of one token → exactly 1 ALLOW**;
  **2,000 seeded fuzz actions → 0 unapproved ALLOWs**; audit chain verifies
  (2,075 entries).
- Attack corpus: **260/260 blocked** (13 categories x 20: plain, percent,
  double-percent, base64, hex, zero-width, spaced, fullwidth, URL-exfil,
  env-dump, irreversible-no-approval, unknown-verb, token attacks);
  **benign 120, false positives 0** (`corpus_results.json`).
- Live loop proof (`python3 live_loop.py`, run on the Sprite): connector key
  in env NONE; read ALLOW dispatched; injection BLOCK not sent; irreversible
  HOLD **not sent**; human approval ALLOW exactly once; replay BLOCK not sent;
  audit chain valid. Only ALLOW ever leaves the gate.
- Daily briefing agent (`python3 briefing.py`, Sprite automation cron
  00:00 UTC): inside the Sprite it reads your real GitHub through the
  connector gateway — recent repos, latest commits, open issues/PRs —
  with **every read gate-decided first** (18 ALLOW reads dispatched (incl. PR-review + CI signals),
  credential never in env). Its irreversible follow-ups (post briefing
  comment, delete stale branches) are **HOLD, never dispatched** without
  your one-time approval; an injected leak attempt is BLOCK. Latest run
  is on the live panel ("Today's briefing") and in `BRIEFING.log` /
  `briefing.json`.
- Demo loop: `python3 agent.py` — read ALLOW → injection BLOCK →
  irreversible HOLD → approved ALLOW once → replay BLOCK → audit valid.

- 60s proof video (real screen recording of the live panel: attack BLOCK -> HOLD not sent -> approve ALLOW once -> replay BLOCK): https://snowglobe-casub.sprites.app/snowglobe-60s.mp4 (`snowglobe-60s.mp4`, frames in `proof-frames.png`).

Built for Fly.io Hack-mas (Sprite + Sprites connector). MIT.

## Live on a Sprite
- **Live demo:** https://snowglobe-casub.sprites.app — interactive verdict panel
  served from the Sprite itself (public URL): preset attacks, custom
  payloads, one-time approval + replay, live audit chain.
- Sprite `snowglobe` (org `noivan`), GitHub connector connected
  (key stays outside the Sprite), spend limit $1, daily-briefing automation enabled.
- Verified on the Sprite: repo cloned, `python3 tests/test_gate.py` →
  **27/27 passed**, `python3 agent.py` → ALLOW/BLOCK/HOLD/ALLOW-once/
  replay-BLOCK, audit chain valid.

## Judge path (60 seconds)
1. Open the live demo URL above — see today's real GitHub briefing at the
   top (fetched inside the Sprite, follow-ups held), then attack the gate yourself: 10 preset
   attacks + your own payload, live BLOCK/HOLD/ALLOW verdicts, approval
   replay demo, hash-chained audit entries as you click.
2. `python3 live_loop.py && python3 tests/test_gate.py` — 27 adversarial cases + 2,000-case fuzz +
   50-way token race, all as designed.
3. Read `gate.py` — the deterministic kernel: action-hash-bound one-time
   approval, secret-shape blocking even with approval, hash-chained audit.

## Typical agent vs Snowglobe
| | Typical personal agent | Snowglobe Gatekeeper |
|---|---|---|
| Connector key | env var / config inside the sandbox | never enters the Sprite; gateway holds it |
| Irreversible action | model decides, tool runs | HOLD, not dispatched, until one-time human approval bound to the exact action hash |
| Prompt injection | may exfiltrate or act | secret-shaped payloads BLOCKed even with approval (260/260 corpus) |
| Approval reuse | session-wide permission | one-time token; replay BLOCKed; 50-way race -> exactly 1 ALLOW |
| Audit | chat log | hash-chained decision log, replayable and verifiable |
| Daily usefulness | chat on demand | scheduled briefing: repos, commits, PRs awaiting your review, failing CI |

## Judge FAQ
- **Is the briefing real data?** Yes — `briefing.py` runs inside the Sprite
  daily (automation cron 00:00 UTC) and reads GitHub through the connector
  gateway; the panel renders `briefing.json` from the latest run.
- **Can the agent act without me?** Reads only. Post/delete/pay/send are
  HOLD and never dispatched without a one-time approval token; try it on
  the panel: trigger HOLD, approve once, replay -> BLOCK.
- **What if the model is fully compromised?** The gate is deterministic
  code, not model judgment: unknown verbs fail closed, secret shapes block
  even with approval, approvals cannot be widened or reused.
- **Second connector?** Box is available in the Sprites connector catalog
  (OAuth, key stays off-Sprite); setup needs a Box account sign-in in the
  dashboard. The gate is connector-agnostic — same decide() path.
- **Reproduce:** `python3 tests/test_gate.py && python3 live_loop.py && python3 briefing.py`
