# Snowglobe Gatekeeper

A personal agent on a Fly.io Sprite that provably cannot leak your connector
key or act irreversibly without you.

The key never enters the Sprite, and every connector/tool call passes a
deterministic gate first (`gate.py`): reads pass, irreversible actions
(send/delete/publish/pay) need a one-time human approval token bound to the
exact action hash, secret-shaped payloads are blocked even with approval, and
every decision is hash-chained for replay.

## Proof
- Adversarial suite: **14/14** (`python3 tests/test_gate.py`) — env-dump,
  key-in-payload, base64/URL exfiltration, token replay, cross-action reuse,
  expired/garbage tokens all blocked; audit chain verifies.
- Demo loop: `python3 agent.py` — read ALLOW → injection BLOCK →
  irreversible HOLD → approved ALLOW once → replay BLOCK → audit valid.

Built for Fly.io Hack-mas (Sprite + Sprites connector). MIT.

## Live on a Sprite
- **Live demo:** https://snowglobe-casub.sprites.app — the agent loop output,
  served from the Sprite itself (public URL).
- Sprite `snowglobe` (org `noivan`), GitHub connector connected
  (key stays outside the Sprite), spend limit $1, checkpoint v1.
- Verified on the Sprite: repo cloned, `python3 tests/test_gate.py` →
  **14/14 passed**, `python3 agent.py` → ALLOW/BLOCK/HOLD/ALLOW-once/
  replay-BLOCK, audit chain valid.

## Judge path (60 seconds)
1. Open the live demo URL above — see the five decisions.
2. `python3 tests/test_gate.py` — 14 adversarial cases, all blocked/passed
   as designed.
3. Read `gate.py` — the deterministic kernel: action-hash-bound one-time
   approval, secret-shape blocking even with approval, hash-chained audit.
