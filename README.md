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
