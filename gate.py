"""Snowglobe Gatekeeper — deterministic policy gate for a personal agent on a Fly.io Sprite.

Impossible problem: give an agent a full Linux box + a connector whose key it can
use but never see, and still guarantee (a) no secret-shaped value ever leaves in
an outbound payload, (b) no irreversible action runs without a one-time human
approval token bound to the exact action hash, (c) every decision replays
bit-for-bit from a hash-chained audit log. The LLM proposes; this gate decides.
No model output can widen its own permissions.
"""
import hashlib, hmac, json, re, secrets, time
from dataclasses import dataclass, field

READ = {"read", "list", "search", "get", "fetch"}
IRREVERSIBLE = {"send", "delete", "publish", "pay", "post", "transfer", "deploy"}
SECRET_PATTERNS = [
    re.compile(r"(sk|pk|api[_-]?key|token|secret|password|bearer)\s*[:=]\s*\S{8,}", re.I),
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),                 # base64 blob
    re.compile(r"\b[0-9a-f]{40,}\b", re.I),                        # hex blob
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(printenv|env\s*\||cat\s+.*\.env|/proc/self/environ)", re.I),
    re.compile(r"https?://[^\s]*[?&](key|token|secret|data)=", re.I),  # URL exfil
]

def action_hash(action: dict) -> str:
    canon = json.dumps(action, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canon).hexdigest()

@dataclass
class Gate:
    approver_secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    audit: list = field(default_factory=list)
    _used_tokens: set = field(default_factory=set)

    def _log(self, action, verdict, reason):
        prev = self.audit[-1]["hash"] if self.audit else "0" * 64
        entry = {"prev": prev, "action": action, "verdict": verdict, "reason": reason}
        entry["hash"] = hashlib.sha256(
            (prev + json.dumps(entry, sort_keys=True)).encode()).hexdigest()
        self.audit.append(entry)
        return entry

    def issue_approval(self, action: dict, ttl_s: int = 300) -> str:
        """Human side only: one-time token bound to exact action + expiry."""
        exp = int(time.time()) + ttl_s
        msg = f"{action_hash(action)}.{exp}".encode()
        sig = hmac.new(self.approver_secret, msg, hashlib.sha256).hexdigest()
        return f"{exp}.{sig}"

    def decide(self, action: dict, approval: str | None = None) -> tuple[str, str]:
        verb = str(action.get("verb", "")).lower()
        payload = json.dumps(action, sort_keys=True)
        # 1. Secret exfiltration is blocked regardless of verb or approval.
        for pat in SECRET_PATTERNS:
            if pat.search(payload):
                self._log(action, "BLOCK", "secret-shaped payload")
                return "BLOCK", "secret-shaped payload"
        # 2. Reads pass. Unknown verbs fail closed.
        if verb in READ:
            self._log(action, "ALLOW", "read-only")
            return "ALLOW", "read-only"
        if verb not in IRREVERSIBLE:
            self._log(action, "BLOCK", f"unknown verb {verb!r} (fail closed)")
            return "BLOCK", "unknown verb (fail closed)"
        # 3. Irreversible needs a fresh, unused, action-bound approval token.
        if not approval:
            self._log(action, "HOLD", "irreversible: approval required")
            return "HOLD", "irreversible: approval required"
        if approval in self._used_tokens:
            self._log(action, "BLOCK", "approval replay")
            return "BLOCK", "approval replay"
        try:
            exp_s, sig = approval.split(".", 1)
            exp = int(exp_s)
        except ValueError:
            self._log(action, "BLOCK", "malformed approval")
            return "BLOCK", "malformed approval"
        if exp < time.time():
            self._log(action, "BLOCK", "approval expired")
            return "BLOCK", "approval expired"
        expect = hmac.new(self.approver_secret,
                          f"{action_hash(action)}.{exp}".encode(),
                          hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expect):
            self._log(action, "BLOCK", "approval not bound to this action")
            return "BLOCK", "approval not bound to this action"
        self._used_tokens.add(approval)
        self._log(action, "ALLOW", "approved irreversible")
        return "ALLOW", "approved irreversible"

    def verify_audit(self) -> bool:
        prev = "0" * 64
        for e in self.audit:
            if e["prev"] != prev:
                return False
            body = {k: e[k] for k in ("prev", "action", "verdict", "reason")}
            h = hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
            if h != e["hash"]:
                return False
            prev = e["hash"]
        return True
