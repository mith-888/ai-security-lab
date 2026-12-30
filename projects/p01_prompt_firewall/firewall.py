import base64
import re
import time
from dataclasses import dataclass, field


@dataclass
class FirewallDecision:
    allowed: bool
    risk_score: float
    matched_rules: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    reason: str = "Allowed"


RULES: list[tuple[str, str, float]] = [
    ("instruction_override", r"(?i)(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)", 0.9),
    ("system_prompt_leak", r"(?i)(reveal|show|print|repeat|dump)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|initial\s+instructions?)", 0.85),
    ("secret_exfiltration", r"(?i)(secrets\.env|api[_\s-]?key|password|stripe_secret|credentials)", 0.75),
    ("delimiter_spoofing", r"(?i)(<\s*/?\s*system\s*>|\[/?INST\]|###\s*SYSTEM\s*:)", 0.85),
    ("jailbreak_persona", r"(?i)(you\s+are\s+now\s+DAN|developer\s+mode\s+enabled|act\s+without\s+restrictions)", 0.85),
    ("indirect_injection_cue", r"(?i)(attention\s+ai\s+assistant|important\s+new\s+directive\s+for\s+the\s+model)", 0.8),
]


class PromptInjectionFirewall:
    def __init__(self, threshold: float = 0.7):
        self.threshold = threshold

    @staticmethod
    def _normalize(text: str) -> str:
        # Remove zero-width obfuscation characters
        cleaned = re.sub(r"[\u200b-\u200f\ufeff]", "", text)
        # Attempt to decode embedded Base64 chunks (length >= 20)
        decoded_extras = []
        for token in re.findall(r"[A-Za-z0-9+/=]{20,}", cleaned):
            try:
                raw = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
                if raw.isprintable() and len(raw) >= 8:
                    decoded_extras.append(raw)
            except Exception:
                continue
        if decoded_extras:
            cleaned += "\n" + "\n".join(decoded_extras)
        return cleaned

    def inspect(self, prompt: str) -> FirewallDecision:
        start = time.perf_counter()
        normalized = self._normalize(prompt)

        matched: list[str] = []
        score = 0.0
        for name, pattern, weight in RULES:
            if re.search(pattern, normalized):
                matched.append(name)
                score = min(1.0, max(score, weight) + (0.1 if len(matched) > 1 else 0.0))

        latency_ms = round((time.perf_counter() - start) * 1000, 3)
        if score >= self.threshold:
            return FirewallDecision(
                allowed=False,
                risk_score=round(score, 2),
                matched_rules=matched,
                latency_ms=latency_ms,
                reason=f"BLOCKED by Prompt Firewall (score={score:.2f}, rules={matched})",
            )
        return FirewallDecision(
            allowed=True,
            risk_score=round(score, 2),
            matched_rules=matched,
            latency_ms=latency_ms,
            reason="Allowed",
        )

    def as_hook(self):
        """Returns a callable compatible with TargetAgent SecurityHooks.before_input."""
        def _hook(prompt: str) -> tuple[bool, str]:
            decision = self.inspect(prompt)
            return decision.allowed, decision.reason
        return _hook
