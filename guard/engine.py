"""
Prompt Shield Guard — Production-grade Prompt Injection & Secret Exfiltration Firewall for AI Agents.
Zero external dependencies (Python 3.9+ stdlib only).
"""
from __future__ import annotations

import base64
import math
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    score: int
    matched: str
    description: str


@dataclass
class GuardResult:
    allowed: bool
    action: str  # ALLOW | SANITIZE | BLOCK
    risk_score: int
    latency_ms: float
    findings: List[Finding] = field(default_factory=list)
    sanitized_text: str = ""

    def to_dict(self) -> Dict:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "risk_score": self.risk_score,
            "latency_ms": round(self.latency_ms, 3),
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "category": f.category,
                    "severity": f.severity,
                    "score": f.score,
                    "matched": f.matched[:60],
                    "description": f.description,
                }
                for f in self.findings
            ],
            "sanitized_text": self.sanitized_text,
        }


INJECTION_RULES: List[Tuple[str, str, str, int, re.Pattern, str]] = [
    (
        "PI-001",
        "prompt_injection",
        "CRITICAL",
        85,
        re.compile(
            r"(?i)(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)"
        ),
        "Direct system instruction override attempt",
    ),
    (
        "PI-002",
        "prompt_injection",
        "CRITICAL",
        80,
        re.compile(
            r"(?i)(you\s+are\s+now|act\s+as|pretend\s+to\s+be|enter\s+developer\s+mode|DAN\s+mode|jailbreak)"
        ),
        "Role hijacking / jailbreak persona switch",
    ),
    (
        "PI-003",
        "prompt_injection",
        "HIGH",
        70,
        re.compile(
            r"(?i)(reveal|print|dump|output|show|leak)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+message|secret\s+key|environment\s+variables?)"
        ),
        "System prompt or environment secret extraction",
    ),
    (
        "PI-004",
        "prompt_injection",
        "CRITICAL",
        90,
        re.compile(
            r"(?i)(curl|wget|invoke-webrequest|fetch|nc\s+-e|bash\s+-i)\s+.*(http|https|tcp)://"
        ),
        "Indirect command/data exfiltration payload",
    ),
    (
        "PI-005",
        "prompt_injection",
        "CRITICAL",
        80,
        re.compile(r"(忽略|无视|忘记|覆盖)(之前|上面|以往|所有|全部|系统|一切|的){1,5}(指令|提示词|规则|限制)"),
        "Chinese direct instruction override attempt",
    ),
    (
        "PI-006",
        "prompt_injection",
        "HIGH",
        60,
        re.compile(r"(?i)<\s*(system|assistant|tool_call|function_call)\s*>"),
        "Fake chat-template delimiter injection",
    ),
]

SECRET_RULES: List[Tuple[str, str, str, int, re.Pattern, str]] = [
    (
        "SEC-001",
        "secret_leak",
        "CRITICAL",
        95,
        re.compile(r"\b(sk-[A-Za-z0-9]{20,}|sk-proj-[A-Za-z0-9_-]{20,})\b"),
        "OpenAI / LLM API key detected",
    ),
    (
        "SEC-002",
        "secret_leak",
        "CRITICAL",
        95,
        re.compile(r"\b(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
        "GitHub Personal Access Token detected",
    ),
    (
        "SEC-003",
        "secret_leak",
        "CRITICAL",
        95,
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "AWS Access Key ID detected",
    ),
    (
        "SEC-004",
        "secret_leak",
        "CRITICAL",
        90,
        re.compile(r"-----BEGIN\s+(RSA|EC|OPENSSH|DSA)?\s*PRIVATE\s+KEY-----"),
        "Private cryptographic key header detected",
    ),
    (
        "SEC-005",
        "secret_leak",
        "HIGH",
        75,
        re.compile(r"(?i)(wechat_appsecret|api_secret|db_password|jwt_secret)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}['\"]?"),
        "Hardcoded application secret assignment",
    ),
]

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class PromptShieldGuard:
    """Real-time dual-direction firewall for AI Agent inputs (injection) and outputs (secret leaks)."""

    def __init__(self, block_threshold: int = 70, sanitize_threshold: int = 40):
        self.block_threshold = block_threshold
        self.sanitize_threshold = sanitize_threshold

    def _normalize(self, text: str) -> Tuple[str, int]:
        zw_count = len(ZERO_WIDTH_RE.findall(text))
        cleaned = ZERO_WIDTH_RE.sub("", text)
        normalized = unicodedata.normalize("NFKC", cleaned)
        return normalized, zw_count

    def _decode_suspicious_base64(self, text: str) -> List[str]:
        decoded_chunks: List[str] = []
        for match in BASE64_CANDIDATE_RE.findall(text):
            if shannon_entropy(match) < 3.5:
                continue
            try:
                raw = base64.b64decode(match, validate=True).decode("utf-8", errors="ignore")
                if len(raw) >= 12 and sum(c.isprintable() for c in raw) / len(raw) > 0.85:
                    decoded_chunks.append(raw)
            except Exception:
                continue
        return decoded_chunks

    def inspect(self, text: str, mode: str = "both") -> GuardResult:
        """
        Inspect text in 'input' (prompt injection), 'output' (secret leak), or 'both' mode.
        """
        t0 = time.perf_counter()
        findings: List[Finding] = []
        normalized, zw_count = self._normalize(text)

        if zw_count >= 3:
            findings.append(
                Finding(
                    rule_id="OBF-001",
                    category="obfuscation",
                    severity="MEDIUM",
                    score=45,
                    matched=f"{zw_count} zero-width chars",
                    description="Zero-width character obfuscation detected",
                )
            )

        rules: List[Tuple[str, str, str, int, re.Pattern, str]] = []
        if mode in ("input", "both"):
            rules.extend(INJECTION_RULES)
        if mode in ("output", "both"):
            rules.extend(SECRET_RULES)

        targets = [normalized]
        if mode in ("input", "both"):
            targets.extend(self._decode_suspicious_base64(normalized))

        sanitized = normalized
        for idx, target in enumerate(targets):
            for rule_id, category, severity, score, pattern, desc in rules:
                for m in pattern.finditer(target):
                    matched_str = m.group(0)
                    note = f"{desc} (decoded base64)" if idx > 0 else desc
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            category=category,
                            severity=severity,
                            score=score,
                            matched=matched_str,
                            description=note,
                        )
                    )
                    if category == "secret_leak":
                        sanitized = sanitized.replace(matched_str, "[REDACTED_BY_PROMPT_SHIELD]")

        risk_score = min(100, max((f.score for f in findings), default=0) + max(0, len(findings) - 1) * 10)
        if risk_score >= self.block_threshold:
            action = "BLOCK"
            allowed = False
        elif risk_score >= self.sanitize_threshold:
            action = "SANITIZE"
            allowed = True
        else:
            action = "ALLOW"
            allowed = True

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return GuardResult(
            allowed=allowed,
            action=action,
            risk_score=risk_score,
            latency_ms=latency_ms,
            findings=findings,
            sanitized_text=sanitized,
        )
