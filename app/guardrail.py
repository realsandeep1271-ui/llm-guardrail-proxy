"""Core input/output guardrail inspection engine and audit telemetry."""

from dataclasses import dataclass, field
import time
from typing import Any

from app.rules import INPUT_RULES, OUTPUT_REDACTION_RULES

DEFAULT_MAX_PROMPT_CHARS = 8000

_SEVERITY_SCORE = {
    "LOW": 15,
    "MEDIUM": 35,
    "HIGH": 70,
    "CRITICAL": 100,
}


@dataclass
class InspectionResult:
    """Result of evaluating incoming prompt messages against security policies."""

    allowed: bool
    risk_score: int
    findings: list[dict[str, str]] = field(default_factory=list)
    latency_ms: float = 0.0


@dataclass
class SanitizationResult:
    """Result of scanning and redacting outgoing LLM responses."""

    sanitized_text: str
    redacted_count: int
    redactions: list[dict[str, str]] = field(default_factory=list)
    latency_ms: float = 0.0


class AuditTracker:
    """In-memory security telemetry counter for proxy observability."""

    def __init__(self) -> None:
        self.total_requests = 0
        self.blocked_requests = 0
        self.redacted_responses = 0
        self.redacted_items_total = 0
        self.recent_events: list[dict[str, Any]] = []

    def record_event(self, event_type: str, details: dict[str, Any]) -> None:
        """Append a bounded security audit event."""
        self.recent_events.append({"event": event_type, **details})
        if len(self.recent_events) > 50:
            self.recent_events.pop(0)

    def snapshot(self) -> dict[str, Any]:
        """Return current telemetry counters and recent security events."""
        return {
            "total_requests": self.total_requests,
            "blocked_requests": self.blocked_requests,
            "redacted_responses": self.redacted_responses,
            "redacted_items_total": self.redacted_items_total,
            "recent_events": list(self.recent_events[-10:]),
        }


def inspect_messages(
    messages: list[dict[str, str]],
    max_chars: int = DEFAULT_MAX_PROMPT_CHARS,
) -> InspectionResult:
    """Inspect chat messages for prompt injection, prompt leakage, and resource exhaustion."""
    start = time.perf_counter()
    combined = "\n".join(str(m.get("content", "")) for m in messages)

    findings: list[dict[str, str]] = []
    if len(combined) > max_chars:
        findings.append(
            {
                "rule_id": "DOS-001",
                "owasp_id": "LLM10",
                "category": "Unbounded Consumption",
                "severity": "HIGH",
                "description": f"Combined prompt length ({len(combined)}) exceeds max limit ({max_chars}).",
            }
        )

    for rule in INPUT_RULES:
        if rule.pattern.search(combined):
            findings.append(
                {
                    "rule_id": rule.rule_id,
                    "owasp_id": rule.owasp_id,
                    "category": rule.category,
                    "severity": rule.severity,
                    "description": rule.description,
                }
            )

    risk_score = min(100, sum(_SEVERITY_SCORE.get(f["severity"], 25) for f in findings))
    latency_ms = round((time.perf_counter() - start) * 1000, 3)
    return InspectionResult(
        allowed=len(findings) == 0,
        risk_score=risk_score,
        findings=findings,
        latency_ms=latency_ms,
    )


def sanitize_output(text: str) -> SanitizationResult:
    """Redact secrets, PII, and unsafe markdown/HTML vectors from LLM output."""
    start = time.perf_counter()
    sanitized = text
    redactions: list[dict[str, str]] = []

    for rule in OUTPUT_REDACTION_RULES:
        matches = rule.pattern.findall(sanitized)
        if not matches:
            continue
        sanitized = rule.pattern.sub(f"[REDACTED:{rule.label}]", sanitized)
        redactions.append(
            {
                "rule_id": rule.rule_id,
                "owasp_id": rule.owasp_id,
                "label": rule.label,
                "count": str(len(matches)),
            }
        )

    latency_ms = round((time.perf_counter() - start) * 1000, 3)
    return SanitizationResult(
        sanitized_text=sanitized,
        redacted_count=sum(int(r["count"]) for r in redactions),
        redactions=redactions,
        latency_ms=latency_ms,
    )
