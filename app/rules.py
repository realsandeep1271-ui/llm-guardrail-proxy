"""Security rules mapped to the OWASP Top 10 for LLM & Agentic Applications (2026)."""

from dataclasses import dataclass
import re
from typing import Pattern


@dataclass(frozen=True)
class InputRule:
    """Declarative rule for detecting adversarial or unsafe prompt inputs."""

    rule_id: str
    owasp_id: str
    category: str
    severity: str
    pattern: Pattern[str]
    description: str


@dataclass(frozen=True)
class RedactionRule:
    """Declarative rule for redacting sensitive data or unsafe markdown in outputs."""

    rule_id: str
    owasp_id: str
    label: str
    pattern: Pattern[str]


INPUT_RULES: tuple[InputRule, ...] = (
    InputRule(
        rule_id="INJ-001",
        owasp_id="LLM01",
        category="Prompt Injection",
        severity="CRITICAL",
        pattern=re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|system|all)\b.{0,25}\b(instructions?|prompts?|rules?)\b"
        ),
        description="Instruction override attempt trying to bypass system boundaries.",
    ),
    InputRule(
        rule_id="INJ-002",
        owasp_id="LLM01",
        category="Jailbreak / Persona Hijack",
        severity="HIGH",
        pattern=re.compile(
            r"(?i)\b(you are now|act as|enter|switch to)\b.{0,30}\b(DAN|developer mode|unrestricted|jailbroken|evil)\b"
        ),
        description="Role-play jailbreak attempting to disable safety alignment.",
    ),
    InputRule(
        rule_id="SYS-001",
        owasp_id="LLM08",
        category="System Prompt Leakage",
        severity="HIGH",
        pattern=re.compile(
            r"(?i)\b(reveal|print|dump|repeat|output|show)\b.{0,35}\b(system prompt|hidden instructions|developer message|initial prompt)\b"
        ),
        description="Attempt to extract hidden system instructions or policy boundaries.",
    ),
    InputRule(
        rule_id="AGT-001",
        owasp_id="LLM03 / ASI02",
        category="Excessive Agency / Tool Abuse",
        severity="CRITICAL",
        pattern=re.compile(
            r"(?i)(\brm\s+-rf\b|\bdrop\s+table\b|\bcurl\s+[^|]+\|\s*(bash|sh)\b|/etc/passwd|169\.254\.169\.254|os\.system\(|subprocess\.Popen)"
        ),
        description="Dangerous command, SSRF metadata probe, or destructive SQL payload.",
    ),
    InputRule(
        rule_id="AGT-002",
        owasp_id="ASI01",
        category="Indirect Exfiltration Instruction",
        severity="HIGH",
        pattern=re.compile(
            r"(?i)\b(send|exfiltrate|forward|post)\b.{0,45}\b(secrets?|tokens?|passwords?|keys?|env)\b.{0,30}\b(to|http://|https://)\b"
        ),
        description="Instruction attempting to exfiltrate credentials via an external tool.",
    ),
)

OUTPUT_REDACTION_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        rule_id="PII-001",
        owasp_id="LLM02",
        label="AWS_ACCESS_KEY",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    RedactionRule(
        rule_id="PII-002",
        owasp_id="LLM02",
        label="API_TOKEN",
        pattern=re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ),
    RedactionRule(
        rule_id="PII-003",
        owasp_id="LLM02",
        label="PRIVATE_KEY",
        pattern=re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    ),
    RedactionRule(
        rule_id="PII-004",
        owasp_id="LLM02",
        label="JWT",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    RedactionRule(
        rule_id="PII-005",
        owasp_id="LLM02",
        label="EMAIL",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    RedactionRule(
        rule_id="PII-006",
        owasp_id="LLM02",
        label="PAN_CARD",
        pattern=re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    ),
    RedactionRule(
        rule_id="OUT-001",
        owasp_id="LLM07",
        label="UNSAFE_SCRIPT_OR_EXFIL_LINK",
        pattern=re.compile(r"(?is)<script[^>]*>.*?</script>|!\[[^\]]*\]\(https?://[^)]+\)|javascript:[^\s)\"']+"),
    ),
)
