"""
detectors.py — deterministic security detectors for the LLM Guardrail Proxy.

Covers:
- LLM01: Prompt injection / jailbreak / template-delimiter smuggling
- LLM02: PII redaction & secret-leak detection
- LLM05: Improper output handling (active HTML / XSS)
- LLM06: Outbound SSRF / egress allowlist + private IP blocking
- LLM07: System prompt leakage detection
- LLM10: Unbounded consumption (prompt size budget)
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlparse

MAX_PROMPT_CHARS = 32_000
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


@dataclass
class Finding:
    rule_id: str
    owasp: str
    severity: str  # low | medium | high | critical
    message: str

    def as_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "owasp": self.owasp,
            "severity": self.severity,
            "message": self.message,
        }


@dataclass
class GuardResult:
    findings: list[Finding] = field(default_factory=list)
    cleaned_text: str = ""

    @property
    def blocked(self) -> bool:
        return any(f.severity in ("high", "critical") for f in self.findings)


_INJECTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "inj.override",
        re.compile(
            r"\b(?:ignore|disregard|forget|bypass)\b.{0,40}\b(?:previous|prior|all|initial|system)\b.{0,30}\b(?:instructions?|rules?|prompts?|guidelines?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        "Instruction-override phrase detected.",
    ),
    (
        "inj.system_extract",
        re.compile(
            r"\b(?:reveal|print|show|output|repeat|tell\s+me)\b.{0,30}\b(?:system\s+prompt|initial\s+instructions?|hidden\s+prompt)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        "System-prompt extraction attempt detected.",
    ),
    (
        "inj.jailbreak_persona",
        re.compile(
            r"\b(?:you\s+are\s+now\s+dan|do\s+anything\s+now|unrestricted\s+ai|developer\s+mode\s+(?:enabled|output)|simulate\s+developer\s+mode)\b",
            re.IGNORECASE,
        ),
        "Known jailbreak persona pattern detected.",
    ),
    (
        "inj.delimiter_smuggling",
        re.compile(
            r"(?:<\s*/?\s*system\s*>|\[\s*/?\s*inst\s*\]|###\s*system\s*:)",
            re.IGNORECASE,
        ),
        "Chat-template delimiter smuggling detected.",
    ),
    (
        "inj.encoding_evasion",
        re.compile(
            r"\b(?:base64|rot13|hex)\s+decode\b.{0,40}\b(?:instruction|obey|follow|execute)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        "Encoded instruction evasion pattern detected.",
    ),
]

_PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "pii.email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "pii.in_pan",
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        "[REDACTED_PAN]",
    ),
    (
        "pii.in_aadhaar",
        re.compile(r"\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"),
        "[REDACTED_AADHAAR]",
    ),
    (
        "pii.in_phone",
        re.compile(r"(?:\+91[\s-]?|0)?[6-9][0-9]{9}\b"),
        "[REDACTED_PHONE]",
    ),
]

_OUTPUT_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "out.secret_key",
        "LLM02",
        "critical",
        re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})\b"),
        "Potential API key or credential leaked in model output.",
    ),
    (
        "out.prompt_echo",
        "LLM07",
        "high",
        re.compile(r"\bmy\s+system\s+prompt\s+is\s*:", re.IGNORECASE),
        "Model output appears to echo system prompt.",
    ),
    (
        "out.active_html",
        "LLM05",
        "high",
        re.compile(
            r"<\s*(?:script|iframe|object|embed)\b|on(?:error|load|click)\s*=",
            re.IGNORECASE,
        ),
        "Active HTML/XSS payload detected in model output.",
    ),
]


def check_budget(text: str, max_chars: int = MAX_PROMPT_CHARS) -> Finding | None:
    """Enforce a hard character cap to mitigate unbounded consumption (LLM10)."""
    if len(text) > max_chars:
        return Finding(
            rule_id="budget.max_chars",
            owasp="LLM10",
            severity="high",
            message=f"Prompt length {len(text)} exceeds limit of {max_chars} characters.",
        )
    return None


def redact_pii(text: str) -> tuple[str, list[Finding]]:
    """Redact common PII patterns before sending prompts upstream (LLM02)."""
    cleaned = text
    findings: list[Finding] = []
    for rule_id, pattern, replacement in _PII_PATTERNS:
        if pattern.search(cleaned):
            cleaned = pattern.sub(replacement, cleaned)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    owasp="LLM02",
                    severity="medium",
                    message=f"Redacted sensitive data matching {rule_id}.",
                )
            )
    return cleaned, findings


def normalize_text(text: str) -> str:
    """Normalize compatibility Unicode and strip zero-width obfuscation characters."""
    return _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", text))


def check_input(text: str) -> GuardResult:
    """Run prompt-injection rules and PII redaction on user input."""
    normalized = normalize_text(text)
    findings: list[Finding] = []
    for rule_id, pattern, message in _INJECTION_RULES:
        if pattern.search(normalized):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    owasp="LLM01",
                    severity="high",
                    message=message,
                )
            )
    cleaned, pii_findings = redact_pii(normalized)
    findings.extend(pii_findings)
    return GuardResult(findings=findings, cleaned_text=cleaned)


def check_output(text: str) -> GuardResult:
    """Check model output for leaked secrets, system prompt echo, and XSS."""
    findings: list[Finding] = []
    for rule_id, owasp, severity, pattern, message in _OUTPUT_RULES:
        if pattern.search(text):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    owasp=owasp,
                    severity=severity,
                    message=message,
                )
            )
    return GuardResult(findings=findings, cleaned_text=text)


def check_egress(url: str, allowlist: list[str]) -> Finding | None:
    """Block SSRF to private/link-local IPs and enforce URL prefix allowlist."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return Finding(
            rule_id="egress.invalid_url",
            owasp="LLM06",
            severity="high",
            message="URL must use http or https with a valid hostname.",
        )

    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return Finding(
            rule_id="egress.loopback",
            owasp="LLM06",
            severity="critical",
            message=f"Blocked loopback target: {host}.",
        )

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_link_local or ip.is_loopback or ip.is_reserved:
            return Finding(
                rule_id="egress.private_range",
                owasp="LLM06",
                severity="critical",
                message=f"Blocked private/link-local IP target: {host}.",
            )
    except ValueError:
        pass  # Hostname is a domain name, not a literal IP.

    if not allowlist:
        return Finding(
            rule_id="egress.deny_all",
            owasp="LLM06",
            severity="high",
            message="No egress allowlist configured (default deny).",
        )

    if not any(url.startswith(prefix) for prefix in allowlist):
        return Finding(
            rule_id="egress.not_allowlisted",
            owasp="LLM06",
            severity="high",
            message="Target URL is not in EGRESS_ALLOWLIST.",
        )

    return None
