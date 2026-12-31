"""Deterministic AI-agent secret egress redactor (Solana + Cloud/API/DB/JWT/PEM)."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from anitya_mcp_server._solguard.firewall import detect_secrets as detect_solana_secrets

PLACEHOLDER_PASSWORDS_RE = re.compile(
    r"^(?:<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|your[_-]?password|password[_-]?here|"
    r"changeme|replace[_-]?me|redacted|\*{3,}|x{4,})$",
    re.IGNORECASE,
)

GENERIC_PATTERNS: Tuple[Tuple[str, int, re.Pattern], ...] = (
    (
        "PRIVATE_KEY_PEM",
        100,
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]{16,}?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
    (
        "DB_CONNECTION_URL",
        95,
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)"
            r"://([^/\s:@\"'`<>]+):([^/\s@\"'`<>]+)@[^\s\"'`<>)\]]+",
            re.IGNORECASE,
        ),
    ),
    (
        "ANTHROPIC_API_KEY",
        92,
        re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "OPENAI_API_KEY",
        90,
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "GITHUB_TOKEN",
        90,
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    (
        "AWS_ACCESS_KEY",
        90,
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "STRIPE_API_KEY",
        89,
        re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    (
        "SLACK_TOKEN",
        88,
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"),
    ),
    (
        "GOOGLE_API_KEY",
        86,
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "HUGGINGFACE_TOKEN",
        86,
        re.compile(r"\bhf_[A-Za-z0-9]{24,}\b"),
    ),
    (
        "JWT_TOKEN",
        85,
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b"),
    ),
)


@dataclass(frozen=True)
class RedactSpan:
    secret_type: str
    line: int
    placeholder: str
    start: int
    end: int
    priority: int


def _is_degenerate_placeholder(value: str) -> bool:
    if not value or "[REDACTED:" in value:
        return True
    body = re.sub(
        r"^(?:sk-ant-api\d{2}-|sk-ant-|sk-proj-|sk-svcacct-|sk-admin-|sk-|"
        r"gh[pousr]_|github_pat_|[sr]k_(?:live|test)_|xox[baprs]-|AIza|hf_|AKIA|ASIA)",
        "",
        value,
        flags=re.IGNORECASE,
    )
    if not body:
        return True
    if re.match(r"^(?:your[_-]?|example[_-]?|sample[_-]?|placeholder[_-]?|dummy[_-]?|fake[_-]?)", body, re.IGNORECASE):
        if re.match(r"^[a-z_-]+$", body, re.IGNORECASE) and "-" in body:
            return True
    if len(body) >= 10 and len(set(body.lower())) <= 2:
        return True
    return False


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def redact_agent_secrets(text: str) -> Dict[str, Any]:
    """Deterministically redact Solana & cloud/API/DB/JWT/PEM secrets with zero raw secrets echoed."""
    if not isinstance(text, str):
        raise ValueError("text must be a string.")

    spans: List[RedactSpan] = []

    # 1. Solana-specific detectors (64-byte keypair array, base58 secret, BIP-39 mnemonic, RPC API key)
    for hit in detect_solana_secrets(text):
        spans.append(
            RedactSpan(
                secret_type=hit.secret_type,
                line=hit.line,
                placeholder=hit.placeholder,
                start=hit.start,
                end=hit.end,
                priority=98 if hit.secret_type == "SOLANA_KEYPAIR_64B" else 87,
            )
        )

    # 2. General developer/cloud/API/DB/JWT/PEM detectors
    for secret_type, priority, pattern in GENERIC_PATTERNS:
        for m in pattern.finditer(text):
            raw_val = m.group(0)
            if secret_type == "OPENAI_API_KEY" and raw_val.startswith("sk-ant-"):
                continue
            if secret_type == "DB_CONNECTION_URL":
                pwd = m.group(2) or ""
                if not pwd or PLACEHOLDER_PASSWORDS_RE.match(pwd):
                    continue
            elif secret_type not in {"PRIVATE_KEY_PEM", "JWT_TOKEN"}:
                if _is_degenerate_placeholder(raw_val):
                    continue

            spans.append(
                RedactSpan(
                    secret_type=secret_type,
                    line=_line_number_at(text, m.start()),
                    placeholder=f"[REDACTED:{secret_type}]",
                    start=m.start(),
                    end=m.end(),
                    priority=priority,
                )
            )

    # Resolve overlaps deterministically: higher priority, then longer span, then earlier start
    spans.sort(key=lambda s: (-s.priority, -(s.end - s.start), s.start))
    accepted: List[RedactSpan] = []
    for candidate in spans:
        if any(not (candidate.end <= existing.start or candidate.start >= existing.end) for existing in accepted):
            continue
        accepted.append(candidate)

    accepted.sort(key=lambda s: s.start)

    out_parts: List[str] = []
    cursor = 0
    for sp in accepted:
        out_parts.append(text[cursor : sp.start])
        out_parts.append(sp.placeholder)
        cursor = sp.end
    out_parts.append(text[cursor:])
    redacted_text = "".join(out_parts)

    type_counts: Counter = Counter(sp.secret_type for sp in accepted)
    findings = [
        {
            "secret_type": sp.secret_type,
            "line": sp.line,
            "placeholder": sp.placeholder,
            "redacted_length": sp.end - sp.start,
        }
        for sp in accepted
    ]

    return {
        "redacted_text": redacted_text,
        "finding_count": len(findings),
        "contains_secrets": len(findings) > 0,
        "counts_by_type": dict(sorted(type_counts.items())),
        "findings": findings,
    }
