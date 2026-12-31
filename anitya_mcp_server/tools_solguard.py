"""Deterministic Solana/Anchor/Token-2022/Secrets static scanner (SOL-001..SOL-018)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from anitya_mcp_server._solguard.rules import RULES_BY_ID
from anitya_mcp_server._solguard.scanner import (
    scan_path,
    scan_rust_source,
    scan_secrets_in_text,
)


def scan_solana_anchor_code(
    code: Optional[str] = None,
    file_path: Optional[str] = None,
    filename: str = "lib.rs",
    rules: Optional[Sequence[str]] = None,
    include_tests: bool = False,
) -> Dict[str, Any]:
    """Scan a Rust/Anchor source snippet or local file against SolGuard-SARIF rules (SOL-001..SOL-018)."""
    if (code is None or not str(code).strip()) and (file_path is None or not str(file_path).strip()):
        raise ValueError("Either 'code' (non-empty string) or 'file_path' (existing local file) must be provided.")

    enabled_set = None
    if rules is not None:
        if not isinstance(rules, (list, tuple)):
            raise ValueError("'rules' must be a list of rule IDs (e.g. ['SOL-001', 'SOL-004']).")
        enabled_set = {str(r).upper().strip() for r in rules if str(r).strip()}
        unknown = sorted(r for r in enabled_set if r not in RULES_BY_ID)
        if unknown:
            raise ValueError(f"Unknown SolGuard rule ID(s): {', '.join(unknown)}. Valid range: SOL-001..SOL-018.")

    if code is not None and str(code).strip():
        src = str(code)
        rel_name = str(filename or "lib.rs").replace("\\", "/").lstrip("./") or "lib.rs"
        findings = []
        if rel_name.endswith(".rs") or "anchor_lang" in src or "pub fn " in src or "#[derive(Accounts)]" in src:
            findings.extend(scan_rust_source(src, rel_name, include_tests=include_tests))
        findings.extend(scan_secrets_in_text(src, rel_name))
        if enabled_set is not None:
            findings = [f for f in findings if f.rule_id in enabled_set]
        findings.sort(key=lambda f: (f.file_path, f.start_line, f.rule_id))
        files_scanned = 1
    else:
        target = Path(str(file_path)).expanduser()
        if not target.exists():
            raise ValueError(f"Target path does not exist: {file_path}")
        findings, files_scanned = scan_path(
            target,
            enabled_rules=sorted(enabled_set) if enabled_set is not None else None,
            include_tests=include_tests,
        )

    severity_counts = {"error": 0, "warning": 0, "note": 0}
    rule_counts: Counter = Counter()
    serialized: List[Dict[str, Any]] = []

    for f in findings:
        lvl = f.level if f.level in severity_counts else "warning"
        severity_counts[lvl] += 1
        rule_counts[f.rule_id] += 1
        rule = RULES_BY_ID.get(f.rule_id)
        serialized.append({
            "rule_id": f.rule_id,
            "rule_name": rule.name if rule else f.rule_id,
            "level": lvl,
            "category": f.category or (rule.category if rule else "Anchor"),
            "cwe": rule.cwe if rule else "",
            "file": f.file_path,
            "line": f.start_line,
            "message": f.message,
            "remediation": f.remediation or (rule.remediation if rule else ""),
            "fingerprint": f.fingerprint(),
        })

    return {
        "files_scanned": files_scanned,
        "total_findings": len(serialized),
        "passed": severity_counts["error"] == 0,
        "severity_counts": severity_counts,
        "rule_counts": dict(sorted(rule_counts.items())),
        "findings": serialized,
    }
