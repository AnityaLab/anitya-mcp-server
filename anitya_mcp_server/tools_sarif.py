"""Deterministic SARIF 2.1.0 validator and baseline diff CI gate (zero dependencies)."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple, Union

SARIF_VERSION = "2.1.0"
VALID_LEVELS = ("error", "warning", "note", "none")
SEVERITY_RANK = {"none": 0, "note": 1, "warning": 2, "error": 3}


def _normalize_uri(uri: str) -> str:
    clean = uri.replace("\\", "/").strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean


def _normalize_context(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip())[:160]


def _compute_fingerprint(result: Dict[str, Any]) -> str:
    partial = result.get("partialFingerprints")
    if isinstance(partial, dict):
        for key in ("solguard/v1", "primaryLocationLineHash"):
            val = partial.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        for val in partial.values():
            if isinstance(val, str) and val.strip():
                return val.strip()

    rule_id = str(result.get("ruleId", "UNKNOWN"))
    uri = ""
    snippet = ""
    start_line = 1
    locations = result.get("locations")
    if isinstance(locations, list) and locations and isinstance(locations[0], dict):
        phys = locations[0].get("physicalLocation")
        if isinstance(phys, dict):
            art = phys.get("artifactLocation")
            if isinstance(art, dict):
                uri = _normalize_uri(str(art.get("uri", "")))
            reg = phys.get("region")
            if isinstance(reg, dict):
                start_line = int(reg.get("startLine", 1) or 1)
                snip = reg.get("snippet")
                if isinstance(snip, dict):
                    snippet = str(snip.get("text", ""))
    props = result.get("properties")
    symbol = str(props.get("symbol", "")) if isinstance(props, dict) else ""
    context = _normalize_context(symbol or snippet or f"line:{start_line}")
    return hashlib.sha256(f"{rule_id}|{uri}|{context}".encode("utf-8")).hexdigest()[:24]


def _validate_structure(report: Any) -> List[str]:
    errors: List[str] = []
    if not isinstance(report, dict):
        return ["SARIF root must be a JSON object."]

    if report.get("version") != SARIF_VERSION:
        errors.append(f"SARIF version must be '{SARIF_VERSION}', got {report.get('version')!r}.")

    schema = report.get("$schema")
    if schema is not None and (not isinstance(schema, str) or "sarif" not in schema.lower()):
        errors.append("SARIF '$schema' must be a SARIF schema URI string when provided.")

    runs = report.get("runs")
    if not isinstance(runs, list) or len(runs) == 0:
        errors.append("SARIF 'runs' must be a non-empty list.")
        return errors

    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            errors.append(f"runs[{run_idx}] must be an object.")
            continue
        tool = run.get("tool")
        if not isinstance(tool, dict) or not isinstance(tool.get("driver"), dict):
            errors.append(f"runs[{run_idx}].tool.driver must be an object.")
        else:
            driver = tool["driver"]
            if not isinstance(driver.get("name"), str) or not driver["name"].strip():
                errors.append(f"runs[{run_idx}].tool.driver.name must be a non-empty string.")
            rules = driver.get("rules")
            if rules is not None and not isinstance(rules, list):
                errors.append(f"runs[{run_idx}].tool.driver.rules must be a list when present.")

        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"runs[{run_idx}].results must be a list.")
            continue

        for res_idx, res in enumerate(results):
            if not isinstance(res, dict):
                errors.append(f"runs[{run_idx}].results[{res_idx}] must be an object.")
                continue
            if not isinstance(res.get("ruleId"), str) or not res["ruleId"].strip():
                errors.append(f"runs[{run_idx}].results[{res_idx}].ruleId must be a non-empty string.")
            level = res.get("level", "warning")
            if level not in VALID_LEVELS:
                errors.append(f"runs[{run_idx}].results[{res_idx}].level invalid: {level!r}.")
            msg = res.get("message")
            if not isinstance(msg, dict) or not isinstance(msg.get("text"), str):
                errors.append(f"runs[{run_idx}].results[{res_idx}].message.text must be a string.")
            locs = res.get("locations")
            if locs is not None:
                if not isinstance(locs, list):
                    errors.append(f"runs[{run_idx}].results[{res_idx}].locations must be a list.")
                elif locs:
                    phys = locs[0].get("physicalLocation") if isinstance(locs[0], dict) else None
                    if not isinstance(phys, dict):
                        errors.append(f"runs[{run_idx}].results[{res_idx}].locations[0].physicalLocation missing.")
                    else:
                        art = phys.get("artifactLocation")
                        reg = phys.get("region")
                        if not isinstance(art, dict) or not isinstance(art.get("uri"), str):
                            errors.append(
                                f"runs[{run_idx}].results[{res_idx}].locations[0].physicalLocation.artifactLocation.uri missing."
                            )
                        if reg is not None and (
                            not isinstance(reg, dict)
                            or not isinstance(reg.get("startLine"), int)
                            or reg["startLine"] < 1
                        ):
                            errors.append(
                                f"runs[{run_idx}].results[{res_idx}].locations[0].physicalLocation.region.startLine must be >= 1."
                            )

    return errors


def _extract_results(report: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    out: List[Tuple[str, Dict[str, Any]]] = []
    for run in report.get("runs", []):
        if not isinstance(run, dict):
            continue
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        tool_name = str(driver.get("name", "unknown")) if isinstance(driver, dict) else "unknown"
        results = run.get("results", [])
        if isinstance(results, list):
            for res in results:
                if isinstance(res, dict):
                    out.append((tool_name, res))
    return out


def _summarize_result(tool_name: str, res: Dict[str, Any]) -> Dict[str, Any]:
    uri = ""
    start_line = 1
    locs = res.get("locations")
    if isinstance(locs, list) and locs and isinstance(locs[0], dict):
        phys = locs[0].get("physicalLocation")
        if isinstance(phys, dict):
            art = phys.get("artifactLocation")
            if isinstance(art, dict):
                uri = _normalize_uri(str(art.get("uri", "")))
            reg = phys.get("region")
            if isinstance(reg, dict) and isinstance(reg.get("startLine"), int):
                start_line = reg["startLine"]
    return {
        "tool": tool_name,
        "rule_id": str(res.get("ruleId", "UNKNOWN")),
        "level": str(res.get("level", "warning")),
        "message": str(res.get("message", {}).get("text", "")) if isinstance(res.get("message"), dict) else "",
        "uri": uri,
        "start_line": start_line,
        "fingerprint": _compute_fingerprint(res),
    }


def _parse_payload(payload: Union[str, Dict[str, Any]], label: str) -> Dict[str, Any]:
    if isinstance(payload, dict):
        return payload
    if isinstance(payload, str):
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{label} is not valid JSON: {exc.msg} (line {exc.lineno}, col {exc.colno})")
        if not isinstance(parsed, dict):
            raise ValueError(f"{label} root must be a JSON object.")
        return parsed
    raise ValueError(f"{label} must be a JSON string or object.")


def validate_sarif_report(
    sarif: Union[str, Dict[str, Any]],
    baseline_sarif: Optional[Union[str, Dict[str, Any]]] = None,
    fail_on_new: str = "error",
    max_warnings: Optional[int] = None,
    strict: bool = True,
) -> Dict[str, Any]:
    """Validate SARIF 2.1.0 report, count findings, optionally diff against baseline, and evaluate CI gate."""
    report = _parse_payload(sarif, "sarif")
    baseline = _parse_payload(baseline_sarif, "baseline_sarif") if baseline_sarif is not None else None

    fail_level = fail_on_new.lower().strip()
    if fail_level not in SEVERITY_RANK:
        raise ValueError(f"fail_on_new must be one of {list(SEVERITY_RANK.keys())}, got {fail_on_new!r}.")

    schema_errors = _validate_structure(report)
    if baseline is not None:
        schema_errors.extend(f"baseline: {e}" for e in _validate_structure(baseline))

    schema_valid = len(schema_errors) == 0
    if not schema_valid and strict:
        return {
            "passed": False,
            "exit_code": 2,
            "schema_valid": False,
            "schema_errors": schema_errors,
            "total_findings": 0,
            "counts_by_level": {"error": 0, "warning": 0, "note": 0, "none": 0},
            "counts_by_rule": {},
            "new_count": 0,
            "existing_count": 0,
            "resolved_count": 0,
            "blocking_count": 0,
            "failure_reasons": ["SARIF 2.1.0 strict schema validation failed."],
            "new_findings": [],
        }

    current_items = _extract_results(report)
    counts_by_level = {"error": 0, "warning": 0, "note": 0, "none": 0}
    counts_by_rule: Counter = Counter()
    for _tool, res in current_items:
        lvl = str(res.get("level", "warning")).lower()
        if lvl in counts_by_level:
            counts_by_level[lvl] += 1
        counts_by_rule[str(res.get("ruleId", "UNKNOWN"))] += 1

    if baseline is None:
        new_items = current_items
        existing_items: List[Tuple[str, Dict[str, Any]]] = []
        resolved_count = 0
    else:
        baseline_items = _extract_results(baseline)
        remaining = Counter(_compute_fingerprint(res) for _t, res in baseline_items)
        new_items = []
        existing_items = []
        for tool_name, res in current_items:
            fp = _compute_fingerprint(res)
            if remaining[fp] > 0:
                remaining[fp] -= 1
                existing_items.append((tool_name, res))
            else:
                new_items.append((tool_name, res))
        resolved_count = sum(remaining.values())

    threshold = SEVERITY_RANK[fail_level]
    blocking: List[Dict[str, Any]] = []
    failure_reasons: List[str] = []

    if fail_level != "none":
        for tool_name, res in new_items:
            lvl = str(res.get("level", "warning")).lower()
            if SEVERITY_RANK.get(lvl, 2) >= threshold:
                blocking.append(_summarize_result(tool_name, res))
        if blocking:
            failure_reasons.append(
                f"Detected {len(blocking)} new finding(s) at or above severity '{fail_level}'."
            )

    new_warnings = sum(1 for _t, r in new_items if str(r.get("level", "warning")).lower() == "warning")
    if max_warnings is not None and new_warnings > max_warnings:
        failure_reasons.append(f"New warning count ({new_warnings}) exceeds max_warnings ({max_warnings}).")

    passed = len(failure_reasons) == 0 and (schema_valid or not strict)
    return {
        "passed": passed,
        "exit_code": 0 if passed else 1,
        "schema_valid": schema_valid,
        "schema_errors": schema_errors,
        "total_findings": len(current_items),
        "counts_by_level": counts_by_level,
        "counts_by_rule": dict(sorted(counts_by_rule.items())),
        "new_count": len(new_items),
        "existing_count": len(existing_items),
        "resolved_count": resolved_count,
        "blocking_count": len(blocking),
        "failure_reasons": failure_reasons,
        "new_findings": [_summarize_result(t, r) for t, r in new_items],
    }
