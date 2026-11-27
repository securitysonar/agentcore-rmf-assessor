"""Security Sonar NIST AI RMF 1.0 finding schema and rollup."""

from __future__ import annotations

from typing import Any, Literal

Status = Literal["pass", "warn", "fail"]
Severity = Literal["info", "low", "medium", "high"]


def make_finding(
    fid: str,
    title: str,
    status: Status,
    severity: Severity,
    nist_ai_rmf: list[str],
    evidence: str,
) -> dict[str, Any]:
    return {
        "id": fid,
        "title": title,
        "status": status,
        "severity": severity,
        "nist_ai_rmf": list(nist_ai_rmf),
        "evidence": evidence,
    }


def summarize_rmf(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Roll up finding statuses by NIST AI RMF 1.0 function and subcategory."""
    functions: dict[str, dict[str, int]] = {}
    subcategories: dict[str, dict[str, Any]] = {}
    for f in findings:
        status = str(f["status"])
        seen_funcs: set[str] = set()
        for tag in f.get("nist_ai_rmf", []):
            func = tag.split()[0]
            if func not in seen_funcs:
                seen_funcs.add(func)
                fb = functions.setdefault(func, {"pass": 0, "warn": 0, "fail": 0})
                fb[status] = fb.get(status, 0) + 1
            sb = subcategories.setdefault(tag, {"pass": 0, "warn": 0, "fail": 0, "finding_ids": []})
            sb[status] = sb.get(status, 0) + 1
            sb["finding_ids"].append(f["id"])
    return {
        "framework": "NIST AI RMF 1.0",
        "functions": dict(sorted(functions.items())),
        "subcategories": dict(sorted(subcategories.items())),
    }


def rollup_domains(domains: dict[str, Any]) -> dict[str, Any]:
    """Aggregate NIST AI RMF 1.0 findings across all assessed domains."""
    all_findings: list[dict[str, Any]] = []
    for domain_name, payload in domains.items():
        if not isinstance(payload, dict):
            continue
        for f in payload.get("findings", []):
            all_findings.append({**f, "domain": domain_name})
    summary = summarize_rmf(all_findings)
    return {
        "framework": "NIST AI RMF 1.0",
        "totals": {
            "pass": sum(1 for f in all_findings if f.get("status") == "pass"),
            "warn": sum(1 for f in all_findings if f.get("status") == "warn"),
            "fail": sum(1 for f in all_findings if f.get("status") == "fail"),
        },
        "functions": summary["functions"],
        "subcategories": summary["subcategories"],
        "non_passing_findings": [f for f in all_findings if f.get("status") != "pass"],
    }


def attach_rmf(payload: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    payload["findings"] = findings
    payload["nist_ai_rmf"] = summarize_rmf(findings)
    return payload
