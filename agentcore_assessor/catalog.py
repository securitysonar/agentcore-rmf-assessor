"""Security Sonar agent platform control catalog (platform-neutral).

Each control is one of the fifteen questions in the Security Sonar brief
"Fifteen Questions to Ask Before AWS Bedrock AgentCore Goes to Production",
written so the same control IDs apply to any agent platform. Platform providers
(AgentCore today) map their findings onto these IDs.

Control IDs use the prefix SSC (Security Sonar Control): SSC-01 to SSC-15.

Control IDs are stable: published reports and articles cite them. Add controls
with new IDs; never renumber. Bump CATALOG_VERSION on any change to a control's
meaning.

assessment:
  automated    - fully decided by read-only configuration checks
  partial      - configuration checks decide part; manual_checks lists the rest
  code-review  - cannot be decided from configuration; needs code review
  manual       - not checked by the assessor; manual_checks lists what to verify

versions:
  1.0  2026-11-27  fifteen controls, one per brief question
  1.1  2026-11-28  SSC-01 autonomy level is the agency scope from the AWS Agentic AI
                   Security Scoping Matrix (AGENCY_SCOPES)
"""

from __future__ import annotations

from typing import Any, Literal

CATALOG_NAME = "Security Sonar Agent Platform Controls"
CATALOG_VERSION = "1.1"

# AWS Agentic AI Security Scoping Matrix, scopes by level of agency and human oversight.
# https://aws.amazon.com/ai/security/agentic-ai-scoping-matrix/ (read 2026-11-28)
AGENCY_SCOPES: dict[int, str] = {
    1: "No Agency",          # read-only; no change without explicit human action
    2: "Prescribed Agency",  # recommends actions; human approval before each one
    3: "Supervised Agency",  # acts on its own within predefined bounds once started
    4: "Full Agency",        # self-initiating; minimal human oversight
}

Assessment = Literal["automated", "partial", "code-review", "manual"]

CONTROLS: list[dict[str, Any]] = [
    {
        "id": "SSC-01",
        "rmf_function": "MAP",
        "title": "Inventory of every agent resource, with agency scope and a named owner",
        "nist_ai_rmf": ["GOVERN 1.6", "MAP 1.1", "MAP 1.5"],
        "assessment": "partial",
        "manual_checks": [
            "Each agent has a recorded agency scope from the AWS Agentic AI Security Scoping "
            "Matrix (1 No Agency, 2 Prescribed Agency, 3 Supervised Agency, 4 Full Agency) "
            "and a named human owner.",
        ],
    },
    {
        "id": "SSC-02",
        "rmf_function": "MAP",
        "title": "Private network with no general internet egress",
        "nist_ai_rmf": ["MAP 4.2"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-03",
        "rmf_function": "MAP",
        "title": "No raw secrets in agent configuration; credentials held in a vault",
        "nist_ai_rmf": ["MAP 4.2", "MANAGE 3.1"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-04",
        "rmf_function": "MAP",
        "title": "End-user identity is verified, not claimed",
        "nist_ai_rmf": ["GOVERN 2.1", "MAP 4.2"],
        "assessment": "code-review",
        "manual_checks": [
            "Agent code takes the end user's identity only from a token the platform or the "
            "code itself has verified (signature, issuer, audience, expiry), never from the "
            "request body or an unchecked header.",
        ],
    },
    {
        "id": "SSC-05",
        "rmf_function": "MAP",
        "title": "No caller-supplied user IDs where a signed user token is available",
        "nist_ai_rmf": ["GOVERN 2.1", "MANAGE 1.3"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-06",
        "rmf_function": "MANAGE",
        "title": "Tool-call policy engine attached and enforcing, not log-only",
        "nist_ai_rmf": ["GOVERN 1.2", "MAP 3.5", "MANAGE 1.3"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-07",
        "rmf_function": "MANAGE",
        "title": "No route around the policy gateway; scoped tokens, not passthrough",
        "nist_ai_rmf": ["MAP 4.2", "MANAGE 1.3"],
        "assessment": "partial",
        "manual_checks": [
            "Each downstream API authorizes the end user, not just the gateway's service role.",
        ],
    },
    {
        "id": "SSC-08",
        "rmf_function": "MANAGE",
        "title": "Execution role scoped as if an attacker held it",
        "nist_ai_rmf": ["GOVERN 2.1", "MANAGE 1.3"],
        "assessment": "partial",
        "manual_checks": [
            "Any code in the agent session can use the execution role; review each permission "
            "for what an attacker running code in the session could do with it.",
        ],
    },
    {
        "id": "SSC-09",
        "rmf_function": "MANAGE",
        "title": "Human approval or hard limits on destructive actions, enforced in policy",
        "nist_ai_rmf": ["GOVERN 3.2", "MAP 3.5"],
        "assessment": "manual",
        "manual_checks": [
            "Write or destructive tools require human approval or strict parameter or budget "
            "limits in the policy engine, not in the system prompt.",
        ],
    },
    {
        "id": "SSC-10",
        "rmf_function": "MEASURE",
        "title": "Prompt-attack filtering in blocking mode, with sensitive-data redaction",
        "nist_ai_rmf": ["MEASURE 2.6", "MEASURE 2.7"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-11",
        "rmf_function": "MEASURE",
        "title": "Agent memory encrypted with customer-managed keys, isolated, with expiry",
        "nist_ai_rmf": ["MAP 4.2", "MEASURE 2.7", "MANAGE 2.3"],
        "assessment": "partial",
        "manual_checks": ["Memory is isolated per tenant or per end user."],
    },
    {
        "id": "SSC-12",
        "rmf_function": "MEASURE",
        "title": "Evaluations on production traces, with human spot-checks",
        "nist_ai_rmf": ["MEASURE 2.4", "MEASURE 2.5"],
        "assessment": "manual",
        "manual_checks": [
            "Evaluations or regression tests run on production traces.",
            "An engineer reads a sample of transcripts instead of trusting an automated pass rate.",
        ],
    },
    {
        "id": "SSC-13",
        "rmf_function": "GOVERN",
        "title": "Immutable, scanned artifacts deployed through reviewed infrastructure code",
        "nist_ai_rmf": ["GOVERN 1.4", "GOVERN 6.1"],
        "assessment": "partial",
        "manual_checks": [
            "Images are scanned and deployed through reviewed infrastructure code, "
            "not console edits.",
        ],
    },
    {
        "id": "SSC-14",
        "rmf_function": "GOVERN",
        "title": "An audit record the agent cannot write, covering what it read and why it acted",
        "nist_ai_rmf": ["MEASURE 2.8", "MANAGE 4.1"],
        "assessment": "partial",
        "manual_checks": [
            "A recorder captures what the agent read and why it acted, stored where the "
            "agent's credentials cannot write.",
        ],
    },
    {
        "id": "SSC-15",
        "rmf_function": "GOVERN",
        "title": "A rehearsed kill switch covering every path, with memory purge",
        "nist_ai_rmf": ["GOVERN 1.7", "MANAGE 2.3", "MANAGE 2.4"],
        "assessment": "partial",
        "manual_checks": [
            "A rehearsed runbook stops the agent on every path (gateway, direct invocation, "
            "execution-role permissions) and purges tainted memory without redeploying code.",
        ],
    },
]

CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in CONTROLS}

_STATUS_RANK = {"pass": 0, "warn": 1, "fail": 2}


def rollup_controls(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Roll findings up to catalog controls.

    A control's status is its worst finding status, or "not_assessed" when no
    automated finding maps to it. A code-review control never shows "pass": it
    shows "needs_code_review" unless a finding already fails or warns.
    requires_manual_review is true for any control that is not fully automated.
    """
    by_control: dict[str, list[dict[str, Any]]] = {c["id"]: [] for c in CONTROLS}
    for f in findings:
        by_control[f["control_id"]].append(f)

    out: list[dict[str, Any]] = []
    for c in CONTROLS:
        fs = by_control[c["id"]]
        if fs:
            status = max((str(f["status"]) for f in fs), key=lambda s: _STATUS_RANK[s])
        else:
            status = "not_assessed"
        if c["assessment"] == "code-review" and status in ("pass", "not_assessed"):
            # Configuration can only show the platform side; passing it proves nothing
            # about how agent code handles identity.
            status = "needs_code_review"
        out.append(
            {
                "id": c["id"],
                "rmf_function": c["rmf_function"],
                "title": c["title"],
                "nist_ai_rmf": list(c["nist_ai_rmf"]),
                "assessment": c["assessment"],
                "status": status,
                "finding_ids": [f["id"] for f in fs],
                "requires_manual_review": c["assessment"] != "automated",
                "manual_checks": list(c["manual_checks"]),
            }
        )
    return out
