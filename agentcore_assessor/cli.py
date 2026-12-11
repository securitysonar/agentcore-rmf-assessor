"""Offline demo fixtures and CLI entry point for agentcore-assess."""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Any

from agentcore_assessor.assessor import AwsClients, BotoSessionAdapter, assess_account
from agentcore_assessor.review import ReviewError, apply_review, load_review


class DemoAwsClients:
    """Realistic mock AWS clients showing both passing controls and common AgentCore gaps."""

    def __init__(self, hardened: bool = False) -> None:
        self._hardened = hardened

    def client(self, service_name: str) -> Any:
        hardened = self._hardened
        if service_name == "sts":
            return _FakeSts()
        if service_name == "bedrock-agentcore-control":
            return _FakeAgentCore(hardened=hardened)
        if service_name == "iam":
            return _FakeIam(hardened=hardened)
        if service_name == "kms":
            return _FakeKms(hardened=hardened)
        if service_name == "bedrock":
            return _FakeBedrock(hardened=hardened)
        if service_name == "cloudtrail":
            return _FakeCloudTrail(hardened=hardened)
        if service_name == "ec2":
            return _FakeEc2(hardened=hardened)
        raise KeyError(f"unexpected service {service_name}")


class ResourceNotFoundException(Exception):  # noqa: N818 - mirrors the AWS error code name
    """Stands in for the AWS error raised when a resource has no policy attached."""


_RUNTIME_ARN = "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/rt-secops-01"
_GATEWAY_ARN = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/gw-mcp-01"


class _FakeSts:
    def get_caller_identity(self) -> dict[str, str]:
        return {"Account": "111122223333"}


class _FakeAgentCore:
    def __init__(self, hardened: bool) -> None:
        self._hardened = hardened

    def list_agent_runtimes(self, **_kw: Any) -> dict[str, Any]:
        return {
            "agentRuntimes": [
                {
                    "agentRuntimeId": "rt-secops-01",
                    "agentRuntimeName": "claims-triage-agent",
                    "status": "READY",
                }
            ]
        }

    def get_agent_runtime(self, agentRuntimeId: str) -> dict[str, Any]:
        if self._hardened:
            return {
                "agentRuntimeId": agentRuntimeId,
                "agentRuntimeArn": _RUNTIME_ARN,
                "roleArn": "arn:aws:iam::111122223333:role/AgentCoreScopedRole",
                "agentRuntimeArtifact": {
                    "containerConfiguration": {
                        "containerUri": "111122223333.dkr.ecr.us-east-1.amazonaws.com/agent@sha256:"
                        + "a" * 64
                    }
                },
                "networkConfiguration": {
                    "networkMode": "VPC",
                    "networkModeConfig": {
                        "subnets": ["subnet-01", "subnet-02"],
                        "securityGroups": ["sg-01"],
                    },
                },
                "environmentVariables": {"LOG_LEVEL": "INFO"},
                "authorizerConfiguration": {
                    "customJWTAuthorizer": {
                        "discoveryUrl": "https://cognito-idp.us-east-1.amazonaws.com/pool/.well-known/openid-configuration",
                        "allowedAudience": ["agentcore"],
                        "allowedWorkloadConfiguration": {
                            "hostingEnvironments": [{"arn": _GATEWAY_ARN}]
                        },
                    }
                },
            }
        return {
            "agentRuntimeId": agentRuntimeId,
            "agentRuntimeArn": _RUNTIME_ARN,
            "roleArn": "arn:aws:iam::111122223333:role/AgentCoreDemoAdminRole",
            "agentRuntimeArtifact": {
                "containerConfiguration": {
                    "containerUri": "111122223333.dkr.ecr.us-east-1.amazonaws.com/agent:latest"
                }
            },
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "environmentVariables": {"LOG_LEVEL": "INFO", "VENDOR_API_KEY": "placeholder"},
            "authorizerConfiguration": {},
        }

    def list_gateways(self, **_kw: Any) -> dict[str, Any]:
        return {
            "items": [
                {"gatewayId": "gw-mcp-01", "name": "claims-mcp-gateway", "status": "READY"},
            ]
        }

    def get_gateway(self, gatewayIdentifier: str) -> dict[str, Any]:
        if self._hardened:
            return {
                "gatewayId": gatewayIdentifier,
                "name": "claims-mcp-gateway",
                "authorizerType": "CUSTOM_JWT",
                "roleArn": "arn:aws:iam::111122223333:role/AgentCoreScopedRole",
                "policyEngineConfiguration": {
                    "arn": "arn:aws:bedrock-agentcore:us-east-1:111122223333:policy-engine/pe-01",
                    "mode": "ENFORCE",
                },
            }
        return {
            "gatewayId": gatewayIdentifier,
            "name": "claims-mcp-gateway",
            "authorizerType": "CUSTOM_JWT",
            "roleArn": "arn:aws:iam::111122223333:role/AgentCoreScopedRole",
            "policyEngineConfiguration": {
                "arn": "arn:aws:bedrock-agentcore:us-east-1:111122223333:policy-engine/pe-01",
                "mode": "LOG_ONLY",
            },
        }

    def list_gateway_targets(self, **_kw: Any) -> dict[str, Any]:
        return {"items": [{"targetId": "tgt-01", "name": "claims-api"}]}

    def get_gateway_target(self, gatewayIdentifier: str, targetId: str) -> dict[str, Any]:
        cred_type = "OAUTH" if self._hardened else "JWT_PASSTHROUGH"
        return {
            "gatewayArn": _GATEWAY_ARN,
            "targetId": targetId,
            "name": "claims-api",
            "credentialProviderConfigurations": [{"credentialProviderType": cred_type}],
        }

    def get_resource_policy(self, resourceArn: str) -> dict[str, Any]:
        raise ResourceNotFoundException(f"no resource policy for {resourceArn}")

    def list_policy_engines(self, **_kw: Any) -> dict[str, Any]:
        return {
            "policyEngines": [
                {"policyEngineId": "pe-01", "name": "claims-cedar-engine", "status": "ACTIVE"}
            ]
        }

    def list_memories(self, **_kw: Any) -> dict[str, Any]:
        return {"memories": [{"id": "mem-claims-01", "name": "claims-session-memory"}]}

    def get_memory(self, memoryId: str) -> dict[str, Any]:
        if self._hardened:
            return {
                "memory": {
                    "id": memoryId,
                    "name": "claims-session-memory",
                    "encryptionKeyArn": "arn:aws:kms:us-east-1:111122223333:key/k-01",
                    "eventExpiryDuration": 30,
                }
            }
        return {
            "memory": {
                "id": memoryId,
                "name": "claims-session-memory",
                "eventExpiryDuration": 365,
            }
        }


class _FakeIam:
    def __init__(self, hardened: bool) -> None:
        self._hardened = hardened

    def list_attached_role_policies(self, RoleName: str) -> dict[str, Any]:
        if not self._hardened and "Admin" in RoleName:
            return {
                "AttachedPolicies": [
                    {
                        "PolicyName": "AdministratorAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    }
                ]
            }
        return {
            "AttachedPolicies": [
                {
                    "PolicyName": "ScopedBedrockInvoke",
                    "PolicyArn": "arn:aws:iam::111122223333:policy/ScopedBedrockInvoke",
                }
            ]
        }

    def get_policy(self, PolicyArn: str) -> dict[str, Any]:
        return {"Policy": {"DefaultVersionId": "v1"}}

    def get_policy_version(self, PolicyArn: str, VersionId: str) -> dict[str, Any]:
        if PolicyArn.endswith(":policy/AdministratorAccess"):
            return {
                "PolicyVersion": {
                    "Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
                }
            }
        return {
            "PolicyVersion": {
                "Document": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["bedrock:InvokeModel"],
                            "Resource": "arn:aws:bedrock:us-east-1::foundation-model/*",
                        }
                    ]
                }
            }
        }

    def list_role_policies(self, RoleName: str) -> dict[str, Any]:
        return {"PolicyNames": []}

    def list_entities_for_policy(self, PolicyArn: str) -> dict[str, Any]:
        if self._hardened:
            return {"PolicyRoles": [], "PolicyUsers": [], "PolicyGroups": []}
        return {
            "PolicyRoles": [{"RoleName": "AgentCoreDevConsoleRole"}],
            "PolicyUsers": [],
            "PolicyGroups": [],
        }


class _FakeKms:
    def __init__(self, hardened: bool) -> None:
        self._hardened = hardened

    def get_key_rotation_status(self, KeyId: str) -> dict[str, Any]:
        return {"KeyRotationEnabled": self._hardened}


class _FakeBedrock:
    def __init__(self, hardened: bool) -> None:
        self._hardened = hardened

    def list_guardrails(self, **_kw: Any) -> dict[str, Any]:
        return {"guardrails": [{"id": "gr-01", "name": "claims-guardrail", "version": "1"}]}

    def get_guardrail(self, guardrailIdentifier: str, guardrailVersion: str) -> dict[str, Any]:
        if self._hardened:
            return {
                "name": "claims-guardrail",
                "contentPolicy": {
                    "filters": [
                        {"type": "PROMPT_ATTACK", "inputStrength": "HIGH", "inputAction": "BLOCK"}
                    ]
                },
                "sensitiveInformationPolicy": {
                    "piiEntities": [{"type": "SSN", "action": "ANONYMIZE"}]
                },
                "contextualGroundingPolicy": {"filters": [{"type": "GROUNDING", "threshold": 0.7}]},
            }
        return {
            "name": "claims-guardrail",
            "contentPolicy": {
                "filters": [
                    {"type": "PROMPT_ATTACK", "inputStrength": "HIGH", "inputAction": "NONE"}
                ]
            },
            "sensitiveInformationPolicy": {},
            "contextualGroundingPolicy": {},
        }


class _FakeCloudTrail:
    def __init__(self, hardened: bool) -> None:
        self._hardened = hardened

    def describe_trails(self, **_kw: Any) -> dict[str, Any]:
        return {
            "trailList": [
                {
                    "Name": "org-audit-trail",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": self._hardened,
                }
            ]
        }

    def get_trail_status(self, Name: str) -> dict[str, Any]:
        return {"IsLogging": True}

    def get_event_selectors(self, TrailName: str) -> dict[str, Any]:
        if not self._hardened:
            return {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}
        return {
            "AdvancedEventSelectors": [
                {
                    "Name": "GatewayDataEvents",
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Data"]},
                        {"Field": "resources.type", "Equals": ["AWS::BedrockAgentCore::Gateway"]},
                    ],
                }
            ]
        }


class _FakeEc2:
    """Only consulted for VPC-mode runtimes (the hardened demo)."""

    def __init__(self, hardened: bool) -> None:
        self._hardened = hardened

    def describe_route_tables(self, **_kw: Any) -> dict[str, Any]:
        return {
            "RouteTables": [
                {
                    "Associations": [{"SubnetId": "subnet-01"}, {"SubnetId": "subnet-02"}],
                    "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}],
                }
            ]
        }

    def describe_security_groups(self, **_kw: Any) -> dict[str, Any]:
        return {
            "SecurityGroups": [
                {
                    "GroupId": "sg-01",
                    "IpPermissionsEgress": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "10.0.0.0/16"}],
                        }
                    ],
                }
            ]
        }


def render_html_report(result: dict[str, Any]) -> str:
    """Render a self-contained Security Sonar NIST AI RMF 1.0 HTML scorecard."""
    rmf = result["nist_ai_rmf_summary"]
    totals = rmf["totals"]
    rows: list[str] = []
    for dname, dpay in result["domains"].items():
        for f in dpay.get("findings", []):
            tags = " ".join(
                f'<span class="tag">{html.escape(t)}</span>' for t in f.get("nist_ai_rmf", [])
            )
            st = html.escape(str(f["status"]))
            rows.append(
                f"<tr><td><code>{html.escape(str(f.get('control_id', '')))}</code></td>"
                f"<td>{html.escape(dname)}</td>"
                f"<td><code>{html.escape(f['id'])}</code></td>"
                f"<td>{html.escape(f['title'])}</td>"
                f'<td><span class="st {st}">{st.upper()}</span></td>'
                f"<td>{tags}</td>"
                f"<td><code>{html.escape(f['evidence'])}</code></td></tr>"
            )
    control_rows: list[str] = []
    for ctl in result.get("controls", []):
        cst = html.escape(str(ctl["status"]))
        manual = "<br>".join(html.escape(m) for m in ctl.get("manual_checks", []))
        rev = ctl.get("review")
        if rev:
            rst = html.escape(rev["status"])
            manual += (
                f'<div class="review"><span class="st {rst}">REVIEW: {rst.upper()}</span> '
                f"{html.escape(rev['evidence'])}</div>"
            )
        control_rows.append(
            f"<tr><td><code>{html.escape(ctl['id'])}</code></td>"
            f"<td>{html.escape(ctl['title'])}</td>"
            f'<td><span class="st {cst}">{cst.upper().replace("_", " ")}</span></td>'
            f"<td>{html.escape(ctl['assessment'])}</td>"
            f"<td>{manual}</td></tr>"
        )
    review_meta = ""
    if result.get("review"):
        r = result["review"]
        review_meta = (
            f'<div class="meta">Reviewed by {html.escape(r["reviewer"])} on '
            f"{html.escape(r['reviewed_at'])} · Scope: {html.escape(r['scope'])} · "
            f"Controls reviewed: {html.escape(', '.join(r['reviewed_controls']))}</div>"
        )
    ctl_counts = {
        k: sum(1 for c in result.get("controls", []) if c["status"] == k)
        for k in ("pass", "warn", "fail")
    }
    acct = html.escape(str(result["account_id"]))
    reg = html.escape(str(result["region"]))
    scope = result.get("scope")
    scope_meta = (
        f" Scope: <code>{html.escape(str(scope['name_prefix']))}*</code> "
        "(account-wide: CloudTrail, IAM) ·"
        if scope
        else ""
    )
    comp = result["overall_compliant"]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>Security Sonar · AgentCore NIST AI RMF 1.0</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;margin:32px;
  background:#f8fafc;color:#0f172a}}
h1{{margin:0 0 6px}} .meta{{color:#475569;margin-bottom:20px;font-size:.9rem}}
.cards{{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:22px}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;
  padding:14px 20px;min-width:140px}}
.card .n{{font-size:1.6rem;font-weight:700}}
.pass{{color:#166534}} .warn{{color:#92400e}} .fail{{color:#991b1b}}
table{{width:100%;border-collapse:collapse;background:#fff;
  border:1px solid #e2e8f0;font-size:.86rem}}
th,td{{padding:9px 12px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}}
th{{background:#f1f5f9;font-size:.76rem;text-transform:uppercase}}
.st{{padding:2px 8px;border-radius:999px;font-weight:700;font-size:.72rem}}
.st.pass{{background:#dcfce7;color:#166534}}
.st.warn{{background:#fef3c7;color:#92400e}}
.st.fail{{background:#fee2e2;color:#991b1b}}
.st.not_assessed,.st.needs_code_review{{background:#e2e8f0;color:#334155}}
h2{{margin:26px 0 10px;font-size:1.1rem}}
.review{{margin-top:8px;padding-top:8px;border-top:1px dashed #e2e8f0}}
.tag{{display:inline-block;background:#eff6ff;color:#1e40af;padding:2px 7px;
  border-radius:999px;font-size:.72rem;font-weight:600;margin:1px}}
code{{font-size:.82em;background:#f1f5f9;padding:1px 4px;border-radius:4px}}
</style></head><body>
<h1>Security Sonar · AWS Bedrock AgentCore NIST AI RMF 1.0 Assessment</h1>
<div class="meta">Account: <code>{acct}</code> · Region: <code>{reg}</code> ·{scope_meta}
  Overall Compliant: <strong>{comp}</strong></div>
{review_meta}
<div class="cards">
  <div class="card"><div>CONTROLS PASS</div><div class="n pass">{ctl_counts["pass"]}</div></div>
  <div class="card"><div>CONTROLS WARN</div><div class="n warn">{ctl_counts["warn"]}</div></div>
  <div class="card"><div>CONTROLS FAIL</div><div class="n fail">{ctl_counts["fail"]}</div></div>
</div>
<div class="cards">
  <div class="card"><div>FINDINGS PASS</div><div class="n pass">{totals["pass"]}</div></div>
  <div class="card"><div>FINDINGS WARN</div><div class="n warn">{totals["warn"]}</div></div>
  <div class="card"><div>FINDINGS FAIL</div><div class="n fail">{totals["fail"]}</div></div>
</div>
<h2>Controls ({html.escape(str(result.get("control_catalog", {}).get("name", "")))}
  v{html.escape(str(result.get("control_catalog", {}).get("version", "")))})</h2>
<table><thead><tr>
  <th>Control</th><th>Question</th><th>Status</th><th>Assessment</th><th>Verify by hand</th>
</tr></thead>
<tbody>{"".join(control_rows)}</tbody></table>
<h2>Findings</h2>
<table><thead><tr>
  <th>Control</th><th>Domain</th><th>Finding ID</th><th>Check</th>
  <th>Status</th><th>NIST AI RMF 1.0</th><th>Evidence</th>
</tr></thead>
<tbody>{"".join(rows)}</tbody></table></body></html>"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentcore-assess",
        description="Read-only AWS Bedrock AgentCore NIST AI RMF 1.0 assessor (Security Sonar).",
    )
    parser.add_argument("--region", default="us-east-1", help="AWS region (default: us-east-1)")
    parser.add_argument("--profile", default=None, help="AWS CLI profile name")
    parser.add_argument(
        "--scope",
        default=None,
        help="Assess only AgentCore resources and guardrails whose names start with this "
        "prefix (one workload in a shared account); '-' and '_' compare equal",
    )
    parser.add_argument(
        "--demo",
        choices=["gaps", "hardened"],
        default=None,
        help="Run offline with realistic mock AWS responses instead of live AWS APIs",
    )
    parser.add_argument(
        "--html-report",
        type=Path,
        default=None,
        help="Optional path to write a self-contained Security Sonar HTML scorecard",
    )
    parser.add_argument(
        "--review",
        type=Path,
        default=None,
        help="Optional JSON file of reviewer results for code-review and manual checks",
    )
    args = parser.parse_args(argv)

    review = None
    if args.review is not None:
        try:
            review = load_review(args.review)
        except ReviewError as e:
            parser.error(str(e))

    aws: AwsClients = (
        DemoAwsClients(hardened=(args.demo == "hardened"))
        if args.demo
        else BotoSessionAdapter(region=args.region, profile=args.profile)
    )
    result = assess_account(aws, region=args.region, scope=args.scope)
    if review is not None:
        result = apply_review(result, review)
    if args.html_report is not None:
        args.html_report.write_text(render_html_report(result), encoding="utf-8")
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0 if result["overall_compliant"] else 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
