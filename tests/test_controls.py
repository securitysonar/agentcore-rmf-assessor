"""Control catalog (schema v1) and the checks added for it."""

from __future__ import annotations

from typing import Any

from agentcore_assessor.assessor import (
    FINDING_CONTROLS,
    SCHEMA_VERSION,
    _doc_allows,
    assess_account,
)
from agentcore_assessor.catalog import CATALOG_VERSION, CONTROLS, CONTROLS_BY_ID
from agentcore_assessor.cli import DemoAwsClients, _FakeEc2


def _findings(res: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f["id"]: f for d in res["domains"].values() for f in d["findings"]}


def _controls(res: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["id"]: c for c in res["controls"]}


def test_catalog_ids_are_stable_and_complete() -> None:
    assert [c["id"] for c in CONTROLS] == [f"SSC-{n:02d}" for n in range(1, 16)]
    assert CATALOG_VERSION == "1.0"
    assert SCHEMA_VERSION == "1.0"
    for c in CONTROLS:
        assert c["nist_ai_rmf"]
        if c["assessment"] != "automated":
            assert c["manual_checks"], c["id"]
    assert set(FINDING_CONTROLS.values()) <= set(CONTROLS_BY_ID)


def test_every_finding_maps_to_a_control() -> None:
    for hardened in (True, False):
        res = assess_account(DemoAwsClients(hardened=hardened), region="us-east-1")
        ids = set(_findings(res))
        assert ids == set(FINDING_CONTROLS), ids ^ set(FINDING_CONTROLS)
        for f in _findings(res).values():
            assert f["control_id"] == FINDING_CONTROLS[f["id"]]
        assert len(res["controls"]) == 15


def test_gaps_demo_new_checks() -> None:
    res = assess_account(DemoAwsClients(hardened=False), region="us-east-1")
    f = _findings(res)
    assert f["user-id-delegation-restricted"]["status"] == "fail"
    assert "AgentCoreDemoAdminRole" in f["user-id-delegation-restricted"]["evidence"]
    assert "role:AgentCoreDevConsoleRole" in f["user-id-delegation-restricted"]["evidence"]
    assert f["runtime-reachable-only-via-gateway"]["status"] == "warn"
    assert "sigv4 without resource policy" in f["runtime-reachable-only-via-gateway"]["evidence"]
    assert f["gateway-targets-no-jwt-passthrough"]["status"] == "warn"
    assert f["runtime-no-general-egress"]["status"] == "fail"
    assert f["gateway-data-events-logged"]["status"] == "warn"
    assert f["execution-role-cannot-write-telemetry"]["status"] == "warn"


def test_control_rollup_statuses() -> None:
    gaps = _controls(assess_account(DemoAwsClients(hardened=False), region="us-east-1"))
    hard = _controls(assess_account(DemoAwsClients(hardened=True), region="us-east-1"))
    # Manual controls are never scored by the assessor.
    for cid in ("SSC-09", "SSC-12"):
        assert gaps[cid]["status"] == hard[cid]["status"] == "not_assessed"
        assert gaps[cid]["finding_ids"] == []
    # A code-review control never reads "pass" from configuration alone.
    assert hard["SSC-04"]["status"] == "needs_code_review"
    assert hard["SSC-04"]["requires_manual_review"] is True
    assert gaps["SSC-04"]["status"] == "warn"
    # Worst finding wins.
    assert gaps["SSC-05"]["status"] == "fail"
    assert gaps["SSC-07"]["status"] == "warn"
    assert all(
        c["status"] in ("pass", "not_assessed", "needs_code_review") for c in hard.values()
    )


def test_doc_allows_wildcards_deny_and_notaction() -> None:
    admin = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    assert _doc_allows(admin, "bedrock-agentcore:GetWorkloadAccessTokenForUserId")
    svc = {"Statement": [{"Effect": "Allow", "Action": ["bedrock-agentcore:*"], "Resource": "*"}]}
    assert _doc_allows(svc, "bedrock-agentcore:InvokeAgentRuntimeForUser")
    denied = {
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock-agentcore:*", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
                "Resource": "*",
            },
        ]
    }
    assert not _doc_allows(denied, "bedrock-agentcore:GetWorkloadAccessTokenForUserId")
    not_action = {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
    assert _doc_allows(not_action, "logs:PutLogEvents")
    assert not _doc_allows(not_action, "iam:CreateUser")
    scoped = {"Statement": [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"}]}
    assert not _doc_allows(scoped, "logs:PutLogEvents")


class _OpenEgressEc2(_FakeEc2):
    def describe_route_tables(self, **_kw: Any) -> dict[str, Any]:
        return {
            "RouteTables": [
                {
                    "Associations": [{"SubnetId": "subnet-01"}, {"SubnetId": "subnet-02"}],
                    "Routes": [
                        {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"},
                        {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-0abc"},
                    ],
                }
            ]
        }

    def describe_security_groups(self, **_kw: Any) -> dict[str, Any]:
        return {
            "SecurityGroups": [
                {
                    "GroupId": "sg-01",
                    "IpPermissionsEgress": [
                        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                    ],
                }
            ]
        }


class _OpenEgressClients(DemoAwsClients):
    def client(self, service_name: str) -> Any:
        if service_name == "ec2":
            return _OpenEgressEc2(hardened=True)
        return super().client(service_name)


def test_vpc_runtime_with_nat_default_route_and_open_sg_has_general_egress() -> None:
    res = assess_account(_OpenEgressClients(hardened=True), region="us-east-1")
    f = _findings(res)["runtime-no-general-egress"]
    assert f["status"] == "fail"
    assert "claims-triage-agent" in f["evidence"]
    assert _controls(res)["SSC-02"]["status"] == "fail"
