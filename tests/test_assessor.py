from __future__ import annotations

import json
from pathlib import Path

from agentcore_assessor.assessor import assess_account
from agentcore_assessor.cli import DemoAwsClients, main


def test_hardened_demo_passes_all_six_domains_and_rmf_functions() -> None:
    res = assess_account(DemoAwsClients(hardened=True), region="us-east-1")
    assert res["ok"] is True
    assert res["overall_compliant"] is True
    rmf = res["nist_ai_rmf_summary"]
    assert rmf["framework"] == "NIST AI RMF 1.0"
    assert rmf["totals"]["fail"] == 0
    assert rmf["totals"]["warn"] == 0
    assert rmf["totals"]["pass"] > 0
    assert set(rmf["functions"]) == {"GOVERN", "MAP", "MEASURE", "MANAGE"}
    assert rmf["non_passing_findings"] == []


def test_gaps_demo_catches_high_signal_agentcore_misconfigurations() -> None:
    res = assess_account(DemoAwsClients(hardened=False), region="us-east-1")
    assert res["ok"] is True
    assert res["overall_compliant"] is False
    rmf = res["nist_ai_rmf_summary"]
    assert rmf["totals"]["fail"] >= 5

    by_id = {f["id"]: f for f in rmf["non_passing_findings"]}
    assert by_id["runtime-immutable-image-digests"]["status"] == "warn"
    assert by_id["runtime-zero-raw-env-secrets"]["status"] == "fail"
    assert by_id["iam-execution-roles-least-privilege"]["status"] == "fail"
    assert by_id["gateway-cedar-enforce-mode"]["status"] == "fail"
    assert by_id["runtime-vpc-isolation"]["status"] == "fail"
    assert by_id["memory-cmk-encryption"]["status"] == "fail"
    assert by_id["memory-bounded-retention-ttl"]["status"] == "warn"
    assert by_id["bedrock-guardrails-prompt-attack"]["status"] == "fail"
    assert by_id["cloudtrail-multi-region-validated"]["status"] == "fail"
    assert by_id["killswitch-deterministic-cedar-gate"]["status"] == "warn"

    # Every finding carries the required schema keys and an RMF mapping
    required_keys = {"id", "title", "status", "severity", "nist_ai_rmf", "evidence"}
    for domain in res["domains"].values():
        assert "compliant" in domain
        assert "nist_ai_rmf" in domain
        for f in domain["findings"]:
            assert required_keys <= set(f)
            assert f["nist_ai_rmf"]


def test_cli_demo_and_html_report(tmp_path: Path, capsys: object) -> None:
    report = tmp_path / "scorecard.html"
    rc_ok = main(["--demo", "hardened", "--html-report", str(report)])
    assert rc_ok == 0
    assert report.exists() and "NIST AI RMF 1.0" in report.read_text()
    _ = capsys.readouterr()  # type: ignore[attr-defined]

    rc_fail = main(["--demo", "gaps"])
    assert rc_fail == 2
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    parsed = json.loads(captured.out)
    assert parsed["task"] == "assess-agentcore-posture"
    assert parsed["overall_compliant"] is False


def test_scope_matches_names_with_hyphens_or_underscores() -> None:
    from agentcore_assessor.assessor import in_scope

    assert in_scope("anything", None)
    assert in_scope("claims_agent", "claims-agent")
    assert in_scope("claims-agent-gateway", "claims_agent")
    assert not in_scope("billing-gateway", "claims-agent")
    assert not in_scope(None, "claims")


def test_scope_assesses_only_named_resources(capsys: object) -> None:
    unscoped = assess_account(DemoAwsClients(hardened=False), region="us-east-1")
    assert "scope" not in unscoped

    res = assess_account(DemoAwsClients(hardened=False), region="us-east-1", scope="claims")
    assert res["scope"]["assessed"]["runtimes"] == ["claims-triage-agent"]
    assert res["scope"]["assessed"]["gateways"] == ["claims-mcp-gateway"]
    assert res["scope"]["assessed"]["guardrails"] == ["claims-guardrail"]

    other = assess_account(DemoAwsClients(hardened=True), region="us-east-1", scope="billing")
    assert other["scope"]["assessed"]["runtimes"] == []
    assert other["scope"]["assessed"]["guardrails"] == []
    # Another workload's guardrail doesn't count for this one.
    by_id = {f["id"]: f for f in other["nist_ai_rmf_summary"]["non_passing_findings"]}
    assert by_id["bedrock-guardrails-prompt-attack"]["status"] == "fail"


def test_cli_scope_shows_in_html(tmp_path: Path, capsys: object) -> None:
    report = tmp_path / "scoped.html"
    main(["--demo", "hardened", "--scope", "claims", "--html-report", str(report)])
    assert "Scope: <code>claims*</code>" in report.read_text()
    _ = capsys.readouterr()  # type: ignore[attr-defined]


def test_token_config_names_are_not_secrets_but_secret_values_are() -> None:
    from agentcore_assessor.assessor import _assess_identity_and_credentials

    class Iam:
        def list_entities_for_policy(self, **_: object) -> dict:
            return {}

    class Aws:
        def client(self, _: str) -> Iam:
            return Iam()

    def flagged(env: dict) -> list[str]:
        rt = [{"agentRuntimeName": "rt", "environmentVariables": env}]
        res = _assess_identity_and_credentials(Aws(), rt, [], {})
        return res["checks"]["secret_env_leaks"]

    assert flagged({"AUTH_TOKEN_ISSUER": "https://cognito-idp.example/pool",
                    "AUTH_TOKEN_AUDIENCE": "client-id", "TOKEN_URL": "https://x"}) == []
    assert flagged({"API_TOKEN": "x"}) == ["rt:API_TOKEN"]
    assert flagged({"AUTH_TOKEN_ISSUER": "AKIAABCDEFGHIJKLMNOP"}) == ["rt:AUTH_TOKEN_ISSUER"]
