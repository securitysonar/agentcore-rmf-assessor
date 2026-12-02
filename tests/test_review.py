"""Service-wide IAM grants (SSC-08) and reviewer results (--review)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentcore_assessor.assessor import _policy_service_wildcards, assess_account
from agentcore_assessor.cli import DemoAwsClients, _FakeIam, main, render_html_report
from agentcore_assessor.review import ReviewError, apply_review, load_review


def _controls(res: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["id"]: c for c in res["controls"]}


def _findings(res: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f["id"]: f for d in res["domains"].values() for f in d["findings"]}


# ── SSC-08: service-wide grants ──────────────────────────────────────────────


def test_service_wildcards_on_all_resources_found() -> None:
    doc = {
        "Statement": [
            {"Effect": "Allow", "Action": ["bedrock:*", "s3:GetObject"], "Resource": "*"},
            {"Effect": "Allow", "Action": "logs:*", "Resource": ["*"]},
        ]
    }
    assert _policy_service_wildcards(doc) == ["bedrock:*", "logs:*"]


@pytest.mark.parametrize(
    "stmt",
    [
        {
            "Effect": "Allow",
            "Action": "bedrock:*",
            "Resource": "arn:aws:bedrock:*::foundation-model/*",
        },
        {"Effect": "Deny", "Action": "bedrock:*", "Resource": "*"},
        {"Effect": "Allow", "Action": "bedrock:Invoke*", "Resource": "*"},
    ],
)
def test_scoped_or_denied_grants_not_flagged(stmt: dict[str, Any]) -> None:
    assert _policy_service_wildcards({"Statement": stmt}) == []


def test_managed_full_access_policy_fails_ssc08(monkeypatch: pytest.MonkeyPatch) -> None:
    full_access = {
        "PolicyVersion": {
            "Document": {"Statement": [{"Effect": "Allow", "Action": "bedrock:*", "Resource": "*"}]}
        }
    }
    monkeypatch.setattr(_FakeIam, "get_policy_version", lambda self, **kw: full_access)
    res = assess_account(DemoAwsClients(hardened=True), region="us-east-1")
    f = _findings(res)["iam-execution-roles-least-privilege"]
    assert f["status"] == "fail" and "bedrock:*" in f["evidence"]
    assert _controls(res)["SSC-08"]["status"] == "fail"


# ── reviewer results ─────────────────────────────────────────────────────────

REVIEW = {
    "reviewer": "Test Reviewer",
    "reviewed_at": "2026-12-01",
    "scope": "demo",
    "controls": {
        "SSC-04": {"status": "fail", "evidence": "agent.py registers no guard"},
        "SSC-09": {"status": "warn", "evidence": "cap only, no human gate"},
        "SSC-02": {"status": "pass", "evidence": "reviewer thinks it's fine"},
    },
}


def _hardened() -> dict[str, Any]:
    return assess_account(DemoAwsClients(hardened=True), region="us-east-1")


def test_review_sets_code_review_and_manual_status() -> None:
    res = _hardened()
    assert _controls(res)["SSC-04"]["status"] == "needs_code_review"
    out = _controls(apply_review(res, REVIEW))
    assert out["SSC-04"]["status"] == "fail"
    assert out["SSC-04"]["automated_status"] == "needs_code_review"
    assert out["SSC-04"]["review"] == {"status": "fail", "evidence": "agent.py registers no guard"}
    assert out["SSC-09"]["status"] == "warn"


def test_review_cannot_hide_an_automated_failure() -> None:
    res = assess_account(DemoAwsClients(hardened=False), region="us-east-1")
    assert _controls(res)["SSC-02"]["status"] == "fail"
    assert _controls(apply_review(res, REVIEW))["SSC-02"]["status"] == "fail"


def test_review_fail_makes_overall_non_compliant() -> None:
    res = _hardened()
    assert res["overall_compliant"] is True
    out = apply_review(res, REVIEW)
    assert out["overall_compliant"] is False
    assert out["review"]["reviewed_controls"] == ["SSC-02", "SSC-04", "SSC-09"]
    assert res["overall_compliant"] is True  # input not mutated


def test_unreviewed_controls_unchanged() -> None:
    res = _hardened()
    out = apply_review(res, REVIEW)
    assert _controls(out)["SSC-12"] == _controls(res)["SSC-12"]


@pytest.mark.parametrize(
    "bad",
    [
        {**REVIEW, "reviewer": ""},
        {**REVIEW, "controls": {}},
        {**REVIEW, "controls": {"SSC-99": {"status": "fail", "evidence": "x"}}},
        {**REVIEW, "controls": {"SSC-04": {"status": "needs_code_review", "evidence": "x"}}},
        {**REVIEW, "controls": {"SSC-04": {"status": "fail", "evidence": " "}}},
    ],
)
def test_malformed_review_rejected(bad: dict[str, Any], tmp_path: Path) -> None:
    p = tmp_path / "r.json"
    p.write_text(json.dumps(bad))
    with pytest.raises(ReviewError):
        load_review(p)


def test_html_shows_review(tmp_path: Path) -> None:
    out = render_html_report(apply_review(_hardened(), REVIEW))
    assert "Reviewed by Test Reviewer" in out
    assert "REVIEW: FAIL" in out and "agent.py registers no guard" in out


def test_cli_review_flag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "r.json"
    p.write_text(json.dumps(REVIEW))
    code = main(["--demo", "hardened", "--review", str(p)])
    res = json.loads(capsys.readouterr().out)
    assert code == 2 and res["review"]["reviewer"] == "Test Reviewer"


def test_cli_without_review_unchanged(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--demo", "hardened"]) == 0
    assert "review" not in json.loads(capsys.readouterr().out)
