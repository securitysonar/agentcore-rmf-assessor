"""Golden-output tests: the full JSON for each offline demo must not change.

These snapshots are the safety net for refactoring (e.g. extracting a shared
rmf-assessor core with AgentCore as the first provider). Any intended change to
findings, control IDs, or schema shows up here as a diff to review.

Regenerate after an intended change:
    UPDATE_GOLDEN=1 uv run pytest tests/test_golden.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from agentcore_assessor.assessor import assess_account
from agentcore_assessor.cli import DemoAwsClients

GOLDEN_DIR = Path(__file__).parent / "golden"


def _normalized(result: dict[str, Any]) -> dict[str, Any]:
    """Drop fields that vary between runs (wall-clock timings)."""
    out = dict(result)
    out.pop("timings_s", None)
    return out


@pytest.mark.parametrize("demo", ["gaps", "hardened"])
def test_demo_output_matches_golden(demo: str) -> None:
    result = _normalized(
        assess_account(DemoAwsClients(hardened=(demo == "hardened")), region="us-east-1")
    )
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    golden = GOLDEN_DIR / f"demo-{demo}.json"

    if os.environ.get("UPDATE_GOLDEN") == "1":
        GOLDEN_DIR.mkdir(exist_ok=True)
        golden.write_text(rendered, encoding="utf-8")

    assert golden.exists(), f"missing {golden}; run with UPDATE_GOLDEN=1 to create it"
    assert rendered == golden.read_text(encoding="utf-8")
