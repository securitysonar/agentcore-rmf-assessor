"""Reviewer results for controls that configuration alone can't decide.

Code-review controls (SSC-04) and the manual checks on partial and manual
controls are answered by a person reading agent code, policies, and logs. A
review file records those answers so the scorecard is regenerated from evidence
rather than edited by hand::

    {
      "reviewer": "Peter Campbell",
      "reviewed_at": "2026-12-01",
      "scope": "aria runtime v11, image sha256:47b7...",
      "controls": {
        "SSC-04": {"status": "fail", "evidence": "agent.py:200 registers no ..."}
      }
    }

Each reviewed control's status becomes the worse of its automated status and
the reviewer's, so a review can lower a control but never hide an automated
failure. Any reviewer ``fail`` makes ``overall_compliant`` false. Controls
without a review entry are unchanged.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from agentcore_assessor.catalog import CONTROLS_BY_ID

REVIEW_STATUSES = ("pass", "warn", "fail")
_RANK = {"pass": 0, "warn": 1, "fail": 2}


class ReviewError(ValueError):
    """The review file is malformed."""


def load_review(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ReviewError(f"cannot read review file {path}: {e}") from e
    validate_review(data)
    review: dict[str, Any] = data
    return review


def validate_review(data: Any) -> None:
    if not isinstance(data, dict):
        raise ReviewError("review must be a JSON object")
    for key in ("reviewer", "reviewed_at", "scope"):
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise ReviewError(f"review needs a non-empty '{key}'")
    controls = data.get("controls")
    if not isinstance(controls, dict) or not controls:
        raise ReviewError("review needs a non-empty 'controls' object")
    for cid, entry in controls.items():
        if cid not in CONTROLS_BY_ID:
            raise ReviewError(f"unknown control id {cid!r}")
        if not isinstance(entry, dict):
            raise ReviewError(f"{cid}: entry must be an object")
        if entry.get("status") not in REVIEW_STATUSES:
            raise ReviewError(f"{cid}: status must be one of {REVIEW_STATUSES}")
        if not isinstance(entry.get("evidence"), str) or not entry["evidence"].strip():
            raise ReviewError(f"{cid}: evidence must be a non-empty string")


def _combine(automated: str, reviewed: str) -> str:
    if automated not in _RANK:  # not_assessed / needs_code_review: no automated verdict
        return reviewed
    return max(automated, reviewed, key=lambda s: _RANK[s])


def apply_review(result: dict[str, Any], review: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of an assessment result with reviewer results applied."""
    validate_review(review)
    out = copy.deepcopy(result)
    entries = review["controls"]
    for ctl in out["controls"]:
        entry = entries.get(ctl["id"])
        if entry is None:
            continue
        ctl["automated_status"] = ctl["status"]
        ctl["status"] = _combine(ctl["status"], entry["status"])
        ctl["review"] = {"status": entry["status"], "evidence": entry["evidence"]}
    out["review"] = {
        "reviewer": review["reviewer"],
        "reviewed_at": review["reviewed_at"],
        "scope": review["scope"],
        "reviewed_controls": sorted(entries),
    }
    if any(e["status"] == "fail" for e in entries.values()):
        out["overall_compliant"] = False
    return out


__all__ = ["REVIEW_STATUSES", "ReviewError", "apply_review", "load_review", "validate_review"]
