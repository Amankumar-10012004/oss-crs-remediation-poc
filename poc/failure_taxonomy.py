"""Structured failure taxonomy and evaluation scorecard for patching CRSs."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class FailureCategory(str, Enum):
    """Canonical failure and verification outcomes aligned with OSS-CRS evaluation."""

    COMPILE_ERROR = "compile_error"
    POV_STILL_CRASHES = "pov_still_crashes"
    REGRESSION_DETECTED = "regression_detected"
    VERIFIED_PATCH = "verified_patch"


@dataclass
class PatchEvaluationRecord:
    """Structured evaluation outcome for a single candidate patch."""

    patch_id: str
    label: str
    category: FailureCategory
    build_passed: bool
    security_passed: bool
    regression_passed: bool
    verification_mode: str
    diff_lines_added: int
    diff_lines_removed: int
    details: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        return data


@dataclass
class EvaluationScorecard:
    """Aggregates patch verification records into failure taxonomy counts."""

    target: str
    records: list[PatchEvaluationRecord] = field(default_factory=list)

    def add_record(self, record: PatchEvaluationRecord) -> None:
        self.records.append(record)

    def taxonomy_counts(self) -> dict[str, int]:
        counts = {category.value: 0 for category in FailureCategory}
        for rec in self.records:
            counts[rec.category.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        counts = self.taxonomy_counts()
        total = len(self.records)
        verified = counts[FailureCategory.VERIFIED_PATCH.value]
        return {
            "target": self.target,
            "total_candidates_evaluated": total,
            "verified_patch_rate": round(verified / total, 3) if total else 0.0,
            "failure_taxonomy": counts,
            "candidates": [rec.to_dict() for rec in self.records],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
