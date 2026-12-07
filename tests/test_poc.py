"""Automated pytest suite verifying the 3-gate patching & regression-guardrail POC."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from poc import demo
from poc.failure_taxonomy import EvaluationScorecard, FailureCategory
from poc.patch_generator import generate_candidate_patches
from poc.patch_verifier import PatchVerifier

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def target_source() -> str:
    return (REPO_ROOT / "targets" / "http_header_parser.c").read_text(encoding="utf-8")


@pytest.fixture
def test_cases() -> dict:
    return json.loads((REPO_ROOT / "targets" / "test_cases.json").read_text(encoding="utf-8"))


def test_unpatched_target_fails_security_gate(target_source: str, test_cases: dict) -> None:
    verifier = PatchVerifier()
    result = verifier.verify_source(
        patch_id="baseline",
        label="Unpatched Target",
        c_source=target_source,
        crash_reports=test_cases["crash_reports"],
        functional_tests=test_cases["functional_tests"],
    )

    assert result.build_gate.passed is True
    assert result.security_gate.passed is False
    assert result.functionality_gate.passed is False
    assert result.category == FailureCategory.POV_STILL_CRASHES
    assert result.verdict == "FAILED: POV_STILL_CRASHES"


def test_naive_patch_a_fails_functional_regression_gate(target_source: str, test_cases: dict) -> None:
    verifier = PatchVerifier()
    patch_a, _ = generate_candidate_patches(target_source, test_cases["crash_reports"])

    result = verifier.verify_patch(
        patch_a,
        crash_reports=test_cases["crash_reports"],
        functional_tests=test_cases["functional_tests"],
    )

    assert result.build_gate.passed is True
    assert result.security_gate.passed is True
    assert result.functionality_gate.passed is False
    assert result.category == FailureCategory.REGRESSION_DETECTED
    assert result.verdict == "FAILED: REGRESSION_DETECTED"
    assert "FUNC-2" in result.functionality_gate.summary


def test_safe_patch_b_passes_all_three_gates(target_source: str, test_cases: dict) -> None:
    verifier = PatchVerifier()
    _, patch_b = generate_candidate_patches(target_source, test_cases["crash_reports"])

    result = verifier.verify_patch(
        patch_b,
        crash_reports=test_cases["crash_reports"],
        functional_tests=test_cases["functional_tests"],
    )

    assert result.build_gate.passed is True
    assert result.security_gate.passed is True
    assert result.functionality_gate.passed is True
    assert result.category == FailureCategory.VERIFIED_PATCH
    assert result.verdict == "PASSED: SAFE_AND_FUNCTIONAL"
    assert "--- a/targets/http_header_parser.c" in patch_b.unified_diff


def test_broken_c_source_fails_compile_gate(target_source: str, test_cases: dict) -> None:
    verifier = PatchVerifier()
    broken_source = target_source.replace("return 0;\n}", "return 0;\n")  # unbalanced brace

    result = verifier.verify_source(
        patch_id="broken",
        label="Broken Syntax Patch",
        c_source=broken_source,
        crash_reports=test_cases["crash_reports"],
        functional_tests=test_cases["functional_tests"],
    )

    assert result.build_gate.passed is False
    assert result.category == FailureCategory.COMPILE_ERROR
    assert result.verdict == "FAILED: COMPILE_ERROR"


def test_failure_taxonomy_scorecard_counts(target_source: str, test_cases: dict) -> None:
    verifier = PatchVerifier()
    candidates = generate_candidate_patches(target_source, test_cases["crash_reports"])
    scorecard = EvaluationScorecard(target="targets/http_header_parser.c")

    for candidate in candidates:
        res = verifier.verify_patch(
            candidate,
            crash_reports=test_cases["crash_reports"],
            functional_tests=test_cases["functional_tests"],
        )
        scorecard.add_record(res.to_record(candidate.diff_lines_added, candidate.diff_lines_removed))

    summary = scorecard.to_dict()
    assert summary["total_candidates_evaluated"] == 2
    assert summary["verified_patch_rate"] == 0.5
    assert summary["failure_taxonomy"] == {
        "compile_error": 0,
        "pov_still_crashes": 0,
        "regression_detected": 1,
        "verified_patch": 1,
    }


def test_end_to_end_demo_runs_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = demo.main()
    output = capsys.readouterr().out

    assert exit_code == 0
    assert "[1] Target & Crashing PoV Reproduction (BEFORE Patch)" in output
    assert "[2] Evaluating Candidate Patch A" in output
    assert "FAILED: REGRESSION_DETECTED" in output
    assert "[3] Evaluating Candidate Patch B" in output
    assert "PASSED: SAFE_AND_FUNCTIONAL" in output
    assert "[4] Evaluation Scorecard & Failure Taxonomy JSON" in output
