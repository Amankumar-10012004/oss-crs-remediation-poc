"""End-to-end screenshot-friendly CLI demonstration of the OSS-CRS Remediation POC."""

from __future__ import annotations

import json
from pathlib import Path

from poc.failure_taxonomy import EvaluationScorecard
from poc.patch_generator import generate_candidate_patches
from poc.patch_verifier import PatchVerificationResult, PatchVerifier


def _print_result(res: PatchVerificationResult) -> None:
    print(f"  Verification Mode : {res.verification_mode}")
    print(f"  [Gate 1] Build/Syntax  : {'PASS' if res.build_gate.passed else 'FAIL'} - {res.build_gate.summary}")
    print(f"  [Gate 2] Security PoV  : {'PASS' if res.security_gate.passed else 'FAIL'} - {res.security_gate.summary}")
    for line in res.security_gate.details:
        print(f"      - {line}")
    print(
        f"  [Gate 3] Regression    : {'PASS' if res.functionality_gate.passed else 'FAIL'} - "
        f"{res.functionality_gate.summary}"
    )
    for line in res.functionality_gate.details:
        print(f"      - {line}")
    print(f"  >>> VERDICT: {res.verdict}")


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    target_path = repo_root / "targets" / "http_header_parser.c"
    cases_path = repo_root / "targets" / "test_cases.json"

    source_code = target_path.read_text(encoding="utf-8")
    cases_data = json.loads(cases_path.read_text(encoding="utf-8"))
    crash_reports = cases_data["crash_reports"]
    functional_tests = cases_data["functional_tests"]

    verifier = PatchVerifier()
    scorecard = EvaluationScorecard(target="targets/http_header_parser.c")

    print("=" * 74)
    print("  OSS-CRS LFX Remediation POC: Minimal, Regression-Free Patching Pipeline")
    print("=" * 74)

    # [1] Baseline unpatched target
    print("\n[1] Target & Crashing PoV Reproduction (BEFORE Patch)")
    print("-" * 74)
    baseline = verifier.verify_source(
        patch_id="baseline-unpatched",
        label="Unpatched Target (targets/http_header_parser.c)",
        c_source=source_code,
        crash_reports=crash_reports,
        functional_tests=functional_tests,
    )
    _print_result(baseline)

    # Generate candidate patches
    candidates = generate_candidate_patches(source_code, crash_reports)

    # [2] Candidate Patch A -> Rejected by Regression Guardrail
    patch_a = candidates[0]
    print(f"\n[2] Evaluating {patch_a.label} -> Rejected by Regression Guardrail")
    print("-" * 74)
    print(f"  Strategy: {patch_a.strategy}")
    print(f"  Diff Size: +{patch_a.diff_lines_added} / -{patch_a.diff_lines_removed} lines")
    res_a = verifier.verify_patch(patch_a, crash_reports, functional_tests)
    _print_result(res_a)
    scorecard.add_record(res_a.to_record(patch_a.diff_lines_added, patch_a.diff_lines_removed))

    # [3] Candidate Patch B -> Verified Safe & Functional
    patch_b = candidates[1]
    print(f"\n[3] Evaluating {patch_b.label} -> Verified Safe & Functional")
    print("-" * 74)
    print(f"  Strategy: {patch_b.strategy}")
    print(f"  Diff Size: +{patch_b.diff_lines_added} / -{patch_b.diff_lines_removed} lines")
    res_b = verifier.verify_patch(patch_b, crash_reports, functional_tests)
    _print_result(res_b)
    scorecard.add_record(res_b.to_record(patch_b.diff_lines_added, patch_b.diff_lines_removed))

    # [4] Evaluation Scorecard & Failure Taxonomy JSON
    print("\n[4] Evaluation Scorecard & Failure Taxonomy JSON")
    print("-" * 74)
    print(scorecard.to_json(indent=2))
    print("=" * 74)

    return 0 if res_b.category.value == "verified_patch" else 1


if __name__ == "__main__":
    raise SystemExit(main())
