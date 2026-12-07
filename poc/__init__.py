"""OSS-CRS Remediation POC package."""

from poc.failure_taxonomy import EvaluationScorecard, FailureCategory, PatchEvaluationRecord
from poc.patch_generator import CandidatePatch, generate_candidate_patches
from poc.patch_verifier import GateResult, PatchVerificationResult, PatchVerifier

__all__ = [
    "CandidatePatch",
    "EvaluationScorecard",
    "FailureCategory",
    "GateResult",
    "PatchEvaluationRecord",
    "PatchVerificationResult",
    "PatchVerifier",
    "generate_candidate_patches",
]
