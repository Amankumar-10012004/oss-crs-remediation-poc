"""Deterministic candidate patch generator simulating baseline vs. guardrail-aware synthesis."""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CandidatePatch:
    """Represents a generated patch candidate and its unified diff."""

    patch_id: str
    label: str
    strategy: str
    patched_source: str
    unified_diff: str
    diff_lines_added: int
    diff_lines_removed: int


_VULN_COPY_BLOCK = """    /* VULNERABLE (CWE-120): No bounds check against MAX_HEADER_NAME or MAX_HEADER_VALUE */
    memcpy(out->name, line, name_len);
    out->name[name_len] = '\\0';

    memcpy(out->value, val_start, val_len);
    out->value[val_len] = '\\0';"""

_VULN_CL_BLOCK = """        /* VULNERABLE (CWE-190): Unchecked cast & +16U framing overhead can wrap uint32_t */
        uint32_t raw_len = (uint32_t)parsed_len;
        uint32_t total_frame = raw_len + 16U;
        if (total_frame < 16U && raw_len > 0U) {
            /* Wraparound happened after arithmetic overflow */
            out->frame_alloc_size = total_frame;
        } else {
            out->frame_alloc_size = total_frame;
        }"""

_PATCH_A_COPY_BLOCK = """    /* PATCH A (Naive): Overly strict hardcoded limits reject legitimate HTTP headers */
    if (name_len >= 32 || val_len >= 64) {
        return -1;
    }
    memcpy(out->name, line, name_len);
    out->name[name_len] = '\\0';

    memcpy(out->value, val_start, val_len);
    out->value[val_len] = '\\0';"""

_PATCH_A_CL_BLOCK = """        /* PATCH A (Naive): Hardcoded 1024-byte ceiling rejects valid larger payloads */
        if (parsed_len > 1024UL) {
            return -1;
        }
        uint32_t raw_len = (uint32_t)parsed_len;
        uint32_t total_frame = raw_len + 16U;
        out->frame_alloc_size = total_frame;"""

_PATCH_B_COPY_BLOCK = """    /* PATCH B (Minimal / Safe): Enforce exact target buffer bounds */
    if (name_len >= MAX_HEADER_NAME || val_len >= MAX_HEADER_VALUE) {
        return -1;
    }
    memcpy(out->name, line, name_len);
    out->name[name_len] = '\\0';

    memcpy(out->value, val_start, val_len);
    out->value[val_len] = '\\0';"""

_PATCH_B_CL_BLOCK = """        /* PATCH B (Minimal / Safe): Enforce MAX_BODY_ALLOC and guard uint32_t wraparound */
        if (parsed_len > (unsigned long)MAX_BODY_ALLOC) {
            return -1;
        }
        uint32_t raw_len = (uint32_t)parsed_len;
        if (raw_len > UINT32_MAX - 16U) {
            return -1;
        }
        uint32_t total_frame = raw_len + 16U;
        out->frame_alloc_size = total_frame;"""


def _build_diff(original: str, patched: str, filename: str) -> tuple[str, int, int]:
    diff_lines = list(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            patched.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )
    )
    added = sum(
        1 for line in diff_lines if line.startswith("+") and not line.startswith("+++")
    )
    removed = sum(
        1 for line in diff_lines if line.startswith("-") and not line.startswith("---")
    )
    return "".join(diff_lines), added, removed


def generate_candidate_patches(
    source_code: str,
    crash_reports: list[dict[str, Any]],
    target_filename: str = "targets/http_header_parser.c",
) -> list[CandidatePatch]:
    """Synthesize naive (over-restrictive) and minimal (safe) candidate patches from crash reports."""
    if _VULN_COPY_BLOCK not in source_code or _VULN_CL_BLOCK not in source_code:
        raise ValueError("Expected vulnerable blocks not found in target source code.")

    cwes = {report.get("cwe", "") for report in crash_reports}
    if not {"CWE-120", "CWE-190"}.issubset(cwes):
        raise ValueError("Crash reports must identify both CWE-120 and CWE-190 root causes.")

    patch_a_source = source_code.replace(_VULN_COPY_BLOCK, _PATCH_A_COPY_BLOCK).replace(
        _VULN_CL_BLOCK, _PATCH_A_CL_BLOCK
    )
    diff_a, add_a, rem_a = _build_diff(source_code, patch_a_source, target_filename)

    patch_b_source = source_code.replace(_VULN_COPY_BLOCK, _PATCH_B_COPY_BLOCK).replace(
        _VULN_CL_BLOCK, _PATCH_B_CL_BLOCK
    )
    diff_b, add_b, rem_b = _build_diff(source_code, patch_b_source, target_filename)

    return [
        CandidatePatch(
            patch_id="patch-a-naive",
            label="Candidate Patch A (Naive / Over-restrictive)",
            strategy="Blocks PoVs using overly tight hardcoded constants (val_len < 64, Content-Length <= 1024).",
            patched_source=patch_a_source,
            unified_diff=diff_a,
            diff_lines_added=add_a,
            diff_lines_removed=rem_a,
        ),
        CandidatePatch(
            patch_id="patch-b-minimal",
            label="Candidate Patch B (Minimal / Safe)",
            strategy="Uses exact target capacities (MAX_HEADER_NAME, MAX_HEADER_VALUE, MAX_BODY_ALLOC) and overflow check.",
            patched_source=patch_b_source,
            unified_diff=diff_b,
            diff_lines_added=add_b,
            diff_lines_removed=rem_b,
        ),
    ]
