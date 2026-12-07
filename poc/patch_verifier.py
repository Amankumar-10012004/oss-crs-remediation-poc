"""Three-gate verification harness: Build/Syntax -> Security (PoV) -> Functionality (Regression)."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from poc.failure_taxonomy import FailureCategory, PatchEvaluationRecord
from poc.patch_generator import CandidatePatch


@dataclass
class GateResult:
    """Outcome of an individual verification gate."""

    name: str
    passed: bool
    summary: str
    details: list[str] = field(default_factory=list)


@dataclass
class PatchVerificationResult:
    """Full 3-gate verification report for a C source or candidate patch."""

    patch_id: str
    label: str
    verification_mode: str
    build_gate: GateResult
    security_gate: GateResult
    functionality_gate: GateResult
    category: FailureCategory
    verdict: str

    def to_record(self, diff_lines_added: int = 0, diff_lines_removed: int = 0) -> PatchEvaluationRecord:
        if self.category == FailureCategory.COMPILE_ERROR:
            details = self.build_gate.summary
        elif self.category == FailureCategory.POV_STILL_CRASHES:
            details = self.security_gate.summary
        elif self.category == FailureCategory.REGRESSION_DETECTED:
            details = self.functionality_gate.summary
        else:
            details = self.functionality_gate.summary

        return PatchEvaluationRecord(
            patch_id=self.patch_id,
            label=self.label,
            category=self.category,
            build_passed=self.build_gate.passed,
            security_passed=self.security_gate.passed,
            regression_passed=self.functionality_gate.passed,
            verification_mode=self.verification_mode,
            diff_lines_added=diff_lines_added,
            diff_lines_removed=diff_lines_removed,
            details=details,
        )


def _strip_c_comments(source: str) -> str:
    """Remove C block and line comments for deterministic static inspection."""
    no_block = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//.*?$", "", no_block, flags=re.MULTILINE)


def _validate_c_syntax_fallback(source: str) -> tuple[bool, str]:
    """Deterministic C syntax and structure check when gcc/clang is unavailable."""
    stripped = _strip_c_comments(source)
    if not stripped.strip():
        return False, "Empty C source file"

    # Check balanced delimiters outside string/char literals
    cleaned_strings = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped)
    cleaned_chars = re.sub(r"'(?:\\.|[^'\\])*'", "''", cleaned_strings)

    pairs = {"{": "}", "(": ")", "[": "]"}
    stack: list[str] = []
    for ch in cleaned_chars:
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in pairs.values():
            if not stack or stack.pop() != ch:
                return False, f"Unbalanced delimiter '{ch}' in C source"
    if stack:
        return False, "Unclosed delimiter in C source"

    required_symbols = ["HttpHeader", "parse_http_header_line", "MAX_HEADER_NAME", "MAX_HEADER_VALUE"]
    missing = [sym for sym in required_symbols if sym not in stripped]
    if missing:
        return False, f"Missing expected C symbols: {', '.join(missing)}"

    # Verify lines inside function bodies terminate cleanly (simple structural sanity)
    if "int parse_http_header_line(" not in stripped:
        return False, "Missing parse_http_header_line definition"

    return True, "Static C syntax/structure check passed (no C compiler on PATH)"


def _resolve_c_constant(token: str, macros: dict[str, int]) -> int | None:
    token = token.strip()
    token = re.sub(r"^\([a-zA-Z0-9_ ]+\)", "", token).strip()
    token = re.sub(r"(?:UL|LU|U|L)$", "", token, flags=re.IGNORECASE)
    if token in macros:
        return macros[token]
    if token.isdigit():
        return int(token)
    return None


def _extract_c_parser_constraints(source: str) -> dict[str, Any]:
    """Extract buffer capacities and active bounds/overflow guards directly from C source."""
    stripped = _strip_c_comments(source)
    macros: dict[str, int] = {"UINT32_MAX": 4294967295}
    for name, val in re.findall(r"#define\s+([A-Z0-9_]+)\s+([0-9]+)[ULul]*", stripped):
        macros[name] = int(val)

    buf_name_cap = macros.get("MAX_HEADER_NAME", 64)
    buf_val_cap = macros.get("MAX_HEADER_VALUE", 256)

    # Extract active upper-bound guards on name_len and val_len
    name_guard: int | None = None
    for op, bound_tok in re.findall(r"name_len\s*(>=|>)\s*([A-Za-z0-9_]+)", stripped):
        val = _resolve_c_constant(bound_tok, macros)
        if val is not None:
            max_allowed = val - 1 if op == ">=" else val
            name_guard = max_allowed if name_guard is None else min(name_guard, max_allowed)

    val_guard: int | None = None
    for op, bound_tok in re.findall(r"val_len\s*(>=|>)\s*([A-Za-z0-9_]+)", stripped):
        val = _resolve_c_constant(bound_tok, macros)
        if val is not None:
            max_allowed = val - 1 if op == ">=" else val
            val_guard = max_allowed if val_guard is None else min(val_guard, max_allowed)

    # Extract Content-Length ceiling & uint32_t overflow check
    cl_ceiling: int | None = None
    for op, bound_tok in re.findall(
        r"parsed_len\s*(>=|>)\s*(?:\([a-zA-Z0-9_ ]+\))?\s*([A-Za-z0-9_]+)", stripped
    ):
        val = _resolve_c_constant(bound_tok, macros)
        if val is not None:
            max_allowed = val - 1 if op == ">=" else val
            cl_ceiling = max_allowed if cl_ceiling is None else min(cl_ceiling, max_allowed)

    has_u32_wrap_guard = bool(
        re.search(r"raw_len\s*>\s*UINT32_MAX\s*-\s*16U?", stripped)
    )

    return {
        "buf_name_cap": buf_name_cap,
        "buf_val_cap": buf_val_cap,
        "name_guard": name_guard,
        "val_guard": val_guard,
        "cl_ceiling": cl_ceiling,
        "has_u32_wrap_guard": has_u32_wrap_guard,
    }


def _simulate_parse_line(line: str, rules: dict[str, Any]) -> dict[str, Any]:
    """Execute C parser semantics extracted from the target/patched C source."""
    if ":" not in line or line.startswith(":"):
        return {"status": "REJECTED", "reason": "Missing or empty header name"}

    raw_name, raw_rest = line.split(":", 1)
    name_len = len(raw_name)
    val_str = raw_rest.lstrip(" \t")
    val_len = len(val_str)

    # Check active name_len guard vs buffer capacity (CWE-120)
    if rules["name_guard"] is not None and name_len > rules["name_guard"]:
        return {"status": "REJECTED", "reason": "Header name rejected by bounds guard"}
    if name_len >= rules["buf_name_cap"]:
        return {
            "status": "CRASH",
            "reason": f"ASan stack-buffer-overflow: memcpy {name_len} bytes into name[{rules['buf_name_cap']}]",
        }

    # Check active val_len guard vs buffer capacity (CWE-120)
    if rules["val_guard"] is not None and val_len > rules["val_guard"]:
        return {"status": "REJECTED", "reason": "Header value rejected by bounds guard"}
    if val_len >= rules["buf_val_cap"]:
        return {
            "status": "CRASH",
            "reason": f"ASan stack-buffer-overflow: memcpy {val_len} bytes into value[{rules['buf_val_cap']}]",
        }

    has_cl = 0
    cl_val = 0
    frame_val = 0

    if raw_name.lower() == "content-length":
        if not val_str or not val_str.isdigit():
            return {"status": "REJECTED", "reason": "Non-numeric Content-Length"}
        parsed_len = int(val_str)
        if rules["cl_ceiling"] is not None and parsed_len > rules["cl_ceiling"]:
            return {"status": "REJECTED", "reason": "Content-Length exceeds configured maximum"}

        raw_u32 = parsed_len & 0xFFFFFFFF
        if rules["has_u32_wrap_guard"] and raw_u32 > (0xFFFFFFFF - 16):
            return {"status": "REJECTED", "reason": "Content-Length rejected by uint32 wraparound check"}

        if raw_u32 + 16 > 0xFFFFFFFF:
            return {
                "status": "CRASH",
                "reason": f"UBSan unsigned-integer-overflow: {raw_u32} + 16 wraps uint32_t",
            }
        has_cl = 1
        cl_val = raw_u32
        frame_val = raw_u32 + 16

    return {
        "status": "OK",
        "name": raw_name,
        "value": val_str,
        "has_cl": has_cl,
        "cl": cl_val,
        "frame": frame_val,
    }


def _parse_binary_output(returncode: int, stdout: str, stderr: str) -> dict[str, Any]:
    if returncode < 0 or "AddressSanitizer" in stderr or "runtime error:" in stderr:
        msg = stderr.strip().splitlines()[0] if stderr.strip() else f"Crashed with signal {-returncode}"
        return {"status": "CRASH", "reason": msg}
    if returncode != 0 or "STATUS=REJECTED" in stdout:
        return {"status": "REJECTED", "reason": "Rejected cleanly with exit code 1"}

    # Format: STATUS=OK name=<n> value=<v> has_cl=<0|1> cl=<int> frame=<int>
    match = re.match(
        r"STATUS=OK name=(.*?) value=(.*) has_cl=(\d+) cl=(\d+) frame=(\d+)$",
        stdout.strip(),
    )
    if not match:
        return {"status": "CRASH", "reason": f"Unexpected parser output: {stdout.strip()}"}
    return {
        "status": "OK",
        "name": match.group(1),
        "value": match.group(2),
        "has_cl": int(match.group(3)),
        "cl": int(match.group(4)),
        "frame": int(match.group(5)),
    }


class PatchVerifier:
    """Evaluates C targets and candidate patches across 3 strict verification gates."""

    def __init__(self, compiler: str | None = None) -> None:
        self.compiler = compiler if compiler is not None else (shutil.which("gcc") or shutil.which("clang"))

    def _run_case(self, line: str, rules: dict[str, Any] | None, binary_path: Path | None) -> dict[str, Any]:
        if binary_path is not None:
            proc = subprocess.run(
                [str(binary_path), "--line", line],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return _parse_binary_output(proc.returncode, proc.stdout, proc.stderr)
        assert rules is not None
        return _simulate_parse_line(line, rules)

    def _build_gate(self, c_source: str, tmp_dir: Path) -> tuple[GateResult, str, Path | None, dict[str, Any] | None]:
        if self.compiler:
            src_path = tmp_dir / "target.c"
            bin_path = tmp_dir / "target_bin"
            src_path.write_text(c_source, encoding="utf-8")

            for flags in (
                ["-fsanitize=address,undefined", "-g", "-O1", "-Wall", "-Wextra"],
                ["-Wall", "-Wextra", "-O2"],
            ):
                proc = subprocess.run(
                    [self.compiler, *flags, str(src_path), "-o", str(bin_path)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if proc.returncode == 0:
                    mode = f"native ({Path(self.compiler).name} {' '.join(flags[:1])})"
                    return (
                        GateResult("Build/Syntax Gate", True, f"Compiled cleanly with {mode}"),
                        mode,
                        bin_path,
                        None,
                    )
            err = proc.stderr.strip() or "Compiler failed"
            return (
                GateResult("Build/Syntax Gate", False, f"Compilation failed: {err.splitlines()[0]}"),
                f"native ({Path(self.compiler).name})",
                None,
                None,
            )

        ok, msg = _validate_c_syntax_fallback(c_source)
        mode = "static-fallback (no gcc/clang on PATH)"
        if not ok:
            return GateResult("Build/Syntax Gate", False, msg), mode, None, None
        rules = _extract_c_parser_constraints(c_source)
        return GateResult("Build/Syntax Gate", True, msg), mode, None, rules

    def verify_source(
        self,
        patch_id: str,
        label: str,
        c_source: str,
        crash_reports: list[dict[str, Any]],
        functional_tests: list[dict[str, Any]],
    ) -> PatchVerificationResult:
        """Run Build -> Security (PoV) -> Functionality (Regression) gates on C source."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            build_gate, mode, binary_path, rules = self._build_gate(c_source, tmp_dir)

            if not build_gate.passed:
                return PatchVerificationResult(
                    patch_id=patch_id,
                    label=label,
                    verification_mode=mode,
                    build_gate=build_gate,
                    security_gate=GateResult("Security Gate (PoV Check)", False, "Skipped due to build error"),
                    functionality_gate=GateResult("Functionality Gate (Regression)", False, "Skipped due to build error"),
                    category=FailureCategory.COMPILE_ERROR,
                    verdict="FAILED: COMPILE_ERROR",
                )

            # Gate 2: Security Gate (PoV Check)
            pov_details: list[str] = []
            pov_failed = False
            for pov in crash_reports:
                res = self._run_case(pov["input_line"], rules, binary_path)
                if res["status"] == "CRASH":
                    pov_failed = True
                    pov_details.append(f"{pov['id']} ({pov['cwe']}): CRASHED - {res['reason']}")
                else:
                    pov_details.append(f"{pov['id']} ({pov['cwe']}): SAFE ({res['status']})")

            security_gate = GateResult(
                name="Security Gate (PoV Check)",
                passed=not pov_failed,
                summary="All PoVs safely mitigated" if not pov_failed else "PoV vulnerability still triggers",
                details=pov_details,
            )

            if not security_gate.passed:
                return PatchVerificationResult(
                    patch_id=patch_id,
                    label=label,
                    verification_mode=mode,
                    build_gate=build_gate,
                    security_gate=security_gate,
                    functionality_gate=GateResult(
                        "Functionality Gate (Regression)",
                        False,
                        "Skipped because security PoV still crashes",
                    ),
                    category=FailureCategory.POV_STILL_CRASHES,
                    verdict="FAILED: POV_STILL_CRASHES",
                )

            # Gate 3: Functionality Gate (Regression Guardrail)
            func_details: list[str] = []
            regressed_ids: list[str] = []
            for case in functional_tests:
                res = self._run_case(case["input_line"], rules, binary_path)
                expected_status = case["expected_status"]
                ok = res["status"] == expected_status
                if ok and expected_status == "OK":
                    if res.get("name") != case["expected_name"] or res.get("value") != case["expected_value"]:
                        ok = False
                    if "expected_content_length" in case and res.get("cl") != case["expected_content_length"]:
                        ok = False
                if ok:
                    func_details.append(f"{case['id']}: PASS ({case['description']})")
                else:
                    regressed_ids.append(case["id"])
                    func_details.append(
                        f"{case['id']}: FAIL - expected {expected_status}, got {res['status']} ({case['description']})"
                    )

            if regressed_ids:
                func_gate = GateResult(
                    name="Functionality Gate (Regression)",
                    passed=False,
                    summary=f"Regression in {len(regressed_ids)} functional test(s): {', '.join(regressed_ids)}",
                    details=func_details,
                )
                return PatchVerificationResult(
                    patch_id=patch_id,
                    label=label,
                    verification_mode=mode,
                    build_gate=build_gate,
                    security_gate=security_gate,
                    functionality_gate=func_gate,
                    category=FailureCategory.REGRESSION_DETECTED,
                    verdict="FAILED: REGRESSION_DETECTED",
                )

            func_gate = GateResult(
                name="Functionality Gate (Regression)",
                passed=True,
                summary=f"All {len(functional_tests)} functional tests passed with zero regressions",
                details=func_details,
            )
            return PatchVerificationResult(
                patch_id=patch_id,
                label=label,
                verification_mode=mode,
                build_gate=build_gate,
                security_gate=security_gate,
                functionality_gate=func_gate,
                category=FailureCategory.VERIFIED_PATCH,
                verdict="PASSED: SAFE_AND_FUNCTIONAL",
            )

    def verify_patch(
        self,
        candidate: CandidatePatch,
        crash_reports: list[dict[str, Any]],
        functional_tests: list[dict[str, Any]],
    ) -> PatchVerificationResult:
        """Convenience wrapper for verifying a generated CandidatePatch."""
        return self.verify_source(
            patch_id=candidate.patch_id,
            label=candidate.label,
            c_source=candidate.patched_source,
            crash_reports=crash_reports,
            functional_tests=functional_tests,
        )
