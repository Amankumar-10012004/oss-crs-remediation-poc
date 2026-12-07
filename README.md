# OSS-CRS Remediation POC: Minimal, Regression-Free Patching

A lightweight, self-contained Proof-of-Concept (POC) built as part of my **OpenSSF OSS-CRS LFX Mentorship (Winter 2027)** proposal on **Automated Remediation (Patching)**.

It demonstrates why naive AI-generated security fixes often break valid functionality (regression) and how a **3-Gate Verification Harness** prevents bad patches while tracking structured failure metrics.

---

## Why This Matters for OSS-CRS

In real-world C/C++ parsers and proxies (such as `libxml2`, `curl`, and `NGINX`), an automated patching agent can often stop a crash PoV simply by adding overly strict limits or early returns. Without a strict **Functionality / Regression Gate** alongside PoV replay, fragile patches look "successful" even when they break real user traffic.

In the full OSS-CRS architecture, these three gates map directly to:
- **Gate 1 (Build/Syntax Gate)** -> `libCRS apply-patch-build` (`builder-sidecar`)
- **Gate 2 (Security / PoV Gate)** -> `libCRS run-pov` (`runner-sidecar`)
- **Gate 3 (Functionality / Regression Gate)** -> `libCRS apply-patch-test` (`builder-sidecar`) + structured `EvaluationScorecard`

---

## Repository Structure

```text
oss-crs-remediation-poc/
├── .gitignore
├── README.md
├── pyproject.toml
├── targets/
│   ├── http_header_parser.c     # Vulnerable C HTTP/proxy header parser (CWE-120 + CWE-190)
│   └── test_cases.json          # Crash PoV traces + valid HTTP functional test suite
├── poc/
│   ├── __init__.py
│   ├── failure_taxonomy.py      # Failure taxonomy enum & JSON scorecard generator
│   ├── patch_generator.py       # Generates Candidate Patch A (naive) & Patch B (minimal/safe)
│   ├── patch_verifier.py        # 3-gate harness (uses gcc/clang if present, or static fallback)
│   └── demo.py                  # End-to-end CLI demo
└── tests/
    ├── __init__.py
    └── test_poc.py              # Automated pytest suite
```

---

## How the Demo Works

1. **Vulnerable Target (`targets/http_header_parser.c`):**
   - `CWE-120`: Unbounded `memcpy` into fixed `name[64]` and `value[256]` buffers.
   - `CWE-190`: Unchecked `uint32_t` framing calculation (`raw_len + 16U`) on `Content-Length`.
2. **Candidate Patch A (Naive / Over-restrictive):**
   - Stops both PoVs by rejecting any header value >= 64 bytes or `Content-Length > 1024`.
   - Passes Gate 1 (Build) and Gate 2 (Security PoV), **fails Gate 3 (`FAILED: REGRESSION_DETECTED`)** because valid `User-Agent`, `Authorization`, and `Content-Length: 4096` headers are wrongly rejected.
3. **Candidate Patch B (Minimal / Safe):**
   - Enforces the exact target capacities (`MAX_HEADER_NAME`, `MAX_HEADER_VALUE`, `MAX_BODY_ALLOC`) and guards `uint32_t` wraparound before adding framing overhead.
   - Passes all 3 gates (**`PASSED: SAFE_AND_FUNCTIONAL`**).

---

## Quick Start

Run from inside `oss-crs-remediation-poc/`:

```bash
# Run the end-to-end CLI demo
python -m poc.demo

# Run the automated test suite
python -m pytest -v
```

> **Note:** No external API keys, network calls, or Docker setup are required. If `gcc` or `clang` is available on `PATH`, the verifier compiles and executes the real C binary with AddressSanitizer/UBSan flags; otherwise it falls back cleanly to a deterministic static C syntax and constraint evaluator.
