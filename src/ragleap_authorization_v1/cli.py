"""Deterministic runners for the three locked v0 conformance corpora."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from .authorization import merge_vector_options, verify_authorization
from .canonicalization import CanonicalizationError, canonical_json

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors"


def _row(case: str, decision: str, code: str | None, step: int | None,
         expected_decision: str, expected_error: str | None,
         boundary_error: str | None = None) -> dict[str, Any]:
    actual_error = boundary_error if boundary_error is not None else code
    passed = decision == expected_decision and actual_error == expected_error
    return {
        "case": case,
        "decision": decision,
        "determining_code": code,
        "boundary_error": boundary_error,
        "step": step,
        "expected_decision": expected_decision,
        "expected_error": expected_error,
        "verdict": "MATCH" if passed else "MISMATCH",
    }


def run_canonicalization() -> list[dict[str, Any]]:
    vectors = json.loads((VECTORS / "canonicalization-v1.json").read_text(encoding="utf-8"))
    rows = []
    for case in vectors:
        try:
            actual = canonical_json(case["input"]).decode("utf-8")
            if case["status"] == "error":
                rows.append({
                    "case": case["id"], "decision": "ERROR",
                    "determining_code": None, "step": None,
                    "expected_decision": "ERROR", "expected_error": case.get("expected_error"),
                    "verdict": "MISMATCH",
                })
            else:
                digest = hashlib.sha256(actual.encode("utf-8")).hexdigest()
                passed = actual == case["expected_canonical_json"] and digest == case["expected_sha256"]
                rows.append({
                    "case": case["id"], "decision": "CANONICAL",
                    "determining_code": None, "step": None,
                    "expected_decision": "CANONICAL", "expected_error": None,
                    "verdict": "MATCH" if passed else "MISMATCH",
                })
        except CanonicalizationError as exc:
            passed = case["status"] == "error" and exc.code == case.get("expected_error")
            rows.append({
                "case": case["id"], "decision": "ERROR",
                "determining_code": exc.code, "step": None,
                "expected_decision": "ERROR", "expected_error": case.get("expected_error"),
                "verdict": "MATCH" if passed else "MISMATCH",
            })
    return rows


def run_authorization() -> list[dict[str, Any]]:
    corpus = json.loads((VECTORS / "authorization-v1.json").read_text(encoding="utf-8"))
    options = {
        "now": 1712448050,
        "expectedAudience": "pep-gateway.local",
        "trustedKeySets": [{"issuer": "issuer-1", "keys": corpus["keys"]}],
    }
    rows = []
    for case in corpus["vectors"]:
        artifact = case["artifact"]
        # AuthorizationV1 verification is deliberately separated from the
        # PEP's step-15 action/state binding checks.
        result = verify_authorization(artifact, options)
        if result.status == "not_supported":
            rows.append({
                "case": case["id"], "decision": "NOT_SUPPORTED",
                "determining_code": None, "step": result.step,
                "expected_decision": case["expected"]["decision"],
                "expected_error": case["expected"].get("error"),
                "verdict": "NOT_SUPPORTED",
            })
            continue

        boundary_error = None
        if result.valid:
            decision, code, step = "ALLOW", None, None
            if "proposed_action" in case:
                action_hash = hashlib.sha256(canonical_json(case["proposed_action"])).hexdigest()
                if action_hash != artifact["intent_hash"]:
                    decision, boundary_error, step = "DENY", "INTENT_HASH_MISMATCH", 15
            if decision == "ALLOW" and "state_snapshot" in case:
                state_hash = hashlib.sha256(canonical_json(case["state_snapshot"])).hexdigest()
                if state_hash != artifact["state_hash"]:
                    decision, boundary_error, step = "DENY", "STATE_HASH_MISMATCH", 15
        else:
            decision, step, code = "DENY", result.step, result.determining_code
            mapping = {
                "AUTH_EXPIRED": "EXPIRED",
                "AUTH_KID_UNKNOWN": "UNKNOWN_KID",
                "AUTH_SIGNATURE_INVALID": "INVALID_SIGNATURE",
                "AUTH_MISSING_FIELD": "STATE_HASH_MISSING" if "state_hash" not in artifact else "MISSING_FIELD",
                "AUTH_AUDIENCE_MISMATCH": "AUDIENCE_MISMATCH",
            }
            boundary_error = mapping.get(code, code)

        rows.append(_row(
            case["id"], decision, code, step,
            case["expected"]["decision"], case["expected"].get("error"),
            boundary_error=boundary_error,
        ))
    return rows


def run_precedence() -> list[dict[str, Any]]:
    corpus = json.loads((VECTORS / "authorization-precedence-v1.json").read_text(encoding="utf-8"))
    defaults = corpus["verifier_options"]
    rows = []
    for case in corpus["vectors"]:
        options = merge_vector_options(defaults, case.get("options", {}))
        result = verify_authorization(case["artifact"], options)
        expected = case["expected"]
        passed = (
            result.status == expected["status"]
            and result.step == expected["step"]
            and result.determining_code == expected["determining_code"]
        )
        rows.append({
            "case": case["id"], "decision": result.status.upper(),
            "determining_code": result.determining_code, "boundary_error": None, "step": result.step,
            "expected_decision": expected["status"].upper(),
            "expected_error": expected["determining_code"],
            "verdict": "MATCH" if passed else "MISMATCH",
        })
    return rows


def _print_report(name: str, rows: list[dict[str, Any]]) -> bool:
    print(f"\n## {name}")
    print("| Case | Decision | Determining code | Boundary outcome | Step | Verdict |")
    print("|---|---|---|---|---:|---|")
    for row in rows:
        code = row["determining_code"] or "—"
        step = row["step"] if row["step"] is not None else "—"
        boundary = row.get("boundary_error") or "—"
        print(f'| {row["case"]} | {row["decision"]} | {code} | {boundary} | {step} | {row["verdict"]} |')
    passed = sum(row["verdict"] == "MATCH" for row in rows)
    unsupported = sum(row["verdict"] == "NOT_SUPPORTED" for row in rows)
    print(f"{passed}/{len(rows) - unsupported} matched; {unsupported} not supported")
    return passed == len(rows) - unsupported


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--corpus",
        choices=("all", "canonicalization", "precedence", "authorization"),
        default="all",
    )
    args = parser.parse_args()
    runners = {
        "canonicalization": run_canonicalization,
        "precedence": run_precedence,
        "authorization": run_authorization,
    }
    selected = runners if args.corpus == "all" else {args.corpus: runners[args.corpus]}
    success = True
    for name, runner in selected.items():
        success = _print_report(name, runner()) and success
    if args.corpus == "all":
        print("\n## Explicit v0 exclusions")
        print("| Capability | Status |")
        print("|---|---|")
        print("| AuthorizationV1 Encoding B | NOT_SUPPORTED |")
        print("| DelegationV1 | NOT_SUPPORTED |")
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
