"""Command-line conformance runner."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .authorization import merge_vector_options, verify_authorization
from .canonicalization import CanonicalizationError, canonical_json

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors"


def run_canonicalization() -> list[dict[str, object]]:
    vectors = json.loads((VECTORS / "canonicalization-v1.json").read_text(encoding="utf-8"))
    rows = []
    for case in vectors:
        try:
            actual = canonical_json(case["input"]).decode("utf-8")
            if case["status"] == "error":
                rows.append({"case": case["id"], "verdict": "MISMATCH", "determining_code": "expected error"})
            else:
                digest = __import__("hashlib").sha256(actual.encode("utf-8")).hexdigest()
                passed = actual == case["expected_canonical_json"] and digest == case["expected_sha256"]
                rows.append({"case": case["id"], "verdict": "MATCH" if passed else "MISMATCH", "determining_code": None})
        except CanonicalizationError as exc:
            passed = case["status"] == "error" and exc.code == case.get("expected_error")
            rows.append({"case": case["id"], "verdict": "MATCH" if passed else "MISMATCH", "determining_code": exc.code})
    return rows


def run_precedence() -> list[dict[str, object]]:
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
            "case": case["id"],
            "verdict": "MATCH" if passed else "MISMATCH",
            "actual": f"{result.status}/step={result.step}/{result.determining_code}",
            "expected": f'{expected["status"]}/step={expected["step"]}/{expected["determining_code"]}',
        })
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", choices=("canonicalization", "precedence"), default="precedence")
    args = parser.parse_args()
    rows = run_canonicalization() if args.corpus == "canonicalization" else run_precedence()
    print("| Case | Verdict | Actual | Expected |")
    print("|---|---|---|---|")
    for row in rows:
        print(f'| {row["case"]} | {row["verdict"]} | {row.get("actual", row.get("determining_code"))} | {row.get("expected", "")} |')
    passed = sum(row["verdict"] == "MATCH" for row in rows)
    print(f"\n{passed}/{len(rows)} matched")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
