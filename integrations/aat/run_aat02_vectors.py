#!/usr/bin/env python3
"""Run the official IETF AAT -02 JWS test vector suite against Vouch Protocol's verifier.

Usage:

    python3 integrations/aat/run_aat02_vectors.py --suite /path/to/aat-jws-vectors.json \\
        --output integrations/aat/results/aat-02-results.json

Verifies the suite's SHA-256, runs every vector through
:func:`integrations.aat.aat_jws.verify_presentation`, asserts replay-state
transitions match ``replay_state.after``, and prints a summary matching
``tenuo-ai/tenuo/ietf/vectors/compare_results.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.aat.aat_jws import (  # noqa: E402
    TrustAnchor,
    VerificationParams,
    VerificationPolicy,
    verify_presentation,
)

EXPECTED_SUITE_SHA256 = "b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b"


def run_suite(suite_path: Path) -> Dict[str, Any]:
    suite_bytes = suite_path.read_bytes()
    suite_sha256 = hashlib.sha256(suite_bytes).hexdigest()
    suite = json.loads(suite_bytes.decode("utf-8"))

    anchors = [
        TrustAnchor(iss=a["iss"], jwk=a["jwk"], kid=a.get("kid")) for a in suite["trust_anchors"]
    ]
    base_params = suite["params"]

    results: Dict[str, Any] = {}
    agree = 0
    differ = 0
    same_step = 0
    deny_agreed = 0
    replay_errors = 0

    for vec in suite["vectors"]:
        vp = dict(base_params)
        if vec.get("params"):
            vp.update(vec["params"])

        params = VerificationParams(
            max_iat_skew=vp["max_iat_skew"],
            max_token_lifetime=vp["max_token_lifetime"],
            max_delegation_depth=vp["max_delegation_depth"],
            max_constraint_depth=vp["max_constraint_depth"],
            max_token_size=vp["max_token_size"],
            max_chain_size=vp["max_chain_size"],
            pop_window=vp["pop_window"],
            audience=vp.get("audience"),
        )
        vpol = vec.get("policy") or {}
        policy = VerificationPolicy(
            require_chain_aud=bool(vpol.get("require_chain_aud", False)),
            require_pop_aud=bool(vpol.get("require_pop_aud", False)),
            nonce=vpol.get("nonce"),
            track_pop_jti=bool(vpol.get("track_pop_jti", False)),
        )

        rstate = vec.get("replay_state")
        rstore = set(rstate["before"]) if rstate is not None else None

        res = verify_presentation(
            vec["chain_compact"],
            vec["pop"]["compact"],
            trust_anchors=anchors,
            tool=vec["tool"],
            args_json=vec["args_json"],
            now=vec["now"],
            params=params,
            policy=policy,
            replay_store=rstore,
        )

        if res.verdict == "PERMIT":
            results[vec["id"]] = "PERMIT"
        else:
            results[vec["id"]] = {"verdict": "DENY", "step": res.step}

        exp = vec["expected"]
        if res.verdict == exp["verdict"]:
            agree += 1
            if exp["verdict"] == "DENY":
                deny_agreed += 1
                if res.step == exp["step"]:
                    same_step += 1
        else:
            differ += 1

        if rstate is not None and rstore != set(rstate["after"]):
            replay_errors += 1

    return {
        "suite_sha256": suite_sha256,
        "spec": suite.get("spec"),
        "total": len(suite["vectors"]),
        "agree": agree,
        "differ": differ,
        "deny_agreed": deny_agreed,
        "same_step": same_step,
        "replay_errors": replay_errors,
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the official AAT -02 JWS vector suite against integrations.aat.aat_jws."
    )
    parser.add_argument("--suite", type=Path, required=True, help="Path to aat-jws-vectors.json")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write compare_results.py-compatible results JSON",
    )
    parser.add_argument(
        "--allow-different-sha",
        action="store_true",
        help="Allow a suite file whose SHA-256 differs from the pinned -02 suite",
    )
    args = parser.parse_args()

    summary = run_suite(args.suite)
    if not args.allow_different_sha and summary["suite_sha256"] != EXPECTED_SUITE_SHA256:
        print(
            f"error: suite SHA-256 mismatch: expected {EXPECTED_SUITE_SHA256}, "
            f"got {summary['suite_sha256']}",
            file=sys.stderr,
        )
        return 2

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary["results"], indent=2) + "\n", encoding="utf-8")

    print(f"suite:  {args.suite.name}")
    print(f"sha256: {summary['suite_sha256']} ({summary['spec']}, {summary['total']} vectors)")
    print(
        f"agree {summary['agree']}, differ {summary['differ']}, "
        f"steps {summary['same_step']}/{summary['deny_agreed']}, "
        f"replay_errors {summary['replay_errors']}"
    )
    return 0 if summary["differ"] == 0 and summary["replay_errors"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
