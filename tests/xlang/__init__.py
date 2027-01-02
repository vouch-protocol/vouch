"""
Cross-language harness: run one input through every Vouch Protocol
implementation and collect what each one answers.

A case is ``{"id", "op", "input"}``. ``run_all(cases)`` runs every case
through:

* ``py``: the Python SDK's public API (the reference),
* ``rust``: the Rust core through the ``vouch._core`` extension, called
  directly with the JSON request,
* ``ts_api`` / ``ts_core``: the TypeScript SDK and the core-wasm call it
  makes (``tests/xlang/ts_runner.ts``, run with vite-node),
* ``go_api`` / ``go_core``: the Go ``signer`` / ``attenuation`` packages
  and the C ABI call they make
  (``go-sidecar/signer/xlang_runner_test.go``, run with ``go test``).

and returns ``{case_id: {implementation: outcome}}``. An implementation that
cannot express a case leaves it out. TypeScript and Go run once per batch,
so a test module builds all of its cases first.

When node (with ``packages/sdk-ts/node_modules``) or go (with
``go-sidecar/lib`` built by ``go-sidecar/build-native.sh``) is missing, that
language is skipped. Set ``VOUCH_XLANG_REQUIRE=ts,go`` (CI does) to make a
missing language an error instead.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import json
import math
import os
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
SDK_TS = ROOT / "packages" / "sdk-ts"
GO_SIDECAR = ROOT / "go-sidecar"

Outcome = Dict[str, Any]
Results = Dict[str, Dict[str, Outcome]]


# ---------------------------------------------------------------------------
# Which languages can run here
# ---------------------------------------------------------------------------


def _required() -> List[str]:
    return [x.strip() for x in os.environ.get("VOUCH_XLANG_REQUIRE", "").split(",") if x.strip()]


def vite_node() -> Optional[Path]:
    tool = SDK_TS / "node_modules" / ".bin" / "vite-node"
    if tool.exists() and shutil.which("node"):
        pkg = (SDK_TS / "node_modules" / "@vouch-protocol-official" / "core-wasm").resolve()
        for wasm in pkg.glob("*.wasm"):
            if ROOT in wasm.parents:
                _check_fresh(
                    wasm, ("core/vouch-core", "core/wasm"), "cd core/wasm && bash build-npm.sh"
                )
        return tool
    return None


_NEWEST: Dict[tuple, float] = {}


def _newest_source(crates) -> float:
    """When the newest source file of these core crates changed (src/ and
    the Cargo files; tests and build output do not count)."""
    if crates not in _NEWEST:
        newest = 0.0
        for crate in crates:
            top = ROOT / crate
            files = [top / "Cargo.toml", top / "Cargo.lock"]
            for folder, _, names in os.walk(top / "src"):
                files += [Path(folder) / n for n in names]
            for path in files:
                if path.is_file():
                    newest = max(newest, path.stat().st_mtime)
        _NEWEST[crates] = newest
    return _NEWEST[crates]


def _check_fresh(built: Path, dirs, rebuild: str) -> None:
    """Refuse a core build older than the core's sources. Go does not track
    the static library its cgo code links, and the Python extension is a
    copied file, so an old build would run here unnoticed and its answers
    would differ from CI's."""
    if built.stat().st_mtime < _newest_source(dirs):
        raise RuntimeError(
            f"{built.relative_to(ROOT)} is older than the core's sources; rebuild it: {rebuild}"
        )


def go_tool() -> Optional[str]:
    go = os.environ.get("VOUCH_GO") or shutil.which("go")
    lib = GO_SIDECAR / "lib" / "libvouch_core_uniffi.a"
    if go and lib.exists():
        _check_fresh(lib, ("core/vouch-core", "core/uniffi"), "bash go-sidecar/build-native.sh")
        return go
    return None


def _check_python_core() -> None:
    from vouch import _core

    built = Path(_core.__file__).resolve()
    if ROOT in built.parents:
        _check_fresh(built, ("core/vouch-core", "core/python"), 'pip install -e ".[dev]"')


def languages() -> List[str]:
    """The languages that run here, Python and the Rust core always."""
    _check_python_core()
    langs = ["python", "rust"]
    if vite_node():
        langs.append("ts")
    if go_tool():
        langs.append("go")
    missing = [x for x in _required() if x not in langs]
    if missing:
        raise RuntimeError(
            f"VOUCH_XLANG_REQUIRE names {missing}, which cannot run here "
            "(TypeScript needs npm ci in packages/sdk-ts; Go needs go and "
            "go-sidecar/build-native.sh)"
        )
    return langs


# ---------------------------------------------------------------------------
# Python and the Rust core
# ---------------------------------------------------------------------------


def _core_call(name: str, request: Any) -> Outcome:
    from vouch import _core

    try:
        return json.loads(_core.call(name, json.dumps(request)))
    except _core.CoreError as e:
        return {"error": str(e)}


def _decision_rust(request: Dict[str, Any]) -> Outcome:
    from vouch import _core

    try:
        got = json.loads(_core.call("verify_decision", json.dumps(request)))
    except _core.CoreError as e:
        if "missing_mldsa_key" in str(e):
            return {"error": "missing_mldsa_key"}
        return {"error": "invalid_request"}
    return {"valid": got["valid"], "reason": got.get("reason")}


def _decision_py(request: Dict[str, Any], replay_store: Any = False) -> Outcome:
    """The Python reference's verdict (the verify-decision generator's
    ``decide``), with every DID document and key it asks for recorded."""
    from unittest import mock

    from vouch import timefmt, verifier
    from vouch.did import web as did_web

    req = copy.deepcopy(request)
    docs = req.get("documents") or {}
    lists = req.get("statusLists") or {}
    resolved = req.get("resolvedKeys")
    ml_keys = req.get("mldsaKeys")
    fetched: List[str] = []
    try:
        now = timefmt.parse_protocol_time(req["now"])
    except (ValueError, TypeError):
        return {"error": "invalid_request", "fetched": fetched}
    skew = req.get("clockSkewSeconds", 30)
    window = req.get("maxReplayWindowSeconds", verifier.DEFAULT_MAX_REPLAY_WINDOW_SECONDS)

    def fetch_document(did, timeout, record=None, fetcher=None):
        fetched.append(did)
        if did not in docs:
            raise ValueError("not in the case")
        return did_web.DIDDocument.from_json(copy.deepcopy(docs[did]))

    def key_resolver(did):
        fetched.append(did)
        return resolved.get(did)

    try:
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(verifier, "_fetch_document", fetch_document))
            stack.enter_context(mock.patch.dict(os.environ, {"VOUCH_TRUSTED_ROOTS": ""}))
            if "trustedKeys" in req or "requireTrustedIssuer" in req:
                v = verifier.Verifier(
                    trusted_root=req.get("trustedKeys"),
                    clock_skew_seconds=skew,
                    replay_store=replay_store,
                    check_status=req.get("checkStatus", True),
                    status_fetch=lambda url: copy.deepcopy(lists[url]),
                    require_post_quantum=req.get("requirePostQuantum", True),
                    max_replay_window=window,
                    require_trusted_issuer=req.get("requireTrustedIssuer", False),
                )
                outcome = v._check(
                    req["credential"],
                    public_key=req.get("publicKey"),
                    key_resolver=key_resolver if resolved is not None else None,
                    trusted_root=req.get("trustedRoot"),
                    mldsa_public_key=req.get("mldsaPublicKey"),
                    now=now,
                    expected_resource=req.get("expectedResource"),
                    max_depth=req.get("maxDepth"),
                    # The cases are the core's decision; the did:key pin
                    # rule is the host's and has its own tests.
                    require_pinned_did_key=False,
                )
            else:
                outcome = verifier.Verifier.verify(
                    req["credential"],
                    public_key=req.get("publicKey"),
                    clock_skew_seconds=skew,
                    key_resolver=key_resolver if resolved is not None else None,
                    trusted_root=req.get("trustedRoot"),
                    now=now,
                    mldsa_public_key=req.get("mldsaPublicKey"),
                    allow_did_resolution=True,
                    require_post_quantum=req.get("requirePostQuantum", True),
                    expected_resource=req.get("expectedResource"),
                    check_status=req.get("checkStatus", True),
                    status_fetch=lambda url: copy.deepcopy(lists[url]),
                    replay_store=replay_store,
                    max_depth=req.get("maxDepth"),
                    mldsa_key_resolver=(lambda d: ml_keys.get(d)) if ml_keys is not None else None,
                    max_replay_window=window,
                    require_pinned_did_key=False,
                )
    except verifier.MissingMLDSAKeyError:
        return {"error": "missing_mldsa_key", "fetched": fetched}
    except (ValueError, TypeError):
        return {"error": "invalid_request", "fetched": fetched}
    return {"valid": outcome.valid, "reason": outcome.reason, "fetched": fetched}


class _FailingStore:
    """A replay store that cannot answer (its backend is down)."""

    def check_and_mark_sync(self, key, expires_at, now=None):
        from vouch.replay import ReplayStoreError

        raise ReplayStoreError("replay store unavailable")

    async def check_and_mark(self, key, expires_at, now=None):
        return self.check_and_mark_sync(key, expires_at, now)


def _replay_sequence_py(inp: Dict[str, Any]) -> Outcome:
    from vouch.replay import MemoryReplayStore

    store = _FailingStore() if inp.get("storeFails") else MemoryReplayStore()
    results = []
    for r in inp["requests"]:
        got = _decision_py(r, replay_store=store)
        got.pop("fetched", None)
        results.append(got)
    return {"results": results}


def _non_finite(v: Any) -> Any:
    return (
        {"NaN": math.nan, "Infinity": math.inf, "-Infinity": -math.inf}.get(v, v)
        if isinstance(v, str)
        else v
    )


def _jwk(seed_hex: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = bytes.fromhex(seed_hex)
    pub = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )

    def b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    return json.dumps({"kty": "OKP", "crv": "Ed25519", "d": b64u(seed), "x": b64u(pub)})


def _sign_py(inp: Dict[str, Any]) -> Outcome:
    from vouch.signer import Signer

    try:
        signer = Signer(private_key=_jwk(inp["seed"]), did=inp["did"])
    except Exception as e:  # noqa: BLE001 - any refusal is the outcome
        return {"refused": True, "error": str(e)}
    intent = dict(inp.get("intent") or {})
    if inp.get("nanField"):
        intent[inp["nanField"]] = math.nan
    # As in the core's issuance request: one Ed25519 proof unless postQuantum.
    kw: Dict[str, Any] = {
        "credential_id": inp.get("credentialId"),
        "post_quantum": bool(inp.get("postQuantum", False)),
    }
    if "validSeconds" in inp:
        kw["valid_seconds"] = inp["validSeconds"]
    if "validFrom" in inp:
        text = inp["validFrom"]
        kw["valid_from"] = (
            datetime.fromisoformat(text.replace("Z", "+00:00"))
            if text.endswith("Z") or "+" in text[10:]
            else datetime.fromisoformat(text)
        )
    try:
        return {"refused": False, "credential": signer.sign(intent, **kw)}
    except Exception as e:  # noqa: BLE001
        return {"refused": True, "error": str(e)}


def _sign_rust(inp: Dict[str, Any]) -> Outcome:
    from vouch import _core

    if inp.get("nanField"):
        return {"unexpressible": True}  # JSON has no NaN
    request: Dict[str, Any] = {
        "issuer": inp["did"],
        "intent": inp.get("intent"),
        "now": inp.get("validFrom") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ed25519Seed": base64.b64encode(bytes.fromhex(inp["seed"])).decode(),
    }
    if inp.get("credentialId"):
        request["credentialId"] = inp["credentialId"]
    if "postQuantum" in inp:
        request["postQuantum"] = inp["postQuantum"]
    if "validSeconds" in inp:
        request["validSeconds"] = inp["validSeconds"]
    if "validFrom" in inp:
        request["validFrom"] = inp["validFrom"]
    try:
        return {
            "refused": False,
            "credential": json.loads(_core.issue_credential(json.dumps(request))),
        }
    except _core.CoreError as e:
        return {"refused": True, "error": str(e)}


def _composite_py(inp: Dict[str, Any]) -> Outcome:
    """The public proof helpers on a composite proof: the single-proof
    verifier and the proof-set verifiers. Accepted if any of them accepts."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from vouch.crypto import data_integrity, data_integrity_hybrid

    ed = Ed25519PublicKey.from_public_bytes(base64.b64decode(inp["ed25519PublicB64"]))
    ml = base64.b64decode(inp["mldsaPublicB64"])
    checks = [
        lambda: data_integrity.verify_proof(copy.deepcopy(inp["credential"]), ed),
        lambda: data_integrity_hybrid.verify_proof_set(
            copy.deepcopy(inp["credentialSet"]), ed25519_public_key=ed, mldsa_public_key=ml
        ),
        lambda: data_integrity_hybrid.verify_dual(
            copy.deepcopy(inp["credentialSet"]), ed25519_public_key=ed, mldsa_public_key=ml
        ),
    ]
    accepted = False
    for check in checks:
        try:
            accepted = accepted or bool(check())
        except Exception:  # noqa: BLE001 - an error is a refusal here
            pass
    return {"accepted": accepted}


def _guarded(fn: Callable[[], Outcome]) -> Outcome:
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 - the error is the outcome
        return {"error": f"{type(e).__name__}: {e}"}


def run_python(cases: List[Dict[str, Any]]) -> Results:
    """``py`` (the public API) and ``rust`` (vouch._core) for every case."""
    return {case["id"]: _python_case(case["op"], case["input"]) for case in cases}


def _python_case(op: str, inp: Dict[str, Any]) -> Dict[str, Outcome]:
    from vouch import _core

    got: Dict[str, Outcome] = {}
    if op == "decision":
        got["py"] = _guarded(lambda: _decision_py(inp))
        got["rust"] = _decision_rust(inp)
    elif op in (
        "inputs_needed",
        "structure_only",
        "grant_chain",
        "normalize_root",
        "guard_session_refusal",
        "guard_authority_refusal",
        "attached_authority_state",
    ):
        name = {
            "inputs_needed": "verify_inputs_needed",
            "structure_only": "check_structure_only",
            "grant_chain": "grant_chain_rules",
            "attached_authority_state": "check_attached_authority_state",
            "normalize_root": "normalize_trusted_root",
        }.get(op, op)
        got["rust"] = _core_call(name, inp)
    elif op == "live_pass":
        got["rust"] = _core_call("verify_live_pass", inp)
        got["py"] = _guarded(lambda: _live_pass_py(inp))
    elif op == "evaluate_trust":
        if isinstance(inp.get("threshold"), (int, float)):
            got["rust"] = _core_call("evaluate_trust", inp)
        got["py"] = _guarded(lambda: _evaluate_trust_py(inp))
    elif op == "attenuation":
        got["rust"] = _core_call("attenuation_rules", inp)
        if inp.get("fn") == "nonExpansion":
            from vouch.delegation import attenuation

            got["py"] = _guarded(
                lambda: {"ok": attenuation.non_expansion(inp["parent"], inp["child"])}
            )
    elif op == "validate_chain":
        from vouch.delegation import attenuation

        got["rust"] = _guarded(lambda: json.loads(_core.validate_delegation_chain(inp["text"])))
        got["py"] = _guarded(lambda: json.loads(attenuation.validate_chain_json(inp["text"])))
    elif op == "jcs":
        got["rust"] = _jcs_rust(inp["text"])
        if not inp.get("coreOnly"):
            got["py"] = _jcs_py(inp["text"])
    elif op == "live_pass_authority":
        from vouch.heartbeat import live_pass

        answer = _core_call("live_pass_authority", {"livePass": inp["livePass"]})
        got["rust"] = {"authority": answer.get("authority")} if "error" not in answer else answer
        got["py"] = _guarded(lambda: {"authority": live_pass.live_pass_authority(inp["livePass"])})
    elif op == "json_no_duplicates":
        try:
            _core.check_json_no_duplicates(inp["text"])
            got["rust"] = {"ok": True}
        except _core.CoreError as e:
            got["rust"] = {"error": str(e)}
    elif op == "equivocation_proof":
        from vouch.heartbeat import lineage

        def eq():
            ok, reason = lineage.verify_equivocation_proof(
                inp["proof"],
                inp["publicKey"],
                # The shared cases hold heartbeats with one signature.
                require_post_quantum=False,
            )
            return {"valid": ok, "reason": reason}

        got["py"] = _guarded(eq)
    elif op == "sign":
        got["py"] = _sign_py(inp)
        got["rust"] = _sign_rust(inp)
    elif op == "replay_sequence":
        got["py"] = _guarded(lambda: _replay_sequence_py(inp))
    elif op == "composite_proof":
        got["py"] = _composite_py(inp)
    return got


def _live_pass_py(inp: Dict[str, Any]) -> Outcome:
    from vouch import timefmt
    from vouch.heartbeat import live_pass

    at = timefmt.parse_protocol_time(inp["now"])
    vitals_services = inp.get("vitals")
    kw = dict(
        at_time=at,
        clock_skew_seconds=inp.get("clockSkewSeconds", 30),
        subject_public_key=inp.get("subjectKey"),
        require_post_quantum=inp.get("requirePostQuantum", True),
    )
    if isinstance(vitals_services, str):
        ok, why = live_pass.verify_live_pass(inp["livePass"], vitals_services, **kw)
    else:
        ok, why = live_pass.verify_live_pass_quorum(
            inp["livePass"], vitals_services, inp.get("threshold", 1), **kw
        )
    return {"ok": ok, "reason": why}


def _evaluate_trust_py(inp: Dict[str, Any]) -> Outcome:
    from vouch import timefmt
    from vouch.heartbeat.trust import evaluate_trust

    e = evaluate_trust(
        inp["livePass"], _non_finite(inp["threshold"]), timefmt.parse_protocol_time(inp["now"])
    )
    return {"trust": e.trust, "passed": e.passed}


def _jcs_rust(text: str) -> Outcome:
    from vouch import _core

    try:
        return {"canonical": _core.canonicalize(text)}
    except _core.CoreError as e:
        return {"error": str(e)}


def _jcs_py(text: str) -> Outcome:
    from vouch.crypto import jcs

    try:
        value = json.loads(text)
    except ValueError as e:
        return {"error": f"ValueError: {e}"}
    try:
        return {"canonical": jcs.canonicalize(value).decode("utf-8")}
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}"}


# ---------------------------------------------------------------------------
# TypeScript and Go, one process per batch
# ---------------------------------------------------------------------------


def _write_cases(tmp: Path, cases: List[Dict[str, Any]]) -> Path:
    path = tmp / "cases.json"
    path.write_text(json.dumps({"cases": cases}), encoding="utf-8")
    return path


def run_ts(cases: List[Dict[str, Any]]) -> Results:
    tool = vite_node()
    if tool is None:
        return {}
    with tempfile.TemporaryDirectory(prefix="vouch-xlang-ts-") as d:
        tmp = Path(d)
        src = _write_cases(tmp, cases)
        dst = tmp / "out.json"
        proc = subprocess.run(
            [str(tool), str(ROOT / "tests" / "xlang" / "ts_runner.ts"), str(src), str(dst)],
            cwd=SDK_TS,
            capture_output=True,
            text=True,
            timeout=900,
        )
        if proc.returncode != 0 or not dst.exists():
            raise RuntimeError(f"the TypeScript runner failed:\n{proc.stdout}\n{proc.stderr}")
        return json.loads(dst.read_text(encoding="utf-8"))


def run_go(cases: List[Dict[str, Any]]) -> Results:
    go = go_tool()
    if go is None:
        return {}
    with tempfile.TemporaryDirectory(prefix="vouch-xlang-go-") as d:
        tmp = Path(d)
        src = _write_cases(tmp, cases)
        dst = tmp / "out.json"
        env = dict(os.environ, VOUCH_XLANG_IN=str(src), VOUCH_XLANG_OUT=str(dst), CGO_ENABLED="1")
        proc = subprocess.run(
            [go, "test", "./signer", "-run", "^TestXLangRunner$", "-count=1"],
            cwd=GO_SIDECAR,
            env=env,
            capture_output=True,
            text=True,
            timeout=1800,
        )
        if proc.returncode != 0 or not dst.exists():
            raise RuntimeError(f"the Go runner failed:\n{proc.stdout}\n{proc.stderr}")
        return json.loads(dst.read_text(encoding="utf-8"))


def run_all(cases: List[Dict[str, Any]]) -> Results:
    """Every case through every language that runs here."""
    langs = languages()
    ids = [c["id"] for c in cases]
    if len(set(ids)) != len(ids):
        raise ValueError("case ids must be unique")
    merged: Results = {c["id"]: {} for c in cases}
    parts = [run_python(cases)]
    if "ts" in langs:
        parts.append(run_ts(cases))
    if "go" in langs:
        parts.append(run_go(cases))
    for part in parts:
        for cid, outcomes in part.items():
            merged.setdefault(cid, {}).update(outcomes)
    return merged


def verdicts(outcomes: Dict[str, Outcome], keys=("valid", "reason", "error")) -> Dict[str, Outcome]:
    """Each implementation's outcome reduced to ``keys`` (for comparison)."""
    return {
        impl: {k: v for k, v in got.items() if k in keys}
        for impl, got in outcomes.items()
        if not got.get("unexpressible")
    }
