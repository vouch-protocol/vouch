"""Python runs the shared deliberation vector. The other languages run it once
they have this check."""

import base64
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.profiles.reasoning import deliberation as d
from vouch.timefmt import parse_protocol_time

FOLDER = Path(__file__).resolve().parent.parent / "test-vectors" / "deliberation"
VECTOR = json.loads((FOLDER / "vector.json").read_text(encoding="utf-8"))

# The cases that leave requirePostQuantum out are for its default, true.
pytestmark = pytest.mark.post_quantum_default

# camelCase member of the core's call -> keyword of check_execution.
ARGS = {
    "executorMldsaPublicKey": "executor_mldsa_public_key",
    "intentPublicKey": "intent_public_key",
    "vetoes": "vetoes",
    "vetoPublicKeys": "veto_public_keys",
    "now": "now",
    "clockSkewSeconds": "clock_skew_seconds",
    "seenAt": "seen_at",
    "escrowReceipt": "escrow_receipt",
    "escrowPublicKey": "escrow_public_key",
    "escrowMldsaPublicKey": "escrow_mldsa_public_key",
    "requirePostQuantum": "require_post_quantum",
    "logReceipt": "log_receipt",
    "logPublicKey": "log_public_key",
    "otherIntents": "other_intents",
    "requireWitness": "require_witness",
    "minClass": "min_class",
}
KEYS = {"intentPublicKey", "escrowPublicKey", "logPublicKey"}


def _key(text):
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(text, validate=True))


def _call(request):
    kwargs = {}
    for name, value in request.items():
        if name in ("fn", "executeCredential", "intentCredential", "executorPublicKey"):
            continue
        if name == "now":
            value = parse_protocol_time(value)
        elif name in KEYS:
            value = _key(value)
        elif name == "vetoPublicKeys":
            value = {did: _key(k) for did, k in value.items()}
        kwargs[ARGS[name]] = value
    return d.check_execution(
        request["executeCredential"],
        request["intentCredential"],
        _key(request["executorPublicKey"]),
        **kwargs,
    )


@pytest.mark.parametrize("case", VECTOR["cases"], ids=[c["name"] for c in VECTOR["cases"]])
def test_each_case(case):
    assert case["request"]["fn"] == "checkExecution"
    assert _call(case["request"]) == case["expected"]


def test_the_vector_pins_the_shipped_default():
    assert VECTOR["requireWitnessByDefault"] is d.REQUIRE_WITNESS_BY_DEFAULT is True


def test_the_generator_writes_the_same_file():
    spec = importlib.util.spec_from_file_location("deliberation_vector", FOLDER / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert json.dumps(module.build(), indent=2) + "\n" == (FOLDER / "vector.json").read_text(
        encoding="utf-8"
    )
