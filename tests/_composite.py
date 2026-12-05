"""The composite proof builder for refusal tests (see
test-vectors/hybrid-eddsa-mldsa44/composite.py). No SDK builds this proof."""

import importlib.util
from pathlib import Path

_PATH = (
    Path(__file__).resolve().parent.parent
    / "test-vectors"
    / "hybrid-eddsa-mldsa44"
    / "composite.py"
)
_spec = importlib.util.spec_from_file_location("vouch_composite_refusal", _PATH)
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)

COMPOSITE_CRYPTOSUITE = _module.COMPOSITE_CRYPTOSUITE
REFUSAL_REASON = _module.REFUSAL_REASON
build_composite_proof = _module.build_composite_proof
