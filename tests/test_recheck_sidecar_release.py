"""scripts/recheck_sidecar_release.py: a release is accepted only when the
served bytes, SHA256SUMS and the attested digests agree."""

import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "recheck", ROOT / "scripts" / "recheck_sidecar_release.py"
)
recheck = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recheck)


def _release(tmp_path, swap=None, attest_swap=None, missing_from_sums=None):
    assets = tmp_path / "assets"
    attested = tmp_path / "attested"
    assets.mkdir()
    attested.mkdir()
    lines = []
    for name in recheck.ASSETS:
        data = f"binary {name}".encode()
        digest = hashlib.sha256(data).hexdigest()
        if name != missing_from_sums:
            lines.append(f"{digest}  {name}")
        (assets / name).write_bytes(b"swapped" if name == swap else data)
        subject_digest = "0" * 64 if name == attest_swap else digest
        (attested / f"{name}.json").write_text(
            json.dumps(
                [
                    {
                        "verificationResult": {
                            "statement": {
                                "subject": [{"name": name, "digest": {"sha256": subject_digest}}]
                            }
                        }
                    }
                ]
            )
        )
    (assets / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    return str(assets), str(attested)


def test_a_matching_release_passes(tmp_path):
    assets, attested = _release(tmp_path)
    assert recheck.check("9.9.9", assets, attested) == []


def test_a_swapped_binary_fails(tmp_path):
    assets, attested = _release(tmp_path, swap="vouch-sidecar-linux-amd64")
    problems = recheck.check("9.9.9", assets, attested)
    assert any("linux-amd64" in p and "SHA256SUMS" in p for p in problems)
    assert any("linux-amd64" in p and "attested" in p for p in problems)


def test_a_binary_without_its_attested_digest_fails(tmp_path):
    assets, attested = _release(tmp_path, attest_swap="vouch-sidecar-darwin-arm64")
    problems = recheck.check("9.9.9", assets, attested)
    assert problems == [p for p in problems if "darwin-arm64" in p] and problems


def test_a_binary_missing_from_sha256sums_fails(tmp_path):
    assets, attested = _release(tmp_path, missing_from_sums="vouch-sidecar-windows-amd64.exe")
    assert any("not listed" in p for p in recheck.check("9.9.9", assets, attested))
