"""The record beside a picture (``.vouch``) has two signatures, and a check
asks for both."""

import base64
import json
import os
from pathlib import Path

import pytest

pytest.importorskip("PIL.Image")

import vouch  # noqa: E402
from vouch import cli  # noqa: E402
from vouch.crypto import data_integrity_hybrid  # noqa: E402
from vouch.did import web as did_web  # noqa: E402
from vouch.keys import KeyManager  # noqa: E402
from vouch.profiles.media.native import (  # noqa: E402
    ClaimType,
    compute_file_digest,
    generate_keypair,
    sign_image_native,
    signature_payload,
    verify_image_native,
)

VECTORS = Path(__file__).resolve().parents[1] / "test-vectors" / "media"

pytestmark = pytest.mark.post_quantum_default


@pytest.fixture
def picture(tmp_path):
    from PIL import Image

    path = tmp_path / "photo.png"
    Image.new("RGB", (8, 8), (1, 2, 3)).save(str(path))
    return path


def _identity():
    return vouch.AgentIdentity.from_keypair(vouch.generate_identity())


@pytest.fixture
def ana():
    return _identity()


def _signed(picture, who, **options):
    result = sign_image_native(picture, who, who.did, "Ana", **options)
    assert result.success, result.error
    return result


def _sidecar(result, change):
    """Rewrite the record beside the picture."""
    with open(result.sidecar_path, encoding="utf-8") as f:
        record = json.load(f)
    change(record)
    with open(result.sidecar_path, "w", encoding="utf-8") as f:
        json.dump(record, f)


def _key(who):
    return who.signer.public_key_mldsa_multikey()


def test_a_signer_signs_with_both_keys_and_both_are_checked(picture, ana):
    done = _signed(picture, ana)
    assert done.signature.mldsa_signature
    assert verify_image_native(done.output_path, mldsa_public_key=_key(ana)).is_valid
    # The signer itself names both its keys.
    assert verify_image_native(done.output_path, public_key=ana).is_valid
    assert verify_image_native(done.output_path, public_key=ana.signer).is_valid
    assert verify_image_native(done.output_path, require_post_quantum=False).is_valid


def test_no_key_and_another_key_are_refused(picture, ana):
    other = _identity()
    done = _signed(picture, ana)
    missing = verify_image_native(done.output_path)
    assert (missing.is_valid, missing.error) == (False, "mldsa_key_missing")
    wrong = verify_image_native(done.output_path, mldsa_public_key=_key(other))
    assert (wrong.is_valid, wrong.error) == (False, "Signature verification failed")
    # Another signer never stands in for this one.
    assert not verify_image_native(done.output_path, public_key=other).is_valid
    with pytest.raises(ValueError, match="ML-DSA"):
        verify_image_native(done.output_path, mldsa_public_key="z6Mk")
    with pytest.raises(ValueError, match="require_post_quantum"):
        verify_image_native(done.output_path, require_post_quantum=0)


def test_a_second_signature_taken_off_is_refused(picture, ana, caplog):
    done = _signed(picture, ana)
    _sidecar(done, lambda r: r.pop("mldsa_signature"))
    once = verify_image_native(done.output_path, public_key=ana)
    assert (once.is_valid, once.error) == (False, "post_quantum_required")
    assert "use: require_post_quantum=False" in caplog.text
    assert verify_image_native(done.output_path, require_post_quantum=False).is_valid


@pytest.mark.parametrize("bad", ["", "not base64", "AAAA", None, 5])
def test_a_second_signature_that_is_not_one_is_refused(picture, ana, bad):
    done = _signed(picture, ana)
    _sidecar(done, lambda r: r.update(mldsa_signature=bad))
    assert not verify_image_native(done.output_path, public_key=ana).is_valid


def test_another_key_over_the_same_record_is_refused(picture, ana):
    from vouch import _core

    done = _signed(picture, ana)
    _, secret = data_integrity_hybrid.generate_mldsa_keypair()
    forged = _core.mldsa_sign_proof(secret, signature_payload(done.signature))
    forged = base64.b64encode(forged).decode("ascii")
    _sidecar(done, lambda r: r.update(mldsa_signature=forged))
    assert not verify_image_native(done.output_path, public_key=ana).is_valid


def test_a_signature_of_another_record_is_refused(picture, ana, tmp_path):
    first = _signed(picture, ana)
    second = _signed(picture, ana, output_path=tmp_path / "again.png")
    moved = second.signature.mldsa_signature
    _sidecar(first, lambda r: r.update(mldsa_signature=moved))
    assert not verify_image_native(first.output_path, public_key=ana).is_valid


def test_a_bare_key_needs_its_second_key(picture, tmp_path):
    key, did = generate_keypair()
    out = tmp_path / "out.png"
    refused = sign_image_native(picture, key, did, "Ana", output_path=out)
    assert not refused.success
    assert "vouch init --add-post-quantum-key" in refused.error
    assert "post_quantum=False" in refused.error
    assert not out.exists()

    pair = data_integrity_hybrid.generate_mldsa_keypair()
    done = sign_image_native(picture, key, did, "Ana", output_path=out, mldsa_keypair=pair)
    assert done.success, done.error
    assert verify_image_native(out, mldsa_public_key=pair[0]).is_valid

    other = data_integrity_hybrid.generate_mldsa_keypair()
    mixed = sign_image_native(picture, key, did, "Ana", mldsa_keypair=(other[0], pair[1]))
    assert not mixed.success

    once = sign_image_native(picture, key, did, "Ana", output_path=out, post_quantum=False)
    assert once.success and once.signature.mldsa_signature is None
    assert "mldsa_signature" not in once.signature.to_dict()
    assert verify_image_native(out, require_post_quantum=False).is_valid


def test_a_signer_with_one_key_or_another_name_is_refused(picture, ana):
    alone = vouch.generate_identity(post_quantum=False)
    signer = vouch.Signer.from_keypair(alone)
    refused = sign_image_native(picture, signer, alone.did, "Ana")
    assert not refused.success and "vouch init --add-post-quantum-key" in refused.error
    assert sign_image_native(picture, signer, alone.did, "Ana", post_quantum=False).success
    assert not sign_image_native(picture, ana, alone.did, "Ana").success
    assert not sign_image_native(picture, ana, ana.did, "Ana", post_quantum=1).success


def test_a_share_keeps_both_signatures(picture, ana):
    first = _signed(picture, ana)
    shared = _signed(picture, ana, claim_type=ClaimType.SHARED, parent_signature=first.signature)
    assert shared.signature.chain_depth == 1
    assert verify_image_native(shared.output_path, public_key=ana).is_valid


def test_a_did_web_document_gives_both_keys(picture, monkeypatch):
    did = "did:web:photos.example"
    keys = vouch.generate_identity()
    signer = vouch.Signer(
        private_key=keys.private_key_jwk, did=did, mldsa_keypair=keys.mldsa_keypair()
    )
    done = sign_image_native(picture, signer, did, "Ana")
    assert done.success, done.error

    def document(*methods):
        listed = [
            {
                "id": f"{did}#key-{n}",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": key,
            }
            for n, key in enumerate(
                (signer.get_public_key_multikey(), signer.public_key_mldsa_multikey()), 1
            )
        ]
        return did_web.DIDDocument.from_json(
            {
                "id": did,
                "verificationMethod": listed,
                "assertionMethod": [f"{did}#key-{n}" for n in methods],
            }
        )

    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda *a, **k: document(1, 2))
    good = verify_image_native(done.output_path)
    assert good.is_valid, good.error
    assert good.key_source == "did:web"
    # A document that does not list the second key for assertions.
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda *a, **k: document(1))
    assert verify_image_native(done.output_path).error == "mldsa_key_missing"


def test_the_command_signs_and_checks_with_both(picture, tmp_path, monkeypatch, capsys):
    made = KeyManager.__init__

    def use(name):
        folder = str(tmp_path / name / "keys")
        monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=folder: made(self, folder))

    for name in list(os.environ):
        if name.startswith("VOUCH_") and name != "VOUCH_VAULT":
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    use("ana")
    assert cli.main(["init", "--yes"]) == 0
    capsys.readouterr()
    assert cli.main(["media", "sign", str(picture)]) == 0
    said = capsys.readouterr().out
    assert "--mldsa-key did:key:" in said and "vouch whoami --mldsa-key" in said
    signed = str(picture.with_name("photo_signed.png"))
    # One's own record needs no key given.
    assert cli.main(["media", "verify", signed]) == 0
    capsys.readouterr()
    assert cli.main(["whoami", "--mldsa-key"]) == 0
    key = capsys.readouterr().out.strip()
    assert cli.main(["whoami"]) == 0
    did = capsys.readouterr().out.strip()

    use("reader")
    assert cli.main(["media", "verify", signed]) == 1
    assert "mldsa_key_missing" in capsys.readouterr().out
    assert cli.main(["media", "verify", signed, "--mldsa-key", f"{did}={key}"]) == 0
    assert cli.main(["media", "verify", signed, "--mldsa-key", "nonsense"]) == 1

    use("ana")
    assert cli.main(["media", "sign", str(picture), "--no-post-quantum"]) == 0
    assert cli.main(["media", "verify", signed]) == 1
    assert "post_quantum_required" in capsys.readouterr().out
    assert cli.main(["media", "verify", signed, "--no-require-post-quantum"]) == 0


def test_a_throwaway_identity_prints_its_second_key(picture, tmp_path, monkeypatch, capsys):
    made = KeyManager.__init__
    folder = str(tmp_path / "empty")
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=folder: made(self, folder))
    for name in ("VOUCH_KEY", "VOUCH_DID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(picture.parent)
    assert cli.main(["media", "sign", str(picture)]) == 0
    line = next(x for x in capsys.readouterr().out.splitlines() if "vouch media verify" in x)
    # The line works as it is printed.
    assert cli.main(line.split("They run: ")[1].split()[1:]) == 0


def _shared_vector(tmp_path):
    vector = json.loads((VECTORS / "record-two-signatures.json").read_text(encoding="utf-8"))
    path = tmp_path / "shared.png"
    path.write_bytes(base64.b64decode(vector["fileB64"]))
    path.with_name("shared.png.vouch").write_text(vector["record"], encoding="utf-8")
    return vector, path


def test_the_shared_record_with_two_signatures_verifies(tmp_path):
    vector, path = _shared_vector(tmp_path)
    good = verify_image_native(path, mldsa_public_key=vector["mldsaPublicKey"])
    assert good.is_valid, good.error
    assert good.signature.to_json() == vector["record"]


def test_a_record_of_5_0_0_is_read_on_request(tmp_path):
    cases = json.loads((VECTORS / "mt-vec1.json").read_text(encoding="utf-8"))["cases"]
    record = next(c for c in cases if c["name"] == "record verifies")["request"]["record"]
    path = tmp_path / "old.png"
    path.write_bytes(b"vouch test picture")
    path.with_name("old.png.vouch").write_text(record, encoding="utf-8")
    assert verify_image_native(path).error == "post_quantum_required"
    old = verify_image_native(path, require_post_quantum=False)
    assert old.is_valid, old.error


def test_the_core_and_python_read_each_others_records(picture, tmp_path):
    from vouch import _core

    def ask(**request):
        return json.loads(_core.call_secret("media_rules", json.dumps(request)))

    def b64(data):
        return base64.b64encode(data).decode("ascii")

    vector, path = _shared_vector(tmp_path)
    digest = ask_digest(path)
    step = {
        "fn": "recordStep",
        "record": vector["record"],
        "canFetch": False,
        "now": vector["now"],
        "answers": {"digests": {"4": digest}},
    }
    assert ask(**step, mldsaPublicKey=vector["mldsaPublicKey"])["valid"] is True
    assert ask(**step)["reason"] == "mldsa_key_missing"

    keys = vouch.generate_identity()
    signer = vouch.Signer.from_keypair(keys)
    public, secret = keys.mldsa_keypair()
    made = ask(
        fn="recordSign",
        seedB64=b64(signer._raw_priv.private_bytes_raw()),
        mldsaSecretKey=b64(secret),
        mldsaPublicKey=b64(public),
        did=keys.did,
        displayName="Jos\u00e9",
        fileDigest=ask_digest(picture),
        now="2026-12-31T10:00:00Z",
    )
    picture.with_name("photo.png.vouch").write_text(made["record"], encoding="utf-8")
    assert verify_image_native(picture, public_key=signer).is_valid


def ask_digest(path):
    with open(path, "rb") as f:
        return compute_file_digest(f)
