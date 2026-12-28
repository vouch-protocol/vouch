"""The Multikey key file: the one key format, the converter that writes it
once from an older key, and the keyring entry that holds the same text."""

import json
import sys
import types

import pytest

from vouch import cli
from vouch.keys import keyfile
from vouch.crypto import multikey
from vouch.keys import KeyManager, generate_identity
from vouch.keys.store import KeyringKeyStore
from vouch.signer import Signer

import _go_sidecar  # noqa: E402

DID = "did:web:agent.example.com"
INTENT = {"action": "read", "target": "reports", "resource": "https://api.example.com/r/1"}


def _pq_available():
    try:
        import pqcrypto.sign.ml_dsa_44  # noqa: F401

        return True
    except ImportError:
        return False


@pytest.mark.parametrize("post_quantum", [False, True])
def test_round_trip(post_quantum):
    if post_quantum and not _pq_available():
        pytest.skip("pqcrypto not installed")
    pair = generate_identity("agent.example.com", post_quantum=post_quantum)
    keys = keyfile.from_key_pair(pair)
    text = keyfile.dumps(keys)
    doc = json.loads(text)
    assert doc["id"] == DID
    assert [m["id"] for m in doc["verificationMethod"]] == (
        [f"{DID}#key-1", f"{DID}#key-2"] if post_quantum else [f"{DID}#key-1"]
    )
    assert doc["verificationMethod"][0]["secretKeyMultibase"].startswith("z3u2")
    back = keyfile.loads(text)
    assert back.did == DID and back.ed25519_seed == keys.ed25519_seed
    assert back.mldsa44 == pair.mldsa44_keypair()
    # The KeyPair it gives signs as the same identity.
    again = keyfile.to_key_pair(back)
    assert again.private_key_jwk == pair.private_key_jwk
    assert Signer.from_keypair(again).sign(intent=INTENT)["issuer"] == DID


def _doc(edit):
    doc = json.loads(keyfile.dumps(keyfile.from_key_pair(generate_identity("agent.example.com"))))
    edit(doc, doc["verificationMethod"])
    return json.dumps(doc)


OTHER = generate_identity("other.example.com")


@pytest.mark.parametrize(
    "text, reason",
    [
        (_doc(lambda d, m: d.pop("id")), '"id" is a DID'),
        (_doc(lambda d, m: d.update(id="agent")), '"id" is a DID'),
        (_doc(lambda d, m: d.update(private_key="x")), "unknown member"),
        (_doc(lambda d, m: m[0].update(type="JsonWebKey")), '"Multikey"'),
        (_doc(lambda d, m: m[0].update(controller="did:web:x")), "controller"),
        (_doc(lambda d, m: m[0].update(id=f"{DID}#key-9")), "#key-1"),
        (_doc(lambda d, m: m[0].update(d="x")), "unknown member"),
        (_doc(lambda d, m: m.append(dict(m[0]))), "two Ed25519"),
        (
            _doc(
                lambda d, m: m[0].update(
                    publicKeyMultibase=json.loads(keyfile.dumps(keyfile.from_key_pair(OTHER)))[
                        "verificationMethod"
                    ][0]["publicKeyMultibase"]
                )
            ),
            "does not match",
        ),
        (
            _doc(lambda d, m: m[0].update(secretKeyMultibase=m[0]["publicKeyMultibase"])),
            "public key",
        ),
        (_doc(lambda d, m: m[0].update(secretKeyMultibase="zzz")), "base58btc|unknown key type"),
        (json.dumps({"id": DID, "verificationMethod": []}), "list of Multikey"),
        ('{"id": "%s", "verificationMethod": [], "id": "x"}' % DID, "not valid JSON"),
        ("[]", "JSON object"),
    ],
    # The documents hold keys made new in each process. Test names must not:
    # parallel test workers have to collect the same names.
    ids=lambda value: "document" if value.startswith(("{", "[")) else None,
)
def test_bad_key_files_are_refused(text, reason):
    with pytest.raises(keyfile.KeyFileError, match=reason):
        keyfile.loads(text)


def test_a_long_or_odd_did_is_not_repeated_in_an_error():
    odd = "did:web:a.example\x1b[2J\u202e" + "SECRET-PASTED-HERE" * 200

    def rename(doc, methods, slot="key-2"):
        doc["id"] = odd
        for method in methods:
            method["controller"] = odd
        methods[0]["id"] = f"{odd}#{slot}"

    with pytest.raises(keyfile.KeyFileError) as refused:
        keyfile.loads(_doc(rename))
    said = str(refused.value)
    assert said.endswith("the Ed25519 key's id must be the key file's DID with #key-1 after it")
    assert "SECRET" not in said and "\x1b" not in said

    def controller(doc, methods):
        rename(doc, methods, "key-1")
        methods[0]["controller"] = "did:web:b.example"

    with pytest.raises(keyfile.KeyFileError) as refused:
        keyfile.loads(_doc(controller))
    assert str(refused.value).endswith("its controller is not the key file's DID")


def test_older_formats_are_refused_with_the_converter_named():
    pair = generate_identity("agent.example.com")
    identity = {"id": DID, "public_key": pair.public_key_jwk, "private_key": pair.private_key_jwk}
    for text in (pair.private_key_jwk, json.dumps(identity)):
        with pytest.raises(keyfile.KeyFileError, match="vouch keys convert"):
            keyfile.loads(text)


def test_secret_codecs():
    seed = bytes(range(32))
    value = keyfile.encode_secret("Ed25519", seed)
    assert keyfile.decode_secret(value) == ("Ed25519", seed)
    with pytest.raises(keyfile.KeyFileError):
        keyfile.encode_secret("Ed25519", seed[:31])
    with pytest.raises(keyfile.KeyFileError, match="32 bytes"):
        keyfile.decode_secret("z" + multikey._b58encode(multikey.ED25519_PRIV_PREFIX + seed[:31]))
    with pytest.raises(keyfile.KeyFileError, match="z-prefix"):
        keyfile.decode_secret("m" + value[1:])
    # "u" (base64url) is the spelling of an SLH-DSA secret key only: an
    # Ed25519 key under it is refused.
    with pytest.raises(keyfile.KeyFileError):
        keyfile.decode_secret("u" + value[1:])


def test_pem_from_the_old_signing_daemon():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    keys = keyfile.from_pem(pem)
    assert keys.did.startswith("did:key:z6Mk")
    assert keyfile.from_pem(pem, DID).did == DID


# ---------------------------------------------------------------------------
# vouch keys convert
# ---------------------------------------------------------------------------


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    folder = tmp_path / "keys"
    folder.mkdir()
    orig = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(folder): orig(self, str(folder))
    )
    for name in ("VOUCH_KEY_PASSPHRASE", "VOUCH_KEY_PASSWORD", "VOUCH_KEY", "VOUCH_KEYSTORE"):
        monkeypatch.delenv(name, raising=False)
    return folder


def test_convert_an_identity_file_and_a_bare_jwk(keystore, tmp_path, capsys):
    pair = generate_identity("agent.example.com")
    KeyManager().save_identity(pair, password="pw")
    out = tmp_path / "key.json"
    # A locked file needs its passphrase.
    assert cli.main(["keys", "convert", KeyManager()._get_filename(DID), "--out", str(out)]) == 1
    assert not out.exists()
    import os

    os.environ["VOUCH_KEY_PASSPHRASE"] = "pw"
    try:
        assert (
            cli.main(["keys", "convert", KeyManager()._get_filename(DID), "--out", str(out)]) == 0
        )
    finally:
        del os.environ["VOUCH_KEY_PASSPHRASE"]
    assert keyfile.load(str(out)).ed25519_seed == keyfile.from_key_pair(pair).ed25519_seed
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    said = capsys.readouterr().out
    assert "vouch sidecar --key" in said
    # The identity had a passphrase, and the key file has none: that is said.
    assert "The new file has no passphrase: anyone who can read it can sign as" in said
    assert '"secretKeyMultibase"' in out.read_text()
    # Never overwrites.
    assert cli.main(["keys", "convert", "--from-keystore", DID, "--out", str(out)]) == 1
    # A bare JWK needs its DID.
    jwk = tmp_path / "agent.jwk"
    jwk.write_text(pair.private_key_jwk)
    jwk.chmod(0o600)  # a private key file is the owner's alone
    assert cli.main(["keys", "convert", str(jwk), "--out", str(tmp_path / "k2.json")]) == 1
    assert (
        cli.main(["keys", "convert", str(jwk), "--did", DID, "--out", str(tmp_path / "k2.json")])
        == 0
    )
    assert keyfile.load(str(tmp_path / "k2.json")).did == DID
    assert "no passphrase" not in capsys.readouterr().out  # it had none to lose
    # A passphrase given for an identity that has none: it may have been replaced.
    KeyManager().save_identity(generate_identity("open.example.com"))
    os.environ["VOUCH_KEY_PASSPHRASE"] = "pw"
    try:
        convert = ["keys", "convert", "--from-keystore", "did:web:open.example.com"]
        assert cli.main(convert + ["--out", str(tmp_path / "k4.json")]) == 1
    finally:
        del os.environ["VOUCH_KEY_PASSPHRASE"]
    assert "not locked" in capsys.readouterr().err
    assert not (tmp_path / "k4.json").exists()
    # A DID that contradicts the identity file is refused.
    assert (
        cli.main(
            [
                "keys",
                "convert",
                "--from-keystore",
                DID,
                "--did",
                "did:web:x",
                "--out",
                str(tmp_path / "k3"),
            ]
        )
        == 1
    )


class FakeKeyring(types.ModuleType):
    def __init__(self):
        super().__init__("keyring")
        self.store = {}

    def get_password(self, service, account):
        return self.store.get((service, account))

    def set_password(self, service, account, value):
        self.store[(service, account)] = value

    def delete_password(self, service, account):
        self.store.pop((service, account), None)


@pytest.fixture
def fake_keyring(monkeypatch):
    fake = FakeKeyring()
    monkeypatch.setitem(sys.modules, "keyring", fake)
    return fake


def test_keyring_store_saves_the_key_file(fake_keyring):
    pair = generate_identity("agent.example.com")
    store = KeyringKeyStore()
    store.save(pair)
    saved = fake_keyring.store[("vouch-protocol", DID)]
    assert keyfile.loads(saved).did == DID
    assert store.load(DID).private_key_jwk == pair.private_key_jwk
    assert store.list() == [DID]
    # An entry for one DID that holds another identity's key is refused.
    fake_keyring.store[("vouch-protocol", "did:web:swap.example.com")] = saved
    with pytest.raises(keyfile.KeyFileError, match="holds the key of"):
        store.load("did:web:swap.example.com")
    # So is an entry an older release saved (JWK text).
    fake_keyring.store[("vouch-protocol", "did:web:old.example.com")] = json.dumps(
        {
            "did": "did:web:old.example.com",
            "private_key_jwk": pair.private_key_jwk,
            "public_key_jwk": pair.public_key_jwk,
        }
    )
    with pytest.raises(keyfile.KeyFileError):
        store.load("did:web:old.example.com")


def test_convert_keyring_entries(fake_keyring, keystore, capsys):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    # The old signing daemon's PEM key becomes a key file under its did:key.
    pem = (
        Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )
    fake_keyring.store[("vouch-protocol", "private_key")] = pem
    assert cli.main(["keys", "convert", "--from-bridge-keyring", "--to-keyring"]) == 0
    did_key = keyfile.from_pem(pem).did
    assert keyfile.loads(fake_keyring.store[("vouch-protocol", did_key)]).did == did_key
    assert f"--key keyring:{did_key}" in capsys.readouterr().out
    # Once there, it is not written over.
    assert cli.main(["keys", "convert", "--from-bridge-keyring", "--to-keyring"]) == 1

    # An entry an older release saved is rewritten in place.
    pair = generate_identity("agent.example.com")
    fake_keyring.store[("vouch-protocol", DID)] = json.dumps(
        {"did": DID, "private_key_jwk": pair.private_key_jwk, "public_key_jwk": pair.public_key_jwk}
    )
    assert cli.main(["keys", "convert", "--from-keyring", DID, "--to-keyring"]) == 0
    assert KeyringKeyStore().load(DID).private_key_jwk == pair.private_key_jwk


def test_convert_needs_the_keyring_package_for_the_keyring(monkeypatch, keystore, tmp_path, capsys):
    monkeypatch.setitem(sys.modules, "keyring", None)
    assert cli.main(["keys", "convert", "--from-bridge-keyring", "--out", str(tmp_path / "k")]) == 1
    assert "pip install keyring" in capsys.readouterr().err


def test_the_go_sidecar_reads_the_key_file_python_writes(tmp_path):
    """Interop: the key file Python writes is the one the Go sidecar's --key
    reads, and it signs as the same identity."""
    pair = generate_identity("agent.example.com", post_quantum=_pq_available())
    path = tmp_path / "key.json"
    keyfile.save(str(path), keyfile.from_key_pair(pair))
    policy = {"signing": {"hybrid": _pq_available()}}
    with _go_sidecar.running(["--key", str(path)], str(tmp_path), policy=policy) as url:
        health = _go_sidecar.get(url, "/health")
        status, credential = _go_sidecar.post(url, "/sign", {"intent": INTENT})
    assert health["did"] == DID and health["key"] == "key file"
    assert status == 200
    import vouch

    if _pq_available():
        ok = vouch.Verifier.verify(
            credential,
            public_key=pair.public_key_jwk,
            mldsa44_public_key=pair.key_for("ML-DSA-44").public_key,
        )[0]
    else:
        ok = vouch.Verifier.verify(credential, public_key=pair.public_key_jwk)[0]
    assert ok
