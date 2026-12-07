"""
Cloud key signing (vouch.keys.kms).

The AWS and Google clients are replaced by stand-ins that hold a local Ed25519
key and answer with the same shapes the real services return (checked against
boto3's KMS service model and google-cloud-kms's types). The provider code
under test is the same that talks to the real services.
"""

import asyncio
import base64
import json
import sys
import types

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import Verifier
from vouch.verifier import verify
from vouch.keys import KeyManager, generate_identity
from vouch.keys.kms import (
    AWSKMSProvider,
    AzureKeyVaultProvider,
    GCPKMSProvider,
    KMSError,
    RotatingKeyProvider,
    provider_for,
)


def _der(public) -> bytes:
    return public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _pem(public) -> str:
    return public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


@pytest.fixture(autouse=True)
def fake_botocore(monkeypatch):
    """botocore's Config, recorded, for tests that stand in for boto3."""

    class Config:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    config_module = types.SimpleNamespace(Config=Config)
    monkeypatch.setitem(sys.modules, "botocore", types.SimpleNamespace(config=config_module))
    monkeypatch.setitem(sys.modules, "botocore.config", config_module)


class FakeAWS:
    """Answers get_public_key and sign like boto3's KMS client."""

    def __init__(self, key=None, key_spec="ECC_NIST_EDWARDS25519", tamper=False, other=None):
        self.key = key or Ed25519PrivateKey.generate()
        self.key_spec = key_spec
        self.tamper = tamper
        self.other = other
        self.calls = []

    ARN = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

    def get_public_key(self, KeyId):
        self.calls.append(("get_public_key", KeyId))
        algorithms = ["ED25519_SHA_512", "ED25519_PH_SHA_512"]
        if self.key_spec != "ECC_NIST_EDWARDS25519":
            algorithms = ["ECDSA_SHA_256"]
            public = generate_private_key(SECP256R1()).public_key()
        else:
            public = self.key.public_key()
        return {
            "KeyId": self.ARN,
            "KeySpec": self.key_spec,
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": algorithms,
            "PublicKey": _der(public),
        }

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        self.calls.append(("sign", KeyId, MessageType, SigningAlgorithm))
        assert MessageType == "RAW" and SigningAlgorithm == "ED25519_SHA_512"
        signer = self.other or self.key
        signature = bytearray(signer.sign(Message))
        if self.tamper:
            signature[0] ^= 1
        return {"KeyId": KeyId, "Signature": bytes(signature), "SigningAlgorithm": SigningAlgorithm}


class FakeGCP:
    """Answers get_public_key and asymmetric_sign like KeyManagementServiceClient."""

    def __init__(self, algorithm="EC_SIGN_ED25519"):
        self.key = Ed25519PrivateKey.generate()
        self.algorithm = algorithm
        self.requests = []

    def get_public_key(self, request, retry="default", timeout=None):
        assert timeout and retry is None, "every call is bounded, with no hidden retries"
        self.requests.append(request)
        return types.SimpleNamespace(
            pem=_pem(self.key.public_key()),
            algorithm=types.SimpleNamespace(name=self.algorithm),
        )

    def asymmetric_sign(self, request, retry="default", timeout=None):
        assert timeout and retry is None, "every call is bounded, with no hidden retries"
        self.requests.append(request)
        assert set(request) == {"name", "data"}, "Ed25519 signs the raw data, never a digest"
        return types.SimpleNamespace(signature=self.key.sign(request["data"]))


GCP_KEY = "projects/p/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1"


def _run(coroutine):
    """Run a coroutine on a loop of its own. asyncio.run leaves no current
    loop behind on Python 3.9, which later tests that make asyncio objects
    outside a loop then miss."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coroutine)
    finally:
        loop.close()


def _public_jwk(private) -> str:
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return json.dumps(
        {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()}
    )


# ---------------------------------------------------------------------------
# AWS
# ---------------------------------------------------------------------------


def test_aws_key_signs_a_credential_that_verifies():
    fake = FakeAWS()
    provider = AWSKMSProvider(key_id="alias/agent", did="did:web:agent.example", client=fake)
    credential = provider.signer().sign(action="read", target="api", resource="https://x/y")
    ok, passport = Verifier.verify(credential, public_key=_public_jwk(fake.key))
    assert ok and passport.issuer == "did:web:agent.example"
    # Signing names the key ARN the service reported, so moving the alias
    # later cannot swap the key behind the published public key.
    assert ("sign", FakeAWS.ARN, "RAW", "ED25519_SHA_512") in fake.calls


def test_aws_public_key_is_fetched_once():
    fake = FakeAWS()
    provider = AWSKMSProvider(key_id="k", client=fake)
    provider.sign_bytes(b"one")
    provider.sign_bytes(b"two")
    assert [c[0] for c in fake.calls].count("get_public_key") == 1


def test_aws_key_that_is_not_ed25519_is_refused():
    provider = AWSKMSProvider(key_id="k", client=FakeAWS(key_spec="ECC_NIST_P256"))
    with pytest.raises(KMSError, match="ECC_NIST_EDWARDS25519"):
        provider.signer()


def test_aws_signature_that_does_not_verify_is_refused():
    provider = AWSKMSProvider(key_id="k", client=FakeAWS(tamper=True))
    with pytest.raises(KMSError, match="does not verify"):
        provider.sign_bytes(b"payload")


def test_aws_signature_from_another_key_is_refused():
    provider = AWSKMSProvider(key_id="k", client=FakeAWS(other=Ed25519PrivateKey.generate()))
    with pytest.raises(KMSError):
        provider.signer().sign(action="read", target="t", resource="https://x/y")


def test_cloud_key_without_a_did_signs_as_its_did_key():
    fake = FakeAWS()
    provider = AWSKMSProvider(key_id="k", client=fake)
    did = provider.get_did()
    assert did.startswith("did:key:z6Mk")
    credential = provider.signer().sign(action="read", target="t", resource="https://x/y")
    # The module-level verify resolves the named did:key and checks the proof.
    ok, _ = verify(credential, trusted_roots=[did])
    assert ok
    credential["proof"]["proofValue"] = "z" + "1" * 80
    assert not verify(credential)[0]


def test_async_methods():
    fake = FakeAWS()
    provider = AWSKMSProvider(key_id="k", client=fake)
    signature = _run(provider.sign(b"msg"))
    fake.key.public_key().verify(signature, b"msg")
    assert json.loads(_run(provider.get_public_key()))["crv"] == "Ed25519"


def test_aws_without_boto3_says_how_to_install(monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(ImportError, match=r"vouch-protocol\[aws\]"):
        AWSKMSProvider(key_id="k").public_key_bytes()


def test_aws_client_is_made_from_boto3(monkeypatch):
    fake = FakeAWS()
    made = {}

    def client(name, **kwargs):
        made.update(name=name, **kwargs)
        return fake

    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=client))
    provider = RotatingKeyProvider(backend="aws-kms", key_id="alias/agent", region="eu-west-1")
    credential = provider.get_signer().sign(action="read", target="t", resource="https://x/y")
    assert made["name"] == "kms" and made["region_name"] == "eu-west-1"
    assert Verifier.verify(credential, public_key=_public_jwk(fake.key))[0]
    assert provider.key_count == 1 and provider.active_key_id == "alias/agent"
    with pytest.raises(ValueError, match="get_signer"):
        provider.get_active_key()


# ---------------------------------------------------------------------------
# Google
# ---------------------------------------------------------------------------


def test_gcp_key_signs_the_raw_data():
    fake = FakeGCP()
    provider = GCPKMSProvider(key_name=GCP_KEY, did="did:web:agent.example", client=fake)
    credential = provider.signer().sign(action="read", target="api", resource="https://x/y")
    assert Verifier.verify(credential, public_key=_public_jwk(fake.key))[0]
    assert any("data" in r for r in fake.requests)


def test_gcp_key_that_is_not_ed25519_is_refused():
    provider = GCPKMSProvider(key_name=GCP_KEY, client=FakeGCP(algorithm="EC_SIGN_P256_SHA256"))
    with pytest.raises(KMSError, match="EC_SIGN_ED25519"):
        provider.public_key_bytes()


def test_gcp_needs_a_key_version():
    with pytest.raises(ValueError, match="cryptoKeyVersions"):
        GCPKMSProvider(key_name="projects/p/locations/global/keyRings/r/cryptoKeys/agent")


# ---------------------------------------------------------------------------
# Azure and backend names
# ---------------------------------------------------------------------------


def test_azure_is_refused_with_the_alternatives():
    with pytest.raises(KMSError, match="AWS KMS or Google Cloud KMS"):
        AzureKeyVaultProvider(vault_url="https://v.vault.azure.net/", key_name="k", did="d")
    with pytest.raises(KMSError):
        RotatingKeyProvider(backend="azure-kv", key_id="https://v.vault.azure.net/keys/k/1")


def test_unknown_backend_is_refused():
    with pytest.raises(ValueError, match="unknown key backend"):
        provider_for("hashicorp", "k")
    with pytest.raises(ValueError, match="needs a key_id"):
        RotatingKeyProvider(backend="aws-kms")


# ---------------------------------------------------------------------------
# Local identity file
# ---------------------------------------------------------------------------


def test_local_file_backend_opens_a_locked_identity(tmp_path):
    keys = generate_identity("agent.example")
    km = KeyManager(str(tmp_path))
    km.create_identity(keys, password="pw")
    path = km._get_filename(keys.did)
    provider = RotatingKeyProvider(backend="local-file", key_id=path, passphrase="pw")
    credential = provider.get_signer().sign(action="read", target="t", resource="https://x/y")
    ok, passport = Verifier.verify(credential, public_key=keys.public_key_jwk)
    assert ok and passport.issuer == keys.did
    with pytest.raises(ValueError):
        RotatingKeyProvider(backend="local-file", key_id=path, passphrase="wrong")
    with pytest.raises(ValueError):
        RotatingKeyProvider(backend="local-file", key_id=path)
    with pytest.raises(ValueError, match="is for"):
        RotatingKeyProvider(
            backend="local-file", key_id=path, passphrase="pw", did="did:web:other.example"
        )


def test_local_file_backend_reads_a_bare_jwk(tmp_path):
    keys = generate_identity()
    path = tmp_path / "agent.jwk"
    path.write_text(keys.private_key_jwk)
    path.chmod(0o600)
    provider = RotatingKeyProvider(backend="local-file", key_id=str(path))
    credential = provider.get_signer().sign(action="read", target="t", resource="https://x/y")
    ok, passport = verify(credential, trusted_roots=[credential["issuer"]])
    assert ok and passport.issuer.startswith("did:key:")


def test_local_file_with_mismatched_public_key_is_refused(tmp_path):
    keys = generate_identity()
    other = json.loads(generate_identity().public_key_jwk)["x"]
    data = json.loads(keys.private_key_jwk)
    data["x"] = other
    path = tmp_path / "agent.jwk"
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    with pytest.raises(ValueError, match="does not match"):
        RotatingKeyProvider(backend="local-file", key_id=str(path))


def test_keys_and_backend_together_are_refused():
    from vouch.keys.kms import KeyConfig

    keys = generate_identity("a.example")
    with pytest.raises(ValueError, match="not both"):
        RotatingKeyProvider(
            [KeyConfig(private_key_jwk=keys.private_key_jwk, did=keys.did)],
            backend="aws-kms",
            key_id="k",
        )


def test_did_key_of_another_key_is_refused():
    other = AWSKMSProvider(key_id="k", client=FakeAWS()).get_did()
    provider = AWSKMSProvider(key_id="k", did=other, client=FakeAWS())
    with pytest.raises(KMSError, match="different key"):
        provider.signer()


def test_region_comes_from_a_key_arn(monkeypatch):
    made = {}
    monkeypatch.setitem(
        sys.modules,
        "boto3",
        types.SimpleNamespace(client=lambda name, **kw: made.update(kw) or FakeAWS()),
    )
    AWSKMSProvider(key_id=FakeAWS.ARN).public_key_bytes()
    assert made["region_name"] == "eu-west-1"
    assert made["config"].read_timeout == 10


def test_backend_that_returns_no_signature_gives_no_credential():
    from vouch.signer import Signer

    keys = generate_identity("a.example")
    for bad in (None, b"", b"\x00" * 63):
        signer = Signer.from_backend(
            did=keys.did, public_key=keys.public_key_jwk, sign=lambda m, bad=bad: bad
        )
        with pytest.raises(ValueError, match="no valid Ed25519 signature"):
            signer.sign(action="read", target="t", resource="https://x/y")


def test_provider_written_against_the_old_interface_still_constructs():
    from vouch.keys.kms import CloudKMSProvider

    class OldStyle(CloudKMSProvider):
        async def sign(self, payload):
            return b"s"

        async def get_public_key(self):
            return "{}"

        def get_did(self):
            return "did:web:old.example"

    assert _run(OldStyle().sign(b"x")) == b"s"


def test_private_jwk_without_x_is_read(tmp_path):
    keys = generate_identity()
    data = json.loads(keys.private_key_jwk)
    data.pop("x")
    path = tmp_path / "agent.jwk"
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    provider = RotatingKeyProvider(backend="local-file", key_id=str(path))
    credential = provider.get_signer().sign(action="r", target="t", resource="https://x/y")
    assert verify(credential, trusted_roots=[credential["issuer"]])[0]
    path.write_text(json.dumps({**data, "d": "AAAA"}))
    path.chmod(0o600)
    with pytest.raises(ValueError, match="32-byte"):
        RotatingKeyProvider(backend="local-file", key_id=str(path))
    other = json.loads(generate_identity().public_key_jwk)["x"]
    path.write_text(keys.private_key_jwk)
    path.chmod(0o600)
    with pytest.raises(ValueError, match="different key"):
        RotatingKeyProvider(
            backend="local-file",
            key_id=str(path),
            did="did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        )
    del other


def test_a_stalled_key_service_is_given_up_on(monkeypatch):
    import time

    import vouch.keys.kms as kms

    monkeypatch.setattr(kms, "_CLOUD_TIMEOUT_SECONDS", 0.5)
    fake = FakeAWS()
    provider = AWSKMSProvider(key_id="k", client=fake)
    provider.public_key_bytes()

    def stall(**kwargs):
        time.sleep(3)

    fake.sign = stall
    started = time.monotonic()
    with pytest.raises(KMSError, match="did not answer"):
        provider.sign_bytes(b"x")
    assert time.monotonic() - started < 2


def test_aws_client_makes_one_attempt(monkeypatch):
    made = {}
    monkeypatch.setitem(
        sys.modules,
        "boto3",
        types.SimpleNamespace(client=lambda name, **kw: made.update(kw) or FakeAWS()),
    )
    AWSKMSProvider(key_id=FakeAWS.ARN).public_key_bytes()
    assert made["config"].retries == {"total_max_attempts": 1}


# ---------------------------------------------------------------------------
# The worker threads: many callers at once, forks, and exit
# ---------------------------------------------------------------------------


class SlowAWS(FakeAWS):
    """A FakeAWS whose answers take a little while, so callers overlap."""

    def __init__(self, delay=0.2, sign_delay=None, **kwargs):
        super().__init__(**kwargs)
        self.delay = delay
        self.sign_delay = delay / 4 if sign_delay is None else sign_delay

    def get_public_key(self, KeyId):
        import time

        time.sleep(self.delay)
        return super().get_public_key(KeyId)

    def sign(self, **kwargs):
        import time

        time.sleep(self.sign_delay)
        return super().sign(**kwargs)


@pytest.mark.parametrize("callers", [16, 32])
def test_many_first_signs_at_once_all_succeed(monkeypatch, callers):
    import threading
    import time

    import vouch.keys.kms as kms

    monkeypatch.setattr(kms, "_CLOUD_TIMEOUT_SECONDS", 5)
    fake = SlowAWS()
    provider = AWSKMSProvider(key_id="alias/agent", client=fake)
    start = threading.Barrier(callers)
    results, errors = [], []

    def first_sign(n):
        start.wait()
        try:
            results.append((n, provider.sign_bytes(b"message %d" % n)))
        except Exception as e:  # noqa: BLE001 - recorded for the assertion
            errors.append(e)

    threads = [threading.Thread(target=first_sign, args=(n,)) for n in range(callers)]
    began = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert errors == [] and len(results) == callers
    for n, signature in results:
        fake.key.public_key().verify(signature, b"message %d" % n)
    # The callers shared one public key fetch, and no one waited for a timeout.
    assert [c[0] for c in fake.calls].count("get_public_key") == 1
    assert time.monotonic() - began < 4
    assert all(c[1] == FakeAWS.ARN for c in fake.calls if c[0] == "sign")


def test_a_failed_public_key_fetch_is_tried_again():
    fake = FakeAWS()
    provider = AWSKMSProvider(key_id="k", client=fake)
    answer = fake.get_public_key
    fake.get_public_key = lambda KeyId: (_ for _ in ()).throw(RuntimeError("throttled"))
    with pytest.raises(RuntimeError, match="throttled"):
        provider.sign_bytes(b"x")
    fake.get_public_key = answer
    fake.key.public_key().verify(provider.sign_bytes(b"x"), b"x")


def test_first_sign_stays_within_one_deadline(monkeypatch):
    import time

    import vouch.keys.kms as kms

    monkeypatch.setattr(kms, "_CLOUD_TIMEOUT_SECONDS", 1)
    # Each call alone answers in time; the two together do not.
    fake = SlowAWS(delay=0.7, sign_delay=0.7)
    provider = AWSKMSProvider(key_id="k", client=fake)
    began = time.monotonic()
    with pytest.raises(KMSError, match="did not answer"):
        provider.sign_bytes(b"x")
    assert time.monotonic() - began < 1.35


def test_clients_are_made_one_at_a_time(monkeypatch):
    import threading
    import time

    inside = {"now": 0, "most": 0}
    lock = threading.Lock()

    def client(name, **kwargs):
        with lock:
            inside["now"] += 1
            inside["most"] = max(inside["most"], inside["now"])
        time.sleep(0.05)
        with lock:
            inside["now"] -= 1
        return FakeAWS()

    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=client))
    providers = [AWSKMSProvider(key_id="alias/agent", region="eu-west-1") for _ in range(8)]
    threads = [threading.Thread(target=p.public_key_bytes) for p in providers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert inside["most"] == 1
    assert all(p._public_raw is not None for p in providers)


def _run_script(script, timeout=60):
    import os
    import subprocess
    import time

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {**os.environ, "PYTHONPATH": root + os.pathsep + os.environ.get("PYTHONPATH", "")}
    began = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return done, time.monotonic() - began


@pytest.mark.skipif(not hasattr(__import__("os"), "fork"), reason="needs fork")
def test_a_forked_child_signs_on_its_first_try():
    script = """
import os, sys, warnings
warnings.simplefilter("ignore")
import vouch.keys.kms as kms
from tests.test_kms import FakeAWS
from vouch.keys.kms import AWSKMSProvider
kms._CLOUD_TIMEOUT_SECONDS = 3
used = AWSKMSProvider(key_id="k", client=FakeAWS())
used.sign_bytes(b"parent")          # the parent's workers now exist
fresh = AWSKMSProvider(key_id="k", client=FakeAWS())
made = []
import types
service = FakeAWS()  # one key in the service, whichever client asks
sys.modules["boto3"] = types.SimpleNamespace(
    client=lambda name, **kw: made.append(os.getpid()) or service)
sys.modules["botocore"] = types.SimpleNamespace(
    config=types.SimpleNamespace(Config=lambda **kw: kw))
sys.modules["botocore.config"] = sys.modules["botocore"].config
own = AWSKMSProvider(key_id="k", region="eu-west-1")
own.public_key_bytes()              # a client made in the parent
pid = os.fork()
if pid == 0:
    try:
        fresh.sign_bytes(b"child")
        used.sign_bytes(b"child")
        own.sign_bytes(b"child")
        # The client made in the parent is made again here; a given one is kept.
        code = 0 if made.count(os.getpid()) == 1 else 3
    except Exception as e:
        print(type(e).__name__, e)
        code = 2
    sys.stdout.flush()
    os._exit(code)
_, status = os.waitpid(pid, 0)
print("child", os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else status >> 8)
"""
    done, _ = _run_script(script)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip().endswith("child 0"), done.stdout + done.stderr


def test_a_stuck_key_service_does_not_hold_up_exit():
    script = """
import time
import vouch.keys.kms as kms
from tests.test_kms import FakeAWS
from vouch.keys.kms import AWSKMSProvider, KMSError
kms._CLOUD_TIMEOUT_SECONDS = 0.5
fake = FakeAWS()
provider = AWSKMSProvider(key_id="k", client=fake)
provider.public_key_bytes()
fake.sign = lambda **kw: time.sleep(60)
try:
    provider.sign_bytes(b"x")
except KMSError:
    print("gave up")
"""
    done, took = _run_script(script)
    assert done.returncode == 0 and "gave up" in done.stdout, done.stderr
    assert took < 20


# ---------------------------------------------------------------------------
# The AWS region
# ---------------------------------------------------------------------------


def _capturing_boto3(monkeypatch):
    made = {}
    monkeypatch.setitem(
        sys.modules,
        "boto3",
        types.SimpleNamespace(client=lambda name, **kw: made.update(kw) or FakeAWS()),
    )
    return made


def test_region_comes_from_aws_region(monkeypatch):
    made = _capturing_boto3(monkeypatch)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.setenv("AWS_REGION", "ap-south-1")
    AWSKMSProvider(key_id="alias/agent").public_key_bytes()
    assert made["region_name"] == "ap-south-1"


def test_region_given_or_in_the_arn_wins_over_aws_region(monkeypatch):
    made = _capturing_boto3(monkeypatch)
    monkeypatch.setenv("AWS_REGION", "ap-south-1")
    AWSKMSProvider(key_id="alias/agent", region="us-east-2").public_key_bytes()
    assert made["region_name"] == "us-east-2"
    AWSKMSProvider(key_id=FakeAWS.ARN).public_key_bytes()
    assert made["region_name"] == "eu-west-1"


def test_no_region_anywhere_is_left_to_botocore(monkeypatch):
    made = _capturing_boto3(monkeypatch)
    monkeypatch.delenv("AWS_REGION", raising=False)
    AWSKMSProvider(key_id="alias/agent").public_key_bytes()
    assert made["region_name"] is None


def test_one_caller_giving_up_does_not_stop_a_shared_fetch(monkeypatch):
    import threading
    import time

    import vouch.keys.kms as kms

    monkeypatch.setattr(kms, "_CLOUD_TIMEOUT_SECONDS", 1)
    release = threading.Event()
    key = Ed25519PrivateKey.generate()

    class Stuck(kms.CloudKMSProvider):
        def __init__(self):
            self._public_raw = kms._ed25519_raw(key.public_key())

        def _sign_remote(self, payload):
            release.wait(30)
            return key.sign(payload)

    class Fresh(kms.CloudKMSProvider):
        def __init__(self):
            self._public_raw = None

        def _fetch_public_key(self):
            return key.public_key()

    stuck = Stuck()
    blockers = []
    for _ in range(kms._CLOUD_WORKER_COUNT):  # every worker busy
        thread = threading.Thread(target=lambda: pytest.raises(KMSError, stuck.sign_bytes, b"x"))
        thread.start()
        blockers.append(thread)
    try:
        time.sleep(0.2)
        fresh = Fresh()
        results = {}

        def call(name, delay, fn):
            time.sleep(delay)
            try:
                fn()
                results[name] = "ok"
            except BaseException as e:  # noqa: BLE001 - recorded for the assertion
                results[name] = type(e)

        first = threading.Thread(target=call, args=("first", 0, lambda: fresh.sign_bytes(b"m")))
        second = threading.Thread(target=call, args=("second", 0.6, fresh.public_key_bytes))
        first.start()
        second.start()
        # The workers free up after the first caller gave up (at 1 s) and
        # before the second one's own deadline (at 1.6 s).
        threading.Timer(1.25, release.set).start()
        first.join(10)
        second.join(10)
        assert results == {"first": KMSError, "second": "ok"}
    finally:
        release.set()
        for thread in blockers:
            thread.join(10)
