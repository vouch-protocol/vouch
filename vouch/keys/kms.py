"""
Vouch Protocol Enterprise Key Management System.

Provides key rotation, multi-key support, cloud KMS integration, and
the Signer class for enterprise deployment scenarios.
"""

import os
import time
import logging
import json
import base64
import threading
from typing import Any, List, Dict, Optional, Callable
from dataclasses import dataclass, field

from jwcrypto import jwk, jws
from jwcrypto.common import json_encode

logger = logging.getLogger(__name__)


@dataclass
class KeyConfig:
    """
    Configuration for a signing key.

    Attributes:
        private_key_jwk: JWK JSON string of the private key
        did: The DID associated with this key
        key_id: Optional identifier for this key
        valid_from: Unix timestamp when key becomes valid (optional)
        valid_until: Unix timestamp when key expires (optional)
    """

    private_key_jwk: str = field(repr=False)
    did: str
    key_id: Optional[str] = None
    valid_from: Optional[int] = None
    valid_until: Optional[int] = None


class RotatingKeyProvider:
    """
    Enterprise Key Management for Vouch.

    Automatically rotates the active signing key based on time or key validity
    periods. Supports multiple keys for high-availability scenarios.
    """

    def __init__(
        self,
        keys: Optional[List[KeyConfig]] = None,
        rotation_interval_hours: int = 24,
        on_rotation: Optional[Callable[[str], None]] = None,
        *,
        backend: Optional[str] = None,
        key_id: Optional[str] = None,
        did: Optional[str] = None,
        region: Optional[str] = None,
        passphrase: Optional[str] = None,
        credentials_path: Optional[str] = None,
    ):
        """
        Either rotate through local ``keys``, or sign with one key held by a
        ``backend``:

        - ``"aws-kms"``: ``key_id`` is the KMS key ID, ARN or alias; ``region``
          picks the region.
        - ``"gcp-kms"``: ``key_id`` is the full key version name;
          ``credentials_path`` is an optional service account file.
        - ``"local-file"``: ``key_id`` is the path of an identity file made by
          `vouch init` (``passphrase`` opens a locked one) or of a private JWK.
        - ``"azure-kv"``: refused, because Azure has no Ed25519 keys.

        ``did`` names the identity; without it a cloud key signs as a did:key
        of its public key, and an identity file as the DID it names.
        """
        self._backend: Optional[CloudKMSProvider] = None
        self._backend_key_id: Optional[str] = None
        if backend is not None:
            if keys:
                raise ValueError("pass either keys or a backend, not both")
            if not key_id:
                raise ValueError(f"the {backend} backend needs a key_id")
            self._backend_key_id = key_id
            if backend == "local-file":
                keys = [_key_config_from_file(key_id, did, passphrase)]
            else:
                self._backend = provider_for(
                    backend, key_id, did=did, region=region, credentials_path=credentials_path
                )
                keys = []
        elif not keys:
            raise ValueError("At least one key configuration is required")

        self._keys = keys
        self._interval = rotation_interval_hours * 3600
        self._on_rotation = on_rotation
        self._last_key_id: Optional[str] = None

        for i, key_config in enumerate(keys):
            try:
                key = jwk.JWK.from_json(key_config.private_key_jwk)
                if key.key_type != "OKP":
                    raise ValueError(f"Key {i} must be Ed25519 (OKP)")
            except Exception as e:
                raise ValueError(f"Invalid key at index {i}: {e}")

    def get_active_key(self) -> KeyConfig:
        if self._backend is not None:
            raise ValueError(
                "a cloud key never leaves its service; use get_signer() to sign with it"
            )
        now = int(time.time())

        for key in self._keys:
            if key.valid_from and key.valid_until:
                if key.valid_from <= now <= key.valid_until:
                    return key

        index = (now // self._interval) % len(self._keys)
        active_key = self._keys[index]

        current_id = active_key.key_id or str(index)
        if self._last_key_id and self._last_key_id != current_id:
            if self._on_rotation:
                try:
                    self._on_rotation(current_id)
                except Exception as e:
                    logger.error(f"Rotation callback failed: {e}")
        self._last_key_id = current_id

        return active_key

    def get_signer(self):
        """A Signer for the active key, or for the backend key."""
        from vouch.signer import Signer

        if self._backend is not None:
            return self._backend.signer()
        active_key = self.get_active_key()
        return Signer(private_key=active_key.private_key_jwk, did=active_key.did)

    def add_key(self, key_config: KeyConfig) -> None:
        if self._backend is not None:
            raise ValueError("a backend provider holds one key; rotate it in the key service")
        try:
            key = jwk.JWK.from_json(key_config.private_key_jwk)
            if key.key_type != "OKP":
                raise ValueError("Key must be Ed25519 (OKP)")
        except Exception as e:
            raise ValueError(f"Invalid key: {e}")

        self._keys.append(key_config)
        logger.info(f"Added key {key_config.key_id} to rotation pool")

    def remove_key(self, key_id: str) -> bool:
        for i, key in enumerate(self._keys):
            if key.key_id == key_id:
                if len(self._keys) <= 1:
                    raise ValueError("Cannot remove last key from pool")
                self._keys.pop(i)
                logger.info(f"Removed key {key_id} from rotation pool")
                return True
        return False

    @property
    def key_count(self) -> int:
        return 1 if self._backend is not None else len(self._keys)

    @property
    def active_key_id(self) -> Optional[str]:
        if self._backend is not None:
            return self._backend_key_id
        return self.get_active_key().key_id


def _key_config_from_file(path: str, did: Optional[str], passphrase: Optional[str]) -> KeyConfig:
    """A KeyConfig from an identity file or a private JWK file."""
    from vouch.keys import load_identity_file
    from vouch.crypto.multikey import encode_ed25519_public

    identity = load_identity_file(path, passphrase)
    if did and identity.did and did != identity.did:
        raise ValueError(f"the key file is for {identity.did}, but did is {did}")
    x = json.loads(identity.public_key_jwk)["x"]
    own = "did:key:" + encode_ed25519_public(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))
    chosen = did or identity.did or own
    if chosen.startswith("did:key:") and chosen != own:
        raise ValueError(f"{chosen} is the did:key of a different key; this key's did:key is {own}")
    return KeyConfig(private_key_jwk=identity.private_key_jwk, did=chosen, key_id=path)


# =============================================================================
# Cloud KMS Providers
# =============================================================================
#
# A cloud key never leaves the provider: the provider signs the bytes it is
# sent with pure Ed25519 and returns the 64-byte signature, which is checked
# against the key's public half before it is used. Vouch Protocol credentials
# carry eddsa-jcs-2022 proofs, so the key must be an Ed25519 key:
#
#   AWS KMS:          key spec ECC_NIST_EDWARDS25519, signed with ED25519_SHA_512
#                     over the RAW message.
#   Google Cloud KMS: algorithm EC_SIGN_ED25519, signed over the raw data.
#   Azure Key Vault:  has no Ed25519 keys, so it cannot sign these credentials.


class KMSError(ValueError):
    """A cloud key cannot be used to sign Vouch Protocol credentials."""


# How long one call to a key service may take.
_CLOUD_TIMEOUT_SECONDS = 10
_CLOUD_WORKER_COUNT = 8


class _Workers:
    """A fixed set of daemon threads that make the calls to key services.

    The threads are daemons, so a call that never returns cannot keep the
    program from exiting. A call that runs on a worker never waits for another
    call on the same workers, so they cannot all end up waiting on each other.
    """

    def __init__(self, count: int) -> None:
        import queue

        self._jobs: Any = queue.SimpleQueue()
        for number in range(count):
            threading.Thread(target=self._serve, name=f"vouch-kms-{number}", daemon=True).start()

    def _serve(self) -> None:
        while True:
            future, call, args = self._jobs.get()
            if not future.set_running_or_notify_cancel():
                continue  # its caller stopped waiting before it started
            try:
                result = call(*args)
            except BaseException as e:  # handed to the caller, who raises it
                future.set_exception(e)
            else:
                future.set_result(result)

    def submit(self, call: Callable[..., Any], *args: Any) -> Any:
        import concurrent.futures

        future: Any = concurrent.futures.Future()
        self._jobs.put((future, call, args))
        return future


# Shared by every provider in this process. A forked child gets fresh ones
# (see _after_fork): the parent's worker threads do not exist there, and a lock
# another thread held at the fork would stay held.
_WORKERS: Optional[_Workers] = None
_WORKERS_LOCK = threading.Lock()
# Guards each provider's record of its public key fetch. Held only briefly.
_STATE_LOCK = threading.Lock()
# Making an SDK client from the default session is not thread-safe.
_CLIENT_LOCK = threading.Lock()
# Counts forks, so a child knows which state it inherited from its parent.
_GENERATION = 0


def _after_fork() -> None:
    global _WORKERS, _WORKERS_LOCK, _STATE_LOCK, _CLIENT_LOCK, _GENERATION
    _WORKERS = None
    _WORKERS_LOCK = threading.Lock()
    _STATE_LOCK = threading.Lock()
    _CLIENT_LOCK = threading.Lock()
    _GENERATION += 1


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _submit(call: Callable[..., Any], *args: Any) -> Any:
    global _WORKERS
    with _WORKERS_LOCK:
        if _WORKERS is None:
            _WORKERS = _Workers(_CLOUD_WORKER_COUNT)
        return _WORKERS.submit(call, *args)


def _await(future: Any, started: float, shared: bool = False) -> Any:
    """The result of a call to a key service, waiting until
    _CLOUD_TIMEOUT_SECONDS after ``started`` at most.

    A call only this caller waits for is cancelled when it gives up, so it
    does not take a worker later. A ``shared`` call (other callers wait for
    it too, each with its own deadline) is never cancelled.

    Raises:
      KMSError: the service did not answer in time.
    """
    import concurrent.futures

    remaining = max(0.0, started + _CLOUD_TIMEOUT_SECONDS - time.monotonic())
    try:
        return future.result(timeout=remaining)
    except (concurrent.futures.TimeoutError, concurrent.futures.CancelledError):
        if not shared:
            future.cancel()
        raise KMSError(
            f"the cloud key service did not answer within {_CLOUD_TIMEOUT_SECONDS} seconds"
        ) from None


def _failed(future: Any) -> bool:
    """Whether a call has ended without a result."""
    return future.done() and (future.cancelled() or future.exception() is not None)


def _within_deadline(call: Callable[..., Any], *args: Any) -> Any:
    """Run one call to a key service, giving up after _CLOUD_TIMEOUT_SECONDS
    in all. SDK timeouts apply per read and per attempt, so they alone cannot
    promise an overall bound; the call runs on a worker thread instead.

    Raises:
      KMSError: the service did not answer in time.
    """
    return _await(_submit(call, *args), time.monotonic())


def _arn_region(key_id: str) -> Optional[str]:
    """The region a key ARN names (arn:aws:kms:<region>:...), or None."""
    parts = key_id.split(":")
    if len(parts) >= 6 and parts[0] == "arn" and parts[2] == "kms" and parts[3]:
        return parts[3]
    return None


def _ed25519_raw(public_key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(public_key, Ed25519PublicKey):
        raise KMSError("the cloud key is not an Ed25519 key")
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _jwk_from_raw(raw: bytes) -> str:
    return json.dumps(
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(),
        }
    )


class CloudKMSProvider:
    """
    A signing key held by a cloud key service.

    Subclasses implement ``sign_bytes`` (pure Ed25519 over the given bytes) and
    ``public_key_bytes`` (the raw 32-byte public key). Every signature the
    service returns is checked against the public key before it is handed
    back, so a wrong key or a wrong algorithm is an error, never a credential
    that fails later.
    """

    _did: Optional[str] = None
    _public_raw: Optional[bytes] = None

    # Subclasses written before these two hooks existed override the async
    # sign/get_public_key/get_did instead, so the hooks are not abstract.
    def _fetch_public_key(self) -> Any:
        """Return the key's public half as a cryptography public key object."""
        raise NotImplementedError("this provider does not implement _fetch_public_key")

    def _sign_remote(self, payload: bytes) -> bytes:
        """Ask the service to sign ``payload`` and return its raw signature."""
        raise NotImplementedError("this provider does not implement _sign_remote")

    def _fetch_public_raw(self) -> bytes:
        raw = _ed25519_raw(self._fetch_public_key())
        self._public_raw = raw
        return raw

    def public_key_bytes(self) -> bytes:
        """The key's raw 32-byte Ed25519 public key (fetched once).

        Callers that ask at the same moment share one fetch. A fetch that fails
        or takes too long is tried again by the next caller.

        Raises:
          KMSError: the service did not answer in time, or the key is not an
            Ed25519 key.
        """
        return self._public_key_within(time.monotonic())

    def _public_key_within(self, started: float) -> bytes:
        """public_key_bytes, giving up _CLOUD_TIMEOUT_SECONDS after ``started``."""
        raw = self._public_raw
        if raw is not None:
            return raw
        started_fetch = False
        with _STATE_LOCK:
            if self._public_raw is not None:
                return self._public_raw
            pending = getattr(self, "_public_fetch", None)
            # A fetch the parent process started before a fork never ends
            # here, and one that failed is not waited for again.
            if pending is None or pending[0] != _GENERATION or _failed(pending[1]):
                pending = (_GENERATION, _submit(self._fetch_public_raw))
                self._public_fetch = pending
                started_fetch = True
        if started_fetch:
            # Outside the lock: the callback runs here at once if the fetch
            # has already ended, and it takes the lock.
            pending[1].add_done_callback(lambda done, mine=pending: self._fetch_ended(mine, done))
        # Every caller waits with its own deadline, and giving up never stops
        # the fetch the others are waiting for.
        return _await(pending[1], started, shared=True)

    def _fetch_ended(self, mine: Any, done: Any) -> None:
        """Forget a public key fetch that failed, so the next caller tries again."""
        if not _failed(done):
            return
        with _STATE_LOCK:
            if getattr(self, "_public_fetch", None) is mine:
                self._public_fetch = None

    def _client_for(self, make: Callable[[], Any]) -> Any:
        """The SDK client: the one given to the provider, or one made here once.

        A client made here is made again in a forked child, since SDK clients
        hold connections that cannot be shared across processes.
        """
        client = getattr(self, "_client", None)
        made_in = getattr(self, "_client_made_in", None)
        if client is not None and (made_in is None or made_in == _GENERATION):
            return client
        with _CLIENT_LOCK:
            client = getattr(self, "_client", None)
            made_in = getattr(self, "_client_made_in", None)
            if client is None or (made_in is not None and made_in != _GENERATION):
                client = make()
                self._client = client
                self._client_made_in = _GENERATION
            return client

    def sign_bytes(self, payload: bytes) -> bytes:
        """Sign ``payload`` with the cloud key and return the 64-byte signature.

        Raises:
          KMSError: the service did not answer in time, or returned a signature
            that the key's public half does not verify.
        """
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        # The public key comes first, from this thread: a call already running
        # on a worker never waits for another one. Both calls together stay
        # within _CLOUD_TIMEOUT_SECONDS.
        started = time.monotonic()
        public = self._public_key_within(started)
        signature = bytes(_await(_submit(self._sign_remote, bytes(payload)), started))
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(signature, payload)
        except (InvalidSignature, ValueError):
            raise KMSError(
                "the cloud key returned a signature that its public key does not verify"
            ) from None
        return signature

    async def sign(self, payload: bytes) -> bytes:
        """Async form of :meth:`sign_bytes`."""
        import asyncio

        return await asyncio.get_running_loop().run_in_executor(None, self.sign_bytes, payload)

    async def get_public_key(self) -> str:
        """The key's public half as an Ed25519 JWK JSON string."""
        import asyncio

        raw = await asyncio.get_running_loop().run_in_executor(None, self.public_key_bytes)
        return _jwk_from_raw(raw)

    def public_key_jwk(self) -> str:
        """The key's public half as an Ed25519 JWK JSON string."""
        return _jwk_from_raw(self.public_key_bytes())

    def get_did(self) -> str:
        """The DID this key signs for: the one given, or a did:key of the key.

        Raises:
          KMSError: the given DID is the did:key of a different key, so every
            credential would fail to verify.
        """
        from vouch.crypto.multikey import encode_ed25519_public

        own = "did:key:" + encode_ed25519_public(self.public_key_bytes())
        if not self._did:
            return own
        if self._did.startswith("did:key:") and self._did != own:
            raise KMSError(
                f"{self._did} is the did:key of a different key; this cloud key's did:key is {own}"
            )
        return self._did

    def signer(self, default_expiry_seconds: int = 300) -> Any:
        """A :class:`~vouch.signer.Signer` that signs Vouch Protocol credentials
        with this cloud key. The private key never enters this process."""
        from vouch.signer import Signer

        return Signer.from_backend(
            did=self.get_did(),
            public_key=self.public_key_jwk(),
            sign=self.sign_bytes,
            default_expiry_seconds=default_expiry_seconds,
        )

    async def sign_token(self, claims: dict) -> str:
        """
        Sign a legacy Vouch JWS token with the cloud key. New work should use
        :meth:`signer`, which issues Data Integrity credentials.
        """
        import asyncio
        import uuid

        did = await asyncio.get_running_loop().run_in_executor(None, self.get_did)
        now = int(time.time())
        full_claims = {
            "jti": str(uuid.uuid4()),
            "iss": did,
            "sub": did,
            "iat": now,
            "exp": now + 300,
            "vouch": {"payload": claims},
        }
        header = {"alg": "EdDSA", "typ": "JWT", "kid": did}
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
        payload_b64 = (
            base64.urlsafe_b64encode(json.dumps(full_claims).encode()).rstrip(b"=").decode()
        )
        signature = await self.sign(f"{header_b64}.{payload_b64}".encode())
        sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
        return f"{header_b64}.{payload_b64}.{sig_b64}"


# =============================================================================
# AWS KMS Provider
# =============================================================================


class AWSKMSProvider(CloudKMSProvider):
    """
    An Ed25519 key in AWS KMS.

    Create the key with key spec ``ECC_NIST_EDWARDS25519`` and key usage
    ``SIGN_VERIFY``. The caller needs ``kms:Sign`` and ``kms:GetPublicKey`` on
    it. Requires ``pip install "vouch-protocol[aws]"`` (boto3).

    Example:
        >>> provider = AWSKMSProvider(key_id="alias/vouch-agent", region="us-east-1",
        ...                           did="did:web:my-agent.example.com")
        >>> credential = provider.signer().sign(action="read", target="api",
        ...                                     resource="https://api.example.com/v1")
    """

    def __init__(
        self,
        key_id: str,
        did: Optional[str] = None,
        region: Optional[str] = None,
        aws_access_key_id: Optional[str] = None,
        aws_secret_access_key: Optional[str] = None,
        client: Any = None,
    ):
        """
        Args:
            key_id: KMS key ID, ARN, or alias.
            did: the DID this key signs for. Without one, a did:key of the key.
            region: AWS region. Without one, a key ARN's own region, else
                AWS_REGION, else the usual AWS configuration
                (AWS_DEFAULT_REGION, the shared config file).
            aws_access_key_id / aws_secret_access_key: explicit credentials;
                without them the usual AWS credential chain is used.
            client: a ready boto3 KMS client, in place of making one.
        """
        if not key_id:
            raise ValueError("AWSKMSProvider needs a key_id")
        self._key_id = key_id
        # The key ARN GetPublicKey reports. Signing names it, so an alias
        # moved to another key later cannot change which key signs under the
        # public key already fetched.
        self._key_arn: Optional[str] = None
        self._did = did
        # botocore reads AWS_DEFAULT_REGION but not AWS_REGION, which the
        # other AWS SDKs (and these docs) use, so it is read here.
        self._region = region or _arn_region(key_id) or os.environ.get("AWS_REGION") or None
        self._access_key = aws_access_key_id
        self._secret_key = aws_secret_access_key
        self._client = client
        self._public_raw = None

    def _kms(self) -> Any:
        return self._client_for(self._make_client)

    def _make_client(self) -> Any:
        try:
            import boto3
        except ImportError:
            raise ImportError(
                'AWS KMS support requires boto3: pip install "vouch-protocol[aws]"'
            ) from None
        from botocore.config import Config  # installed with boto3

        return boto3.client(
            "kms",
            region_name=self._region,
            aws_access_key_id=self._access_key,
            aws_secret_access_key=self._secret_key,
            # Bound each call, as the Go sidecar does, so a slow service
            # cannot hold a request for minutes.
            config=Config(
                connect_timeout=5,
                read_timeout=_CLOUD_TIMEOUT_SECONDS,
                retries={"total_max_attempts": 1},
            ),
        )

    def _fetch_public_key(self) -> Any:
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        response = self._kms().get_public_key(KeyId=self._key_id)
        if response.get("KeySpec") != "ECC_NIST_EDWARDS25519" or "ED25519_SHA_512" not in (
            response.get("SigningAlgorithms") or []
        ):
            raise KMSError(
                f"AWS KMS key {self._key_id} is not an Ed25519 signing key. Create one with "
                "key spec ECC_NIST_EDWARDS25519 and key usage SIGN_VERIFY"
            )
        if response.get("KeyId"):
            self._key_arn = response["KeyId"]
        return load_der_public_key(response["PublicKey"])

    def _sign_remote(self, payload: bytes) -> bytes:
        # sign_bytes fetched the public key first, which learned the key ARN.
        response = self._kms().sign(
            KeyId=self._key_arn or self._key_id,
            Message=payload,
            MessageType="RAW",
            SigningAlgorithm="ED25519_SHA_512",
        )
        return response["Signature"]


# =============================================================================
# Google Cloud KMS Provider
# =============================================================================


class GCPKMSProvider(CloudKMSProvider):
    """
    An Ed25519 key in Google Cloud KMS.

    Create the key with purpose ``ASYMMETRIC_SIGN`` and algorithm
    ``EC_SIGN_ED25519``, and name one of its versions. The caller needs the
    ``roles/cloudkms.signerVerifier`` role on it (sign and read the public key).
    Requires ``pip install "vouch-protocol[gcp]"`` (google-cloud-kms).

    Example:
        >>> provider = GCPKMSProvider(
        ...     key_name="projects/p/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1",
        ...     did="did:web:my-agent.example.com")
        >>> signer = provider.signer()
    """

    def __init__(
        self,
        key_name: str,
        did: Optional[str] = None,
        credentials_path: Optional[str] = None,
        client: Any = None,
    ):
        """
        Args:
            key_name: full resource name of the key version.
            did: the DID this key signs for. Without one, a did:key of the key.
            credentials_path: a service account JSON file; without it the usual
                Google application default credentials are used.
            client: a ready KeyManagementServiceClient, in place of making one.
        """
        if not key_name or "/cryptoKeyVersions/" not in key_name:
            raise ValueError(
                "GCPKMSProvider needs the full name of a key version, ending in "
                "/cryptoKeyVersions/<n>"
            )
        self._key_name = key_name
        self._did = did
        self._credentials_path = credentials_path
        self._client = client
        self._public_raw = None

    def _kms(self) -> Any:
        return self._client_for(self._make_client)

    def _make_client(self) -> Any:
        try:
            from google.cloud import kms
        except ImportError:
            raise ImportError(
                'Google Cloud KMS support requires google-cloud-kms: pip install "vouch-protocol[gcp]"'
            ) from None
        if self._credentials_path:
            return kms.KeyManagementServiceClient.from_service_account_file(self._credentials_path)
        return kms.KeyManagementServiceClient()

    def _fetch_public_key(self) -> Any:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        response = self._kms().get_public_key(
            request={"name": self._key_name}, retry=None, timeout=_CLOUD_TIMEOUT_SECONDS
        )
        algorithm = getattr(response.algorithm, "name", str(response.algorithm))
        if not str(algorithm).endswith("EC_SIGN_ED25519"):
            raise KMSError(
                f"Google Cloud KMS key {self._key_name} is not an Ed25519 signing key. "
                "Create one with algorithm EC_SIGN_ED25519"
            )
        return load_pem_public_key(response.pem.encode("utf-8"))

    def _sign_remote(self, payload: bytes) -> bytes:
        response = self._kms().asymmetric_sign(
            request={"name": self._key_name, "data": payload},
            retry=None,
            timeout=_CLOUD_TIMEOUT_SECONDS,
        )
        return response.signature


# =============================================================================
# Azure Key Vault
# =============================================================================


_AZURE_HAS_NO_ED25519 = (
    "Azure Key Vault and Azure Managed HSM do not offer Ed25519 keys, and Vouch Protocol "
    "credentials are signed with Ed25519. Use AWS KMS or Google Cloud KMS, or keep the key "
    "in a passphrase-locked identity file made by `vouch init`"
)


class AzureKeyVaultProvider(CloudKMSProvider):
    """
    Azure Key Vault. Azure offers RSA and NIST-curve keys only, so it cannot
    sign Vouch Protocol credentials; constructing this raises :class:`KMSError`
    with the alternatives.
    """

    def __init__(self, *args: Any, **kwargs: Any):
        raise KMSError(_AZURE_HAS_NO_ED25519)

    def _fetch_public_key(self) -> Any:  # pragma: no cover - never constructed
        raise KMSError(_AZURE_HAS_NO_ED25519)

    def _sign_remote(self, payload: bytes) -> bytes:  # pragma: no cover - never constructed
        raise KMSError(_AZURE_HAS_NO_ED25519)


def provider_for(
    backend: str,
    key_id: str,
    did: Optional[str] = None,
    region: Optional[str] = None,
    credentials_path: Optional[str] = None,
) -> CloudKMSProvider:
    """Make the cloud provider for a backend name: "aws-kms", "gcp-kms" or
    "azure-kv"."""
    if backend == "aws-kms":
        return AWSKMSProvider(key_id=key_id, did=did, region=region)
    if backend == "gcp-kms":
        return GCPKMSProvider(key_name=key_id, did=did, credentials_path=credentials_path)
    if backend == "azure-kv":
        raise KMSError(_AZURE_HAS_NO_ED25519)
    raise ValueError(f"unknown key backend {backend!r}: use aws-kms, gcp-kms or local-file")
