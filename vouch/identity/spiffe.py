"""
A bridge between SPIFFE workload identity and Vouch Protocol agent DIDs.

Many platforms already give each workload a SPIFFE identity: SPIRE (or a
service mesh) hands it a short-lived X.509-SVID or JWT-SVID through the
SPIFFE Workload API, and services check each other with mutual TLS. That
says which workload is calling. A Vouch Protocol credential says which agent
signed the request and what it asked to do. This module ties the two
together, so a server can ask both questions about one caller.

1. The agent signs a **binding credential** (``VouchSpiffeBinding``) with its
   own key. It names the agent's DID and the SPIFFE ID of the workload it
   runs as. Anyone can verify it with the agent's public key; it holds no
   secret and no SVID.
2. A guard given :class:`SpiffeBindings` then accepts a Vouch Protocol
   credential only when the caller's mTLS peer SPIFFE ID is the one a valid
   binding names for the credential's verified issuer. A credential stolen
   from the agent and replayed from another workload is refused, and so is
   a workload that tries to use a credential of an agent it is not bound to.

The binding does not replace the SVID check: the TLS stack still verifies
the peer's X.509-SVID against the SPIFFE trust bundle, and
:func:`peer_spiffe_id` reads the SPIFFE ID from that verified certificate.

SPIFFE ID parsing, X.509-SVID reading and the binding need only the
``cryptography`` package. Reading SVIDs from the SPIFFE Workload API, and
checking JWT-SVIDs, use py-spiffe (``pip install "vouch-protocol[spiffe]"``,
Python 3.10 or later).

Every refusal is a fixed reason code (the ``REASON_`` constants), so it can
be logged and traced without echoing what the caller sent.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from vouch import timefmt
from vouch._paths import path_as_found, path_as_written
from vouch._readfile import read_regular_file
from vouch.crypto import data_integrity

logger = logging.getLogger("vouch.identity.spiffe")

__all__ = [
    "BINDING_TYPE",
    "SpiffeError",
    "SpiffeId",
    "SvidFacts",
    "BindingCheck",
    "SpiffeBindings",
    "parse_spiffe_id",
    "x509_svid_facts",
    "jwt_svid_facts",
    "peer_spiffe_id",
    "PeerCertificate",
    "tls_extension_from_ssl_object",
    "fetch_svid",
    "issue_binding",
    "verify_binding",
]

BINDING_TYPE = "VouchSpiffeBinding"
VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

#: How long a binding is valid when the caller does not say (one day).
DEFAULT_BINDING_SECONDS = 24 * 3600
#: The longest binding :func:`issue_binding` makes and :func:`verify_binding`
#: accepts by default (30 days).
MAX_BINDING_SECONDS = 30 * 24 * 3600

# -- reason codes --------------------------------------------------------------

REASON_SPIFFE_ID_MALFORMED = "spiffe_id_malformed"
REASON_SVID_MALFORMED = "svid_malformed"
REASON_SVID_EXPIRED = "svid_expired"
REASON_SVID_NOT_YET_VALID = "svid_not_yet_valid"
REASON_SVID_UNTRUSTED = "svid_untrusted"
REASON_SVID_UNAVAILABLE = "svid_unavailable"
REASON_TRUST_DOMAIN = "trust_domain_not_accepted"
REASON_SPIFFE_ID_MISMATCH = "spiffe_id_mismatch"
REASON_BINDING_MALFORMED = "binding_malformed"
REASON_BINDING_KEY_UNRESOLVED = "binding_key_unresolved"
REASON_BINDING_SIGNATURE = "binding_signature_invalid"
REASON_BINDING_EXPIRED = "binding_expired"
REASON_BINDING_NOT_YET_VALID = "binding_not_yet_valid"
REASON_BINDING_TOO_LONG = "binding_lifetime_too_long"
REASON_BINDING_WRONG_AGENT = "binding_names_another_agent"

# -- the guard's details (under "untrusted issuer") ------------------------------

DETAIL_NO_PEER = "no SPIFFE ID from the mTLS peer"
DETAIL_PEER_MALFORMED = "the mTLS peer SPIFFE ID is malformed"
DETAIL_TRUST_DOMAIN = "the mTLS peer trust domain is not accepted"
DETAIL_NO_BINDING = "no SPIFFE binding for this issuer"
DETAIL_BINDING_INVALID = "the SPIFFE binding did not verify"
DETAIL_MISMATCH = "the mTLS peer SPIFFE ID does not match the binding"

#: Every detail a guard with SPIFFE bindings can give.
DETAILS = (
    DETAIL_NO_PEER,
    DETAIL_PEER_MALFORMED,
    DETAIL_TRUST_DOMAIN,
    DETAIL_NO_BINDING,
    DETAIL_BINDING_INVALID,
    DETAIL_MISMATCH,
)


class SpiffeError(ValueError):
    """A SPIFFE ID, SVID or binding was refused. ``reason`` is a fixed code;
    the message also says which one it was about, when there are several."""

    def __init__(
        self, reason: str, about: Optional[str] = None, detail: Optional[str] = None
    ) -> None:
        message = reason if about is None else f"{reason} ({about})"
        super().__init__(message if detail is None else f"{message}: {detail}")
        self.reason = reason
        #: More in plain words, when there is more to say: an algorithm or a
        #: key that is not accepted.
        self.detail = detail


# ---------------------------------------------------------------------------
# SPIFFE IDs
# ---------------------------------------------------------------------------

_TRUST_DOMAIN = re.compile(r"[a-z0-9._-]{1,255}")
_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
_MAX_ID_BYTES = 2048


@dataclass(frozen=True)
class SpiffeId:
    """A SPIFFE ID: ``spiffe://<trust domain><path>``."""

    trust_domain: str
    path: str

    def __str__(self) -> str:
        return f"spiffe://{self.trust_domain}{self.path}"


def parse_spiffe_id(value: Any) -> SpiffeId:
    """Parse a SPIFFE ID the way the SPIFFE standard writes it.

    The scheme is ``spiffe://`` in lower case; the trust domain is lower-case
    letters, digits, ``.``, ``-`` and ``_``; the path is empty or ``/``
    segments of letters, digits, ``.``, ``-`` and ``_``, none of them ``.``
    or ``..`` and no trailing slash. No port, user, query or fragment. At most
    2048 bytes.

    Raises:
      SpiffeError: ``spiffe_id_malformed``.
    """
    # What is not ASCII is refused below, so characters are bytes here.
    if not isinstance(value, str) or len(value) > _MAX_ID_BYTES:
        raise SpiffeError(REASON_SPIFFE_ID_MALFORMED)
    prefix = "spiffe://"
    if not value.startswith(prefix):
        raise SpiffeError(REASON_SPIFFE_ID_MALFORMED)
    rest = value[len(prefix) :]
    domain, slash, path = rest.partition("/")
    if not _TRUST_DOMAIN.fullmatch(domain):
        raise SpiffeError(REASON_SPIFFE_ID_MALFORMED)
    if slash:
        segments = path.split("/")
        for segment in segments:
            if not _SEGMENT.fullmatch(segment) or segment in (".", ".."):
                raise SpiffeError(REASON_SPIFFE_ID_MALFORMED)
        return SpiffeId(domain, "/" + path)
    return SpiffeId(domain, "")


def _workload_id(value: Any) -> SpiffeId:
    """A SPIFFE ID that names a workload: it must have a path."""
    parsed = parse_spiffe_id(value)
    if not parsed.path:
        raise SpiffeError(REASON_SPIFFE_ID_MALFORMED)
    return parsed


def _accepted(trust_domains: Optional[Iterable[str]]) -> Optional[frozenset]:
    if trust_domains is None:
        return None
    if isinstance(trust_domains, str):
        trust_domains = [trust_domains]
    out = set()
    for td in trust_domains:
        if not isinstance(td, str) or not _TRUST_DOMAIN.fullmatch(td):
            raise ValueError("trust_domains must be SPIFFE trust domain names, such as example.org")
        out.add(td)
    return frozenset(out)


# ---------------------------------------------------------------------------
# SVIDs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SvidFacts:
    """What a checked SVID says.

    Attributes:
      spiffe_id: the workload's SPIFFE ID.
      kind: ``x509`` or ``jwt``.
      not_after: when the SVID expires.
      not_before: when it became valid (X.509 only).
    """

    spiffe_id: str
    kind: str
    not_after: datetime
    not_before: Optional[datetime] = None

    @property
    def trust_domain(self) -> str:
        return parse_spiffe_id(self.spiffe_id).trust_domain


def _certificates(value: Any) -> List[Any]:
    """A certificate chain (leaf first) from a py-spiffe X509Svid, a list of
    ``cryptography`` certificates, DER bytes (one or concatenated) or PEM."""
    from cryptography import x509

    if hasattr(value, "cert_chain") and not isinstance(value, (bytes, bytearray, str)):
        value = value.cert_chain
    if isinstance(value, x509.Certificate):
        return [value]
    if isinstance(value, str):
        value = value.encode("ascii", "replace")
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        try:
            if data.lstrip().startswith(b"-----BEGIN"):
                return list(x509.load_pem_x509_certificates(data))
            return _der_chain(data)
        except ValueError:
            raise SpiffeError(REASON_SVID_MALFORMED) from None
    if isinstance(value, (list, tuple, set, frozenset)) and value:
        out: List[Any] = []
        for item in value:
            out.extend(_certificates(item))
        return out
    raise SpiffeError(REASON_SVID_MALFORMED)


def _der_chain(data: bytes) -> List[Any]:
    """Concatenated DER certificates (the Workload API's form)."""
    from cryptography import x509

    out = []
    offset = 0
    while offset < len(data):
        if data[offset] != 0x30 or offset + 2 > len(data):
            raise ValueError("not DER")
        length = data[offset + 1]
        header = 2
        if length & 0x80:
            count = length & 0x7F
            if count == 0 or count > 4 or offset + 2 + count > len(data):
                raise ValueError("not DER")
            length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
            header = 2 + count
        end = offset + header + length
        if end > len(data):
            raise ValueError("not DER")
        out.append(x509.load_der_x509_certificate(data[offset:end]))
        offset = end
    if not out:
        raise ValueError("empty")
    return out


# The keys and signature algorithms a certificate in an X.509-SVID chain may
# use are the core's list, the same in every Vouch Protocol SDK: ECDSA P-256 or
# P-384 with SHA-256 or SHA-384, RSA of 2048 to 16384 bits with SHA-256,
# SHA-384 or SHA-512 (PKCS #1 v1.5, or PSS in its usual form), and ML-DSA-44,
# -65 and -87 (RFC 9881). The core also checks the ML-DSA signatures.
_ML_DSA = "2.16.840.1.101.3.4.3."


def _certificate_use(cert: Any, issuer: Any = None) -> Dict[str, Any]:
    from cryptography.hazmat.primitives.serialization import Encoding

    from vouch import _corecall

    request = {
        "fn": "certificateUse",
        "certificate": base64.b64encode(cert.public_bytes(Encoding.DER)).decode("ascii"),
    }
    if issuer is not None:
        der = issuer.public_bytes(Encoding.DER)
        request["issuer"] = base64.b64encode(der).decode("ascii")
    return _corecall.call("guard_rules", request)


def _refused_signature(cert: Any) -> Optional[str]:
    """What ``cert`` is signed with, in plain words, when that is not accepted."""
    return _certificate_use(cert)["signature"]


def _refused_key(cert: Any) -> Optional[str]:
    """``cert``'s own key, in plain words, when that is not accepted."""
    return _certificate_use(cert)["key"]


def _not_accepted(what: str) -> SpiffeError:
    return SpiffeError(
        REASON_SVID_UNTRUSTED,
        detail=f"a certificate uses {what}, which is not accepted. Use ECDSA P-256 or P-384 with "
        "SHA-256 or SHA-384, RSA of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, or "
        "ML-DSA-44, ML-DSA-65 or ML-DSA-87",
    )


def _leaf_spiffe_id(leaf: Any) -> SpiffeId:
    """The one SPIFFE ID in a leaf certificate's URI SAN."""
    from cryptography import x509

    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (x509.ExtensionNotFound, ValueError):
        # ValueError: an extension that cannot be read.
        raise SpiffeError(REASON_SVID_MALFORMED) from None
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if len(uris) != 1:
        raise SpiffeError(REASON_SVID_MALFORMED)
    try:
        constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        constraints = None
    if constraints is not None and constraints.ca:
        raise SpiffeError(REASON_SVID_MALFORMED)
    if not _leaf_signs(leaf):
        raise SpiffeError(REASON_SVID_MALFORMED)
    try:
        return _workload_id(uris[0])
    except SpiffeError:
        raise SpiffeError(REASON_SVID_MALFORMED) from None


def _not_before(cert: Any) -> datetime:
    value = getattr(cert, "not_valid_before_utc", None)
    return value if value is not None else cert.not_valid_before.replace(tzinfo=timezone.utc)


def _not_after(cert: Any) -> datetime:
    value = getattr(cert, "not_valid_after_utc", None)
    return value if value is not None else cert.not_valid_after.replace(tzinfo=timezone.utc)


def _inside(cert: Any, moment: datetime) -> bool:
    return _not_before(cert) <= moment <= _not_after(cert)


def _window(cert: Any, moment: datetime) -> None:
    if moment < _not_before(cert):
        raise SpiffeError(REASON_SVID_NOT_YET_VALID)
    if moment > _not_after(cert):
        raise SpiffeError(REASON_SVID_EXPIRED)


def _bundle(bundle: Any) -> Tuple[List[Any], Optional[str]]:
    """(the bundle's CA certificates, its trust domain when it names one)."""
    if bundle is None:
        return [], None
    authorities = getattr(bundle, "x509_authorities", None)
    if authorities is not None:  # a py-spiffe X509Bundle
        if callable(authorities):
            authorities = authorities()
        td = getattr(bundle, "trust_domain", None)
        name = getattr(td, "name", None) or (str(td) if td is not None else None)
        return list(authorities), name
    return _certificates(bundle), None


def _bundle_file(bundle: Any) -> Any:
    """What the PEM file ``bundle`` names holds, or ``bundle`` itself."""
    if isinstance(bundle, os.PathLike) or (
        isinstance(bundle, str) and "-----BEGIN" not in bundle and len(bundle) < 4096
    ):
        with open(os.path.expanduser(bundle), "rb") as handle:
            return handle.read()
    return bundle


_MAX_CHAIN_DEPTH = 8
"""The most intermediates one path may hold."""

_MAX_BETWEEN = 32
"""The most certificates between a leaf and a bundle remembered for one trust
domain."""

_MAX_SIGNATURE_CHECKS = 64
"""The most signature checks one chain may cost."""

_MAX_CERTIFICATES = 64
"""The most certificates a chain or a bundle may hold, as in the core."""


def _path_to(
    chain: Sequence[Any],
    roots: Sequence[Any],
    moment: datetime,
    refused: Optional[List[str]] = None,
) -> Optional[List[Any]]:
    """The certificates that sign ``chain`` (leaf first) up to an anchor in
    ``roots``, nearest first and the anchor last, or None when there is no
    such path.

    The path runs from the leaf through some of the intermediates the peer
    sent, in any order, to an anchor. Every certificate on the path is inside
    its validity window and allowed to sign the one below it (see
    :func:`_may_sign_for`). A certificate the peer sent that is not on the
    path is ignored, whatever its window. These are the rules of Go's
    ``x509svid.Verify`` and of the TypeScript SDK, so a chain one SDK accepts
    the others accept too: without them, any workload could sign a
    certificate for another workload's SPIFFE ID with its own SVID key.
    """
    from cryptography.hazmat.primitives import hashes

    leaf = chain[0]
    if not _leaf_may_be_an_svid(leaf) or _unhandled_critical(leaf):
        return None
    sent: List[Any] = []
    seen = set()
    for cert in chain[1:]:
        # Each certificate once: a copy adds no new path.
        key = cert.fingerprint(hashes.SHA256())
        if key not in seen:
            seen.add(key)
            sent.append(cert)
    budget = [_MAX_SIGNATURE_CHECKS]

    def issued_by(below: Any, signer: Any) -> bool:
        if below.issuer != signer.subject:
            return False
        # Signature checks are the cost of the search: stop after a fixed number.
        if budget[0] <= 0:
            raise SpiffeError(REASON_SVID_UNTRUSTED)
        budget[0] -= 1
        what = _refused_signature(below) or _refused_key(signer)
        if what is not None:
            if refused is not None:
                refused.append(what)
            return False
        return _issued_by(below, signer)

    on_path = {id(leaf)}

    def search(current: Any, signers: List[Any]) -> Optional[List[Any]]:
        for root in roots:
            if _inside(root, moment) and issued_by(current, root):
                if _may_sign_for(signers + [root], leaf, anchor=root):
                    return signers + [root]
        if len(signers) >= _MAX_CHAIN_DEPTH:
            return None
        for candidate in sent:
            if id(candidate) in on_path or not _inside(candidate, moment):
                continue
            if not issued_by(current, candidate):
                continue
            on_path.add(id(candidate))
            found = search(candidate, signers + [candidate])
            on_path.discard(id(candidate))
            if found is not None:
                return found
        return None

    try:
        return search(leaf, [])
    except SpiffeError:
        return None


def _extension(cert: Any, kind: Any) -> Any:
    from cryptography import x509

    try:
        return cert.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def _unhandled_critical(cert: Any) -> bool:
    """True when ``cert`` has a critical extension other than the ones this
    check reads: BasicConstraints, KeyUsage, ExtendedKeyUsage, the subject
    alternative names, name constraints and the key identifiers. A critical
    policy extension (PolicyConstraints, CertificatePolicies, ...) is one this
    check does not enforce, so the chain is refused rather than half-checked."""
    from cryptography import x509

    read = (
        x509.BasicConstraints,
        x509.KeyUsage,
        x509.ExtendedKeyUsage,
        x509.SubjectAlternativeName,
        x509.NameConstraints,
        x509.AuthorityKeyIdentifier,
        x509.SubjectKeyIdentifier,
    )
    return any(ext.critical and not isinstance(ext.value, read) for ext in cert.extensions)


def _anchor_trust_domain(anchor: Any) -> Optional[str]:
    """The trust domain a bundle certificate names in its SPIFFE URI SAN
    (``spiffe://example.org``), or None."""
    from cryptography import x509

    san = _extension(anchor, x509.SubjectAlternativeName)
    if san is None:
        return None
    domains = set()
    for uri in san.get_values_for_type(x509.UniformResourceIdentifier):
        if isinstance(uri, str) and uri.startswith("spiffe://"):
            rest = uri[len("spiffe://") :]
            domains.add(rest.split("/", 1)[0])
    return domains.pop() if len(domains) == 1 else None


def _leaf_may_be_an_svid(leaf: Any) -> bool:
    """An SVID leaf may not sign certificates or revocation lists."""
    from cryptography import x509

    usage = _extension(leaf, x509.KeyUsage)
    return usage is None or not (usage.key_cert_sign or usage.crl_sign)


def _leaf_signs(leaf: Any) -> bool:
    """An X.509-SVID leaf must allow digitalSignature (SPIFFE X.509-SVID
    specification): its key signs the TLS handshake."""
    from cryptography import x509

    usage = _extension(leaf, x509.KeyUsage)
    return usage is not None and usage.digital_signature


def _may_sign_for(path: Sequence[Any], leaf: Any, *, anchor: Any) -> bool:
    """True when every certificate in ``path`` (the signers above ``leaf``,
    nearest first, ending at the trust anchor) may sign the chain below it.

    - Every signer, the bundle's anchor included, is a CA (BasicConstraints
      present with ``ca`` true).
    - A signer whose KeyUsage is present must allow ``keyCertSign``.
    - A signer's ``pathLenConstraint`` is at least the number of CA
      certificates between it and the leaf.
    - The leaf's names fit every signer's name constraints.
    - No signer carries a critical extension this check cannot read.
    """
    from cryptography import x509

    for below, signer in enumerate(path):
        constraints = _extension(signer, x509.BasicConstraints)
        # Every signer, the bundle's anchor included, must say it is a CA
        # (go-spiffe refuses an anchor without BasicConstraints too).
        if constraints is None or not constraints.ca:
            return False
        if constraints is not None and constraints.path_length is not None:
            if below > constraints.path_length:
                return False
        usage = _extension(signer, x509.KeyUsage)
        if usage is not None and not usage.key_cert_sign:
            return False
        if _unhandled_critical(signer):
            return False
        try:
            names = signer.extensions.get_extension_for_class(x509.NameConstraints)
        except x509.ExtensionNotFound:
            names = None
        if names is not None and not _fits_name_constraints(
            leaf, names.value, critical=names.critical
        ):
            return False
    return True


def _domain_fits(host: str, constraint: str) -> bool:
    """RFC 5280 domain matching, as Go's crypto/x509 does it: ``example.org``
    covers itself and its subdomains, ``.example.org`` only its subdomains."""
    host = host.lower().rstrip(".")
    constraint = constraint.lower()
    if not constraint:
        return True
    if constraint.startswith("."):
        return host.endswith(constraint) and len(host) > len(constraint)
    return host == constraint or host.endswith("." + constraint)


def _fits_name_constraints(leaf: Any, names: Any, *, critical: bool = True) -> bool:
    """True when the leaf's URI and DNS names fit ``names`` (a NameConstraints).

    URI constraints are matched against the URI's host, which for a SPIFFE
    ID is its trust domain. An IP address or email address constraint refuses
    the chain when the leaf carries a name of that kind, whatever the
    constraint says, as Go and TypeScript do. A constraint on any other kind
    of name (a directory name, an otherName, a registeredID) is one this
    check does not understand: in a critical extension it refuses the chain,
    in a non-critical one it is ignored (RFC 5280 4.2).
    """
    from urllib.parse import urlsplit

    from cryptography import x509

    san = _extension(leaf, x509.SubjectAlternativeName)
    leaf_names = {
        x509.UniformResourceIdentifier: [
            urlsplit(uri).hostname or ""
            for uri in san.get_values_for_type(x509.UniformResourceIdentifier)
        ]
        if san is not None
        else [],
        x509.DNSName: san.get_values_for_type(x509.DNSName) if san is not None else [],
    }
    for subtrees, permitted in (
        (names.permitted_subtrees, True),
        (names.excluded_subtrees, False),
    ):
        if not subtrees:
            continue
        by_kind: Dict[Any, List[str]] = {}
        for tree in subtrees:
            kind = type(tree)
            if kind not in leaf_names:
                if kind in (x509.IPAddress, x509.RFC822Name):
                    if _leaf_has(san, kind):
                        return False
                elif critical:
                    return False
                continue
            by_kind.setdefault(kind, []).append(tree.value)
        for kind, constraints in by_kind.items():
            for host in leaf_names[kind]:
                # An empty name, or one written with a trailing dot, is not a name
                # this check can place inside a subtree: refuse (Go does too).
                if not host or host.endswith("."):
                    return False
                hit = any(_domain_fits(host, c) for c in constraints)
                if hit != permitted:
                    return False
    return True


def _leaf_has(san: Any, kind: Any) -> bool:
    return san is not None and bool(san.get_values_for_type(kind))


def _issued_by(cert: Any, issuer: Any) -> bool:
    if cert.signature_algorithm_oid.dotted_string.startswith(_ML_DSA):
        return _certificate_use(cert, issuer).get("signed") is True
    try:
        cert.verify_directly_issued_by(issuer)
    except Exception:  # noqa: BLE001 - any failure means "not issued by"
        return False
    return True


def x509_svid_facts(
    svid: Any,
    *,
    bundle: Any = None,
    trust_domain: Optional[str] = None,
    now: Optional[datetime] = None,
) -> SvidFacts:
    """Check an X.509-SVID and read its SPIFFE ID.

    The leaf must carry exactly one URI SAN, a SPIFFE ID with a path, and
    must not be a CA certificate, and must be inside its validity window.
    With ``bundle`` (the trust domain's X.509 authorities:
    a py-spiffe ``X509Bundle``, ``cryptography`` certificates or PEM), the
    chain must lead to one of them through the intermediates it carries (in
    any order, each inside its window; the others are ignored), and the
    SPIFFE ID's trust domain must be the bundle's (or ``trust_domain``).

    Args:
      svid: a py-spiffe ``X509Svid``, a certificate chain (leaf first) as
        ``cryptography`` certificates, DER or PEM.

    Raises:
      SpiffeError: ``svid_malformed``, ``svid_expired``,
        ``svid_not_yet_valid``, ``svid_untrusted`` or
        ``trust_domain_not_accepted``.
    """
    moment = timefmt.resolve_now(now)
    chain = _certificates(svid)
    if len(chain) > _MAX_CERTIFICATES:
        raise SpiffeError(REASON_SVID_MALFORMED)
    leaf = chain[0]
    spiffe_id = _leaf_spiffe_id(leaf)
    # The leaf's own window. A certificate above it counts only when it is on
    # the path to the bundle, and is checked there.
    _window(leaf, moment)
    what = _refused_key(leaf)
    if what is not None:
        raise _not_accepted(what)
    roots, bundle_domain = _bundle(bundle)
    expected = trust_domain or bundle_domain
    if expected is not None and spiffe_id.trust_domain != expected:
        raise SpiffeError(REASON_TRUST_DOMAIN)
    if bundle is not None:
        refused: List[str] = []
        path = _path_to(chain, roots, moment, refused)
        if path is None:
            if refused:
                raise _not_accepted(refused[0])
            raise SpiffeError(REASON_SVID_UNTRUSTED)
        anchor = path[-1]
        # A bundle belongs to one trust domain. Given as bare certificates,
        # with no trust domain named, the anchor must name it in its SPIFFE
        # URI SAN; otherwise one domain's CA could vouch for another's IDs.
        if expected is None and _anchor_trust_domain(anchor) != spiffe_id.trust_domain:
            raise SpiffeError(REASON_TRUST_DOMAIN)
    return SvidFacts(
        spiffe_id=str(spiffe_id),
        kind="x509",
        not_after=_not_after(leaf),
        not_before=_not_before(leaf),
    )


def peer_spiffe_id(
    peer_certificate: Any,
    *,
    bundle: Any = None,
    trust_domain: Optional[str] = None,
    now: Optional[datetime] = None,
) -> str:
    """The SPIFFE ID of an mTLS peer, from the certificate it presented.

    Pass what the TLS stack gives you, for example
    ``ssl_socket.getpeercert(binary_form=True)`` (the leaf, DER). Use it on
    a connection whose TLS context already verified the peer against the
    SPIFFE trust bundle; give ``bundle`` to check the chain here as well.

    Raises:
      SpiffeError: as :func:`x509_svid_facts`.
    """
    return x509_svid_facts(
        peer_certificate, bundle=bundle, trust_domain=trust_domain, now=now
    ).spiffe_id


class PeerCertificate:
    """Opt-in: read the mTLS peer's SPIFFE ID from the TLS connection itself.

    Give it to a guard adapter (``peer_certificate=`` on
    ``vouch.guard.mcp.FastMCP``, ``guard_server`` or
    ``vouch.guard.fastapi.RouteGuard``) and the adapter reads the caller's verified client certificate from the
    ASGI scope, takes its one SPIFFE URI SAN, and puts that ID on the call.
    The rules, all of them refusals:

    * The certificate must come from the TLS layer, never from a header. A
      forwarded header (``X-Forwarded-Client-Cert`` and the like) is not read.
    * The TLS layer must have verified it: the ASGI ``tls`` extension must say
      TLS is used, carry a client certificate chain and have no
      ``client_cert_error``.
    * The leaf has exactly one URI SAN, a workload SPIFFE ID, and is no CA.
    * The leaf must chain to an authority of the trust domain its own SPIFFE ID
      names, taken from ``bundles``. So a certificate authority of another
      trust domain (a federated partner, say) cannot mint IDs for this one.

    Any refusal leaves the call with no peer identity, so a guard given
    ``spiffe=`` refuses it with ``no SPIFFE ID from the mTLS peer``. The log
    says why, once, and what to change.

    No bundle, no reader: an empty ``bundles`` raises ``ValueError``.

    Args:
      bundles: ``{trust domain: trust bundle}`` for each trust domain you
        accept, such as ``{"example.org": "workspaces-ca.pem"}``. A bundle is
        the path of a PEM file, read once, or what :func:`x509_svid_facts`
        takes: a py-spiffe ``X509Bundle``, ``cryptography`` certificates or
        PEM.
    """

    def __init__(self, bundles: Any) -> None:
        if not isinstance(bundles, dict) or not bundles:
            raise ValueError("bundles must map each accepted trust domain to its trust bundle")
        accepted = _accepted(list(bundles))
        assert accepted is not None
        self._bundles: Dict[str, List[Any]] = {}
        for domain, bundle in bundles.items():
            try:
                roots, named = _bundle(_bundle_file(bundle))
            except (OSError, SpiffeError) as exc:
                why = f": {exc.strerror}" if isinstance(exc, OSError) and exc.strerror else ""
                raise ValueError(f"the bundle for {domain} cannot be read{why}") from exc
            if not roots:
                raise ValueError(f"the bundle for {domain} holds no authority")
            if len(roots) > _MAX_CERTIFICATES:
                raise ValueError(f"the bundle for {domain} cannot be read")
            if named is not None and named != domain:
                raise ValueError(f"the bundle for {domain} belongs to {named}")
            self._bundles[domain] = roots
        # trust domain -> the certificates between a leaf and the bundle that
        # were on a checked path, by their bytes. A connection that resumes an
        # earlier TLS session shows the leaf alone, so these are tried for it.
        self._between: Dict[str, Dict[bytes, Any]] = {domain: {} for domain in self._bundles}
        self._told: Set[str] = set()

    def read(self, scope: Any, *, now: Optional[datetime] = None) -> str:
        """The peer's SPIFFE ID from an ASGI ``scope``.

        Raises:
          SpiffeError: ``svid_unavailable`` (no TLS or no client certificate),
            ``svid_untrusted`` (the TLS layer did not verify it, or it does not
            chain to its trust domain's bundle), ``trust_domain_not_accepted``,
            or as :func:`x509_svid_facts`.
        """
        chain = _certificates(_scope_certificates(scope))
        named = x509_svid_facts(chain, now=now)
        domain = named.trust_domain
        roots = self._bundles.get(domain)
        if roots is None:
            raise SpiffeError(REASON_TRUST_DOMAIN)
        moment = timefmt.resolve_now(now)
        refused: List[str] = []
        path = _path_to(chain, roots, moment, refused)
        if path is None and len(chain) == 1:
            kept = [*chain, *list(self._between[domain].values())]
            path = _path_to(kept, roots, moment, refused)
        if path is None:
            if refused:
                raise _not_accepted(refused[0])
            raise SpiffeError(REASON_SVID_UNTRUSTED)
        self._keep(domain, path[:-1])
        return named.spiffe_id

    def _keep(self, domain: str, between: Sequence[Any]) -> None:
        """Remember the certificates that signed a leaf. Each is checked again
        whenever it is used, so what is kept only saves asking for it."""
        from cryptography.hazmat.primitives.serialization import Encoding

        kept = self._between[domain]
        for cert in between:
            raw = cert.public_bytes(Encoding.DER)
            if raw in kept:
                continue
            fresh = list(kept.items())[-(_MAX_BETWEEN - 1) :] + [(raw, cert)]
            kept = self._between[domain] = dict(fresh)

    def read_or_none(self, scope: Any, *, now: Optional[datetime] = None) -> Optional[str]:
        """:meth:`read`, but None on any refusal (what an adapter uses)."""
        try:
            return self.read(scope, now=now)
        except Exception as exc:  # noqa: BLE001 - any failure means no peer identity
            why = _why_no_peer(scope, getattr(exc, "reason", REASON_SVID_MALFORMED))
            self._tell(why, getattr(exc, "detail", None))
            return None

    def _tell(self, why: str, detail: Optional[str]) -> None:
        """Tell the server's owner each reason once. Only the first one says its
        detail too: a detail can quote what the client sent, so it is never what
        counts as the same thing."""
        if why not in self._told:
            self._told.add(why)
            logger.warning("Vouch Protocol: %s", why if detail is None else f"{why}: {detail}")


#: What to add to a uvicorn command so that it says who the client is.
_UVICORN_HTTP = "--http vouch.integrations.uvicorn_tls:HTTPProtocol"
_UVICORN_TLS = (
    "--ssl-keyfile server.key --ssl-certfile server.pem --ssl-ca-certs workspaces-ca.pem "
    "--ssl-cert-reqs 2"
)


def _why_no_peer(scope: Any, reason: str) -> str:
    """Why a call has no workspace, for the server's owner, and what to change."""
    if not isinstance(scope, dict):
        return (
            "a call came with no web request behind it (over stdio, for example), so there is no "
            "workspace certificate to read, and a guard with spiffe= refuses it. Serve it over HTTPS"
        )
    extensions = scope.get("extensions")
    tls = extensions.get("tls") if isinstance(extensions, dict) else None
    if not isinstance(tls, dict):
        # Without HTTPS both parts are missing: say so in one go.
        add = _UVICORN_HTTP if scope.get("scheme") == "https" else f"{_UVICORN_HTTP} {_UVICORN_TLS}"
        return (
            "the web server does not say which certificate a client used, so a guard with spiffe= "
            f"refuses every call. With uvicorn, add: {add}"
        )
    if tls.get("tls_used") is not True:
        return (
            "a call came without HTTPS, so there is no workspace certificate to read. With "
            f"uvicorn, add: {_UVICORN_TLS}"
        )
    if tls.get("client_cert_error") or not tls.get("client_cert_chain"):
        return (
            "a call came over a connection with no verified client certificate, so its workspace is "
            "not known. With uvicorn, ask for one: --ssl-ca-certs workspaces-ca.pem --ssl-cert-reqs 2"
        )
    why = {
        REASON_SVID_UNTRUSTED: "no authority in peer_certificate= signed it. If it was signed "
        "through another certificate, add that one to the same file",
        REASON_TRUST_DOMAIN: "peer_certificate= has no entry for its trust domain",
    }.get(reason, reason)
    return (
        f"a call came with a client certificate that names no workspace this server accepts ({why})"
    )


def _scope_certificates(scope: Any) -> Any:
    """The verified client certificate chain (leaf first) of an ASGI scope's
    ``tls`` extension."""
    if not isinstance(scope, dict):
        raise SpiffeError(REASON_SVID_UNAVAILABLE)
    extensions = scope.get("extensions")
    tls = extensions.get("tls") if isinstance(extensions, dict) else None
    if not isinstance(tls, dict) or tls.get("tls_used") is not True:
        raise SpiffeError(REASON_SVID_UNAVAILABLE)
    if tls.get("client_cert_error"):
        raise SpiffeError(REASON_SVID_UNTRUSTED)
    chain = tls.get("client_cert_chain")
    if isinstance(chain, (str, bytes)) or not chain:
        raise SpiffeError(REASON_SVID_UNAVAILABLE)
    items = list(chain)
    if not items or not all(isinstance(item, str) for item in items):
        raise SpiffeError(REASON_SVID_MALFORMED)
    return items


def tls_extension_from_ssl_object(ssl_object: Any) -> Dict[str, Any]:
    """The ASGI ``tls`` extension for a connection, for server integrators.

    On uvicorn, ``vouch.integrations.uvicorn_tls.HTTPProtocol`` does this for
    you. Other ASGI servers (Hypercorn, Daphne, Granian) do not fill the
    ``tls`` extension with a client certificate today either. A server hook or
    a protocol subclass can, with this: pass it the connection's
    ``ssl.SSLObject`` (``transport.get_extra_info("ssl_object")``) and set
    ``scope["extensions"]["tls"]`` to the result.

    It reports a client certificate only when the connection's context
    requires one (``CERT_REQUIRED``) and the handshake validated it (so
    ``getpeercert()`` is not empty). Otherwise ``client_cert_chain`` is left
    out and ``client_cert_error`` says why.

    The chain is the verified chain on Python 3.13 and later
    (``SSLObject.get_verified_chain``). On earlier versions it is the leaf
    alone, so only a leaf signed directly by an authority in the trust bundle
    is accepted; a leaf issued through an intermediate is refused.
    """
    import ssl

    if ssl_object is None:
        return {"tls_used": False}
    out: Dict[str, Any] = {"tls_used": True}
    context = getattr(ssl_object, "context", None)
    if getattr(context, "verify_mode", None) != ssl.CERT_REQUIRED:
        out["client_cert_error"] = "the server does not require and verify a client certificate"
        return out
    if not ssl_object.getpeercert():
        out["client_cert_error"] = "no validated client certificate"
        return out
    der = ssl_object.getpeercert(binary_form=True)
    if der:
        chain = [der]
        # Python 3.13 and later give the whole verified chain, so a workload
        # certificate issued through an intermediate can be read. Earlier
        # versions give the leaf alone: then only a leaf signed directly by an
        # authority in the trust bundle works through this helper.
        getter = getattr(ssl_object, "get_verified_chain", None)
        if callable(getter):
            try:
                verified = list(getter())
            except Exception:  # noqa: BLE001 - fall back to the leaf alone
                verified = []
            if verified and all(isinstance(item, (bytes, bytearray)) for item in verified):
                if bytes(verified[0]) == bytes(der):
                    chain = [bytes(item) for item in verified]
        out["client_cert_chain"] = [ssl.DER_cert_to_PEM_cert(item) for item in chain]
    return out


def _py_spiffe() -> Any:
    try:
        import spiffe  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            'reading SVIDs from the SPIFFE Workload API needs py-spiffe: pip install "vouch-protocol[spiffe]"'
        ) from exc
    return spiffe


def jwt_svid_facts(
    token: str,
    *,
    bundle: Any,
    audience: Union[str, Iterable[str]],
    now: Optional[datetime] = None,
) -> SvidFacts:
    """Check a JWT-SVID with py-spiffe and read its SPIFFE ID.

    Args:
      token: the JWT-SVID.
      bundle: the trust domain's py-spiffe ``JwtBundle``.
      audience: the audience the token must be for.
      now: the time to check expiry at (py-spiffe also checks it at the
        current time).

    Raises:
      SpiffeError: ``svid_malformed``, ``svid_expired`` or
        ``trust_domain_not_accepted``.
      ImportError: py-spiffe is not installed.
    """
    spiffe = _py_spiffe()
    wanted = {audience} if isinstance(audience, str) else set(audience)
    try:
        svid = spiffe.JwtSvid.parse_and_validate(token, bundle, wanted)
    except Exception as exc:  # noqa: BLE001 - py-spiffe raises several kinds
        text = str(exc).lower()
        if "expired" in text:
            raise SpiffeError(REASON_SVID_EXPIRED) from None
        if "trust domain" in text:
            raise SpiffeError(REASON_TRUST_DOMAIN) from None
        raise SpiffeError(REASON_SVID_MALFORMED) from None
    expiry = datetime.fromtimestamp(int(svid.expiry), tz=timezone.utc)
    if timefmt.resolve_now(now) > expiry:
        raise SpiffeError(REASON_SVID_EXPIRED)
    try:
        spiffe_id = str(_workload_id(str(svid.spiffe_id)))
    except SpiffeError:
        raise SpiffeError(REASON_SVID_MALFORMED) from None
    return SvidFacts(spiffe_id=spiffe_id, kind="jwt", not_after=expiry)


def fetch_svid(
    *,
    socket_path: Optional[str] = None,
    kind: str = "x509",
    audience: Optional[Union[str, Iterable[str]]] = None,
    timeout: float = 5.0,
    now: Optional[datetime] = None,
) -> SvidFacts:
    """Fetch this workload's SVID from the SPIFFE Workload API and check it.

    An X.509-SVID is checked against the trust bundle the same Workload API
    returns for its trust domain. A JWT-SVID (``kind="jwt"``, which needs
    ``audience``) is checked against the JWT bundle the Workload API returns.

    Args:
      socket_path: the Workload API socket, ``unix:///...``; by default the
        ``SPIFFE_ENDPOINT_SOCKET`` environment variable.

    Raises:
      SpiffeError: ``svid_unavailable`` when the Workload API gave nothing
        usable, or as :func:`x509_svid_facts` / :func:`jwt_svid_facts`.
      ImportError: py-spiffe is not installed.
    """
    spiffe = _py_spiffe()
    if kind not in ("x509", "jwt"):
        raise ValueError("kind must be 'x509' or 'jwt'")
    if kind == "jwt" and not audience:
        raise ValueError("a JWT-SVID needs an audience")
    try:
        client = spiffe.WorkloadApiClient(socket_path=socket_path, default_timeout=timeout)
    except Exception:  # noqa: BLE001 - no socket, bad address
        raise SpiffeError(REASON_SVID_UNAVAILABLE) from None
    try:
        if kind == "x509":
            try:
                context = client.fetch_x509_context()
                svid = context.default_svid
                bundle = context.x509_bundle_set.get_bundle_for_trust_domain(
                    svid.spiffe_id.trust_domain
                )
            except Exception:  # noqa: BLE001
                raise SpiffeError(REASON_SVID_UNAVAILABLE) from None
            if bundle is None:
                raise SpiffeError(REASON_SVID_UNTRUSTED)
            return x509_svid_facts(svid, bundle=bundle, now=now)
        wanted = {audience} if isinstance(audience, str) else set(audience or ())
        try:
            jwt_svid = client.fetch_jwt_svid(audience=wanted)
            bundles = client.fetch_jwt_bundles()
            jwt_bundle = bundles.get_bundle_for_trust_domain(jwt_svid.spiffe_id.trust_domain)
        except Exception:  # noqa: BLE001
            raise SpiffeError(REASON_SVID_UNAVAILABLE) from None
        if jwt_bundle is None:
            raise SpiffeError(REASON_SVID_UNTRUSTED)
        return jwt_svid_facts(jwt_svid.token, bundle=jwt_bundle, audience=wanted, now=now)
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# The binding credential
# ---------------------------------------------------------------------------


def issue_binding(
    signer: Any,
    svid: Union[SvidFacts, str],
    *,
    valid_seconds: int = DEFAULT_BINDING_SECONDS,
    now: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Sign a binding between the signer's DID and a SPIFFE ID, with two
    proofs, Ed25519 and ML-DSA, or with ``post_quantum=False`` the Ed25519
    proof alone.

    Args:
      signer: the agent, as a :class:`vouch.Signer` or a
        :class:`vouch.AgentIdentity` (it must hold its Ed25519 key, or sign through a
        backend).
      svid: the workload's checked SVID (:func:`fetch_svid`,
        :func:`x509_svid_facts`, :func:`jwt_svid_facts`), or a SPIFFE ID
        string when the caller has checked it some other way.
      valid_seconds: the binding's lifetime, 1 second to 30 days (default
        one day). It is independent of the SVID's: SVIDs rotate every hour or
        so, and the binding names the workload, which stays the same.
      now: the issue time (default now).
      post_quantum: sign with the ML-DSA key too (the default). The signer
        must hold one in this process.

    Returns:
      The signed ``VouchSpiffeBinding`` credential.

    Raises:
      SpiffeError: the SVID has expired or is not valid yet, or the SPIFFE
        ID is malformed.
      ValueError: ``valid_seconds`` is out of range, or the signer cannot
        sign (it holds no ML-DSA key, or its key is held elsewhere: the
        message says to add one or to sign with ``post_quantum=False``).
    """
    from vouch._lifetime import check_valid_seconds

    if post_quantum is not True and post_quantum is not False:
        raise ValueError("post_quantum is True or False")
    if valid_seconds is None:
        raise ValueError("valid_seconds must be a whole number of seconds greater than zero")
    check_valid_seconds(valid_seconds)
    if valid_seconds > MAX_BINDING_SECONDS:
        raise ValueError("valid_seconds must be at most 30 days")
    moment = timefmt.resolve_now(now)
    if isinstance(svid, SvidFacts):
        if svid.not_before is not None and moment < svid.not_before:
            raise SpiffeError(REASON_SVID_NOT_YET_VALID)
        if moment > svid.not_after:
            raise SpiffeError(REASON_SVID_EXPIRED)
        spiffe_id = _workload_id(svid.spiffe_id)
    else:
        spiffe_id = _workload_id(svid)
    signer = getattr(signer, "signer", signer)
    did = signer.get_did() if hasattr(signer, "get_did") else signer.did
    issued = moment.replace(microsecond=0)
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", BINDING_TYPE],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": did,
        "validFrom": timefmt.format_protocol_time(issued),
        "validUntil": timefmt.format_protocol_time(issued + timedelta(seconds=valid_seconds)),
        "credentialSubject": {
            "id": did,
            "spiffeId": str(spiffe_id),
            "trustDomain": spiffe_id.trust_domain,
        },
    }
    if post_quantum:
        from vouch.identity.root_of_trust import _sign

        return _sign(signer, credential, created=issued, post_quantum=True)
    key = getattr(signer, "_raw_priv", None) or getattr(signer, "_sign_func", None)
    if key is None:
        raise ValueError("the signer holds no key and no signing backend")
    credential["proof"] = data_integrity.build_proof(
        credential, key, signer.verification_method_id(), created=issued
    )
    return credential


@dataclass(frozen=True)
class BindingCheck:
    """The answer of :func:`verify_binding`.

    Attributes:
      valid: True when every check passed.
      reason: None when valid, else a fixed reason code.
      did: the agent DID the binding names (when readable).
      spiffe_id: the SPIFFE ID the binding names (when readable).
      valid_until: the binding's end (when readable).
    """

    valid: bool
    reason: Optional[str] = None
    did: Optional[str] = None
    spiffe_id: Optional[str] = None
    valid_until: Optional[str] = None

    def __bool__(self) -> bool:
        return self.valid


def is_binding(value: Any) -> bool:
    """Whether ``value`` says it is a binding. It checks nothing else."""
    types = value.get("type") if isinstance(value, dict) else None
    return isinstance(types, list) and BINDING_TYPE in types


def _binding_fields(binding: Any) -> Tuple[str, str, str, str, Any]:
    """(did, spiffe id, validFrom, validUntil, proof), or SpiffeError."""
    if not isinstance(binding, dict):
        raise SpiffeError(REASON_BINDING_MALFORMED)
    types = binding.get("type")
    if not isinstance(types, list) or BINDING_TYPE not in types:
        raise SpiffeError(REASON_BINDING_MALFORMED)
    if "VerifiableCredential" not in types:
        raise SpiffeError(REASON_BINDING_MALFORMED)
    issuer = binding.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    subject = binding.get("credentialSubject")
    if not isinstance(issuer, str) or not issuer.startswith("did:"):
        raise SpiffeError(REASON_BINDING_MALFORMED)
    if not isinstance(subject, dict):
        raise SpiffeError(REASON_BINDING_MALFORMED)
    if subject.get("id") != issuer:
        # A binding is the agent speaking for itself.
        raise SpiffeError(REASON_BINDING_WRONG_AGENT)
    try:
        spiffe_id = _workload_id(subject.get("spiffeId"))
    except SpiffeError:
        raise SpiffeError(REASON_BINDING_MALFORMED) from None
    if subject.get("trustDomain") != spiffe_id.trust_domain:
        raise SpiffeError(REASON_BINDING_MALFORMED)
    valid_from, valid_until = binding.get("validFrom"), binding.get("validUntil")
    if not timefmt.is_protocol_time(valid_from) or not timefmt.is_protocol_time(valid_until):
        raise SpiffeError(REASON_BINDING_MALFORMED)
    # One Ed25519 proof, or a set of it and an ML-DSA proof, by the issuer.
    proof = binding.get("proof")
    members = proof if isinstance(proof, list) else [proof]
    if not all(
        isinstance(one, dict) and data_integrity._proof_bound_to_issuer(one, issuer)
        for one in members
    ):
        raise SpiffeError(REASON_BINDING_MALFORMED)
    if isinstance(proof, list) and not _is_proof_set(proof):
        raise SpiffeError(REASON_BINDING_MALFORMED)
    return issuer, str(spiffe_id), valid_from, valid_until, proof


def _binding_key(did: str, public_key: Any, key_resolver: Optional[Callable[[str], Any]]) -> Any:
    from vouch.verifier import _coerce_any_public_key, _resolve_did_key

    candidate = public_key
    if candidate is None and key_resolver is not None:
        try:
            candidate = key_resolver(did)
        except Exception:  # noqa: BLE001 - a resolver that fails resolved no key
            raise SpiffeError(REASON_BINDING_KEY_UNRESOLVED) from None
    if candidate is not None:
        key = _coerce_any_public_key(candidate)
        if key is None:
            raise SpiffeError(REASON_BINDING_KEY_UNRESOLVED)
        if did.startswith("did:key:"):
            # A did:key carries its key: another key cannot speak for it.
            own = _resolve_did_key(did)
            if own is None or _raw(own) != _raw(key):
                raise SpiffeError(REASON_BINDING_SIGNATURE)
        return key
    key = _resolve_did_key(did)
    if key is None:
        raise SpiffeError(REASON_BINDING_KEY_UNRESOLVED)
    return key


def _raw(key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def verify_binding(
    binding: Any,
    *,
    public_key: Any = None,
    key_resolver: Optional[Callable[[str], Any]] = None,
    trust_domains: Optional[Iterable[str]] = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    max_lifetime_seconds: int = MAX_BINDING_SECONDS,
    check_window: bool = True,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> BindingCheck:
    """Verify a ``VouchSpiffeBinding`` credential.

    Checks, in order (the first failure wins): its shape (types, issuer is
    the subject, a workload SPIFFE ID with its trust domain, the window, an
    eddsa-jcs-2022 proof by the issuer's DID, alone or in a set with an
    ML-DSA proof); the issuer's key (``public_key``, then
    ``key_resolver(did)``, then a did:key's own key; a did:key binding must
    be signed by the key its DID carries); the signatures; the lifetime cap;
    the window (unless ``check_window`` is False); the accepted trust
    domains.

    Both proofs must hold, the ML-DSA one under ``mldsa_public_key`` (raw
    bytes or a "u" Multikey: the agent's ML-DSA key, as you pin it, since a
    did:key does not carry it). The Ed25519 proof alone is refused unless
    ``require_post_quantum=False`` and no ML-DSA key is given. With both of
    those, a set counts on its Ed25519 proof.

    Returns:
      A :class:`BindingCheck`; ``reason`` is a fixed code when not valid.
    """
    try:
        did, spiffe_id, valid_from, valid_until, _proof = _binding_fields(binding)
    except SpiffeError as exc:
        return BindingCheck(False, exc.reason)
    shown = BindingCheck(False, None, did, spiffe_id, valid_until)
    try:
        key = _binding_key(did, public_key, key_resolver)
        _check_proofs(binding, key, mldsa_public_key, require_post_quantum)
        _check_lifetime(valid_from, valid_until, max_lifetime_seconds)
        if check_window:
            state = timefmt.window_state(
                timefmt.resolve_now(now), valid_from, valid_until, clock_skew_seconds
            )
            if state == "expired":
                raise SpiffeError(REASON_BINDING_EXPIRED)
            if state != "ok":
                raise SpiffeError(REASON_BINDING_NOT_YET_VALID)
        _check_domain(spiffe_id, _accepted(trust_domains))
    except SpiffeError as exc:
        return BindingCheck(False, exc.reason, did, spiffe_id, valid_until)
    return BindingCheck(True, None, shown.did, shown.spiffe_id, shown.valid_until)


def _check_proofs(binding: Any, key: Any, mldsa_key: Any, require_post_quantum: bool) -> None:
    """The proofs of a binding under the rule :func:`verify_binding` states,
    or SpiffeError."""
    from vouch.crypto import data_integrity_hybrid
    from vouch.verifier import _coerce_mldsa_public_key

    if require_post_quantum is not True and require_post_quantum is not False:
        raise ValueError("require_post_quantum is True or False")
    ml: Optional[bytes] = None
    if mldsa_key is not None:
        ml = _coerce_mldsa_public_key(mldsa_key)
        if ml is None:
            raise ValueError("mldsa_public_key is not an ML-DSA public key")
    proof = binding["proof"]
    try:
        if ml is not None:
            ok = isinstance(proof, list) and data_integrity_hybrid.verify_dual(
                binding, ed25519_public_key=key, mldsa_public_key=ml
            )
        elif require_post_quantum:
            ok = False
        elif isinstance(proof, list):
            # Opted out, with no ML-DSA key to check: the set counts on its
            # Ed25519 proof, as a grant in a chain does.
            ok = _ed25519_member_holds(binding, key)
        else:
            ok = data_integrity.verify_proof(binding, key)
    except (ValueError, TypeError):
        ok = False
    if not ok:
        raise SpiffeError(REASON_BINDING_SIGNATURE)


def _is_proof_set(proof: List[Any]) -> bool:
    """Whether ``proof`` is a proof set: one Ed25519 proof, at most one ML-DSA
    proof (of any level) and one SLH-DSA proof, at least one of those two, and
    no other."""
    from vouch.crypto import data_integrity_hybrid as hybrid

    kinds = []
    for one in proof:
        suite = one.get("cryptosuite")
        if suite == hybrid.CRYPTOSUITE_EDDSA:
            kinds.append("eddsa")
        elif suite in hybrid.MLDSA_LEVEL_OF_SUITE:
            kinds.append("mldsa")
        elif suite == hybrid.CRYPTOSUITE_SLHDSA128:
            kinds.append("slhdsa128")
        else:
            return False
    return (
        kinds.count("eddsa") == 1
        and len(set(kinds)) == len(kinds)
        and ("mldsa" in kinds or "slhdsa128" in kinds)
    )


def _ed25519_member_holds(binding: Dict[str, Any], key: Any) -> bool:
    """Whether the Ed25519 proof of ``binding``'s proof set holds under
    ``key``."""
    from vouch.crypto import data_integrity_hybrid

    ed = next(
        one
        for one in binding["proof"]
        if one.get("cryptosuite") == data_integrity_hybrid.CRYPTOSUITE_EDDSA
    )
    return data_integrity.verify_proof({**binding, "proof": ed}, key)


def _check_lifetime(valid_from: str, valid_until: str, longest: int) -> None:
    lifetime = timefmt.parse_protocol_time(valid_until) - timefmt.parse_protocol_time(valid_from)
    if not 0 < lifetime.total_seconds() <= longest:
        raise SpiffeError(REASON_BINDING_TOO_LONG)


def _check_domain(spiffe_id: str, accepted: Optional[frozenset]) -> None:
    if accepted is not None and parse_spiffe_id(spiffe_id).trust_domain not in accepted:
        raise SpiffeError(REASON_TRUST_DOMAIN)


# ---------------------------------------------------------------------------
# The guard option
# ---------------------------------------------------------------------------


_MAX_BINDINGS_BYTES = 8 * 1024 * 1024


#: How long a key that a ``key_resolver`` gave counts before it is asked again.
_KEY_COUNTS_FOR = timedelta(minutes=5)


def _asked_once(
    resolver: Optional[Callable[[str], Any]], only: Optional[str] = None
) -> Optional[Callable[[str], Any]]:
    """``resolver`` for the length of one call: each key is looked up once,
    however many bindings the agent has. ``only``: the one agent to look up."""
    if resolver is None:
        return None
    answers: Dict[str, Any] = {}

    def ask(did: str) -> Any:
        if only is not None and did != only:
            return None
        if did not in answers:
            try:
                answers[did] = resolver(did)
            except Exception as exc:  # noqa: BLE001 - raised again below
                answers[did] = exc
        if isinstance(answers[did], Exception):
            raise answers[did]
        return answers[did]

    return ask


@dataclass
class _Held:
    """A binding a guard keeps. ``checked``: the did:key it names signed it,
    which stays so. ``asked``: when it was last checked with an answer of the
    ``key_resolver``. One with neither is checked at the agent's call.
    ``told``: the reasons the log has given for it not counting."""

    binding: Any
    valid_from: str
    valid_until: str
    spiffe_id: str
    checked: bool
    asked: Optional[datetime] = None
    told: Tuple[str, ...] = ()
    #: The ML-DSA key both its proofs last held under, so a call checked
    #: with that key does not check them again.
    held_with: Optional[bytes] = None


_Kept = Dict[str, List[_Held]]


def _read_bindings(path: str) -> bytes:
    text = read_regular_file(path, _MAX_BINDINGS_BYTES)
    if len(text) > _MAX_BINDINGS_BYTES:
        raise ValueError("it is too large")
    return text


def _bindings_in(text: bytes) -> List[Any]:
    """The bindings in a file: a list of them, or one."""
    try:
        held = json.loads(text.decode("utf-8-sig", "replace"))
    except (ValueError, RecursionError):
        raise ValueError("it is not JSON") from None
    if isinstance(held, dict):
        return [held]
    if not isinstance(held, list):
        raise ValueError("it holds no list of bindings")
    return held


class SpiffeBindings:
    """The bindings a guard accepts, and the check it runs with them.

    Give it to :class:`vouch.guard.Guard` (``spiffe=``) and pass the caller's
    mTLS peer SPIFFE ID on each :class:`vouch.guard.Call`
    (``peer_spiffe_id=``). After the credential has verified, the guard then
    also requires a valid binding, signed by the credential's verified
    issuer, that names exactly that SPIFFE ID. Otherwise it refuses with
    ``untrusted issuer`` and one of the fixed ``DETAIL_`` texts.

    Args:
      bindings: the file that holds them, such as ``"bindings.json"`` (what
        ``vouch bind`` writes), or the binding credentials themselves. A file
        is read again at every check, so a new binding counts at once and one
        that is taken out stops at once. Each binding is verified when it is
        read or added (its signature and shape then, its window at every
        check). For an agent that is not a did:key the signature is checked
        when it calls, with the key its call was checked with; the log says so
        once when that one does not verify.
      trust_domains: when given, the only trust domains accepted, for the
        peer and for the bindings.
      key_resolver: ``did -> public key``: a look-up of your own, to check
        bindings with its keys instead. A key it gives counts for five
        minutes, and then it is asked again. While it gives no key, that
        agent's bindings do not count; it is asked again at the agent's next
        call. (A did:key holds its own key. For one, an answer may only agree
        with that key, and an error still refuses.)
      accept_presented: also accept a binding that arrives with the call
        (``Call.spiffe_binding``), verified at that moment. Off by default:
        the server's own list is the safer source.
      clock_skew_seconds: allowed clock drift for the binding's window.

    Raises:
      SpiffeError: a binding given here does not verify. (While the program
        runs, one that does not verify is left out, the others go on
        counting, and the log names it.)
      OSError: the file cannot be read.
      ValueError: the file holds no list of bindings.
    """

    def __init__(
        self,
        bindings: Union[str, "os.PathLike[str]", Iterable[Any]] = (),
        *,
        trust_domains: Optional[Iterable[str]] = None,
        key_resolver: Optional[Callable[[str], Any]] = None,
        accept_presented: bool = False,
        clock_skew_seconds: int = 30,
        max_lifetime_seconds: int = MAX_BINDING_SECONDS,
    ) -> None:
        self._trust = _accepted(trust_domains)
        self._resolver = key_resolver
        self._accept_presented = bool(accept_presented)
        self._skew = timefmt.check_clock_skew(clock_skew_seconds)
        self._max = max_lifetime_seconds
        # did -> [(binding, validFrom, validUntil, spiffe id)], each verified
        # when added.
        self._by_did: _Kept = {}
        self._file: Optional[str] = None
        # What the file held when it was last read, and the bytes it was read
        # from: one value, so that calls side by side never mix two readings.
        self._read: Tuple[Optional[bytes], _Kept] = (None, {})
        self._told: Optional[str] = None
        if isinstance(bindings, (str, os.PathLike)):
            self._file = path_as_written(os.path.expanduser(bindings))
            text = _read_bindings(self._file)
            held, wrong = self._verified(_bindings_in(text), _asked_once(self._resolver))
            if wrong:
                raise wrong[0]
            self._read = (text, held)
            return
        for binding in [bindings] if isinstance(bindings, dict) else bindings:
            self.add(binding)

    def add(self, binding: Any) -> BindingCheck:
        """Verify a binding's shape and signature and keep it. The answer for
        one whose agent is not a did:key says ``binding_key_unresolved``: its
        signature is checked when that agent calls.

        Raises:
          SpiffeError: it does not verify (its window is checked at each call).
        """
        return self._add_to(self._by_did, binding, self._resolver)

    def _add_to(self, kept: _Kept, binding: Any, resolver: Any) -> BindingCheck:
        # Its Ed25519 proof now; its ML-DSA proof at each call, with the key
        # that call was checked with.
        check = verify_binding(
            binding,
            key_resolver=resolver,
            trust_domains=self._trust,
            max_lifetime_seconds=self._max,
            check_window=False,
            require_post_quantum=False,
        )
        # A did:key holds its key. Any other key may be found later: a lookup
        # that fails now is made again when the agent calls.
        waits = check.reason == REASON_BINDING_KEY_UNRESOLVED and (
            self._resolver is not None or not str(check.did).startswith("did:key:")
        )
        if not check.valid and not waits:
            raise SpiffeError(check.reason or REASON_BINDING_MALFORMED)
        assert check.did is not None and check.spiffe_id is not None
        if waits:
            # What takes no key is checked now.
            _check_lifetime(binding["validFrom"], binding["validUntil"], self._max)
            _check_domain(check.spiffe_id, self._trust)
        kept.setdefault(check.did, []).append(
            _Held(
                binding,
                binding["validFrom"],
                binding["validUntil"],
                check.spiffe_id,
                checked=check.valid and self._resolver is None,
                asked=timefmt.resolve_now(None) if check.valid and resolver is not None else None,
            )
        )
        return check

    def _verified(
        self, bindings: Iterable[Any], resolver: Any = None
    ) -> Tuple[_Kept, List[SpiffeError]]:
        """The bindings that count, and why each other one does not. Without
        ``resolver``, the key of an agent that is not a did:key is looked up
        when that agent calls."""
        kept: _Kept = {}
        wrong: List[SpiffeError] = []
        for number, binding in enumerate(bindings, 1):
            try:
                self._add_to(kept, binding, resolver)
            except SpiffeError as exc:
                from vouch.verifier import showable_did

                issuer = binding.get("issuer") if isinstance(binding, dict) else None
                by = f", by {issuer}" if showable_did(issuer) else ""
                where = path_as_found(self._file or "")
                wrong.append(SpiffeError(exc.reason, f"number {number} in {where}{by}"))
        return kept, wrong

    def _in_the_file(self) -> _Kept:
        """What the file holds now. While it cannot be used, nothing in it
        counts, and the log says why once."""
        if self._file is None:
            return {}
        try:
            text = _read_bindings(self._file)
            before, held = self._read
            if text != before:
                held, wrong = self._verified(_bindings_in(text))
                self._read = (text, held)
                for one in wrong:
                    logger.warning("Vouch Protocol: a SPIFFE binding does not count: %s", one)
            self._told = None
            return held
        except (OSError, ValueError) as exc:
            why = getattr(exc, "strerror", None) or getattr(exc, "reason", None) or str(exc)
        if why != self._told:
            self._told = why
            logger.warning(
                "Vouch Protocol: the file of SPIFFE bindings cannot be used, so none in it "
                "counts: %s (%s)",
                why,
                path_as_found(self._file),
            )
        return {}

    def _kept(self, did: str) -> List[_Held]:
        return self._by_did.get(did, []) + self._in_the_file().get(did, [])

    def _signed(
        self,
        held: _Held,
        did: str,
        key: Any,
        resolver: Any,
        moment: datetime,
        rule: Tuple[bool, Optional[bytes]] = (False, None),
    ) -> bool:
        """Whether ``held`` is signed by ``did``, whose call was checked with
        ``key``, under ``rule``: (post-quantum asked of ``did``, the ML-DSA
        key its call was checked with). The log says why not, once for each
        reason."""
        post_quantum, mldsa_key = rule
        if mldsa_key is not None or post_quantum:
            # Both proofs, the ML-DSA one under the key of this call.
            if mldsa_key is None or held.held_with != mldsa_key:
                held.held_with = None
                return self._check_held(held, did, key, resolver, moment, rule)
        if held.checked:
            return True
        asked = held.asked
        if asked is not None and abs(moment - asked) <= _KEY_COUNTS_FOR:
            return True
        return self._check_held(held, did, key, resolver, moment, rule)

    def _check_held(
        self,
        held: _Held,
        did: str,
        key: Any,
        resolver: Any,
        moment: datetime,
        rule: Tuple[bool, Optional[bytes]],
    ) -> bool:
        post_quantum, mldsa_key = rule
        check = verify_binding(
            held.binding,
            public_key=key,
            key_resolver=resolver,
            trust_domains=self._trust,
            max_lifetime_seconds=self._max,
            check_window=False,
            mldsa_public_key=mldsa_key,
            require_post_quantum=post_quantum,
        )
        if check.valid and mldsa_key is not None:
            held.held_with = mldsa_key
        # The agent's own key may change from call to call. The answer of your
        # key_resolver is kept for a while.
        held.asked = moment if check.valid and resolver is not None else None
        if check.valid:
            held.told = ()
        elif check.reason not in held.told:
            from vouch.verifier import showable_did

            held.told += (check.reason,)
            logger.warning(
                "Vouch Protocol: a SPIFFE binding does not count: %s (%s%s)%s",
                check.reason,
                held.spiffe_id,
                f", by {did}" if showable_did(did) else "",
                ". If the agent has a new key, run vouch bind again"
                if check.reason == REASON_BINDING_SIGNATURE
                else "",
            )
        return check.valid

    def spiffe_ids(self, did: str) -> List[str]:
        """The SPIFFE IDs kept for ``did`` (valid now or not)."""
        return [held.spiffe_id for held in self._kept(did)]

    def refusal(
        self,
        did: str,
        peer_spiffe_id: Optional[str],
        *,
        now: Optional[datetime] = None,
        presented: Any = None,
        post_quantum: bool = False,
        issuer_key: Any = None,
        issuer_mldsa_key: Any = None,
    ) -> Optional[str]:
        """None when ``peer_spiffe_id`` is bound to ``did``, else the fixed
        detail of the refusal.

        ``issuer_key``: the key ``did``'s call was checked with. The binding of
        an agent that is not a did:key must be signed with it.

        ``post_quantum``: post-quantum is asked of the issuer (its call
        carried such a proof, that key is pinned, or the policy requires
        one). ``issuer_mldsa_key``: the ML-DSA key its call was checked with
        (raw bytes or a "u" Multikey). A binding then counts with both
        proofs, the ML-DSA one under that key, and one with the Ed25519 proof
        alone does not."""
        return self._refusal_until(
            did,
            peer_spiffe_id,
            clock=lambda: timefmt.resolve_now(now),
            presented=presented,
            post_quantum=post_quantum,
            issuer_key=issuer_key,
            issuer_mldsa_key=issuer_mldsa_key,
        )[0]

    def _refusal_until(
        self,
        did: str,
        peer_spiffe_id: Optional[str],
        *,
        clock: Callable[[], datetime],
        presented: Any = None,
        post_quantum: bool = False,
        issuer_key: Any = None,
        issuer_mldsa_key: Any = None,
    ) -> Tuple[Optional[str], Optional[int]]:
        """What :meth:`refusal` answers, and with a yes the last moment the
        binding that counted still counts (its validUntil plus the clock
        skew, in nanoseconds since the epoch), else None. A binding counts
        only while its window holds after its key was looked up: ``clock`` is
        read again then. For the guard only."""
        if not peer_spiffe_id:
            return DETAIL_NO_PEER, None
        try:
            peer = str(_workload_id(peer_spiffe_id))
        except SpiffeError:
            return DETAIL_PEER_MALFORMED, None
        if self._trust is not None and parse_spiffe_id(peer).trust_domain not in self._trust:
            return DETAIL_TRUST_DOMAIN, None
        moment = clock()
        key = issuer_key if self._resolver is None else None
        rule = (bool(post_quantum), _mldsa_raw(issuer_mldsa_key))

        resolver = _asked_once(self._resolver, did)

        kept = self._kept(did)
        current = [
            held
            for held in kept
            if timefmt.window_state(moment, held.valid_from, held.valid_until, self._skew) == "ok"
        ]
        # The bindings that name this workspace come first: one of them is enough.
        current.sort(key=lambda held: held.spiffe_id != peer)
        bound: List[str] = []
        matched: Optional[int] = None
        for held in current:
            if not self._signed(held, did, key, resolver, moment, rule) or not self._counts_until(
                held.valid_until, clock()
            ):
                continue
            if held.spiffe_id == peer:
                return None, self._last_moment(held.valid_until)
            bound.append(held.spiffe_id)
        stale = bool(kept) and not bound
        if presented is not None and self._accept_presented:
            check = verify_binding(
                presented,
                public_key=key,
                key_resolver=resolver,
                trust_domains=self._trust,
                now=moment,
                clock_skew_seconds=self._skew,
                max_lifetime_seconds=self._max,
                mldsa_public_key=rule[1],
                require_post_quantum=rule[0],
            )
            if (
                check.valid
                and check.did == did
                and check.spiffe_id is not None
                and check.valid_until is not None
                and self._counts_until(check.valid_until, clock())
            ):
                bound.append(check.spiffe_id)
                if check.spiffe_id == peer:
                    matched = self._last_moment(check.valid_until)
            else:
                stale = True
        if peer in bound:
            return None, matched
        if bound:
            return DETAIL_MISMATCH, None
        return (DETAIL_BINDING_INVALID if stale else DETAIL_NO_BINDING), None

    def _counts_until(self, valid_until: str, moment: datetime) -> bool:
        """Whether a binding that ends at ``valid_until`` still counts at
        ``moment``, with this check's clock skew."""
        return timefmt.window_state(moment, None, valid_until, self._skew) != "expired"

    def _last_moment(self, valid_until: str) -> int:
        """The last moment (nanoseconds since the epoch) a binding that ends
        at ``valid_until`` still counts: its end plus this check's clock
        skew."""
        return timefmt.parse_protocol_time_ns(valid_until) + int(self._skew * 10**9)


def _mldsa_raw(key: Any) -> Optional[bytes]:
    """The raw ML-DSA key of ``key`` (raw bytes or a "u" Multikey), or None."""
    if key is None:
        return None
    from vouch.verifier import _coerce_mldsa_public_key

    raw = _coerce_mldsa_public_key(key)
    if raw is None:
        raise ValueError("issuer_mldsa_key is not an ML-DSA public key")
    return raw


def binding_digest(binding: Dict[str, Any]) -> str:
    """SHA-256 of a binding's canonical form (for logs and history)."""
    from vouch.crypto import jcs

    return hashlib.sha256(jcs.canonicalize(binding)).hexdigest()
