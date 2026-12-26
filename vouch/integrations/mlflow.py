"""
Vouch Protocol MLflow Integration.

Sign a model artifact with a Vouch Credential at log or registration time, so a
registered model carries verifiable lineage: who registered it, on whose
authority, and a content digest that breaks if the weights are tampered with.

This module has no hard dependency on MLflow. The core helpers operate on a file
or directory path, so they work with any artifact store. If MLflow is installed,
log the returned credential as a tag or artifact on the run.

Format versions: the credential's ``intent.resource`` is
``model:v2:sha256:<hex>`` (see :func:`compute_model_digest`). Credentials from
earlier releases carry ``model:sha256:<hex>``, a digest that could not tell
some different directory trees apart; they are refused with a reason that says
to sign the model again.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import struct
from typing import IO, Any, Dict, List, Optional, Tuple, Union

from vouch import Signer, Verifier
from vouch.signer import ParentCredential
from vouch.verifier import MissingMLDSA44KeyError, VerifyOutcome

_RESOURCE_PREFIX = "model:v2:sha256:"
_RESOURCE_PREFIX_V1 = "model:sha256:"
_DIGEST_DOMAIN = b"vouch-protocol/model-digest/v2\x00"
_CHUNK = 1 << 20
#: The deepest a model directory may be nested, in levels below its root.
MAX_TREE_DEPTH = 64

REASON_NO_ANCHOR = (
    "no trust anchor: pass public_key, expected_issuer or trusted_roots "
    "(for example the policy's trust.roots)"
)
REASON_V1_FORMAT = (
    "the model was signed in the older digest format; sign it again with this release"
)
REASON_DIGEST = "the model no longer matches the digest the credential was bound to"
REASON_BAD_EXPECTED_ISSUER = "expected_issuer is not a DID or a domain name"
REASON_EMPTY_ROOTS = "trusted_roots is empty: name at least one DID or domain you trust"
REASON_BAD_ROOTS = "trusted_roots holds something that is not a DID or a domain name"

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
# Walk a model directory through directory file descriptors: every
# sub-directory and file is opened relative to its parent's descriptor and
# never through a symlink. Where the platform lacks O_DIRECTORY, O_NOFOLLOW,
# dir_fd= or scandir on a descriptor (Windows), the path walk is used instead.
_FD_WALK = bool(
    _O_DIRECTORY
    and _O_NOFOLLOW
    and os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.scandir in os.supports_fd
)


class ModelDigestError(ValueError):
    """The model path holds something the digest refuses (a symlink, a device,
    a pipe or a socket), or a file changed while it was being hashed."""


def _u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def _open_regular(path: str, follow: bool) -> IO[bytes]:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    if not follow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise ModelDigestError(f"refusing a symlink: {os.path.basename(path)}") from None
        raise
    f = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
        f.close()
        raise ModelDigestError(f"not a regular file: {os.path.basename(path)}")
    return f


def _hash_open(h: Any, f: IO[bytes]) -> None:
    """Feed ``u64(size) || content`` of an open file into ``h``, refusing a
    file that is not exactly ``size`` bytes long when it is read."""
    size = os.fstat(f.fileno()).st_size
    h.update(_u64(size))
    remaining = size
    while remaining:
        chunk = f.read(min(_CHUNK, remaining))
        if not chunk:
            raise ModelDigestError("a file changed while it was being hashed")
        h.update(chunk)
        remaining -= len(chunk)
    if f.read(1):
        raise ModelDigestError("a file changed while it was being hashed")


def _hash_file(h: Any, path: str, follow: bool) -> None:
    """Feed ``u64(size) || content`` of the file at ``path`` into ``h``."""
    with _open_regular(path, follow) as f:
        _hash_open(h, f)


def _too_deep() -> ModelDigestError:
    return ModelDigestError(f"the model directory is nested more than {MAX_TREE_DEPTH} levels deep")


def _walk(root: str) -> List[Tuple[bytes, str, str]]:
    """Every entry under ``root`` as ``(relative path bytes, kind, full path)``,
    kind ``"d"`` (directory) or ``"f"`` (regular file), sorted by path.

    Raises:
        ModelDigestError: an entry is a symlink or a special file, or the
            tree is nested more than :data:`MAX_TREE_DEPTH` levels deep.
    """
    found: List[Tuple[bytes, str, str]] = []
    pending: List[Tuple[str, bytes, int]] = [(root, b"", 0)]
    while pending:
        folder, prefix, depth = pending.pop()
        if depth > MAX_TREE_DEPTH:
            raise _too_deep()
        with os.scandir(folder) as entries:
            for entry in entries:
                rel = prefix + os.fsencode(entry.name)
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISLNK(mode):
                    raise ModelDigestError(f"refusing a symlink: {os.fsdecode(rel)}")
                if stat.S_ISDIR(mode):
                    found.append((rel, "d", entry.path))
                    pending.append((entry.path, rel + b"/", depth + 1))
                elif stat.S_ISREG(mode):
                    found.append((rel, "f", entry.path))
                else:
                    raise ModelDigestError(f"refusing a special file: {os.fsdecode(rel)}")
    found.sort(key=lambda item: item[0])
    return found


_Identity = Tuple[int, int]


def _identity(st: os.stat_result) -> _Identity:
    return (st.st_dev, st.st_ino)


def _open_dir_at(name: Union[str, bytes], dir_fd: int, rel: bytes) -> int:
    """The descriptor of the directory ``name`` inside ``dir_fd``, opened
    without following a symlink.

    Raises:
        ModelDigestError: the entry is now a symlink or no longer a directory.
    """
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except OSError as e:
        # ELOOP on Linux and macOS, EMLINK on FreeBSD: the entry is a symlink.
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise ModelDigestError(f"refusing a symlink: {os.fsdecode(rel)}") from None
        if e.errno == errno.ENOTDIR:
            raise ModelDigestError("the model changed while it was being hashed") from None
        raise


def _walk_fd(root_fd: int) -> List[Tuple[bytes, str, _Identity]]:
    """:func:`_walk` through descriptors: ``(relative path bytes, kind,
    (device, inode))`` for every entry under the directory open as
    ``root_fd``, sorted by path. Each sub-directory is opened relative to its
    parent without following a symlink, and must still be the directory that
    was listed. At most one descriptor per level of the tree is open at once.

    Raises:
        ModelDigestError: an entry is a symlink or a special file, a
            directory was replaced while the tree was being read, or the
            tree is nested more than :data:`MAX_TREE_DEPTH` levels deep.
    """
    found: List[Tuple[bytes, str, _Identity]] = []
    # One frame per open directory: its descriptor, its path prefix and the
    # sub-directories still to visit (name, relative path, identity).
    frames: List[Tuple[int, bytes, List[Tuple[str, bytes, _Identity]]]] = []

    def enter(fd: int, prefix: bytes) -> None:
        subdirs: List[Tuple[str, bytes, _Identity]] = []
        frames.append((fd, prefix, subdirs))
        with os.scandir(fd) as entries:
            for entry in entries:
                rel = prefix + os.fsencode(entry.name)
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    raise ModelDigestError(f"refusing a symlink: {os.fsdecode(rel)}")
                if stat.S_ISDIR(st.st_mode):
                    found.append((rel, "d", _identity(st)))
                    subdirs.append((entry.name, rel, _identity(st)))
                elif stat.S_ISREG(st.st_mode):
                    found.append((rel, "f", _identity(st)))
                else:
                    raise ModelDigestError(f"refusing a special file: {os.fsdecode(rel)}")

    try:
        root_copy = os.dup(root_fd)
        enter(root_copy, b"")
        while frames:
            fd, _prefix, subdirs = frames[-1]
            if not subdirs:
                frames.pop()
                os.close(fd)
                continue
            name, rel, ident = subdirs.pop()
            if len(frames) > MAX_TREE_DEPTH:
                raise _too_deep()
            child = _open_dir_at(name, fd, rel)
            try:
                same = _identity(os.fstat(child)) == ident
            except OSError:
                os.close(child)
                raise
            if not same:
                os.close(child)
                raise ModelDigestError("the model changed while it was being hashed")
            enter(child, rel + b"/")
    finally:
        for fd, _prefix, _subdirs in frames:
            os.close(fd)
    found.sort(key=lambda item: item[0])
    return found


class _DirChain:
    """The open directories from the tree's root down to the one being read,
    kept between files of the same directory. Each one is opened relative to
    its parent without following a symlink, and must be the directory the
    walk listed."""

    def __init__(self, root_fd: int, identities: Dict[bytes, _Identity]) -> None:
        self._fds: List[int] = [root_fd]
        self._parts: List[bytes] = []
        self._identities = identities

    def dir_fd(self, parts: List[bytes]) -> int:
        common = 0
        while (
            common < len(self._parts)
            and common < len(parts)
            and self._parts[common] == parts[common]
        ):
            common += 1
        while len(self._parts) > common:
            self._parts.pop()
            os.close(self._fds.pop())
        for part in parts[common:]:
            rel = b"/".join(self._parts + [part])
            fd = _open_dir_at(part, self._fds[-1], rel)
            self._fds.append(fd)
            self._parts.append(part)
            if _identity(os.fstat(fd)) != self._identities.get(rel):
                raise ModelDigestError("the model changed while it was being hashed")
        return self._fds[-1]

    def close(self) -> None:
        """Close every directory but the root (the caller's)."""
        while len(self._fds) > 1:
            os.close(self._fds.pop())
        self._parts = []


def _hash_file_at(h: Any, name: bytes, dir_fd: int, ident: _Identity, rel: bytes) -> None:
    """Feed the file ``name`` inside ``dir_fd`` into ``h``, opened without
    following a symlink; it must be the regular file the walk listed."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | _O_NOFOLLOW
    try:
        fd = os.open(name, flags | _O_CLOEXEC, dir_fd=dir_fd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise ModelDigestError(f"refusing a symlink: {os.fsdecode(rel)}") from None
        raise
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ModelDigestError(f"not a regular file: {os.fsdecode(rel)}")
        if _identity(st) != ident:
            raise ModelDigestError("a file changed while it was being hashed")
        _hash_open(h, f)


def _hash_tree_fd(h: Any, path: str) -> None:
    """The directory part of the digest, read through descriptors."""
    # The path given may itself be a symlink to the model directory; inside
    # it nothing is followed.
    root_fd = os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        entries = _walk_fd(root_fd)
        chain = _DirChain(root_fd, {rel: ident for rel, kind, ident in entries if kind == "d"})
        try:
            for rel, kind, ident in entries:
                h.update(kind.encode("ascii"))
                h.update(_u64(len(rel)))
                h.update(rel)
                if kind == "f":
                    parent, _sep, name = rel.rpartition(b"/")
                    folder = chain.dir_fd(parent.split(b"/") if parent else [])
                    _hash_file_at(h, name, folder, ident, rel)
        finally:
            chain.close()
    finally:
        os.close(root_fd)


def _hash_tree_path(h: Any, path: str) -> None:
    """The directory part of the digest, read by path (platforms without
    descriptor-relative opens)."""
    for rel, kind, full in _walk(path):
        h.update(kind.encode("ascii"))
        h.update(_u64(len(rel)))
        h.update(rel)
        if kind == "f":
            _hash_file(h, full, follow=False)


def compute_model_digest(path: str) -> str:
    """Return the SHA-256 hex digest a model credential binds to.

    For a single file: a version label, then ``"F"``, the file's length and
    its bytes.

    For a directory: a version label, then ``"T"``, then every entry under it
    in sorted relative-path order (``/`` separated, compared as bytes). A
    sub-directory is written as ``"d"``, the path's length and the path; a
    file as ``"f"``, the path's length, the path, the content's length and the
    content. Because every field carries its length, two different trees can
    never produce the same byte stream. Empty directories count.

    The path you pass may itself be a symlink; inside a directory, symlinks
    and special files (devices, pipes, sockets) are refused rather than
    followed, so nothing outside the tree can change what was signed.

    On Linux, macOS and other POSIX systems the tree is read through
    directory file descriptors: each directory and file is opened relative to
    the directory that listed it, never through a symlink, and must still be
    the entry the listing saw. A directory swapped for a symlink while the
    digest is computed is refused, never followed. On platforms without
    ``O_NOFOLLOW``, ``O_DIRECTORY`` and ``dir_fd=`` support (Windows), the
    tree is walked by path, with every entry checked before it is read.

    Raises:
        ModelDigestError: the tree holds a symlink or special file, is nested
            more than :data:`MAX_TREE_DEPTH` levels deep, or a file or
            directory changed while it was being hashed.
        OSError: the path cannot be read.
    """
    h = hashlib.sha256()
    h.update(_DIGEST_DOMAIN)
    mode = os.stat(path).st_mode
    if stat.S_ISDIR(mode):
        h.update(b"T")
        if _FD_WALK:
            _hash_tree_fd(h, path)
        else:
            _hash_tree_path(h, path)
    elif stat.S_ISREG(mode):
        h.update(b"F")
        _hash_file(h, path, follow=True)
    else:
        raise ModelDigestError("the model path is neither a file nor a directory")
    return h.hexdigest()


def sign_model(
    signer: Signer,
    path: str,
    *,
    name: Optional[str] = None,
    parent_credential: Optional[ParentCredential] = None,
    hybrid: bool = False,
    valid_seconds: Optional[int] = None,
    post_quantum: Optional[bool] = None,
) -> Dict[str, Any]:
    """Issue a Vouch Credential binding the model at ``path`` to the signer.

    The credential's ``resource`` is the model's content digest
    (:func:`compute_model_digest`), so any change to the files, their names or
    the directory layout breaks verification.

    Args:
        signer: The registering principal's Signer.
        path: Path to the model file or directory.
        name: Human label for the model. Defaults to the basename of ``path``.
        parent_credential: Optional grant, or grant chain (a list of grants,
            root first), to sign under (delegation). Left out, it is signed
            under no grant: the one ``VOUCH_GRANT`` names is for tool calls.
        post_quantum: With True, sign with post-quantum signatures too
            (:meth:`Signer.sign_post_quantum`): the credential carries a
            proof set, Ed25519 with ML-DSA-44, and SLH-DSA too when the
            signer holds that key. With False or left out, it carries one
            signature (Ed25519). This is the name every Vouch Protocol SDK
            uses.
        hybrid: The earlier name of ``post_quantum``. It means the same and
            keeps working. Give one of the two.
        valid_seconds: Optional validity window override.

    Returns:
        A signed Vouch Credential dict. Log it as an MLflow tag or artifact.

    Raises:
        ModelDigestError: the model directory holds a symlink or special file.
        TypeError: ``hybrid`` is true and ``post_quantum`` is given too.
    """
    from vouch._names import switch_of

    hybrid = switch_of("post_quantum", post_quantum, "hybrid", hybrid)
    digest = compute_model_digest(path)
    target = name or os.path.basename(os.path.normpath(path)) or "model"
    intent = {"action": "register", "target": target, "resource": f"{_RESOURCE_PREFIX}{digest}"}
    # An Agent signs with the signer it holds.
    signer = getattr(signer, "signer", signer)
    issue = signer.sign_hybrid if hybrid else signer.sign
    return issue(
        intent=intent,
        parent_credential=parent_credential,
        valid_seconds=valid_seconds,
    )


# ---------------------------------------------------------------------------
# Whom a model verifier trusts (shared with the safetensors integration)
# ---------------------------------------------------------------------------


def _anchor_config_problem(expected_issuer: Any, trusted_roots: Any) -> Optional[str]:
    """Why the trust anchors given cannot be used (an empty or malformed
    ``expected_issuer`` or ``trusted_roots``), or None."""
    from vouch.trusted_roots import TrustedRootError, normalize_root
    from vouch.verifier import _normalize_trusted_roots

    if expected_issuer is not None:
        try:
            normalize_root(expected_issuer)
        except TrustedRootError:
            return REASON_BAD_EXPECTED_ISSUER
    if trusted_roots is not None:
        if isinstance(trusted_roots, str) and not trusted_roots.strip():
            return REASON_EMPTY_ROOTS
        try:
            dids = _normalize_trusted_roots(trusted_roots)[1]
        except (TypeError, ValueError):
            return REASON_BAD_ROOTS
        if not dids:
            return REASON_EMPTY_ROOTS
    return None


def _has_anchor(public_key: Any, expected_issuer: Optional[str], trusted_roots: Any) -> bool:
    """True when the caller named whom to trust."""
    return public_key is not None or expected_issuer is not None or trusted_roots is not None


def _anchor_problem(
    passport: Any, public_key: Any, expected_issuer: Optional[str], trusted_roots: Any
) -> Optional[str]:
    """Why a verified credential is still not one the caller trusts, or None.

    ``expected_issuer`` must be the credential's issuer. ``trusted_roots``
    (or, when nothing was named, the saved roots) must hold the issuer or the
    root of its delegation chain. A pinned ``public_key`` is an anchor by
    itself: the signature was checked against it.
    """
    from vouch.trusted_roots import normalize_root
    from vouch.verifier import _normalize_trusted_roots

    issuer = passport.iss
    if expected_issuer is not None and issuer != normalize_root(expected_issuer):
        return "the model was signed by another issuer than the one expected"
    roots: Optional[List[str]] = None
    if trusted_roots is not None:
        roots = _normalize_trusted_roots(trusted_roots)[1] or []
    elif public_key is None and expected_issuer is None:
        return REASON_NO_ANCHOR
    if roots is not None:
        chain = passport.delegation_chain or []
        if issuer not in roots and not (chain and chain[0].issuer in roots):
            return "the issuer is not one of the trusted roots"
    return None


def _resource_of(credential: Any) -> Optional[str]:
    if not isinstance(credential, dict):
        return None
    subject = credential.get("credentialSubject")
    intent = subject.get("intent") if isinstance(subject, dict) else None
    resource = intent.get("resource") if isinstance(intent, dict) else None
    return resource if isinstance(resource, str) else None


def _os_reason(error: OSError) -> str:
    """A plain reason for a read failure, without the path."""
    return error.strerror or type(error).__name__


def verify_model(
    path: str,
    credential: Dict[str, Any],
    public_key: Optional[Any] = None,
    *,
    expected_issuer: Optional[str] = None,
    trusted_roots: Optional[Any] = None,
    allow_did_resolution: bool = True,
    check_status: bool = True,
    replay_store: Optional[Any] = False,
    trusted_root: Optional[Any] = None,
) -> VerifyOutcome:
    """Verify a model credential: who signed it, and that the on-disk content
    still matches.

    A signature alone proves only that someone signed the model, so you also
    say whom you trust. Pass at least one of:

    - ``public_key``: the registering principal's key;
    - ``expected_issuer``: its DID (a bare domain means its did:web); the key
      is found from the DID (did:key offline, did:web through its DID
      document);
    - ``trusted_root``: who you trust, as one DID, a list of DIDs, or a
      ``{did: key}`` map; the issuer must be one of them, or its delegation
      chain must start at one. ``trusted_roots`` is its earlier name and
      means the same. Give one of the two.

    When none of the three is given, the model does not verify. The artifact is checked every time it is loaded, so it is not
    remembered as a one-time presentation unless you pass a ``replay_store``.

    Which signatures: the key here is an Ed25519 key, and the Ed25519
    signature is always checked. This call takes no ML-DSA-44 or SLH-DSA key.
    A credential that carries one of those signatures is checked with the key
    its issuer's DID document publishes.

    Returns:
        A :class:`~vouch.verifier.VerifyOutcome`: it unpacks as
        ``(is_valid, passport)`` and carries ``.reason`` when not valid.
        ``is_valid`` is False if the signature fails, the signer is not one
        you trust, the recomputed digest does not match, the model directory
        holds a symlink or special file or is nested more than 64 levels
        deep, the model cannot be read (missing, unreadable, too many open
        files), the credential uses the older digest format, or ``expected_issuer`` / ``trusted_root`` is empty or
        not a DID (or domain).

    Raises:
        TypeError: ``trusted_root`` and ``trusted_roots`` are both given.
    """
    from vouch._names import one_of

    trusted_roots = one_of("trusted_root", trusted_root, "trusted_roots", trusted_roots)
    problem = _anchor_config_problem(expected_issuer, trusted_roots)
    if problem is not None:
        return VerifyOutcome(False, None, problem)
    if not _has_anchor(public_key, expected_issuer, trusted_roots):
        return VerifyOutcome(False, None, REASON_NO_ANCHOR)
    resource = _resource_of(credential)
    if resource is not None and resource.startswith(_RESOURCE_PREFIX_V1):
        return VerifyOutcome(False, None, REASON_V1_FORMAT)
    try:
        expected = f"{_RESOURCE_PREFIX}{compute_model_digest(path)}"
    except ModelDigestError as e:
        return VerifyOutcome(False, None, f"the model cannot be checked: {e}")
    except OSError as e:
        return VerifyOutcome(False, None, f"the model cannot be read: {_os_reason(e)}")
    if resource != expected:
        return VerifyOutcome(False, None, REASON_DIGEST)
    try:
        outcome = Verifier.verify(
            credential,
            public_key=public_key,
            trusted_roots=trusted_roots,
            allow_did_resolution=allow_did_resolution,
            check_status=check_status,
            replay_store=replay_store,
            expected_resource=expected,
            # The signer is checked against the caller's anchor next.
            require_pinned_did_key=False,
        )
    except MissingMLDSA44KeyError:
        return VerifyOutcome(False, None, "the credential needs an ML-DSA-44 key to verify")
    ok, passport = outcome
    if not ok:
        return outcome
    if passport.resource != expected:
        return VerifyOutcome(False, passport, REASON_DIGEST)
    problem = _anchor_problem(passport, public_key, expected_issuer, trusted_roots)
    if problem is not None:
        return VerifyOutcome(False, passport, problem)
    return VerifyOutcome(True, passport)
