"""
``vouch sidecar``: find the Go sidecar binary and run it.

The signing sidecar is the Go program ``vouch-sidecar``. This command looks
for it and runs it with exactly the flags it was given, so
``vouch sidecar --did did:web:agent.example.com --policy vouch-policy.json`` and
``vouch-sidecar --did did:web:agent.example.com --policy vouch-policy.json`` do the
same thing. Run ``vouch sidecar --help`` for the flags.

Where it looks, in order:

1. ``VOUCH_SIDECAR_BIN``, the path to the binary;
2. ``vouch-sidecar`` on the ``PATH``;
3. the download cache, ``~/.vouch/bin``;
4. where ``go install`` puts a binary built from source: ``$GOBIN``,
   ``$GOPATH/bin``, ``~/go/bin``.

When none is found, ``vouch sidecar`` downloads the ready-made binary for this
platform from the sidecar's GitHub release (tag ``sidecar-v<version>``). The
release carries a ``SHA256SUMS`` file, and this package carries its own copy
of the hashes for the sidecar version it pins (``sidecar-hashes.json``, filled
in when that release is cut). The download is checked before it is marked
executable:

* for a version with pinned hashes, the binary must match the pinned hash, and
  ``SHA256SUMS`` must say the same; any disagreement is refused, so a release
  whose files were swapped after this package shipped is never run;
* the version this package names (``SIDECAR_VERSION``) is never downloaded
  without a pinned hash;
* for any other version, chosen with ``VOUCH_SIDECAR_VERSION`` and not pinned
  here, the binary must match ``SHA256SUMS`` from the same release, and a
  warning says the pin is not there.

A binary that fails the check is deleted and never run. Every redirect is
checked, and an https download is never followed to plain http. A cached
binary is hashed again before every run, against the pin, or, for a version
with no pin, against the ``SHA256SUMS`` hash recorded next to it when it was
downloaded; one that does not match is deleted. ``~/.vouch``, ``~/.vouch/bin``
and the cached binary must be this user's own: a symbolic link, or anything
other users can change, is never used. Set
``VOUCH_SIDECAR_NO_DOWNLOAD=1`` to turn the download off; the command then says
how to get a binary and exits with status 127.

``vouch sidecar --help`` (or ``-h``) never downloads. When a binary is already
installed it prints the sidecar's own flags; when none is, it prints what the
command does and how it gets the binary, and exits with status 0.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional

from vouch.servers._connection import shown_address

BINARY_ENV = "VOUCH_SIDECAR_BIN"
BINARY_NAME = "vouch-sidecar"
NOT_FOUND_STATUS = 127

#: The sidecar release this package downloads (the ``sidecar-v<version>`` tag).
SIDECAR_VERSION = "0.8.0"
#: Download a different sidecar release.
VERSION_ENV = "VOUCH_SIDECAR_VERSION"
#: Where the releases are, for a mirror: https only (plain http only on this machine).
RELEASES_ENV = "VOUCH_SIDECAR_RELEASES"
#: Set to 1 to never download.
NO_DOWNLOAD_ENV = "VOUCH_SIDECAR_NO_DOWNLOAD"
RELEASES_URL = "https://github.com/vouch-protocol/vouch/releases/download"
CHECKSUMS_NAME = "SHA256SUMS"
#: The pinned hashes shipped in this package: {version: {asset: sha256}}.
PINNED_HASHES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sidecar-hashes.json")

#: The platforms the release builds a binary for: (operating system, CPU).
PLATFORMS = (
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
)

_MAX_BINARY_BYTES = 256 * 1024 * 1024
_MAX_CHECKSUMS_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 60
# A download host has several addresses. One that does not answer is given up
# after this long, and the next one is tried.
_CONNECT_SECONDS = 5
_MAX_REDIRECTS = 5
# Each pattern must match the whole text (fullmatch): "$" would also let a
# trailing newline through.
_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_SUM_LINE_RE = re.compile(r"([0-9a-fA-F]{64}) [ *](\S+)")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
#: Next to a cached binary of a version with no pin: the SHA-256 it was
#: checked against when it was downloaded.
_DIGEST_SUFFIX = ".sha256"

INSTALL_HELP = (
    "vouch sidecar runs the Go sidecar binary (vouch-sidecar), and none was found.\n"
    "Get it one of these ways:\n"
    "  download the binary for your platform from a sidecar-v* release at\n"
    "    https://github.com/vouch-protocol/vouch/releases (check it against SHA256SUMS)\n"
    "  docker run ghcr.io/vouch-protocol/sidecar:latest   (the container image)\n"
    "  build it from source: bash go-sidecar/build-native.sh, then\n"
    "    go build ./cmd/vouch-sidecar in go-sidecar (needs Rust, Go and a C compiler)\n"
    f"Or set {BINARY_ENV} to the path of a vouch-sidecar binary you already have."
)


#: The arguments that ask for help. The Go flag package accepts all three.
HELP_FLAGS = ("-h", "--help", "-help")


def wants_help(args: List[str]) -> bool:
    """Whether args ask for help: a help flag before any ``--``."""
    for arg in args:
        if arg == "--":
            return False
        if arg in HELP_FLAGS:
            return True
    return False


def launcher_help(environ: Optional[Mapping[str, str]] = None) -> str:
    """What ``vouch sidecar --help`` prints when no binary is installed yet."""
    env = os.environ if environ is None else environ
    try:
        version = _version(env)
    except DownloadRefused:
        version = SIDECAR_VERSION
    return (
        "usage: vouch sidecar [flags]\n"
        "\n"
        "Runs the Vouch Protocol signing sidecar, the Go program vouch-sidecar, with\n"
        "the flags you give it. The sidecar holds the agent's key and signs what the\n"
        "agent is about to do.\n"
        "\n"
        "The vouch-sidecar binary is not installed yet, so its flags cannot be listed\n"
        "here. The first `vouch sidecar` run downloads the ready-made binary for this\n"
        f"platform from the sidecar-v{version} release, checks its SHA-256 against the\n"
        f"hash pinned in this package and the release's {CHECKSUMS_NAME}, and saves it in\n"
        f"{cache_dir(env)}. After that, `vouch sidecar --help` lists every flag.\n"
        "\n"
        "Where it looks for the binary, in order:\n"
        f"  {BINARY_ENV}, vouch-sidecar on the PATH, {cache_dir(env)},\n"
        "  then $GOBIN, $GOPATH/bin and ~/go/bin\n"
        "\n"
        "Environment:\n"
        f"  {BINARY_ENV}           the path of a vouch-sidecar binary to run\n"
        f"  {VERSION_ENV}       download a different sidecar release\n"
        f"  {RELEASES_ENV}      download from a mirror (https only)\n"
        f"  {NO_DOWNLOAD_ENV}=1  never download\n"
    )


class BinaryNotFound(RuntimeError):
    """No Go sidecar binary was found. ``help`` says what to do next."""

    @property
    def help(self) -> Optional[str]:
        """What to do next: get the binary, or name one already there."""
        from vouch._help import help_for_group

        return help_for_group("sidecar-binary")


class DownloadRefused(BinaryNotFound):
    """The sidecar binary could not be downloaded, or the download failed its
    SHA-256 check. Nothing was installed."""


def _executable(path: str) -> bool:
    return os.path.isfile(path) and os.access(path, os.X_OK)


def _os_name(system: Optional[str]) -> str:
    name = sys.platform if system is None else system
    if name == "win32":
        return "windows"
    if name.startswith("linux"):
        return "linux"
    return name


def _exe_suffix(os_name: str) -> str:
    return ".exe" if os_name == "windows" else ""


def platform_tag(system: Optional[str] = None, machine: Optional[str] = None) -> str:
    """This platform as the release names it, for example ``linux-amd64``.

    Args:
      system: a ``sys.platform`` value (default: this one).
      machine: a ``platform.machine()`` value (default: this one).

    Raises:
      DownloadRefused: the release has no binary for this platform.
    """
    os_name = _os_name(system)
    cpu = (platform.machine() if machine is None else machine).lower()
    cpu = {"x86_64": "amd64", "aarch64": "arm64"}.get(cpu, cpu)
    if (os_name, cpu) not in PLATFORMS:
        raise DownloadRefused(
            f"there is no ready-made vouch-sidecar binary for {os_name}-{cpu}.\n" + INSTALL_HELP
        )
    return f"{os_name}-{cpu}"


def asset_name(tag: str) -> str:
    """The release asset for a platform tag, for example ``vouch-sidecar-linux-amd64``."""
    return f"{BINARY_NAME}-{tag}{_exe_suffix(tag.split('-', 1)[0])}"


def _home(env: Mapping[str, str]) -> str:
    return env.get("HOME") or os.path.expanduser("~")


def cache_dir(environ: Optional[Mapping[str, str]] = None) -> str:
    """Where downloaded binaries are kept: ``~/.vouch/bin``."""
    env = os.environ if environ is None else environ
    return os.path.join(_home(env), ".vouch", "bin")


def _version(env: Mapping[str, str]) -> str:
    version = env.get(VERSION_ENV) or SIDECAR_VERSION
    if version.startswith("v"):
        version = version[1:]
    if not _VERSION_RE.fullmatch(version):
        raise DownloadRefused(f"{VERSION_ENV} is {version!r}, which is not a version like 1.2.3")
    return version


def _cached_path(env: Mapping[str, str], version: str, os_name: str) -> str:
    return os.path.join(cache_dir(env), f"{BINARY_NAME}-{version}{_exe_suffix(os_name)}")


def _unsafe(path: str, want_dir: bool) -> Optional[str]:
    """Why ``path`` may not hold or be a binary this command runs, or None.

    It must be a real directory (or regular file), not a symbolic link, and
    no user other than its owner (this user or root) may change it."""
    from vouch.policy._file import _others_can_write

    try:
        st = os.lstat(path)
    except OSError as e:
        return f"{path} cannot be read: {e}"
    if stat.S_ISLNK(st.st_mode):
        return f"{path} is a symbolic link"
    if want_dir and not stat.S_ISDIR(st.st_mode):
        return f"{path} is not a directory"
    if not want_dir and not stat.S_ISREG(st.st_mode):
        return f"{path} is not a regular file"
    if _others_can_write(st):
        return f"{path} can be changed by other users"
    return None


def _unsafe_home(env: Mapping[str, str]) -> Optional[str]:
    """Why the home folder may not hold the download cache, or None: another
    user can change it, and so could swap ``~/.vouch`` for their own."""
    from vouch.policy._file import _others_can_write

    home = os.path.dirname(os.path.dirname(cache_dir(env)))
    try:
        st = os.stat(home)
    except OSError as e:
        return f"{home} cannot be read: {e}"
    if not stat.S_ISDIR(st.st_mode):
        return f"{home} is not a directory"
    if _others_can_write(st):
        return f"{home} can be changed by other users"
    return None


def _unsafe_cache(env: Mapping[str, str]) -> Optional[str]:
    """Why the download cache (the home folder, ``~/.vouch`` and
    ``~/.vouch/bin``) may not be used, or None."""
    if os.name == "posix":
        problem = _unsafe_home(env)
        if problem is not None:
            return problem
    folder = cache_dir(env)
    for path in (os.path.dirname(folder), folder):
        problem = _unsafe(path, want_dir=True)
        if problem is not None:
            return problem
    return None


def _prepare_cache(env: Mapping[str, str]) -> str:
    """Create the download cache, private to this user, and check it.

    Raises:
      DownloadRefused: it is a symbolic link, or other users can change it.
    """
    folder = cache_dir(env)
    top = os.path.dirname(folder)
    try:
        os.makedirs(os.path.dirname(top), exist_ok=True)
    except OSError as e:
        raise DownloadRefused(f"{os.path.dirname(top)} could not be created: {e}") from e
    if os.name == "posix":
        problem = _unsafe_home(env)
        if problem is not None:
            raise DownloadRefused(
                f"refused to download into {folder}: {problem}. Nothing was installed."
            )
    # Each level is created, then checked before anything is made inside it,
    # so a symbolic link in place of ~/.vouch is refused before bin is made
    # through it.
    for path in (top, folder):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        except OSError as e:
            raise DownloadRefused(f"{path} could not be created: {e}") from e
        problem = _unsafe(path, want_dir=True)
        if problem is not None:
            raise DownloadRefused(
                f"refused to download into {folder}: {problem}. Nothing was installed."
            )
    problem = _unsafe_cache(env)
    if problem is not None:
        raise DownloadRefused(
            f"refused to download into {folder}: {problem}. Nothing was installed."
        )
    return folder


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _allowed(url: str) -> bool:
    """https anywhere, plain http only to this machine."""
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and _loopback(parts.hostname))


def _releases_url(env: Mapping[str, str]) -> str:
    base = (env.get(RELEASES_ENV) or RELEASES_URL).rstrip("/")
    if "@" in base:
        # A password can hold a mark that ends the name of a host, so no part
        # of such an address is safe to show.
        raise DownloadRefused(
            f"{RELEASES_ENV} has an @ in it. A download address takes no user name and no "
            "password: leave them out"
        )
    if not _allowed(base):
        raise DownloadRefused(
            f"{RELEASES_ENV} is {shown_address(base)!r}: binaries are downloaded over https only "
            "(plain http only from this machine)"
        )
    return base


def _allowed_redirect(previous: str, newurl: str) -> bool:
    """A redirect the download may follow: to a URL it may use, and never
    from https to plain http (not even to this machine)."""
    if not _allowed(newurl):
        return False
    was_https = urllib.parse.urlsplit(previous).scheme == "https"
    return not was_https or urllib.parse.urlsplit(newurl).scheme == "https"


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to a URL the download may use, checked at every hop."""

    max_redirections = _MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not _allowed_redirect(req.full_url, newurl):
            raise DownloadRefused(
                f"{shown_address(req.full_url)} redirected to {shown_address(newurl)}, which is not https"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _reach(address, timeout, source_address=None):  # type: ignore[no-untyped-def]
    found = socket.create_connection(address, _CONNECT_SECONDS, source_address)
    found.settimeout(timeout)
    return found


class _Connection(http.client.HTTPSConnection):
    """Waits less long for an address to answer than for the download, or for
    a proxy that has to find the way first."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = _reach


class _HTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):  # type: ignore[no-untyped-def]
        return self.do_open(_Connection, req)


_OPENER = urllib.request.build_opener(_CheckedRedirects, _HTTPS)


def _fetch(url: str, limit: int, sink: Callable[[bytes], None]) -> None:
    """Fetch url into sink, refusing more than limit bytes and a redirect to
    anything but https (at every hop; an https URL is never followed to plain
    http)."""
    if not _allowed(url):
        raise DownloadRefused(f"{shown_address(url)} is not https")
    try:
        with _OPENER.open(url, timeout=_TIMEOUT_SECONDS) as response:
            if not _allowed_redirect(url, response.geturl()):
                raise DownloadRefused(
                    f"{shown_address(url)} redirected to {shown_address(response.geturl())}, which is not https"
                )
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise DownloadRefused(f"{shown_address(url)} is larger than {limit} bytes")
                sink(chunk)
    except urllib.error.HTTPError as e:
        raise DownloadRefused(
            f"{shown_address(url)} could not be downloaded (HTTP {e.code})"
        ) from e
    except http.client.InvalidURL:  # its words repeat part of the address
        raise DownloadRefused(
            f"{shown_address(url)} could not be downloaded: it is not an address a download can use"
        ) from None
    except (urllib.error.URLError, OSError) as e:
        raise DownloadRefused(f"{shown_address(url)} could not be downloaded: {e}") from e


def parse_checksums(text: str) -> Dict[str, str]:
    """``SHA256SUMS`` (the ``sha256sum`` output format) as {file name: hex digest}.

    Raises:
      DownloadRefused: a line is not in that format, or one file is listed twice.
    """
    sums: Dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = _SUM_LINE_RE.fullmatch(line)
        if not match:
            raise DownloadRefused(f"{CHECKSUMS_NAME} line {number} is not '<sha256>  <file>'")
        digest, name = match.group(1).lower(), match.group(2)
        if name in sums:
            raise DownloadRefused(f"{CHECKSUMS_NAME} lists {name} more than once")
        sums[name] = digest
    return sums


def load_pinned_hashes(path: Optional[str] = None) -> Dict[str, Dict[str, str]]:
    """The pinned hashes shipped in this package, as {version: {asset: sha256}}.

    Args:
      path: the file to read (default ``PINNED_HASHES_FILE``).

    Raises:
      DownloadRefused: the file is missing or is not in that shape. A download
        never goes ahead on a pin file it cannot read.
    """
    path = PINNED_HASHES_FILE if path is None else path
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise DownloadRefused(f"the pinned sidecar hashes ({path}) could not be read: {e}") from e
    if not isinstance(data, dict):
        raise DownloadRefused(f"the pinned sidecar hashes ({path}) are not a JSON object")
    pins: Dict[str, Dict[str, str]] = {}
    for version, assets in data.items():
        if not _VERSION_RE.fullmatch(version) or not isinstance(assets, dict):
            raise DownloadRefused(
                f"the pinned sidecar hashes ({path}) have a bad entry {version!r}"
            )
        for name, digest in assets.items():
            if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
                raise DownloadRefused(
                    f"the pinned sidecar hashes ({path}) have a bad hash for {version} {name}"
                )
        pins[version] = dict(assets)
    return pins


def download_binary(
    environ: Optional[Mapping[str, str]] = None,
    *,
    system: Optional[str] = None,
    machine: Optional[str] = None,
) -> str:
    """Download the sidecar binary for this platform into ``~/.vouch/bin``.

    The release's ``SHA256SUMS`` is fetched first. When this package pins
    hashes for the version, the pinned hash is the one the binary must match,
    and ``SHA256SUMS`` must agree with it before the binary is fetched. For a
    version with no pin, the ``SHA256SUMS`` entry is used. The binary is
    written to a temporary file next to its final name and its SHA-256 is
    compared with the expected hash. Only a match is made executable and moved
    into place. Anything else leaves nothing behind.

    Returns:
      The path of the installed binary.

    Raises:
      DownloadRefused: the platform has no binary, the release or the asset
        is missing, the checksum file has no entry for it, the pinned hash and
        ``SHA256SUMS`` disagree, or the SHA-256 differs.
    """
    env = os.environ if environ is None else environ
    tag = platform_tag(system, machine)
    os_name = tag.split("-", 1)[0]
    version = _version(env)
    release = f"{_releases_url(env)}/sidecar-v{version}"
    asset = asset_name(tag)
    pinned_assets = load_pinned_hashes().get(version)
    if pinned_assets is None and version == SIDECAR_VERSION:
        raise DownloadRefused(
            f"this package has no pinned hashes for sidecar-v{version}, the version it "
            "downloads, so it cannot check the download. Nothing was installed.\n" + INSTALL_HELP
        )

    raw = bytearray()
    _fetch(f"{release}/{CHECKSUMS_NAME}", _MAX_CHECKSUMS_BYTES, raw.extend)
    try:
        sums = parse_checksums(bytes(raw).decode("utf-8"))
    except UnicodeDecodeError as e:
        raise DownloadRefused(f"{CHECKSUMS_NAME} of sidecar-v{version} is not text") from e
    listed = sums.get(asset)
    if listed is None:
        raise DownloadRefused(f"{CHECKSUMS_NAME} of sidecar-v{version} has no entry for {asset}")
    if pinned_assets is None:
        expected, source = listed, CHECKSUMS_NAME
        print(
            f"vouch sidecar: WARNING: no pinned hash for sidecar-v{version} in this package "
            f"({VERSION_ENV} is set), checking against {CHECKSUMS_NAME} only",
            file=sys.stderr,
        )
    else:
        pinned = pinned_assets.get(asset)
        if pinned is None:
            raise DownloadRefused(
                f"this package pins sidecar-v{version} but has no hash for {asset}. "
                "Nothing was installed."
            )
        if not hmac.compare_digest(pinned, listed):
            raise DownloadRefused(
                f"refused {asset} of sidecar-v{version}: {CHECKSUMS_NAME} says {listed}, "
                f"but the hash pinned in this package is {pinned}. Nothing was installed."
            )
        expected, source = pinned, f"the pinned hash and {CHECKSUMS_NAME}"

    print(f"vouch sidecar: downloading {asset} (sidecar-v{version})", file=sys.stderr)
    folder = _prepare_cache(env)
    final = _cached_path(env, version, os_name)
    record = final + _DIGEST_SUFFIX
    fd, partial = tempfile.mkstemp(prefix=f".{asset}.", suffix=".part", dir=folder)
    installed = False
    try:
        digest = hashlib.sha256()
        with os.fdopen(fd, "wb") as out:

            def sink(chunk: bytes) -> None:
                digest.update(chunk)
                out.write(chunk)

            _fetch(f"{release}/{asset}", _MAX_BINARY_BYTES, sink)
        got = digest.hexdigest()
        if not hmac.compare_digest(got, expected):
            raise DownloadRefused(
                f"refused {asset} of sidecar-v{version}: its SHA-256 is {got}, "
                f"but {source} says {expected}. Nothing was installed."
            )
        os.chmod(partial, 0o700)
        if pinned_assets is None:
            # A version with no pin keeps the hash it was checked against,
            # so the cached binary is checked again before every run.
            _write_record(folder, record, expected)
        os.replace(partial, final)
        installed = True
    finally:
        if not installed:
            try:
                os.unlink(partial)
            except FileNotFoundError:
                pass
    print(f"vouch sidecar: SHA-256 matches {source}, installed {final}", file=sys.stderr)
    return final


def _write_record(folder: str, record: str, digest: str) -> None:
    fd, partial = tempfile.mkstemp(prefix=".digest.", suffix=".part", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as out:
            out.write(digest + "\n")
        os.replace(partial, record)
    except BaseException:
        try:
            os.unlink(partial)
        except FileNotFoundError:
            pass
        raise


def _read_record(record: str) -> Optional[str]:
    """The SHA-256 recorded for a cached binary, or None when there is no
    usable record."""
    if _unsafe(record, want_dir=False) is not None:
        return None
    try:
        with open(record, "r", encoding="ascii") as f:
            text = f.read(200)
    except (OSError, UnicodeDecodeError):
        return None
    digest = text[:-1] if text.endswith("\n") else text
    return digest if _DIGEST_RE.fullmatch(digest) else None


def _fd_sha256(fd: int) -> str:
    """The SHA-256 of the whole file open at ``fd``, read from its start."""
    digest = hashlib.sha256()
    offset = 0
    while True:
        chunk = os.pread(fd, 1024 * 1024, offset)
        if not chunk:
            break
        digest.update(chunk)
        offset += len(chunk)
    return digest.hexdigest()


#: Cached binaries that were hashed and matched, each with the descriptor the
#: hash was read from, so the program run is the one that was checked.
_VERIFIED: Dict[str, int] = {}


def _open_cached(path: str) -> int:
    """Open a cached binary without following a link, and check the file that
    was opened: a regular file no other user can change.

    Raises:
      OSError: it cannot be opened, is a link, or breaks that rule.
    """
    from vouch.policy._file import _others_can_write

    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or _others_can_write(st):
            raise OSError(f"{path} is not a regular file of this user's own")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _checked_cache(
    env: Mapping[str, str], system: Optional[str], machine: Optional[str]
) -> Optional[str]:
    """The cached binary for this version, when it may be run.

    The cache folders and the binary must be this user's own: no symbolic
    link, and nothing other users can change. A cached binary of a pinned
    version is hashed again and must match the pin; one that does not is
    deleted. A cached binary of this package's own version with no pin is
    never run. A cached binary of another version with no pin is hashed again
    and must match the ``SHA256SUMS`` hash recorded when it was downloaded;
    one with no record is never run.
    """
    try:
        version = _version(env)
        tag = platform_tag(system, machine)
    except DownloadRefused:
        return None
    cached = _cached_path(env, version, tag.split("-", 1)[0])
    if not os.path.lexists(cached):
        return None
    problem = _unsafe_cache(env) or _unsafe(cached, want_dir=False)
    if problem is not None:
        print(f"vouch sidecar: not running the cached binary: {problem}", file=sys.stderr)
        return None
    if not _executable(cached):
        return None
    try:
        pinned_assets = load_pinned_hashes().get(version)
    except DownloadRefused:
        return None
    if pinned_assets is None:
        if version == SIDECAR_VERSION:
            return None
        pinned = _read_record(cached + _DIGEST_SUFFIX)
    else:
        pinned = pinned_assets.get(asset_name(tag))
    if pinned is None:
        return None
    try:
        # Hashed from one descriptor, opened without following a link; the
        # same descriptor is what main() runs where the system allows it.
        fd = _open_cached(cached)
    except OSError:
        return None
    try:
        ok = hmac.compare_digest(_fd_sha256(fd), pinned)
    except OSError:
        ok = False
    if ok:
        old_fd = _VERIFIED.pop(cached, None)
        if old_fd is not None:
            os.close(old_fd)
        _VERIFIED[cached] = fd
        return cached
    os.close(fd)
    against = "pinned in this package" if pinned_assets is not None else "it was checked against"
    print(
        f"vouch sidecar: the cached {cached} does not match the hash {against}; deleted it",
        file=sys.stderr,
    )
    for path in (cached, cached + _DIGEST_SUFFIX):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    return None


def find_binary(
    environ: Optional[Mapping[str, str]] = None,
    *,
    download: bool = False,
    system: Optional[str] = None,
    machine: Optional[str] = None,
) -> str:
    """The path of the Go sidecar binary.

    Args:
      environ: the environment to read (default ``os.environ``).
      download: when no binary is found, download the release binary for this
        platform, unless ``VOUCH_SIDECAR_NO_DOWNLOAD`` is set.
      system, machine: the platform, for tests (default: this one).

    Raises:
      BinaryNotFound: there is none, or ``VOUCH_SIDECAR_BIN`` names a file
        that is not an executable program.
      DownloadRefused: the download failed or did not match ``SHA256SUMS``.
    """
    env = os.environ if environ is None else environ
    named = env.get(BINARY_ENV, "")
    if named:
        if not _executable(named):
            raise BinaryNotFound(f"{BINARY_ENV} is {named!r}, which is not an executable file")
        return named
    os_name = _os_name(system)
    exe = BINARY_NAME + _exe_suffix(os_name)
    on_path = shutil.which(exe, path=env.get("PATH"))
    if on_path:
        return on_path
    folders = []
    cached = _checked_cache(env, system, machine)
    if cached is not None:
        return cached
    if env.get("GOBIN"):
        folders.append(env["GOBIN"])
    for gopath in (env.get("GOPATH") or "").split(os.pathsep):
        if gopath:
            folders.append(os.path.join(gopath, "bin"))
    folders.append(os.path.join(_home(env), "go", "bin"))
    for folder in folders:
        candidate = os.path.join(folder, exe)
        if _executable(candidate):
            return candidate
    if download and env.get(NO_DOWNLOAD_ENV, "") in ("", "0"):
        return download_binary(env, system=system, machine=machine)
    raise BinaryNotFound(INSTALL_HELP)


def main(argv: Optional[List[str]] = None) -> int:
    """Run the Go sidecar with ``argv``; returns its exit status, or 127 when
    there is no binary to run."""
    args = list(sys.argv[1:] if argv is None else argv)
    if wants_help(args):
        # A help request never downloads: an installed binary prints its own
        # flags, and with none this prints what the command does.
        try:
            binary = find_binary(download=False)
        except BinaryNotFound:
            sys.stdout.write(launcher_help())
            return 0
    else:
        try:
            binary = find_binary(download=True)
        except BinaryNotFound as e:
            print(f"vouch sidecar: {e}", file=sys.stderr)
            if e.help and sys.stderr is not None:
                print(f"What to do: {e.help}", file=sys.stderr)
            return NOT_FOUND_STATUS
    if os.name == "posix":
        # Become the sidecar, so signals and the exit status are its own.
        sys.stdout.flush()
        sys.stderr.flush()
        fd = _VERIFIED.get(binary)
        if fd is not None and os.execve in os.supports_fd:
            # Run the very file whose hash was checked.
            os.execve(fd, [binary] + args, os.environ)
        os.execv(binary, [binary] + args)
    try:
        return subprocess.call([binary] + args)
    except KeyboardInterrupt:
        return 130
