"""File-walking detector that applies VOUCH_PATTERNS across a tree.

The detector reads text and nothing else: no AST and no external services.
Findings are structured so downstream tooling (Gatekeeper, the Pro hosted
monitor, CI gating) can serialize them deterministically.

A finding names the kind of key, the file, the line and a short hash. It never
holds a part of the key itself, so a report is safe to print, log and post.
"""

from __future__ import annotations

import codecs
import hashlib
import io
import json
import logging
import os
import re
import stat
from bisect import bisect_right
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Dict, Iterable, List, Optional, Set, Tuple

from vouch.tools.scan import finders
from vouch.tools.scan.finders import HIDDEN, Found, hide_name_keys, hide_secrets
from vouch.tools.scan.patterns import VOUCH_PATTERNS, Kind, Severity, VouchPattern

logger = logging.getLogger(__name__)

# File extensions we scan for every kind. A file with another name is scanned
# for keys when it looks like text (see _KEY_KINDS).
TEXT_EXTENSIONS = {
    ".py",
    ".pyi",
    ".pyx",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".swift",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".cs",
    ".rb",
    ".php",
    ".scala",
    ".clj",
    ".ex",
    ".exs",
    ".erl",
    ".json",
    ".jsonc",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".html",
    ".htm",
    ".md",
    ".mdx",
    ".rst",
    ".txt",
    ".env",
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".ps1",
    ".bat",
    ".cmd",
    ".sql",
    ".graphql",
    ".tf",
    ".dockerfile",
}

# Directories we never descend into: the stores of version control, installed
# packages, build output and the caches of tools. Every other folder is
# walked, also one whose name starts with a dot, such as .github or .vscode.
# A folder named in _SKIP_IF_VIRTUALENV is skipped only when it is a Python
# virtual environment.
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "venv",
    ".venv",
    "dist",
    "build",
    "target",
    "out",
    ".next",
    ".turbo",
    ".tox",
    ".eggs",
    "*.egg-info",
    ".angular",
    ".cache",
    ".cargo",
    ".dart_tool",
    ".gradle",
    ".hypothesis",
    ".ipynb_checkpoints",
    ".m2",
    ".nox",
    ".npm",
    ".nuget",
    ".nuxt",
    ".nvm",
    ".parcel-cache",
    ".pnpm-store",
    ".rustup",
    ".svelte-kit",
    ".yarn",
}

# Names that often hold settings, and that are also given to Python virtual
# environments. Such a folder is skipped only when it holds pyvenv.cfg.
_SKIP_IF_VIRTUALENV = {"env", ".env"}

# Files we never read (binary indicators / cache files).
SKIP_FILES_EXACT = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
    "Gemfile.lock",
}

# Files we always treat as text regardless of their (Python-computed) suffix.
# Python's Path.suffix for ".env" returns "" because the file is considered
# extension-less; we whitelist these by name.
TEXT_FILENAMES_EXACT = {
    ".env",
    ".envrc",
    ".bashrc",
    ".zshrc",
    ".npmrc",
    ".gitconfig",
    ".gitignore",
    "Dockerfile",
    "Makefile",
    "Procfile",
    "Gemfile",
    "Rakefile",
    "README",
    "LICENSE",
    "CHANGELOG",
    "AUTHORS",
}

# Filename prefixes we treat as text. ".env.local", ".env.production", ".env.test", etc.
TEXT_FILENAME_PREFIXES = (".env.",)

# File formats that hold no text. They are not opened.
BINARY_EXTENSIONS = {
    ".7z",
    ".avi",
    ".bmp",
    ".bz2",
    ".class",
    ".dll",
    ".dylib",
    ".eot",
    ".exe",
    ".flac",
    ".gif",
    ".gz",
    ".ico",
    ".jar",
    ".jpeg",
    ".jpg",
    ".mov",
    ".mp3",
    ".mp4",
    ".o",
    ".ogg",
    ".otf",
    ".parquet",
    ".pdf",
    ".png",
    ".pyc",
    ".so",
    ".tar",
    ".tgz",
    ".tiff",
    ".ttf",
    ".wasm",
    ".wav",
    ".webm",
    ".webp",
    ".whl",
    ".woff",
    ".woff2",
    ".xz",
    ".zip",
}

# How much of a file is looked at to tell text from other data.
_SNIFF_BYTES = 8192

#: How much of a file is scanned at once. A larger file is read whole, in
#: parts this size that overlap by _OVERLAP_CHARS, so a key that sits across
#: the edge of a part is found too.
MAX_FILE_BYTES = 5 * 1024 * 1024
_OVERLAP_CHARS = 64 * 1024
_READ_BYTES = 1024 * 1024

_UTF16_MARKS = (b"\xff\xfe", b"\xfe\xff")


@dataclass
class Finding:
    """One detection event."""

    kind: Kind
    severity: Severity
    file: str  # relative to the scan root
    line: int  # 1-indexed line number of the start of the match
    column: int  # 1-indexed column of the start of the match
    snippet: str  # the name of the field that holds the key, and "[hidden]" for the key
    # sha256 prefix of the key as it is written (its letters, with spaces and
    # line breaks taken out), so one key has one hash in every file. Empty
    # when the key could be found by hashing guesses.
    matched_hash: str
    description: str
    remediation: str
    detected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self) -> None:
        # A file can be named after its key, in any spelling.
        self.file = hide_name_keys(self.file)
        self.snippet = hide_secrets(self.snippet)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["kind"] = self.kind.value
        d["severity"] = self.severity.value
        return d


def _is_text_file(path: Path) -> bool:
    """Decide whether a file looks like text we should scan."""
    if path.name in SKIP_FILES_EXACT:
        return False
    if path.name in TEXT_FILENAMES_EXACT:
        return True
    if any(path.name.startswith(prefix) for prefix in TEXT_FILENAME_PREFIXES):
        return True
    ext = path.suffix.lower()
    if ext in TEXT_EXTENSIONS:
        return True
    # Files with no extension but matching vouch-config naming should still be checked.
    if path.suffix == "" and any(name_part in path.name.lower() for name_part in ("vouch", "did")):
        return True
    return False


#: The kinds looked for in a file whose name does not say it is text. A phrase
#: of words is left out there: ordinary prose has that shape too often.
_ALL_KINDS = frozenset(Kind)
_KEY_KINDS = _ALL_KINDS - {Kind.MNEMONIC_NEAR_VOUCH_CONFIG}


_NEWLINE_RE = re.compile(r"\n")
# Spaces, line breaks and their escapes, taken out of a key before it is hashed.
_LAYOUT_RE = re.compile(r"\s|\\{1,15}[nrt]")


def _key_hash(text: str, match: Found) -> str:
    """The short hash of the key a finder found: of its letters when the
    finder knows where they are, else of the whole match."""
    start, end = match.secret if match.secret is not None else (match.start, match.end)
    # The "=" at the end of base64 is padding, written or left out: one key
    # has one hash either way.
    written = _LAYOUT_RE.sub("", text[start:end]).rstrip("=")
    digest = hashlib.sha256(written.encode("utf-8", "surrogatepass"))
    return "sha256:" + digest.hexdigest()[:16]


@dataclass
class _Part:
    """Where a part of a large file sits in the file, and what the parts
    before it found."""

    first_line: int = 1  # the number of the part's first line
    line_start: int = 0  # where that line starts, counted from the part's start
    keep_below: Optional[int] = None  # only a finding that starts before this is kept
    offset: int = 0  # where the part starts in the file
    seen: set = field(default_factory=set)  # (kind, place of the key) found so far
    written: Set[str] = field(default_factory=set)  # the keys found, as they are written
    # The share numbers of each recovery backup seen so far in the file.
    share_numbers: Dict[bytes, Set[int]] = field(default_factory=dict)


def _scan(
    text: str,
    file_label: str,
    kinds: Iterable[Kind],
    part: Optional[_Part] = None,
) -> list[Finding]:
    """The findings in ``text``, which is all of a file or one ``part`` of it.
    A key that an earlier part found is not listed again."""
    part = part if part is not None else _Part()
    line_starts: List[int] = []
    findings: list[Finding] = []
    # One reading of the recovery shares serves both of their kinds.
    shares: Optional[List[Tuple[Found, bool]]] = None
    for pattern in VOUCH_PATTERNS:
        # The filename-pattern kind is applied to file paths, not contents.
        if pattern.kind not in kinds or pattern.kind == Kind.VOUCH_CONFIG_FILENAME:
            continue
        found: Iterable[Found]
        if pattern.finder is None:
            found = _regex_matches(pattern, text)
        elif pattern.kind in (Kind.RECOVERY_SHARE, Kind.RECOVERY_SHARE_SET):
            if shares is None:
                shares = finders._recovery_shares(text, part.share_numbers)
            wanted = pattern.kind == Kind.RECOVERY_SHARE_SET
            found = [share for share, enough in shares if enough == wanted]
        else:
            found = pattern.finder(text)
        for match in found:
            if part.keep_below is not None and match.start >= part.keep_below:
                continue
            place = part.offset + (match.secret[0] if match.secret else match.start)
            if (pattern.kind, place) in part.seen:
                continue
            part.seen.add((pattern.kind, place))
            if match.secret is not None:
                part.written.add(text[match.secret[0] : match.secret[1]])
            if not line_starts:
                line_starts = [part.line_start]
                line_starts.extend(newline.end() for newline in _NEWLINE_RE.finditer(text))
            line = bisect_right(line_starts, match.start)
            findings.append(
                Finding(
                    kind=pattern.kind,
                    severity=pattern.severity,
                    file=file_label,
                    line=line + part.first_line - 1,
                    column=match.start - line_starts[line - 1] + 1,
                    snippet=match.label,
                    matched_hash=_key_hash(text, match) if match.hash_ok else "",
                    description=pattern.description,
                    remediation=pattern.remediation,
                )
            )
    return findings


def _regex_matches(pattern: VouchPattern, text: str) -> Iterable[Found]:
    """The matches of a pattern that has no finder, such as one a caller
    added with only a regex. Each match is hidden whole and shows no hash."""
    return (
        Found(
            start=match.start(),
            end=match.end(),
            label=f"{pattern.kind.value}: {HIDDEN}",
            secret=match.span(),
        )
        for match in pattern.pattern.finditer(text)
        if match.end() > match.start()
    )


#: The shortest key written in a file whose letters are taken out of the
#: file's name.
_SHORTEST_WRITTEN = 16


def _hide_written(findings: List[Finding], written: Set[str]) -> None:
    """Take each key found in a file, as it is written there, out of the
    names its findings show. A key that does not look random keeps no name
    of its own either."""
    keys = [key for key in written if len(key) >= _SHORTEST_WRITTEN]
    if not keys or not findings:
        return
    # A file's findings show one name or two, so each name is checked once.
    shown: Dict[str, str] = {}
    for name in {text for finding in findings for text in (finding.file, finding.snippet)}:
        held = sorted((key for key in keys if key in name), key=len, reverse=True)
        for key in held:
            name_shown = shown.get(name, name)
            shown[name] = name_shown.replace(key, HIDDEN)
    if not shown:
        return
    for finding in findings:
        finding.file = shown.get(finding.file, finding.file)
        finding.snippet = shown.get(finding.snippet, finding.snippet)


def scan_text(text: str, file_label: str = "<inline>") -> list[Finding]:
    """Run all VOUCH_PATTERNS against a single string."""
    part = _Part()
    findings = _scan(text, file_label, frozenset(Kind), part)
    _hide_written(findings, part.written)
    return findings


def _scan_stream(
    handle: BinaryIO,
    file_label: str,
    named_as_text: bool,
    findings: List[Finding],
    written: Optional[Set[str]] = None,
) -> None:
    """Scan the text read from ``handle`` and add what is found to ``findings``.

    With ``named_as_text`` the name says it is text. Without it the file is
    read only when its first bytes look like text, and a phrase of words is
    not looked for. The text is UTF-8, or UTF-16 when it opens with that
    mark. A file of any size is read whole, in parts of MAX_FILE_BYTES.
    Each key found, as it is written, is added to ``written``.
    """
    first = handle.read(_SNIFF_BYTES)
    marked = first.startswith(_UTF16_MARKS)
    if not named_as_text and not marked and b"\0" in first:
        return
    kinds = _ALL_KINDS if named_as_text else _KEY_KINDS
    decoder = codecs.getincrementaldecoder("utf-16" if marked else "utf-8-sig")(errors="replace")
    text = decoder.decode(first)
    part = _Part()
    while True:
        ended = False
        while len(text) < MAX_FILE_BYTES:
            data = handle.read(_READ_BYTES)
            text += decoder.decode(data, final=not data)
            if not data:
                ended = True
                break
        if ended:
            part.keep_below = None
            findings.extend(_scan(text, file_label, kinds, part))
            if written is not None:
                written.update(part.written)
            return
        # The next part begins at a line start when it can, and overlaps this
        # one. A key the two parts both hold is listed once.
        cut = text.rfind("\n", 0, len(text) - _OVERLAP_CHARS) + 1
        if cut < len(text) // 2:
            cut = len(text) - _OVERLAP_CHARS
        part.keep_below = cut
        findings.extend(_scan(text, file_label, kinds, part))
        # The line the next part starts in, and where that line starts
        # (before the part, when the cut is inside a line).
        last_break = text.rfind("\n", 0, cut)
        part.line_start = (last_break + 1 if last_break >= 0 else part.line_start) - cut
        part.first_line += text.count("\n", 0, cut)
        part.offset += cut
        text = text[cut:]


def _never_opened(path: Path, named_as_text: bool) -> bool:
    """True for a file whose name says it holds no text to scan."""
    return not named_as_text and (
        path.name in SKIP_FILES_EXACT or path.suffix.lower() in BINARY_EXTENSIONS
    )


def _scan_bytes(data: bytes, name: str) -> list[Finding]:
    """Scan the contents of one file, given as bytes, the way ``vouch scan``
    reads a file called ``name``: UTF-8 or UTF-16 by its mark, a file of a
    binary format left out, and a phrase of words looked for only where the
    name says text. ``name`` is the label of each finding. The name itself is
    checked by :func:`_filename_finding`. For the GitHub App.
    """
    return _scan_handle(io.BytesIO(data), name)


def _scan_handle(handle: BinaryIO, name: str, named: Optional[Finding] = None) -> list[Finding]:
    """:func:`_scan_bytes`, for the bytes read from ``handle``. ``named`` is
    the finding for the file's name, if any: a key found in the file is
    taken out of its name as well."""
    path = Path(name)
    named_as_text = _is_text_file(path)
    if _never_opened(path, named_as_text):
        return []
    findings: List[Finding] = []
    written: Set[str] = set()
    _scan_stream(handle, name, named_as_text, findings, written)
    _hide_written(findings + ([named] if named is not None else []), written)
    return findings


def _filename_finding(name: str, label: Optional[str] = None) -> Optional[Finding]:
    """The finding for a file whose name Vouch Protocol tools use for keys,
    or None. ``name`` is the path that is checked, ``label`` the file to
    show (``name`` by default). A key in the name is hidden."""
    from vouch.tools.scan.patterns import VOUCH_CONFIG_FILENAME_RE

    if not VOUCH_CONFIG_FILENAME_RE.match(name):
        return None
    pattern = next(p for p in VOUCH_PATTERNS if p.kind == Kind.VOUCH_CONFIG_FILENAME)
    shown = hide_name_keys(re.split(r"[\\/]", name)[-1])
    return Finding(
        kind=pattern.kind,
        severity=pattern.severity,
        file=label if label is not None else name,
        line=1,
        column=1,
        snippet=shown,
        # Of the name as it is shown, so a key in the name is not in it.
        matched_hash="sha256:"
        + hashlib.sha256(shown.encode("utf-8", "surrogatepass")).hexdigest()[:16],
        description=pattern.description,
        remediation=pattern.remediation,
    )


def scan_file(path: Path, root: Path | None = None) -> list[Finding]:
    """Scan one file. Returns findings with paths relative to `root`."""
    return _scan_file(path, root, [])


def _scan_file(path: Path, root: Optional[Path], unread: List[str]) -> list[Finding]:
    """:func:`scan_file`. A file that was not read is added to ``unread``."""
    if root is None:
        root = path.parent
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)

    findings: list[Finding] = []
    written: Set[str] = set()
    # The name is checked whatever the file holds, and whether it can be read.
    named = _filename_finding(str(path), rel)
    if named is not None:
        findings.append(named)

    named_as_text = _is_text_file(path)
    if _never_opened(path, named_as_text):
        return findings
    try:
        # A pipe or a device would make the scan wait, so only a plain file
        # is opened. Anything else is named as not read.
        if not stat.S_ISREG(path.stat().st_mode):
            unread.append(f"{rel} (not a plain file)")
            return findings
        with open(path, "rb") as handle:
            _scan_stream(handle, rel, named_as_text, findings, written)
    except FileNotFoundError:
        pass  # a link that leads nowhere, or a file taken away meanwhile
    except OSError:
        unread.append(rel)
    _hide_written(findings, written)
    return findings


def _iter_files(
    root: Path, unread: List[str], outside: Optional[List[str]] = None
) -> Iterable[Path]:
    """Walk root yielding files we are willing to scan. A folder that cannot
    be opened is added to ``unread``, its name ending in a slash. A link to a
    folder outside root is not followed: it is added to ``outside``, with the
    folder it leads to."""

    def closed(error: OSError) -> None:
        if error.filename is not None:
            folder = Path(error.filename)
            shown = folder.relative_to(root) if folder.is_relative_to(root) else folder
            unread.append(str(shown) + os.sep)

    def skipped(folder: str, name: str) -> bool:
        if name in _SKIP_IF_VIRTUALENV:
            return os.path.isfile(os.path.join(folder, name, "pyvenv.cfg"))
        return name in SKIP_DIRS

    def leads_to(link: Path) -> Optional[Path]:
        """Where a link to a folder leads, or None when that cannot be told."""
        try:
            return link.resolve(strict=True)
        except (OSError, RuntimeError):
            return None

    def in_skipped(target: Path) -> bool:
        """True for a folder inside root that the walk skips, or that is in
        one it skips."""
        here = root
        for name in target.relative_to(root).parts:
            if skipped(str(here), name):
                return True
            here = here / name
        return False

    for dirpath, dirnames, filenames in os.walk(root, onerror=closed):
        # Prune skipped directories in-place so os.walk doesn't descend.
        dirnames[:] = [d for d in dirnames if not skipped(dirpath, d)]
        # A link to a folder is not followed. A folder inside root is read by
        # its own path, or skipped as build output and the like are. A folder
        # outside root is not part of the scan: it is named, so it can be
        # scanned on its own. A link that leads nowhere is named as not read.
        for name in dirnames:
            link = Path(dirpath) / name
            if not link.is_symlink():
                continue
            target = leads_to(link)
            if target is None:
                unread.append(f"{link.relative_to(root)}{os.sep} (a link, not followed)")
            elif not target.is_relative_to(root):
                if outside is not None:
                    outside.append(f"{link.relative_to(root)}{os.sep} -> {target}")
            elif in_skipped(target):
                continue
        for name in filenames:
            yield Path(dirpath) / name


def scan_path(path: str | Path) -> list[Finding]:
    """Scan a file or directory. Returns the accumulated findings list.

    A folder is walked whole, but for the stores, build output and caches in
    SKIP_DIRS and a Python virtual environment. A file or folder that cannot
    be read is named in a warning on this module's logger. A link to a folder
    outside the scan is not followed, and is named at the info level.
    """
    outside: List[str] = []
    findings, unread = _scan_tree(path, outside)
    if outside:
        logger.info("%s", _outside_to_text(outside).rstrip("\n"))
    if unread:
        logger.warning("%s", _unread_to_text(unread).rstrip("\n"))
    return findings


def _scan_tree(
    path: str | Path, outside: Optional[List[str]] = None
) -> Tuple[list[Finding], List[str]]:
    """:func:`scan_path`, and the files and folders that were not read
    because they could not be opened. A link to a folder outside the scan is
    added to ``outside``."""
    root = Path(path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"scan target does not exist: {root}")

    findings: list[Finding] = []
    unread: List[str] = []
    if root.is_file():
        findings.extend(_scan_file(root, root.parent, unread))
    else:
        for file_path in _iter_files(root, unread, outside):
            findings.extend(_scan_file(file_path, root, unread))
    return findings, unread


def _unread_to_text(unread: List[str], most: int = 20) -> str:
    """One note for the files and folders a scan did not read. Empty when it
    read them all. A key in a name is hidden."""
    if not unread:
        return ""
    count = len(unread)
    one = count == 1
    lines = [
        f"vouch scan: {count} file{' or folder was' if one else 's or folders were'} not "
        f"read, so this answer says nothing about {'it' if one else 'them'}:"
    ]
    lines.extend(f"  {hide_name_keys(name)}" for name in unread[:most])
    if count > most:
        lines.append(f"  and {count - most} more")
    return "\n".join(lines) + "\n"


def _outside_to_text(outside: List[str], most: int = 20) -> str:
    """One note for the links to folders outside the scan, which it did not
    follow. Empty when there are none. A key in a name is hidden."""
    if not outside:
        return ""
    one = len(outside) == 1
    lines = [
        f"vouch scan: {'a link leads' if one else 'links lead'} to a folder outside the "
        "scan, not followed. To scan one, run vouch scan on the folder it leads to:"
    ]
    lines.extend(f"  {hide_name_keys(name)}" for name in outside[:most])
    if len(outside) > most:
        lines.append(f"  and {len(outside) - most} more")
    return "\n".join(lines) + "\n"


def findings_to_json(findings: list[Finding]) -> str:
    """Serialize findings as a JSON array suitable for piping or storage."""
    return json.dumps([f.to_dict() for f in findings], indent=2)


def _report(findings: list[Finding], unread: List[str], as_json: bool) -> Tuple[str, str]:
    """What ``vouch scan`` prints: the report, and a note for the error
    stream that names what was not read (empty when it read everything)."""
    if as_json:
        report = findings_to_json(findings) + "\n"
    elif not findings and unread:
        report = "vouch scan: no Vouch Protocol private keys found in the files that were read.\n\n"
    else:
        report = findings_to_text(findings) + "\n"
    return report, _unread_to_text(unread)


def findings_to_text(findings: list[Finding]) -> str:
    """Render findings as a human-readable report (single string)."""
    if not findings:
        return "vouch scan: no Vouch-shaped key material detected.\n"

    # Group by severity, then by kind for readability.
    by_severity: dict[Severity, list[Finding]] = {}
    for f in findings:
        by_severity.setdefault(f.severity, []).append(f)

    lines: list[str] = []
    lines.append(
        f"vouch scan: {len(findings)} finding{'s' if len(findings) != 1 else ''} detected\n"
    )

    severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
    for sev in severity_order:
        items = by_severity.get(sev, [])
        if not items:
            continue
        lines.append(f"## {sev.value.upper()} ({len(items)})")
        for f in items:
            lines.append(f"  [{f.kind.value}] {f.file}:{f.line}:{f.column}")
            lines.append(f"    description: {f.description}")
            lines.append(f"    match:       {f.snippet}")
            if f.matched_hash:
                lines.append(f"    hash:        {f.matched_hash}")
            lines.append(f"    remediation: {f.remediation}")
            lines.append("")
    return "\n".join(lines)


def has_severity_at_or_above(findings: list[Finding], minimum: Severity) -> bool:
    """True if any finding is at or above the given severity threshold."""
    order = {Severity.CRITICAL: 3, Severity.HIGH: 2, Severity.MEDIUM: 1, Severity.LOW: 0}
    threshold = order[minimum]
    return any(order[f.severity] >= threshold for f in findings)
