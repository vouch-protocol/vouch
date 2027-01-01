"""CLI handlers for `vouch attribute` (per-region human/AI code attribution)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from vouch.crypto.record_proofs import mldsa_multikey
from vouch.profiles.media import attribution as attr


# ANSI styling, matched to the rest of the CLI's tone.
_AI = "\033[95m"  # magenta for machine
_HU = "\033[96m"  # cyan for human
_PRE = "\033[2m"  # dim for preexisting
_OK = "\033[92m"
_BAD = "\033[91m"
_END = "\033[0m"


def _repo_root() -> Path:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=True,
        )
        return Path(out.stdout.strip())
    except Exception:
        return Path.cwd()


def _session_dir(session: Optional[str] = None) -> Path:
    sid = session or os.environ.get("VOUCH_ATTRIBUTION_SESSION", "current")
    return _repo_root() / ".vouch" / "attribution" / sid


def _open_session(
    session: Optional[str] = None,
    model: Optional[str] = None,
    *,
    signing: bool = True,
    post_quantum: bool = True,
) -> attr.AttributionSession:
    return attr.AttributionSession(
        _session_dir(session), model=model, signing=signing, post_quantum=post_quantum
    )


def _read(path: str) -> str:
    p = Path(path)
    return p.read_text(encoding="utf-8") if p.exists() else ""


def _rel(path: str) -> str:
    try:
        return str(Path(path).resolve().relative_to(_repo_root()))
    except Exception:
        return path


# ---------------------------------------------------------------------------
# record / hook
# ---------------------------------------------------------------------------


def cmd_attr_record(args) -> int:
    """Record one AI edit (scripting / testing entry point)."""
    after = args.after if args.after is not None else _read(args.after_file)
    before = None
    if args.before is not None:
        before = args.before
    elif args.before_file:
        before = _read(args.before_file)
    session = _open_session(args.session, args.model, post_quantum=args.post_quantum)
    session.record_edit(_rel(args.path), after, before, model=args.model)
    print(f"recorded AI edit: {_rel(args.path)}")
    return 0


# Files larger than this are not attributed line by line.
_MAX_FILE_BYTES = 1 << 20


def _git_bytes(args: List[str]) -> Optional[bytes]:
    try:
        return subprocess.run(
            ["git", *args], cwd=str(_repo_root()), capture_output=True, check=True
        ).stdout
    except Exception:
        return None


def _changed_paths() -> Set[str]:
    """Repository paths that differ from the index, untracked files included."""
    out = _git_bytes(["status", "--porcelain=v1", "-z", "--untracked-files=all"])
    paths: Set[str] = set()
    if not out:
        return paths
    entries = out.split(b"\0")
    i = 0
    while i < len(entries):
        entry = entries[i]
        i += 1
        if len(entry) < 4:
            continue
        status, path = entry[:2], entry[3:].decode("utf-8", "surrogateescape")
        if status[:1] in (b"R", b"C"):
            i += 1  # the original path follows a rename or copy
        if not path.startswith(".vouch/"):
            paths.add(path)
    return paths


def _text_on_disk(rel: str) -> Optional[str]:
    path = _repo_root() / rel
    try:
        if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _text_in_index(rel: str) -> str:
    out = _git_bytes(["show", f":{rel}"])
    if out is None:
        return ""
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _observe_before_command(session: attr.AttributionSession) -> None:
    """Before an AI assistant shell command: whatever changed on disk since the
    last snapshot was the human's. Afterwards only the command's own changes
    are credited to the AI."""
    changed = False
    for rel in sorted(_changed_paths() | set(session._files)):
        content = _text_on_disk(rel)
        if content is None:
            continue
        if rel not in session._files:
            # First seen: the committed copy is preexisting, and what differs
            # from it on disk was typed by the human.
            session.observe(rel, _text_in_index(rel), save=False)
        changed = session.observe(rel, content, save=False) or changed
    if changed:
        session._save_state()


def _record_after_command(
    session: attr.AttributionSession, model: Optional[str], only: Optional[str] = None
) -> None:
    """After an AI assistant shell command (or a notebook edit): record each file
    it changed as an AI edit, against the snapshot taken before it ran, or the
    index copy for a file that was clean then."""
    paths = {only} if only else _changed_paths() | set(session._files)
    for rel in sorted(paths):
        after = _text_on_disk(rel)
        if after is None:
            continue
        st = session._files.get(rel)
        before = st.snapshot if st is not None else _text_in_index(rel)
        if after != before:
            session.record_edit(rel, after, before, model=model)


def cmd_attr_hook(args) -> int:
    """
    Read a Claude Code hook event from stdin and record the AI edit.

    PostToolUse on Edit, Write and MultiEdit records the edit itself. Bash and
    NotebookEdit change files without naming the lines, so PreToolUse on Bash
    takes a snapshot first, and PostToolUse records what the command changed.
    Never fails the tool call: on any problem it says so on stderr and exits 0
    so the AI assistant is not disrupted.
    """
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0
    try:
        tool = event.get("tool_name", "")
        tin = event.get("tool_input", {}) or {}
        phase = "pre" if getattr(args, "pre", False) else event.get("hook_event_name", "")
        model = event.get("model") or os.environ.get("VOUCH_AI_MODEL")
        if tool == "Bash":
            session = _open_session(args.session, model, post_quantum=args.post_quantum)
            if phase in ("pre", "PreToolUse"):
                _observe_before_command(session)
            else:
                _record_after_command(session, model)
            return 0
        if tool == "NotebookEdit":
            path = tin.get("notebook_path")
            if path and phase not in ("pre", "PreToolUse"):
                session = _open_session(args.session, model, post_quantum=args.post_quantum)
                _record_after_command(session, model, only=_rel(path))
            return 0
        path = tin.get("file_path")
        if not path or tool not in ("Edit", "Write", "MultiEdit"):
            return 0
        if phase in ("pre", "PreToolUse"):
            return 0
        rel = _rel(path)
        after = _read(path)  # PostToolUse fires after the edit is applied
        before: Optional[str] = None
        if tool == "Edit":
            old = tin.get("old_string", "")
            new = tin.get("new_string", "")
            if old or new:
                # Reconstruct the pre-edit content so the new_string lines are
                # diffed as AI-authored.
                before = after.replace(new, old, 1) if new else after
        elif tool == "Write":
            before = None  # session falls back to last snapshot or empty
        session = _open_session(args.session, model, post_quantum=args.post_quantum)
        session.record_edit(rel, after, before, model=model)
    except Exception as e:
        # Never break the AI assistant, but never fail silently either.
        print(f"vouch attribute hook: not recorded: {e}", file=sys.stderr)
        return 0
    return 0


# ---------------------------------------------------------------------------
# finalize
# ---------------------------------------------------------------------------


def _load_human_signer():
    from vouch.signer import Signer
    from vouch.keys import KeyManager

    try:
        did = subprocess.run(
            ["git", "config", "--get", "vouch.did"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except Exception:
        did = ""
    if not did:
        raise SystemExit(
            f"{_BAD}No Vouch identity configured for git.{_END} "
            "Run `vouch git init` first, or set git config vouch.did."
        )
    ident = KeyManager().load_identity(did)
    return Signer(
        private_key=ident.private_key_jwk, did=ident.did, mldsa_keypair=ident.mldsa_keypair()
    )


def cmd_attr_finalize(args) -> int:
    # The human's finalize never opens the AI-session key: the manifest
    # carries what the hook signed at edit time.
    sdir = _session_dir(args.session)
    if not any(
        p.exists()
        for p in (sdir / "ai-session.pub.json", sdir / "ai-session.json", attr.ai_key_path(sdir))
    ):
        print("No AI edits recorded for this session; nothing to finalize.")
        return 0
    try:
        session = _open_session(args.session, signing=False)
    except attr.AttributionStateError as e:
        print(f"{_BAD}Cannot finalize:{_END} {e}")
        return 1
    if not session._files:
        print("No AI edits recorded for this session; nothing to finalize.")
        return 0
    signer = _load_human_signer()
    files: Dict[str, str] = {}
    for rel in session._files:
        files[rel] = _read(str(_repo_root() / rel))
    try:
        manifest = session.finalize(
            files, signer, commit=args.commit, post_quantum=args.post_quantum
        )
    except ValueError as e:
        print(f"{_BAD}Cannot finalize:{_END} {e}")
        return 1

    out = Path(args.out) if args.out else _session_dir(args.session) / "manifest.json"
    out.write_text(json.dumps(manifest, indent=2))
    s = attr.summarize(manifest)
    print(f"{_OK}Attribution manifest written:{_END} {out}")
    print(f"  files      : {len(manifest['files'])}")
    print(f"  {_AI}AI lines{_END}   : {s['lines'][attr.SOURCE_AI]} ({s['aiPercent']}%)")
    print(f"  {_HU}human lines{_END}: {s['lines'][attr.SOURCE_HUMAN]} ({s['humanPercent']}%)")
    print(f"  signed by  : {manifest['createdBy']}  +  {manifest['aiSession']['did']}")
    print("  A verifier pins the AI key with: vouch attribute verify --ai-key <AI session DID>")
    if session.ai_mldsa_public_key:
        print(f"    and --ai-mldsa-key {session.ai_mldsa_public_key}")
    return 0


# ---------------------------------------------------------------------------
# blame / verify
# ---------------------------------------------------------------------------


def _load_manifest(args) -> dict:
    path = (
        Path(args.manifest)
        if args.manifest
        else _session_dir(getattr(args, "session", None)) / "manifest.json"
    )
    if not path.exists():
        raise SystemExit(
            f"{_BAD}No manifest at {path}.{_END} Run `vouch attribute finalize` first."
        )
    return json.loads(path.read_text())


def cmd_attr_blame(args) -> int:
    manifest = _load_manifest(args)
    rel = _rel(args.path)
    lines = attr.blame(manifest, rel)
    if not lines:
        print(f"No attribution for {rel} in this manifest.")
        return 1
    content = _read(str(_repo_root() / rel)).split("\n")
    for entry in lines:
        n = entry["line"]
        src = entry["source"]
        text = content[n - 1] if n - 1 < len(content) else ""
        if src == attr.SOURCE_AI:
            tag = f"{_AI}AI  {_END}"
        elif src == attr.SOURCE_HUMAN:
            tag = f"{_HU}human{_END}"
        else:
            tag = f"{_PRE}prior{_END}"
        print(f"{tag} {n:>4} | {text}")
    return 0


def cmd_attr_verify(args) -> int:
    manifest = _load_manifest(args)
    human_pub = None
    human_mldsa = args.human_mldsa_key
    # Human public key: from --human-key, else resolve from git DID document is
    # out of scope here; require the key or read from the local identity.
    if args.human_key:
        human_pub = _read(args.human_key)
    else:
        from vouch.keys import KeyManager

        try:
            ident = KeyManager().load_identity(manifest["createdBy"])
            human_pub = ident.public_key_jwk
            saved = ident.key_for("ML-DSA")
            if human_mldsa is None and saved is not None:
                human_mldsa = saved.public_key
        except Exception:
            raise SystemExit(
                f"{_BAD}Need the human public key to verify.{_END} Pass --human-key <file.jwk>."
            )
    ai_key, ai_mldsa = _pinned_ai_key(args)
    files = None
    if args.check_files:
        files = {f["path"]: _read(str(_repo_root() / f["path"])) for f in manifest["files"]}
    try:
        res = attr._verify_manifest(
            manifest,
            human_pub,
            ai_key,
            files,
            human_mldsa=mldsa_multikey(human_mldsa, "--human-mldsa-key"),
            ai_mldsa=mldsa_multikey(ai_mldsa, "--ai-mldsa-key"),
            require_post_quantum=args.require_post_quantum,
            option="vouch attribute verify --no-require-post-quantum",
        )
    except ValueError as e:
        raise SystemExit(f"{_BAD}Cannot verify:{_END} {e}")
    if res.ok:
        s = attr.summarize(manifest)
        print(f"{_OK}VERIFIED{_END}  human + AI signatures valid, regions complete.")
        print(f"  {_AI}AI{_END} {s['aiPercent']}%   {_HU}human{_END} {s['humanPercent']}%")
        return 0
    print(f"{_BAD}FAILED{_END}")
    for r in res.reasons:
        print(f"  - {r}")
    return 1


def _pinned_ai_key(args) -> Tuple[Optional[str], Optional[str]]:
    """The AI-session keys to check AI attestations with, Ed25519 and ML-DSA,
    from outside the manifest: --ai-key (a did:key, or a JWK file) with
    --ai-mldsa-key, else the keys this machine kept for the session when the
    hook made them."""
    value = getattr(args, "ai_key", None)
    mldsa = getattr(args, "ai_mldsa_key", None)
    if value:
        return (value if value.startswith("did:key:") else _read(value)), mldsa
    key_file = attr.ai_key_path(_session_dir(getattr(args, "session", None)))
    if key_file.exists():
        try:
            kept = json.loads(key_file.read_text())
            public = kept["publicKeyJwk"]
            mldsa = mldsa or kept.get("mldsaPublicKey")
        except (ValueError, KeyError, TypeError):
            return None, mldsa
        return (public if isinstance(public, str) else json.dumps(public)), mldsa
    return None, mldsa


# ---------------------------------------------------------------------------
# argparse wiring (called from cli.py)
# ---------------------------------------------------------------------------


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "attribute",
        help="Per-region human/AI code authorship attribution (PAD-061)",
    )
    sub = p.add_subparsers(dest="attr_command", help="Attribution commands")

    pr = sub.add_parser("record", help="Record one AI edit")
    pr.add_argument("path", help="The file the AI edited")
    pr.add_argument("--after", help="The file's text after the edit")
    pr.add_argument("--after-file", help="Read the text after the edit from this file")
    pr.add_argument("--before", help="The file's text before the edit")
    pr.add_argument("--before-file", help="Read the text before the edit from this file")
    pr.add_argument("--model", help="The AI model that made the edit, for the record")
    pr.add_argument(
        "--post-quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Sign the AI edit with both keys, Ed25519 and ML-DSA (on by default); "
        "--no-post-quantum signs with Ed25519 alone",
    )
    pr.add_argument(
        "--session",
        help="The attribution session name (default: VOUCH_ATTRIBUTION_SESSION, else current)",
    )

    ph = sub.add_parser("hook", help="Record from a Claude Code tool event on stdin")
    ph.add_argument(
        "--session",
        help="The attribution session name (default: VOUCH_ATTRIBUTION_SESSION, else current)",
    )
    ph.add_argument(
        "--post-quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Sign each AI edit with both keys, Ed25519 and ML-DSA (on by default); "
        "--no-post-quantum signs with Ed25519 alone",
    )
    ph.add_argument("--pre", action="store_true", help="The event is a PreToolUse event")

    pf = sub.add_parser("finalize", help="Sign the attribution manifest for this session")
    pf.add_argument(
        "--commit",
        default="working-tree",
        help="The commit the manifest describes (default: working-tree)",
    )
    pf.add_argument(
        "--out", help="Where to write the manifest (default: the session's manifest.json)"
    )
    pf.add_argument(
        "--post-quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Sign the manifest with both your keys, Ed25519 and ML-DSA (on by default); "
        "--no-post-quantum signs with Ed25519 alone",
    )
    pf.add_argument(
        "--session",
        help="The attribution session name (default: VOUCH_ATTRIBUTION_SESSION, else current)",
    )

    pb = sub.add_parser("blame", help="Show per-line authorship for a file")
    pb.add_argument("path", help="The file to show")
    pb.add_argument(
        "--manifest", help="A signed manifest to read (default: the session's manifest.json)"
    )
    pb.add_argument(
        "--session",
        help="The attribution session name (default: VOUCH_ATTRIBUTION_SESSION, else current)",
    )

    pv = sub.add_parser("verify", help="Verify an attribution manifest")
    pv.add_argument(
        "--manifest", help="The manifest to verify (default: the session's manifest.json)"
    )
    pv.add_argument("--human-key", help="Human public key JWK file")
    pv.add_argument(
        "--ai-key",
        help="The AI session's key: its did:key, or a public key JWK file "
        "(default: the key this machine kept for the session)",
    )
    pv.add_argument(
        "--human-mldsa-key",
        help='The person\'s ML-DSA public key, a "u" Multikey, as `vouch whoami --mldsa-key` '
        "prints it. It checks the second signature (default: the key saved on this machine)",
    )
    pv.add_argument(
        "--ai-mldsa-key",
        help="The AI session's ML-DSA public key, as `vouch attribute finalize` prints "
        "it. It checks the second signature of each AI edit (default: the key this machine kept "
        "for the session)",
    )
    pv.add_argument(
        "--require-post-quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Refuse a manifest that does not carry both signatures (on by default); use "
        "--no-require-post-quantum for one made with an older version, which has one",
    )
    pv.add_argument("--check-files", action="store_true", help="Compare hashes to files on disk")
    pv.add_argument(
        "--session",
        help="The attribution session name (default: VOUCH_ATTRIBUTION_SESSION, else current)",
    )

    return p


def dispatch(args, parser_help) -> int:
    cmd = getattr(args, "attr_command", None)
    if cmd == "record":
        return cmd_attr_record(args)
    if cmd == "hook":
        return cmd_attr_hook(args)
    if cmd == "finalize":
        return cmd_attr_finalize(args)
    if cmd == "blame":
        return cmd_attr_blame(args)
    if cmd == "verify":
        return cmd_attr_verify(args)
    parser_help()
    return 0
