"""Kernel rule sets: the rules ``vouch run`` hands to the kernel, worked out
from a signed grant the same way every time.

A grant's ``credentialSubject.intent.kernelScope`` lists what the agent may
reach::

    [
        {"kind": "file", "path": "/srv/project", "ops": ["read", "write"]},
        {"kind": "file", "path": "/srv/project/deploy.sh", "ops": ["write"], "singleUse": true},
        {"kind": "connect", "host": "api.example.com", "port": 443},
        {"kind": "icmp", "host": "192.0.2.10"},
    ]

A ``connect`` entry allows TCP and UDP to one host and port. An ``icmp``
entry allows ICMP echo requests (ping) to one host; without one, the agent
sends no ICMP at all.

:func:`compile_scope` applies a fixed procedure (profile ``PROFILE_ID``) and
returns the rule set. :func:`rule_set_digest` writes it in the JSON
Canonicalization Scheme (RFC 8785) and hashes it. Anyone who holds the grant
gets the same digest, so a verifier can recompute it and compare it with the
one the launcher reported. The Go helper ``vouch-ebpf`` runs the same
procedure, and both are checked against ``test-vectors/kernel-rules``.

The procedure:

1. Every entry is checked. Unknown fields, wrong types, relative paths, "." or
   ".." path parts, and malformed hosts or ports are refused.
2. Paths lose repeated slashes and any trailing slash. Host names go to lower
   case. IP addresses are written in their standard short form.
3. Entries with the same kind and the same path (or host and port, or host
   for ``icmp``) merge into one rule: the union of their operations, and
   single use if any of them is. An ``icmp`` entry is never single use.
4. Each rule's operations are sorted.
5. Rules are sorted by kind, then path bytes, or host bytes then port.
6. The result is written in canonical form, and its SHA-256 is the digest.

Everything is denied unless a rule allows it. A file rule covers its path and
everything beneath it. A single-use rule allows one use, after which the
kernel refuses it. The kernel checks network rules when a connection is made
or a datagram addressed, and again on every packet the agent's sockets send.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import string
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vouch.crypto.jcs import canonicalize

__all__ = [
    "KIND_CONNECT",
    "KIND_FILE",
    "KIND_ICMP",
    "KernelRuleError",
    "PROFILE_ID",
    "check_narrower",
    "compile_grant",
    "compile_scope",
    "kernel_scope_of",
    "rule_set_digest",
]

PROFILE_ID = "vouch-kernel-rules/1"

KIND_CONNECT = "connect"
KIND_FILE = "file"
KIND_ICMP = "icmp"

OP_CONNECT = "connect"
OP_PING = "ping"
OP_READ = "read"
OP_WRITE = "write"

MAX_PATH_BYTES = 200
MAX_ENTRIES = 128
MAX_HOST_BYTES = 253

_HOST_CHARS = frozenset(string.ascii_lowercase + string.digits + "-")


class KernelRuleError(ValueError):
    """A kernel scope or rule set was refused."""


def kernel_scope_of(grant: Any) -> List[Any]:
    """Return a grant's ``credentialSubject.intent.kernelScope`` list."""
    if not isinstance(grant, dict):
        raise KernelRuleError("the grant is not a JSON object")
    subject = grant.get("credentialSubject")
    if not isinstance(subject, dict):
        raise KernelRuleError("the grant has no credentialSubject object")
    intent = subject.get("intent")
    if not isinstance(intent, dict):
        raise KernelRuleError("the grant has no intent object")
    if "kernelScope" not in intent:
        raise KernelRuleError("the grant has no kernelScope")
    scope = intent["kernelScope"]
    if not isinstance(scope, list):
        raise KernelRuleError("kernelScope is not a list")
    return scope


def compile_grant(grant: Any) -> Dict[str, Any]:
    """Compile a grant's kernel scope into a rule set."""
    return compile_scope(kernel_scope_of(grant))


def _only_fields(entry: Dict[str, Any], i: int, allowed: Sequence[str]) -> None:
    for name in entry:
        if name not in allowed:
            raise KernelRuleError("kernelScope entry %d has an unknown field %r" % (i + 1, name))


def _single_use(entry: Dict[str, Any], i: int) -> bool:
    if "singleUse" not in entry:
        return False
    value = entry["singleUse"]
    if not isinstance(value, bool):
        raise KernelRuleError("kernelScope entry %d: singleUse must be true or false" % (i + 1))
    return value


def _normalize_path(raw: Any, i: int) -> str:
    if not isinstance(raw, str) or not raw:
        raise KernelRuleError("kernelScope entry %d: a file entry needs a path" % (i + 1))
    if "\x00" in raw:
        raise KernelRuleError(
            "kernelScope entry %d: the path holds a byte that is not allowed" % (i + 1)
        )
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        raise KernelRuleError(
            "kernelScope entry %d: the path holds a byte that is not allowed" % (i + 1)
        )
    if not raw.startswith("/"):
        raise KernelRuleError("kernelScope entry %d: the path %r is not absolute" % (i + 1, raw))
    parts: List[str] = []
    for part in raw.split("/"):
        if part == "":
            continue
        if part in (".", ".."):
            raise KernelRuleError(
                "kernelScope entry %d: the path %r contains %r" % (i + 1, raw, part)
            )
        parts.append(part)
    path = "/" + "/".join(parts)
    if len(path.encode("utf-8")) > MAX_PATH_BYTES:
        raise KernelRuleError(
            "kernelScope entry %d: the path is longer than %d bytes" % (i + 1, MAX_PATH_BYTES)
        )
    return path


def _file_ops(raw: Any, i: int) -> List[str]:
    if not isinstance(raw, list) or not raw:
        raise KernelRuleError(
            "kernelScope entry %d: a file entry needs a non-empty ops list" % (i + 1)
        )
    ops = set()
    for item in raw:
        if not isinstance(item, str) or item not in (OP_READ, OP_WRITE):
            raise KernelRuleError('kernelScope entry %d: file ops are "read" and "write"' % (i + 1))
        ops.add(item)
    return sorted(ops)


_C_DIGITS = {8: "01234567", 10: "0123456789", 16: "0123456789abcdefABCDEF"}


def _c_number(part: str) -> Optional[int]:
    """Read ``part`` the way C's ``strtoul(.., 0)`` does inside ``inet_aton``:
    "0x" hex, a leading "0" octal, else decimal. None when it is not a number.

    Mirrors ``c_number`` in ``core/vouch-core/src/did_web.rs``.
    """
    if part[:2] in ("0x", "0X"):
        digits, base = part[2:], 16
    elif len(part) > 1 and part[0] == "0":
        digits, base = part[1:], 8
    else:
        digits, base = part, 10
    if not digits or any(c not in _C_DIGITS[base] for c in digits):
        return None
    value = int(digits, base)
    if value >= 1 << 64:
        return None
    return value


def _is_inet_aton_address(host: str) -> bool:
    """True when ``host`` is an IPv4 address in any form ``inet_aton`` accepts
    ("127.0.0.1", "127.1", "0x7f000001", "017700000001", ...).

    Mirrors ``is_inet_aton_address`` in ``core/vouch-core/src/did_web.rs``.
    """
    parts = host.split(".")
    if len(parts) > 4:
        return False
    values = []
    for part in parts:
        value = _c_number(part)
        if value is None:
            return False
        values.append(value)
    if any(v > 255 for v in values[:-1]):
        return False
    return values[-1] < (1 << (8 * (5 - len(parts))))


def _normalize_host(raw: Any, i: int) -> str:
    if not isinstance(raw, str) or not raw:
        raise KernelRuleError("kernelScope entry %d: a connect entry needs a host" % (i + 1))
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        addr = None
    if addr is not None:
        scoped = isinstance(addr, ipaddress.IPv6Address) and (
            addr.scope_id is not None or addr.ipv4_mapped is not None
        )
        if scoped:
            raise KernelRuleError(
                "kernelScope entry %d: write the address %r without a zone or IPv4 mapping"
                % (i + 1, raw)
            )
        return addr.compressed
    if ":" in raw or "%" in raw:
        raise KernelRuleError("kernelScope entry %d: %r is not a valid address" % (i + 1, raw))
    if any(ord(c) >= 0x80 for c in raw):
        raise KernelRuleError(
            "kernelScope entry %d: %r is not a valid host name (use punycode for other letters)"
            % (i + 1, raw)
        )
    host = raw.lower()
    if len(host) > MAX_HOST_BYTES:
        raise KernelRuleError("kernelScope entry %d: the host name is too long" % (i + 1))
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63 or not set(label) <= _HOST_CHARS:
            raise KernelRuleError(
                "kernelScope entry %d: %r is not a valid host name (use punycode for other letters)"
                % (i + 1, raw)
            )
        if label[0] == "-" or label[-1] == "-":
            raise KernelRuleError(
                "kernelScope entry %d: %r is not a valid host name" % (i + 1, raw)
            )
    if labels[-1].isdigit():
        raise KernelRuleError(
            "kernelScope entry %d: %r is neither an address nor a host name" % (i + 1, raw)
        )
    if _is_inet_aton_address(host):
        raise KernelRuleError(
            "kernelScope entry %d: %r is an IP address written another way; "
            "write it as a plain address such as 127.0.0.1" % (i + 1, raw)
        )
    return host


def _port(raw: Any, i: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 65535:
        raise KernelRuleError(
            "kernelScope entry %d: the port must be a whole number from 1 to 65535" % (i + 1)
        )
    return raw


def compile_scope(scope: Sequence[Any]) -> Dict[str, Any]:
    """Compile a kernel scope list into a rule set (a JSON-ready dict).

    Raises:
        KernelRuleError: an entry was refused.
    """
    if not isinstance(scope, (list, tuple)):
        raise KernelRuleError("kernelScope is not a list")
    if len(scope) > MAX_ENTRIES:
        raise KernelRuleError(
            "kernelScope has %d entries; the most allowed is %d" % (len(scope), MAX_ENTRIES)
        )
    files: Dict[str, Dict[str, Any]] = {}
    nets: Dict[Tuple[str, int], Dict[str, Any]] = {}
    pings: Dict[str, Dict[str, Any]] = {}
    for i, entry in enumerate(scope):
        if not isinstance(entry, dict):
            raise KernelRuleError("kernelScope entry %d is not an object" % (i + 1))
        kind = entry.get("kind")
        if not isinstance(kind, str):
            raise KernelRuleError("kernelScope entry %d has no kind" % (i + 1))
        single = _single_use(entry, i)
        if kind == KIND_FILE:
            _only_fields(entry, i, ("kind", "path", "ops", "singleUse"))
            path = _normalize_path(entry.get("path"), i)
            ops = _file_ops(entry.get("ops"), i)
            if path in files:
                rule = files[path]
                rule["ops"] = sorted(set(rule["ops"]) | set(ops))
                rule["singleUse"] = rule["singleUse"] or single
            else:
                files[path] = {"kind": KIND_FILE, "path": path, "ops": ops, "singleUse": single}
        elif kind == KIND_CONNECT:
            _only_fields(entry, i, ("kind", "host", "port", "ops", "singleUse"))
            host = _normalize_host(entry.get("host"), i)
            port = _port(entry.get("port"), i)
            if "ops" in entry and entry["ops"] != [OP_CONNECT]:
                raise KernelRuleError(
                    'kernelScope entry %d: a connect entry\'s ops must be ["connect"]' % (i + 1)
                )
            key = (host, port)
            if key in nets:
                nets[key]["singleUse"] = nets[key]["singleUse"] or single
            else:
                nets[key] = {
                    "kind": KIND_CONNECT,
                    "host": host,
                    "port": port,
                    "ops": [OP_CONNECT],
                    "singleUse": single,
                }
        elif kind == KIND_ICMP:
            _only_fields(entry, i, ("kind", "host", "ops"))
            host = _normalize_host(entry.get("host"), i)
            if "ops" in entry and entry["ops"] != [OP_PING]:
                raise KernelRuleError(
                    'kernelScope entry %d: an icmp entry\'s ops must be ["ping"]' % (i + 1)
                )
            pings.setdefault(
                host, {"kind": KIND_ICMP, "host": host, "ops": [OP_PING], "singleUse": False}
            )
        else:
            raise KernelRuleError(
                'kernelScope entry %d has kind %r; the kinds are "file", "connect" and "icmp"'
                % (i + 1, kind)
            )
    connect_rules = sorted(nets.values(), key=lambda r: (r["host"].encode("utf-8"), r["port"]))
    file_rules = sorted(files.values(), key=lambda r: r["path"].encode("utf-8"))
    icmp_rules = sorted(pings.values(), key=lambda r: r["host"].encode("utf-8"))
    return {"profile": PROFILE_ID, "rules": connect_rules + file_rules + icmp_rules}


def rule_set_digest(rule_set: Dict[str, Any]) -> str:
    """Return a rule set's digest: ``"u"`` and the base64url (no padding) of
    the bytes ``0x12 0x20`` followed by the SHA-256 of its canonical form."""
    digest = hashlib.sha256(canonicalize(rule_set)).digest()
    return "u" + base64.urlsafe_b64encode(b"\x12\x20" + digest).decode("ascii").rstrip("=")


def _covers(pattern: str, path: str) -> bool:
    return pattern == "/" or pattern == path or path.startswith(pattern + "/")


def _file_answer(rule_set: Dict[str, Any], path: str) -> Tuple[set, bool]:
    ops: set = set()
    single = False
    for rule in rule_set["rules"]:
        if rule["kind"] == KIND_FILE and _covers(rule["path"], path):
            ops |= set(rule["ops"])
            single = single or rule["singleUse"]
    return ops, single


def check_narrower(child: Dict[str, Any], parent: Dict[str, Any]) -> Optional[str]:
    """Return None when ``child`` allows nothing that ``parent`` does not,
    otherwise the reason. Wherever the parent is single use, the child must be
    single use too."""
    if child.get("profile") != parent.get("profile"):
        return "the child rule set uses profile %r and the parent %r" % (
            child.get("profile"),
            parent.get("profile"),
        )
    patterns = [
        rule["path"] for s in (child, parent) for rule in s["rules"] if rule["kind"] == KIND_FILE
    ]
    for pattern in patterns:
        child_ops, child_single = _file_answer(child, pattern)
        parent_ops, parent_single = _file_answer(parent, pattern)
        for op in (OP_READ, OP_WRITE):
            if op not in child_ops:
                continue
            if op not in parent_ops:
                return "the child asks for %s on %s, which the parent does not allow" % (
                    op,
                    pattern,
                )
            if parent_single and not child_single:
                return (
                    "the parent allows %s on %s once only, and the child asks for it "
                    "without that limit" % (op, pattern)
                )
    parent_nets = {(r["host"], r["port"]): r for r in parent["rules"] if r["kind"] == KIND_CONNECT}
    for rule in child["rules"]:
        if rule["kind"] != KIND_CONNECT:
            continue
        where = (
            "[%s]:%d" % (rule["host"], rule["port"])
            if ":" in rule["host"]
            else "%s:%d" % (rule["host"], rule["port"])
        )
        match = parent_nets.get((rule["host"], rule["port"]))
        if match is None:
            return "the child asks to connect to %s, which the parent does not allow" % where
        if match["singleUse"] and not rule["singleUse"]:
            return (
                "the parent allows connecting to %s once only, and the child asks for it "
                "without that limit" % where
            )
    parent_pings = {r["host"] for r in parent["rules"] if r["kind"] == KIND_ICMP}
    for rule in child["rules"]:
        if rule["kind"] == KIND_ICMP and rule["host"] not in parent_pings:
            return "the child asks to ping %s, which the parent does not allow" % rule["host"]
    return None
