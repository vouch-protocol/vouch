"""Generate the refusal reason reference.

Collects every fixed reason string a credential check can give:

- the guard's reasons and details (``vouch/guard/_engine.py``, the vocabulary
  the TypeScript and Go guards share), the details the agent card check adds
  (``vouch/guard/a2a.py``) and the rules' reasons (``vouch/policy/rules.py``);
- the Rust core's reasons: the ``REASON_*``, ``STATUS_*`` and ``DETAIL_*`` constants, and
  the literal reasons the verifier decision and the delegation chain check
  return (``core/vouch-core/src``);
- every reason the shared test vectors expect (``test-vectors/``), so a reason
  that only a vector shows is never missed;
- the reasons an announced action is refused
  (``vouch/profiles/reasoning/deliberation.py``);
- the SPIFFE bridge's reasons and the guard details it adds
  (``vouch/identity/spiffe.py``), and the ROS 2 action gate's grant reasons
  and request reasons (``integrations/ros2/vouch_ros2``).

Each reason needs a plain-English meaning and fix in ``refusals.json`` next to
this script. The help a reader sees comes from ``help.json`` (see gen_help.py). The generator stops when a reason has none, or when that file
explains a reason the code no longer gives. The fixed codes and what each
means come from ``refusalCodes`` in ``help.json``. Writes
``website/src/app/reference/_data/refusals.json``.

    python3 scripts/reference/gen_refusals.py [--check]
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

from _common import REPO, main_for, mark_new

CORE = REPO / "core" / "vouch-core" / "src"
CATALOG = REPO / "scripts" / "reference" / "refusals.json"
VECTOR_DIRS = ("verify-decision", "delegation-chain", "delegation-attenuation", "issuance")

#: Core files on the credential-checking path, and the group each belongs to.
CORE_FILES = {
    "decision.rs": "verifier",
    "delegation.rs": "delegation",
    "delegatee_keys.rs": "delegation",
    "grant_chain.rs": "delegation",
    "status_list.rs": "status",
    "live_pass.rs": "session",
    "reasoning.rs": "reasoning",
}

#: Literals in those files that are not reasons (values compared, not returned).
NOT_REASONS = {
    "OKP",
    "Ed25519",
    "documents",
    "statusLists",
    "mldsa",
    "single",
    "set",
    "depth",
    "size",
    "assertionMethod",
}

GROUPS = [
    (
        "guard",
        "Guard",
        "The reason a guard gives when it refuses a call (Decision.reason). Every adapter gives the same reasons, in Python, TypeScript and Go.",
    ),
    (
        "guard-detail",
        "Guard detail",
        "The detail under a guard reason (Decision.detail), saying more about why.",
    ),
    ("rules", "Rules", "The reason the policy rules give when no rule allows the call."),
    (
        "verifier",
        "Verifier",
        "The reason the verifier gives when a credential is not valid (the reason of a failed verify).",
    ),
    ("delegation", "Delegation chain", "The reason a delegation chain or a grant is refused."),
    (
        "session",
        "Live pass",
        "The reason a LivePass from a heartbeat vitals service is refused.",
    ),
    ("status", "Revocation status", "What a status list says about a credential."),
    ("reasoning", "Reasoned actions", "The reason a reasoned-action credential is refused."),
    (
        "deliberation",
        "Announced actions",
        "The reason an announced action is refused (check_execution in vouch.profiles.reasoning.deliberation). When a witness does not hold up, check_execution can also give the escrow reasons listed under Reasoned actions, or invalid_signed_tree_head or inclusion_failed for a log receipt.",
    ),
    (
        "spiffe",
        "SPIFFE bridge",
        "The reason an SVID or a SPIFFE binding is refused (vouch.identity.spiffe and the Go spiffe package).",
    ),
    (
        "ros2",
        "ROS 2 action gate",
        "The reason the ROS 2 action gate denies a request, sent on its denial topic.",
    ),
]

DELIBERATION = REPO / "vouch" / "profiles" / "reasoning" / "deliberation.py"
SPIFFE = REPO / "vouch" / "identity" / "spiffe.py"
ROS2 = REPO / "integrations" / "ros2" / "vouch_ros2"


def _rust_source(path) -> str:
    """A Rust file without its test module, with continued strings joined."""
    text = path.read_text()
    cut = text.find("#[cfg(test)]")
    if cut != -1:
        text = text[:cut]
    # "abc \<newline>    def" is one string "abc def".
    return re.sub(r"\\\n\s*", "", text)


def _strings(text: str) -> List[str]:
    return [
        bytes(s, "utf-8").decode("unicode_escape") for s in re.findall(r'"((?:[^"\\]|\\.)*)"', text)
    ]


def core_reasons() -> List[Tuple[str, str, str]]:
    """(reason, group, source file) for the Rust core."""
    out: List[Tuple[str, str, str]] = []
    for name, group in CORE_FILES.items():
        path = CORE / name
        if not path.exists():
            continue
        src = _rust_source(path)
        # Constants.
        for m in re.finditer(
            r"pub const (REASON|STATUS)_(\w+): &str =\s*\"((?:[^\"\\]|\\.)*)\";", src
        ):
            if m.group(1) == "STATUS" and m.group(2) not in ("REVOKED", "SUSPENDED", "UNAVAILABLE"):
                continue  # purposes and "no problem" values, never a refusal
            out.append((m.group(3), group, name))
        for m in re.finditer(r"const DETAIL_\w+: &str =\s*\"((?:[^\"\\]|\\.)*)\";", src):
            out.append((m.group(1), group, name))
        # Literals returned as a refusal.
        for m in re.finditer(r"(?:Some|Err|Refused|refuse)\(\s*\"((?:[^\"\\]|\\.)*)\"", src):
            text = m.group(1)
            if text in NOT_REASONS or text.startswith("did:"):
                continue
            out.append((text, group, name))
        for m in re.finditer(r"then_some\(\s*\"((?:[^\"\\]|\\.)*)\"", src):
            out.append((m.group(1), group, name))
        # Literals behind a closure such as `let malformed = || Some("...")`.
        for m in re.finditer(r"=\s*\|\|\s*Some\(\"((?:[^\"\\]|\\.)*)\"", src):
            out.append((m.group(1), group, name))
        # format! templates in refusals.
        for m in re.finditer(
            r"(?:Refused|refuse|Some|Err)\(\s*format!\(\s*\"((?:[^\"\\]|\\.)*)\"", src
        ):
            template = m.group(1)
            if template.startswith("delegation_{"):
                for status in ("revoked", "suspended", "status_unavailable"):
                    out.append((f"delegation_{status}", "delegation", name))
                continue
            if template.startswith("{"):
                continue  # a reason constant with details after it
            out.append((re.sub(r"\{[^}]*\}", "<value>", template), group, name))
    # A reason with "<root DID>" in it names the chain's starting point.
    return out


def guard_reasons() -> List[Tuple[str, str, str]]:
    import vouch.guard._engine as engine
    import vouch.guard.a2a as cards
    from vouch.policy import rules

    out: List[Tuple[str, str, str]] = []
    rule_reasons = {getattr(rules, n) for n in dir(rules) if n.startswith("REASON_")}
    for reason in engine.REASONS:
        group = "rules" if reason in rule_reasons or reason == "malformed rules" else "guard"
        out.append((reason, group, "vouch/guard/_engine.py"))
    for name in sorted(dir(engine)):
        if name.startswith("DETAIL_"):
            out.append((getattr(engine, name), "guard-detail", "vouch/guard/_engine.py"))
    # The details of its own that the agent card check gives.
    for name in sorted(cards.__all__):
        if name.startswith("DETAIL_"):
            out.append((getattr(cards, name), "guard-detail", "vouch/guard/a2a.py"))
    return out


def _constants(path, pattern: str) -> List[str]:
    """String values of the module-level constants whose names match and that
    the module uses (a constant defined and never used gives no refusal)."""
    if not path.exists():
        return []
    text = path.read_text()
    return [
        value
        for name, _, value in re.findall(rf"""^({pattern})\s*=\s*(["'])([^"'\n]+)\2""", text, re.M)
        if len(re.findall(rf"\b{name}\b", text)) > 1
    ]


def bridge_reasons() -> List[Tuple[str, str, str]]:
    """The reasons only one language gives: an announced action's, the SPIFFE
    bridge's (and its guard details), and the ROS 2 gate's."""
    out: List[Tuple[str, str, str]] = []
    for reason in _constants(DELIBERATION, r"REASON_\w+"):
        out.append((reason, "deliberation", "vouch/profiles/reasoning/deliberation.py"))
    for reason in _constants(SPIFFE, r"REASON_\w+"):
        out.append((reason, "spiffe", "vouch/identity/spiffe.py"))
    for detail in _constants(SPIFFE, r"DETAIL_\w+"):
        out.append((detail, "guard-detail", "vouch/identity/spiffe.py"))
    for reason in _constants(ROS2 / "grants.py", r"(?:GRANT_[A-Z_]+|OUTSIDE_GRANT)"):
        if reason.startswith("grant_") or reason == "outside_grant":
            out.append((reason, "ros2", "integrations/ros2/vouch_ros2/grants.py"))
    for reason in _constants(ROS2 / "core.py", r"(?:REQUEST_PREDATES_GATE|FIELD_MISSING)"):
        out.append((reason, "ros2", "integrations/ros2/vouch_ros2/core.py"))
    return out


def vector_reasons() -> List[str]:
    """Every reason the shared vectors expect."""
    found: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("reason", "expectedReason", "expected_reason") and isinstance(
                    value, str
                ):
                    found.append(value)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for folder in VECTOR_DIRS:
        for path in sorted((REPO / "test-vectors" / folder).glob("*.json")):
            walk(json.loads(path.read_text()))
    return found


def generalize(reason: str) -> str:
    """The catalog form of a reason: the starting point DID and error names
    are placeholders."""
    reason = re.sub(r"`vouch trust did:[^`]+`", "`vouch trust <root DID>`", reason)
    reason = re.sub(
        r"^the credential is malformed \(\w+\)$", "the credential is malformed (<value>)", reason
    )
    reason = re.sub(r"^scope_exceeds_parent:\w+$", "scope_exceeds_parent:<value>", reason)
    reason = re.sub(
        r"^(live_pass_malformed|live_pass_unverified|live_pass_quorum_not_met):.*$",
        r"\1:<value>",
        reason,
    )
    return reason


def collect() -> Dict[str, Dict[str, Any]]:
    """reason -> {groups, sources}."""
    found: Dict[str, Dict[str, Any]] = {}

    def add(reason: str, group: str, source: str) -> None:
        reason = generalize(reason)
        entry = found.setdefault(reason, {"groups": [], "sources": []})
        if group not in entry["groups"]:
            entry["groups"].append(group)
        if source not in entry["sources"]:
            entry["sources"].append(source)

    for reason, group, source in guard_reasons():
        add(reason, group, source)
    for reason, group, source in core_reasons():
        add(reason, group, f"core/vouch-core/src/{source}")
    for reason, group, source in bridge_reasons():
        add(reason, group, source)
    for reason in vector_reasons():
        if generalize(reason) not in found:
            group = "delegation" if "_" in reason and " " not in reason else "verifier"
            add(reason, group, "test-vectors")
    return found


def help_text(reason: str) -> Any:
    """The help a reader sees for this reason (from scripts/reference/help.json),
    or None when it has none, as for robotics reasons for now."""
    from vouch._help import help_for

    found = help_for(reason)
    if found is not None:
        return found
    table = json.loads((REPO / "scripts" / "reference" / "help.json").read_text())
    for entry in table["reasons"].values():
        if reason in entry.get("details", {}):
            return entry["details"][reason]
    return None


def code_text(reason: str) -> Any:
    """The fixed code a reader sees for this reason (from
    scripts/reference/help.json), or None when it has none. A guard detail
    uses the code of its own detail row."""
    from vouch._help import code_for

    found = code_for(reason)
    if found is not None:
        return found
    table = json.loads((REPO / "scripts" / "reference" / "help.json").read_text())
    for entry in table["reasons"].values():
        if reason in entry.get("details", {}):
            return entry.get("detailCodes", {}).get(reason, entry.get("code"))
    return None


def build() -> Dict[str, Any]:
    found = collect()
    catalog = json.loads(CATALOG.read_text())
    missing = [r for r in found if r not in catalog]
    stale = [r for r in catalog if r not in found]
    problems = []
    if missing:
        problems.append(
            "reasons with no meaning in scripts/reference/refusals.json:\n  " + "\n  ".join(missing)
        )
    if stale:
        problems.append(
            "entries in scripts/reference/refusals.json the code no longer gives:\n  "
            + "\n  ".join(stale)
        )
    for reason, entry in catalog.items():
        if not entry.get("meaning") or not entry.get("fix"):
            problems.append(f"{reason!r} needs both a meaning and a fix")
    if problems:
        raise SystemExit("\n".join(problems))
    groups = []
    for key, title, description in GROUPS:
        reasons = [
            {
                "reason": reason,
                "meaning": catalog[reason]["meaning"],
                "fix": catalog[reason]["fix"],
                "help": help_text(reason),
                "code": code_text(reason),
                "sources": entry["sources"],
            }
            for reason, entry in found.items()
            if entry["groups"][0] == key
        ]
        if reasons:
            groups.append(
                {"id": key, "title": title, "description": description, "reasons": reasons}
            )
    table = json.loads((REPO / "scripts" / "reference" / "help.json").read_text())
    codes = [{"code": code, "meaning": meaning} for code, meaning in table["refusalCodes"].items()]
    return {"groups": groups, "codes": codes}


if __name__ == "__main__":
    raise SystemExit(main_for(lambda: mark_new("refusals", build()), "refusals.json"))
