"""Generate the policy file reference from the JSON Schema and the loader.

Reads ``schemas/vouch-policy-1.json`` for every key, its description, type,
allowed values and example, asks the Python loader (``vouch.policy``) for the
defaults and for the exact refusal it gives when a value is wrong, and adds
every refusal from ``tests/policy_files/error_vectors.json`` that belongs to a
key. Writes ``website/src/app/reference/_data/policy.json``.

    python3 scripts/reference/gen_policy.py [--check]
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from _common import REPO, main_for, mark_new

SCHEMA = REPO / "schemas" / "vouch-policy-1.json"
VECTORS = REPO / "tests" / "policy_files" / "error_vectors.json"
TIERS = ("routine", "sensitive", "critical")

#: What a key needs around it before the loader accepts its example.
CONTEXT: Dict[str, Dict[str, Any]] = {
    "/trust/acceptDelegates": {"trust": {"roots": ["acme.com"]}},
    "/checks/chain": {"trust": {"roots": ["acme.com"]}},
    "/heartbeat/quorum": {"heartbeat": {"vitals": ["did:web:vitals.acme.com"]}},
    "/signing/maxValidity": {"signing": {"defaultValidity": "1m"}},
    "/heartbeat/vitalsService/interval": {
        "heartbeat": {"vitalsService": {"livePassValidity": "5m"}}
    },
    "/heartbeat/vitalsService/livePassValidity": {
        "heartbeat": {"vitalsService": {"interval": "1m"}}
    },
}

_PLURALS = {
    "did": "DIDs",
    "root": "roots (DIDs or domain names)",
    "host": "host names",
    "name": "names",
}

#: Wrong values that show each kind of refusal, by the key's kind.
_FORMAT_LABELS = {
    "name": "name",
    "did": "DID",
    "root": "DID or domain",
    "host": "host name",
    "multikey": "Multikey",
    "duration": "duration",
    "tier": "tier",
}


def _load(path) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _resolve(schema: Dict[str, Any], node: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
    """The node behind a $ref, and the $defs name it came from."""
    ref = node.get("$ref")
    if not ref:
        return node, None
    name = ref.rsplit("/", 1)[-1]
    merged = dict(schema["$defs"][name])
    merged.update({k: v for k, v in node.items() if k != "$ref"})
    return merged, name


def _type_label(node: Dict[str, Any], fmt: Optional[str], schema: Dict[str, Any]) -> str:
    if fmt in _FORMAT_LABELS:
        return _FORMAT_LABELS[fmt]
    if "const" in node:
        return "integer" if isinstance(node["const"], int) else "constant"
    if "enum" in node:
        return "one of " + ", ".join(json.dumps(v) for v in node["enum"])
    if "anyOf" in node and any(a.get("const") == "*" for a in node["anyOf"]):
        return 'DID or "*"'
    kind = node.get("type")
    if kind == "array":
        items, item_fmt = _resolve(schema, node.get("items", {}))
        if items.get("type") == "object":
            return "list of objects"
        if "origin" in items.get("pattern", "") or "extension" in items.get("pattern", ""):
            return "list of origins"
        return "list of " + _PLURALS.get(item_fmt or "", "strings")
    if kind == "object":
        if "additionalProperties" in node and isinstance(node["additionalProperties"], dict):
            return "map of DID to key"
        return "object"
    if isinstance(kind, list):
        if node.get("pattern") == schema["$defs"]["duration"]["pattern"]:
            return "duration or null"
        return " or ".join(kind)
    return str(kind)


def _allowed(node: Dict[str, Any], fmt: Optional[str], schema: Dict[str, Any]) -> str:
    """The allowed values or range, in plain words."""
    parts: List[str] = []
    if "enum" in node:
        parts.append(", ".join(json.dumps(v) for v in node["enum"]))
    if "const" in node:
        parts.append(json.dumps(node["const"]))
    lo = node.get("minimum")
    hi = node.get("maximum")
    if node.get("exclusiveMinimum") is not None:
        parts.append(f"more than {node['exclusiveMinimum']} and at most {hi}")
    elif lo is not None and hi is not None:
        parts.append(f"{lo} to {hi}")
    if node.get("type") == "array":
        lo_items = node.get("minItems")
        hi_items = node.get("maxItems")
        if "anyOf" in node:
            parts.append("none, or 2 to 16 items")
        elif lo_items and hi_items:
            parts.append(f"{lo_items} to {hi_items} items")
        elif hi_items:
            parts.append(f"at most {hi_items:,} items")
        if node.get("uniqueItems"):
            parts.append("no repeats")
        items, item_fmt = _resolve(schema, node.get("items", {}))
        if item_fmt:
            parts.append(schema["$defs"][item_fmt]["description"])
    elif fmt and fmt in schema["$defs"] and fmt != "tierSettings":
        parts.append(schema["$defs"][fmt]["description"])
    if "maxLength" in node and node.get("type") == "string" and not fmt:
        parts.append(f"at most {node['maxLength']:,} characters")
    if (
        isinstance(node.get("type"), list)
        and node.get("pattern") == schema["$defs"]["duration"]["pattern"]
    ):
        parts.append(schema["$defs"]["duration"]["description"] + " null means none")
    if node.get("minLength") == 1 and node.get("maxLength") == 4096 and not fmt:
        parts.append(
            'a path pattern: segments split on "/", "*" is one segment, "**" is any number, at most 64 segments'
        )
    if "pattern" in node and not fmt and node.get("type") == "string":
        if "redis" in node["pattern"]:
            parts.append('"memory", or a redis://, rediss:// or unix:// URL')
        elif node["pattern"].startswith("^https?"):
            parts.append("an http:// or https:// URL")
    if node.get("type") == "boolean":
        parts.append("true or false")
    return "; ".join(parts)


def _wrong_values(node: Dict[str, Any], fmt: Optional[str], schema: Dict[str, Any]) -> List[Any]:
    """Values that the loader refuses, one per kind of mistake."""
    kind = node.get("type")
    if fmt == "duration" or (isinstance(kind, list) and "pattern" in node):
        return ["10", "999999999d"]
    if fmt in ("did",):
        return ["agents.acme.com"]
    if fmt == "root":
        return ["not a root"]
    if fmt == "host":
        return ["https://api.acme.com/"]
    if fmt == "multikey":
        return ["z-not-a-key"]
    if fmt in ("name",):
        return [""]
    if fmt == "tier" or "enum" in node:
        return ["urgent"]
    if "const" in node:
        return [2]
    if kind == "boolean":
        return ["yes"]
    if kind in ("integer", ["integer", "null"]):
        out: List[Any] = [1.5]
        if node.get("minimum") is not None:
            out.append(node["minimum"] - 1)
        return out
    if kind == "number":
        return ["high", (node.get("maximum") or 1) + 1]
    if kind == "array":
        items, item_fmt = _resolve(schema, node.get("items", {}))
        bad = _wrong_values(items, item_fmt, schema)
        return ["one", [bad[0]] if bad else []]
    if kind == "string":
        if "pattern" in node:
            return ["ftp://example"]
        return [7]
    if kind == "object":
        if isinstance(node.get("additionalProperties"), dict):
            return [[], {"did:web:agents.acme.com": "z-not-a-key"}]
        return [[]]
    return []


def _set(doc: Dict[str, Any], path: List[str], value: Any) -> None:
    """Put ``value`` at ``path``; "[]" makes a one-item list of objects."""
    here: Any = doc
    for i, key in enumerate(path):
        last = i == len(path) - 1
        nxt = path[i + 1] if not last else None
        if key == "[]":
            continue
        if last:
            here[key] = value
            return
        if nxt == "[]":
            here.setdefault(key, [{}])
            here = here[key][0]
        else:
            here = here.setdefault(key, {})


def _merge(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _rule_base() -> Dict[str, Any]:
    return {
        "version": 1,
        "target": "billing-api",
        "trust": {"issuers": ["did:web:agents.acme.com:nightly"]},
        "rules": [
            {
                "did": "did:web:agents.acme.com:nightly",
                "allow": [{"action": "charge", "resource": "invoices/**"}],
            }
        ],
    }


def _snippet(pointer: str, path: List[str], value: Any) -> Dict[str, Any]:
    """The smallest whole policy file that shows ``value`` at ``path``."""
    if path[0] == "rules":
        doc = _rule_base()
        if path[-1] == "did":
            doc["rules"][0]["did"] = value
        else:
            doc["rules"][0]["allow"][0][path[-1]] = value
        return doc
    if path[0] in ("version", "$schema"):
        return {path[0]: value} if path[0] == "version" else {"$schema": value, "version": 1}
    doc: Dict[str, Any] = {"version": 1}
    _set(doc, path, value)
    for prefix, extra in CONTEXT.items():
        if pointer == prefix:
            doc = _merge(doc, extra)
    return doc


def _refusals(document: Dict[str, Any]) -> List[str]:
    """The loader's refusal lines for ``document``, without the file name."""
    from vouch.exceptions import PolicyError
    from vouch.policy import Policy

    try:
        Policy.from_dict(document, env={}, source="vouch-policy.json")
    except PolicyError as exc:
        return [line for line in str(exc).splitlines() if line.strip()]
    return []


def _split_line(line: str) -> Optional[Tuple[str, str]]:
    """(pointer, message) from one loader error line, or None."""
    _, sep, rest = line.partition(": ")
    if not sep:
        return None
    if rest.startswith(": "):
        return "", rest[2:]
    if not rest.startswith("/"):
        return None
    # The pointer ends at the last ": " before the message. Pointers can hold
    # colons (a DID), messages never hold ": ".
    pointer, sep, message = rest.rpartition(": ")
    return (pointer, message) if sep else None


def _vector_errors() -> List[Tuple[str, str]]:
    """(pointer, message) for every error line in the loader's error vectors."""
    out = []
    for case in _load(VECTORS)["cases"]:
        for line in case["errors"]:
            parsed = _split_line(line)
            if parsed:
                out.append(parsed)
    return out


def _defaults() -> Dict[str, Any]:
    from vouch.policy import Policy

    doc = {"version": 1, "heartbeat": {"vitalsService": {}}}
    return Policy.from_dict(doc, env={}).to_dict()


def _lookup(tree: Any, path: List[str]) -> Tuple[bool, Any]:
    here = tree
    for key in path:
        if key == "[]" or not isinstance(here, dict) or key not in here:
            return False, None
        here = here[key]
    return True, here


def _norm_pointer(pointer: str) -> str:
    """A pointer with list positions turned into [] (rules/0 -> rules/[])."""
    return re.sub(r"/\d+(?=/|$)", "/[]", pointer)


def build() -> Dict[str, Any]:
    schema = _load(SCHEMA)
    defaults = _defaults()
    vectors = _vector_errors()
    keys: List[Dict[str, Any]] = []

    def entry(node, fmt, path, section, display_path=None, tier=None):
        pointer = "/" + "/".join(path)
        shown = display_path or pointer
        examples = node.get("examples")
        record: Dict[str, Any] = {
            "key": ".".join(p for p in (display_path or pointer).strip("/").split("/")),
            "pointer": shown,
            "section": section,
            "description": node.get("description", ""),
            "type": _type_label(node, fmt, schema),
            "allowed": _allowed(node, fmt, schema),
        }
        found, default = _lookup(defaults, path)
        if path[0] == "rules":
            found = False
        if tier is not None:
            found, default = _lookup(defaults, path)
            record["defaults"] = {
                t: _lookup(defaults, ["freshness", "tiers", t] + path[3:])[1] for t in TIERS
            }
            found = False
        if path[-1] == "maxPendingPerHost":
            # The effective value is worked out from network.workers.
            record["default"] = None
        elif found and not isinstance(default, dict):
            record["default"] = default
        if examples:
            record["example"] = examples[0]
            record["snippet"] = _snippet(pointer, path, examples[0])
        refused: List[Dict[str, Any]] = []
        if examples or node.get("type") in ("boolean",):
            for wrong in _wrong_values(node, fmt, schema):
                doc = _snippet(pointer, path, wrong)
                lines = [p for p in (_split_line(ln) for ln in _refusals(doc)) if p]
                mine = [p for p in lines if _norm_pointer(p[0]).startswith(_norm_pointer(pointer))]
                for _ptr, message in mine or lines[:1]:
                    if not any(r["message"] == message for r in refused):
                        refused.append({"value": wrong, "message": message})
        norm = _norm_pointer(pointer)
        for vp, message in vectors:
            if _norm_pointer(vp) == norm or (
                norm.startswith("/trust/keys")
                and vp.startswith("/trust/keys/")
                and pointer == "/trust/keys"
            ):
                if not any(r["message"] == message for r in refused):
                    refused.append({"value": None, "message": message})
        record["refusals"] = refused
        keys.append(record)

    def walk(node, path, section):
        for key, child in node.get("properties", {}).items():
            sub = path + [key]
            resolved, fmt = _resolve(schema, child)
            sec = section or key
            if sub[:2] == ["freshness", "tiers"] and len(sub) == 3:
                # One set of tier keys, shown once with each tier's default.
                if key != "routine":
                    continue
                settings = schema["$defs"]["tierSettings"]
                entry(
                    {
                        "description": schema["properties"]["freshness"]["properties"]["tiers"][
                            "description"
                        ],
                        "type": "object",
                    },
                    None,
                    ["freshness", "tiers"],
                    "freshness",
                )
                for tkey, tchild in settings["properties"].items():
                    tres, tfmt = _resolve(schema, tchild)
                    tpath = ["freshness", "tiers", "routine", tkey]
                    entry(
                        tres, tfmt, tpath, "freshness", f"/freshness/tiers/<tier>/{tkey}", tier=True
                    )
                    for akey, achild in tres.get("properties", {}).items():
                        ares, afmt = _resolve(schema, achild)
                        apath = tpath + [akey]
                        entry(
                            ares,
                            afmt,
                            apath,
                            "freshness",
                            f"/freshness/tiers/<tier>/{tkey}/{akey}",
                            tier=True,
                        )
                continue
            if sub == ["freshness", "tiers"]:
                walk(resolved, sub, sec)
                continue
            entry(resolved, fmt, sub, sec)
            if resolved.get("type") == "object" and "properties" in resolved:
                walk(resolved, sub, sec)
            items = resolved.get("items")
            if isinstance(items, dict):
                ires, _ = _resolve(schema, items)
                if "properties" in ires:
                    walk(ires, sub + ["[]"], sec)

    walk(schema, [], None)
    formats = [
        {"name": name, "description": node["description"]}
        for name, node in schema["$defs"].items()
        if name != "tierSettings"
    ]
    sections = []
    for name, node in schema["properties"].items():
        if node.get("type") == "object" or name == "rules":
            sections.append({"name": name, "description": node.get("description", "")})
    return {
        "source": "schemas/vouch-policy-1.json",
        "schemaId": schema["$id"],
        "description": schema.get("description", ""),
        "sections": sections,
        "formats": formats,
        "keys": keys,
    }


if __name__ == "__main__":
    raise SystemExit(main_for(lambda: mark_new("policy", build()), "policy.json"))
