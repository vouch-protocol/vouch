"""
Agent Trust Index, core crawler and scoring (MVP).

It discovers AI agents from public sources and checks one thing for each: can the
agent prove who it is? Today that means looking for a resolvable decentralized
identity (a did:web document the agent publishes at its own domain) with a usable
key. Almost no agent in the wild publishes one yet, and that gap is the finding
worth showing.

This MVP uses one source, the public Model Context Protocol registry, and the
Vouch did:web resolver. It scans the whole registry (paginated) and resolves each
unique domain once, so the number is defensible rather than a small sample.
"""

from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0/servers"
USER_AGENT = "agent-trust-index/0.1 (+https://vouch-protocol.org)"
PAGE_SIZE = 100

# Any did:web or did:key string embedded in an agent card.
DID_RE = re.compile(r"did:(?:web|key):[A-Za-z0-9._:%#-]+")
# How many DIDs named in one agent card are looked up. Each did:web lookup can
# take seconds, so a card naming thousands would hold a worker for hours.
MAX_DIDS_PER_CARD = 10


@dataclass
class AgentRecord:
    name: str
    title: str
    description: str
    domains: List[str] = field(default_factory=list)
    source: str = "mcp-registry"


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


def _fetch_json(url: str) -> Dict[str, Any]:
    """Fetch one registry page, retrying on transient timeouts.

    A single slow page used to kill an entire 11k scan, so we retry a few times
    with a short backoff before giving up.
    """
    last: Optional[Exception] = None
    for attempt in range(5):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.load(resp)
        except Exception as exc:  # noqa: BLE001 - transient network errors
            last = exc
            time.sleep(1.5 * (attempt + 1))
    if last:
        raise last
    raise RuntimeError("registry fetch failed")


def _next_cursor(metadata: Dict[str, Any]) -> Optional[str]:
    """Pull the pagination cursor out of a registry response's metadata."""
    if not metadata:
        return None
    for key in ("next_cursor", "nextCursor", "cursor", "next"):
        value = metadata.get(key)
        if value:
            return str(value)
    return None


# ---------------------------------------------------------------------------
# Registry discovery
# ---------------------------------------------------------------------------


_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


# Suffixes many owners share: a namespace that is only one of these names no
# single owner, so it stands for no domain. A name under one (io.github.alice)
# still does.
SHARED_SUFFIXES = frozenset(
    {
        "github.io",
        "gitlab.io",
        "vercel.app",
        "netlify.app",
        "fly.dev",
        "onrender.com",
        "render.app",
        "herokuapp.com",
        "pages.dev",
        "workers.dev",
        "web.app",
        "firebaseapp.com",
        "azurewebsites.net",
        "cloudfront.net",
        "appspot.com",
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "co.jp",
        "co.in",
        "com.br",
        "co.nz",
        "co.za",
    }
)


def own_domain(name: str) -> Optional[str]:
    """The domain an MCP registry name stands for. Names are reverse-DNS, so
    `com.example/weather` stands for example.com and `io.github.alice/tool`
    for alice.github.io. None when the name has no such namespace: one that
    is not plain ASCII, whose last label (the top-level domain) is all
    digits, as in an IP address, or that is only a shared suffix such as
    io.github or uk.co."""
    namespace = name.split("/", 1)[0]
    if not namespace.isascii():
        return None
    labels = namespace.lower().split(".")
    if len(labels) < 2 or not all(_LABEL_RE.fullmatch(label) for label in labels):
        return None
    if labels[0].isdigit():
        return None
    domain = ".".join(reversed(labels))
    return None if domain in SHARED_SUFFIXES else domain


def own_hosts(name: str, hosts: List[str]) -> List[str]:
    """The hosts that belong to the agent: its own domain and its subdomains.
    Any other host an agent lists is someone else's, so its signals never
    count for this agent."""
    own = own_domain(name)
    if own is None:
        return []
    return sorted({h for h in hosts if h == own or h.endswith("." + own)})


def fetch_servers(max_servers: Optional[int]) -> List[AgentRecord]:
    """Page through the whole MCP registry and pull out each agent's own
    domains (see `own_hosts`)."""
    records: List[AgentRecord] = []
    cursor: Optional[str] = None
    while True:
        url = f"{REGISTRY_URL}?limit={PAGE_SIZE}"
        if cursor:
            url += f"&cursor={cursor}"
        try:
            data = _fetch_json(url)
        except Exception as exc:  # noqa: BLE001
            print(
                f"warning: registry page failed after retries ({exc}); "
                f"stopping with {len(records)} records collected so far",
                file=sys.stderr,
            )
            return records

        page = data.get("servers", []) or []
        for item in page:
            server = item.get("server", item)
            domains: List[str] = []
            for remote in server.get("remotes", []) or []:
                host = urlparse(remote.get("url", "")).hostname
                if host:
                    domains.append(host)
            name = server.get("name", "") or ""
            records.append(
                AgentRecord(
                    name=name,
                    title=server.get("title", "") or "",
                    description=(server.get("description", "") or "")[:160],
                    domains=own_hosts(name if isinstance(name, str) else "", domains),
                )
            )

        cursor = _next_cursor(data.get("metadata", {}) or {})
        if not cursor or not page:
            return records
        if max_servers and len(records) >= max_servers:
            return records
        time.sleep(0.1)


# ---------------------------------------------------------------------------
# Identity resolution and scoring
# ---------------------------------------------------------------------------


def _resolve_declared_did(
    did: str, sig: Dict[str, Any], domain: str, cards: List[Any], now: datetime
) -> str:
    """Count a DID an agent declares in its card but does not serve at the
    bare domain, when it is tied to the domain: a path-based did:web on the
    domain's own host (resolves at domain/path/did.json), or a did:key that
    signed a vouchCredential on the domain's card (see
    `declared_did_signals`). The did:web is fetched and read the way
    `vouch grade` and the web grader read one at the bare domain. Returns ""
    when the DID counts, else the reason it does not.
    """
    from vouch.profiles.reputation.grade import declared_did_signals, fetch_did_document

    try:
        found, why = declared_did_signals(
            domain, did, cards, lambda d: fetch_did_document(d, timeout=5), now
        )
    except Exception as exc:  # noqa: BLE001 - one DID must never stop the domain
        print(f"warning: {domain}: {type(exc).__name__}: {exc}"[:300], file=sys.stderr)
        return "a DID the agent card names could not be checked"
    if found is None:
        return why
    reasons = sig.setdefault("reasons", {})
    sig["has_did"] = True
    sig["did"] = found["did"]
    reasons["has_did"] = found["reasons"]["has_did"]
    reasons["has_verification_method"] = found["reasons"]["has_verification_method"]
    if found["has_verification_method"]:
        sig["has_verification_method"] = True
        sig["method"] = found["method"]
    return ""


def resolve_domain(domain: str) -> Dict[str, Any]:
    """The trust signals of one domain (see `_resolve_domain`). Anything that
    goes wrong with one domain is logged and recorded as no signals, so a
    single hostile or broken domain never stops the sweep."""
    try:
        return _resolve_domain(domain)
    except Exception as exc:  # noqa: BLE001 - one domain must never stop the sweep
        print(f"warning: {domain}: {type(exc).__name__}: {exc}"[:300], file=sys.stderr)
        from vouch.profiles.reputation.grade import empty_signals

        return empty_signals()


def _resolve_domain(domain: str) -> Dict[str, Any]:
    """Resolve one domain and gather every trust signal we can observe.

    Identity (did:web) is the headline. The post-quantum, revocation and
    agent-card signals come from `vouch.profiles.reputation.grade`, the same evidence checks the
    `vouch grade` command and the web grader run, so the Index counts a signal
    only when the key, status list or signed card checks out. Delegation and
    continuous trust are deliberately absent: they appear only when an agent
    presents a credential at runtime, never in a static published document.
    """
    from vouch.profiles.reputation.grade import inspect_domain

    sig, cards = inspect_domain(domain, timeout=5)

    # Look in the agent cards for a DID the agent declares but does not serve
    # at the bare domain: at most MAX_DIDS_PER_CARD from each card. Only a DID
    # tied to the domain counts; the first refusal is added to the reason.
    refused = ""
    now = datetime.now(timezone.utc)
    if not sig["has_verification_method"]:
        for card in cards:
            if not isinstance(card, dict):
                continue
            try:
                text = json.dumps(card)
            except (RecursionError, TypeError, ValueError):  # too deep to search
                continue
            named = [
                did for did in dict.fromkeys(DID_RE.findall(text)) if did != f"did:web:{domain}"
            ]
            if len(named) > MAX_DIDS_PER_CARD:
                sig["reasons"]["declared_dids"] = (
                    f"checked the first {MAX_DIDS_PER_CARD} of the {len(named)} DIDs "
                    "an agent card names"
                )
            for did in named[:MAX_DIDS_PER_CARD]:
                why = _resolve_declared_did(did, sig, domain, cards, now)
                refused = refused or why
                if sig["has_verification_method"]:
                    break
            if sig["has_verification_method"]:
                break
        if refused and not sig["has_verification_method"]:
            flag = "has_verification_method" if sig["has_did"] else "has_did"
            sig["reasons"][flag] = f"{sig['reasons'][flag]}; {refused}"

    return sig


def score(signals: Dict[str, Any]) -> Dict[str, Any]:
    """Turn the signals into a 0 to 100 Trust Score and a letter grade."""
    from vouch.profiles.reputation.grade import score_signals

    return score_signals(signals)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def run(max_servers: Optional[int] = None, workers: int = 20) -> List[Dict[str, Any]]:
    """Discover agents, resolve each unique domain once, score every agent.

    Domains are resolved concurrently and deduplicated, so an agent that lists
    several domains is scored on the best signals across all of them.
    """
    from vouch.profiles.reputation.grade import CARD_STATES, empty_signals

    records = fetch_servers(max_servers)
    unique_domains = sorted({d for r in records for d in r.domains})

    domain_signals: Dict[str, Dict[str, Any]] = {}
    if unique_domains:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for domain, sig in zip(unique_domains, pool.map(resolve_domain, unique_domains)):
                domain_signals[domain] = sig

    results: List[Dict[str, Any]] = []
    for record in records:
        signals = empty_signals()
        for index, domain in enumerate(record.domains):
            sig = domain_signals.get(domain, {})
            reasons = sig.get("reasons") or {}
            if index == 0:
                # Start from the first domain's reasons, so an agent with no
                # identity still says why.
                for flag in ("has_did", "has_verification_method"):
                    if flag in reasons:
                        signals["reasons"][flag] = reasons[flag]
            if sig.get("has_did") and not signals["has_did"]:
                signals["has_did"] = True
                signals["did"] = sig.get("did") or f"did:web:{domain}"
                signals["method"] = sig.get("method")
                signals["reasons"]["has_did"] = reasons.get("has_did", "")
            if sig.get("has_verification_method") and not signals["has_verification_method"]:
                signals["has_verification_method"] = True
                if not signals["method"]:
                    signals["method"] = sig.get("method")
                signals["reasons"]["has_verification_method"] = reasons.get(
                    "has_verification_method", ""
                )
            for flag in ("pq_ready", "has_revocation"):
                if sig.get(flag) and not signals[flag]:
                    signals[flag] = True
                    signals["reasons"][flag] = reasons.get(flag, "")
            if reasons.get("declared_dids") and "declared_dids" not in signals["reasons"]:
                signals["reasons"]["declared_dids"] = reasons["declared_dids"]
            state = sig.get("card_identity", "no")
            if CARD_STATES.index(state) > CARD_STATES.index(signals["card_identity"]):
                signals["card_identity"] = state
                signals["has_card_identity"] = state == "verified"
                signals["reasons"]["card_identity"] = reasons.get("card_identity", "")

        scored = score(signals)
        results.append(
            {
                "name": record.name,
                "title": record.title,
                "description": record.description,
                "source": record.source,
                "domains": record.domains,
                "signals": signals,
                "score": scored["score"],
                "grade": scored["grade"],
                "breakdown": scored["breakdown"],
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        )

    results.sort(key=lambda r: r["score"], reverse=True)
    return results
