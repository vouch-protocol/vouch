"""
Generate the vectors for guarding an HTTP request, from the Python guard.

    PYTHONPATH=. python test-vectors/http-call/generate.py [--check]

Each case is a request as a server received it, what the route asks for, and
what the Python guard answers. A runner makes a did:key identity with both
keys, pins both in the policy's ``trust.keys``, signs a credential with both
proofs for ``sign`` (the resource the case's credential names), puts it in
the Vouch-Credential header when ``credential`` is "header", and expects the
same answer from its own guard.

A case with ``peer`` builds its guard to check the caller's workload: the
signer binds itself to ``peer.spiffeId`` (at the top), and the guard reads the
client certificate in ``peer.chain`` with the bundles at the top.
"""

import asyncio
import base64
import json
import sys
from pathlib import Path

from starlette.requests import ClientDisconnect, Request

from vouch import Signer
from vouch.guard import Guard, http_resource
from vouch.guard._resource import request_url
from vouch.guard.fastapi import RouteGuard, status_for
from vouch.identity.spiffe import PeerCertificate, SpiffeBindings, issue_binding
from vouch.keys import generate_identity
from vouch.policy import Policy
from vouch.replay import MemoryReplayStore

HERE = Path(__file__).resolve().parent
ACTION = "call"
TARGET = "api"
# Room for a credential with both proofs (an ML-DSA-44 proof alone is over 3 KB).
MAX_BYTES = 16384
WORKLOAD = "spiffe://example.org/ns/prod/sa/agent"
CERTIFICATES = json.loads(
    (HERE.parent / "spiffe" / "peer-certificates.json").read_text(encoding="utf-8")
)


def client_certificate(name):
    """The chain of a case in spiffe/peer-certificates.json. Only chains that
    are Ed25519 and valid until 2099, or refused at any time, so every SDK
    checks them alone, and the answer stays the same."""
    for c in CERTIFICATES["cases"]:
        if c["name"] == name:
            return c["chain"]
    raise KeyError(name)


def case(name, method="GET", target="/items", host="api.example", scheme="https", **more):
    headers = more.pop("headers", None)
    if headers is None:
        headers = [] if host is None else [["Host", host]]
    out = {
        "name": name,
        "request": {
            "method": method,
            "scheme": scheme,
            "target": target,
            "headers": headers,
            "body": more.pop("body", None),
            "server": more.pop("server", {"host": "api.example", "port": 443}),
        },
        "credential": more.pop("credential", "header"),
        "peer": more.pop("peer", None),
        "sign": more.pop("sign", None),
        "allow": more.pop("allow", ["**"]),
        "route": {
            "resource": more.pop("resource", None),
            "params": more.pop("params", {}),
            "bindBody": more.pop("bindBody", True),
        },
    }
    # Members that only some cases have. README.md says what they mean.
    for name in ("routePath", "bodyFails"):
        if name in more:
            out["request"][name] = more.pop(name)
    if "spends" in more:
        out["route"]["amount"] = more.pop("spends")
    for name in ("amount", "sent"):
        if name in more:
            out[name] = more.pop(name)
    assert not more, more
    return out


def spending(name, spends="total", body=None, method="POST", **more):
    """A case whose credential states that it spends 5."""
    kind = more.pop("kind", None)
    headers = [["Host", "api.example"], *(["Content-Type", k] for k in kind or [])]
    return case(name, method=method, body=body, headers=headers, spends=spends, amount=5, **more)


JSON = ["application/json"]
FORM = ["application/x-www-form-urlencoded"]


ONLY_API = ["GET https://api.example/**", "POST https://api.example/**"]

CASES = [
    case("a GET that is allowed"),
    case("a query is part of the address", target="/items?page=2"),
    case("a POST binds its body", method="POST", body='{"a":1}'),
    case("a PUT with no body binds the digest of no bytes", method="PUT"),
    case("a DELETE with no body binds no digest", method="DELETE"),
    case("a lower-case method is read in upper case", method="get"),
    case("plain http is allowed, with its own address", scheme="http"),
    case("a scheme that is not http or https", scheme="ftp"),
    case(
        "a credential for https does not cover http",
        scheme="http",
        sign="GET https://api.example/items",
    ),
    case("a credential for another path", sign="GET https://api.example/other"),
    case(
        "a POST whose body was changed",
        method="POST",
        body='{"a":2}',
        sign=http_resource("POST", "https://api.example/items", b'{"a":1}'),
    ),
    case("no credential", credential="none"),
    case("two credential headers", credential="twice"),
    case("a host the rules do not list", host="evil.example", allow=ONLY_API),
    case("a host the rules list", allow=ONLY_API),
    case("a private address the rules do not list", host="10.0.0.5", allow=ONLY_API),
    case("a loopback address", host="127.0.0.1:8080", scheme="http"),
    case("a short form of a loopback address", host="127.1", scheme="http"),
    case("a hex form of a loopback address", host="0x7f.0.0.1"),
    case("a number that reads as an address", host="2130706433"),
    case("an IPv6 loopback address", host="[::1]:8080", scheme="http"),
    case("an IPv6 address that is not in its short form", host="[0:0::1]"),
    case("an IPv6 address with a zone", host="[fe80::1%25eth0]"),
    case("a user name in the Host header", host="user@api.example"),
    case("a host that hides another after @", host="api.example@evil.example"),
    case("a host that holds a path", host="evil.example/api.example"),
    case("a backslash in the host", host="api.example\\@evil.example"),
    case("an upper-case host", host="API.example"),
    case("an upper-case host with a port", host="Api.Example:8443"),
    case("a punycode host", host="xn--caf-dma.example"),
    case("a punycode label that is plain ASCII", host="xn--abc-.example"),
    case("a punycode label that decodes to nothing", host="xn--a.example"),
    case("a punycode label that is an upper-case letter", host="xn--dca.example"),
    case("a host written with letters outside ASCII", host="caf\u00e9.example"),
    case("a dot at the end of the host", host="api.example."),
    case("an empty label in the host", host="api..example"),
    case("an empty host", host=""),
    case("the default port written out", host="api.example:443"),
    case("a port with a leading zero", host="api.example:0443"),
    case("port zero", host="api.example:0"),
    case("another port", host="api.example:8443"),
    case("two Host headers", headers=[["Host", "api.example"], ["Host", "evil.example"]]),
    case("no Host header, so the server's own address", host=None),
    case(
        "no Host header and another port", host=None, server={"host": "api.example", "port": 8443}
    ),
    case("a path that climbs", target="/a/../b"),
    case("an escaped climb", target="/a/%2e%2e/b"),
    case("a climb escaped twice", target="/a/%252e%252e/b"),
    case("an empty piece in the path", target="/a//b"),
    case("a trailing slash", target="/a/b/"),
    case("a climb in the query", target="/a?next=/..&b=1"),
    case("two dots inside a name are fine", target="/a..b?range=1..5"),
    case("a fragment in the target", target="/a#b"),
    case("an escape that is not UTF-8", target="/a/%ff"),
    case("an escaped letter is signed plain", target="/%61"),
    case("an escaped space keeps its escape", target="/files/my%20report"),
    case("a slash in an escape stays escaped", target="/a%2Fb"),
    case("a GET with a body", body="x"),
    case(
        "a GET that announces a body",
        headers=[["Host", "api.example"], ["Content-Length", "3"]],
        body="abc",
    ),
    case(
        "a GET that announces an empty body",
        headers=[["Host", "api.example"], ["Content-Length", "0"]],
    ),
    case("a body larger than the policy takes", method="POST", body="x" * (MAX_BYTES + 1)),
    case("a named resource", resource="reports", sign="reports"),
    case(
        "a resource from the route's parameters",
        resource="reports/{name}",
        params={"name": "q3"},
        sign="reports/q3",
    ),
    case(
        "a parameter that climbs out of the template",
        resource="reports/{name}",
        params={"name": "../secret"},
        sign="reports/../secret",
    ),
    case("a route that leaves the body out", method="POST", body="zzz", bindBody=False),
    case(
        "a client certificate for the bound workload",
        peer={"chain": client_certificate("a long-lived workload")},
    ),
    case(
        "a client certificate for another workload",
        peer={"chain": client_certificate("another long-lived workload")},
    ),
    case("no client certificate, while the guard checks the workload", peer={"chain": None}),
    case(
        "a client certificate a partner's authority signed",
        peer={"chain": client_certificate("a partner's authority signs our ID")},
    ),
    case(
        "a client certificate with two SPIFFE IDs",
        peer={"chain": client_certificate("two SPIFFE IDs")},
    ),
    case("an expired client certificate", peer={"chain": client_certificate("expired")}),
    # What a request spends. The credential states 5, and the guard counts what
    # the request says where the route reads it.
    spending("an amount in the body", body='{"total":5}', kind=JSON),
    spending("another amount in the body", body='{"total":6}', kind=JSON),
    spending("an amount in a body that does not say what it is", body='{"total":5}'),
    spending("no amount in the body", body='{"note":"x"}', kind=JSON),
    spending("an amount in the body that is text", body='{"total":"5"}', kind=JSON),
    spending("an amount named twice", body='{"total":5,"total":1000000}', kind=JSON),
    spending("a second amount with a capital", body='{"total":5,"Total":1000000}', kind=JSON),
    spending("a second amount in capitals first", body='{"TOTAL":1000000,"total":5}', kind=JSON),
    spending(
        "a second amount written with an escape", body='{"total":5,"\\u0054otal":1}', kind=JSON
    ),
    spending("the amount with a capital only", body='{"Total":5}', kind=JSON),
    spending(
        "a second amount with a long s", "cost", body='{"cost":5,"co\u017ft":1000000}', kind=JSON
    ),
    spending(
        "a second amount with a Kelvin sign",
        "kilos",
        body='{"kilos":5,"\u212ailos":1000000}',
        kind=JSON,
    ),
    spending("a name inside another member", body='{"total":5,"note":{"Total":6}}', kind=JSON),
    spending("a name that only starts the same", body='{"total":5,"totals":6}', kind=JSON),
    spending("an amount in the body and the query", target="/c?total=5", body='{"total":5}'),
    spending(
        "an amount in the body and with a capital in the query",
        target="/c?Total=1000000",
        body='{"total":5}',
    ),
    spending("an amount in a form, where JSON is read", body="total=5", kind=FORM),
    spending("a body of two types at once", body='{"total":5}', kind=[*JSON, *FORM]),
    spending("an amount in the query", "query:total", method="GET", target="/c?total=5"),
    spending("another amount in the query", "query:total", method="GET", target="/c?total=6"),
    spending("no amount in the query", "query:total", method="GET", target="/c"),
    spending(
        "an amount twice in the query", "query:total", method="GET", target="/c?total=5&total=6"
    ),
    spending(
        "a second amount in the query with a capital",
        "query:total",
        method="GET",
        target="/c?total=5&TOTAL=1000000",
    ),
    spending(
        "a second amount in the query as a list",
        "query:total",
        method="GET",
        target="/c?total=5&Total[]=1000000",
    ),
    spending(
        "an amount in the query of a POST", "query:total", target="/c?total=5", body='{"note":1}'
    ),
    spending(
        "an amount in the query and in the body with a capital",
        "query:total",
        target="/c?total=5",
        body='{"Total":1000000}',
    ),
    spending(
        "an amount in the query and a form beside it",
        "query:total",
        target="/c?total=5",
        body="note=x",
        kind=FORM,
    ),
    spending(
        "an amount in the query and in a form",
        "query:total",
        target="/c?total=5",
        body="note=x&total=1000000",
        kind=FORM,
    ),
    spending(
        "an amount in the query and in a form with a capital",
        "query:total",
        target="/c?total=5",
        body="T%6ftal=1000000",
        kind=FORM,
    ),
    spending("a plain name is not read from the query", method="GET", target="/c?total=5"),
    spending("a path amount that no parameter holds", method="GET", target="/pay/1000000?total=5"),
    spending("an amount in the path", method="GET", target="/pay/5", params={"total": "5"}),
    spending("another amount in the path", method="GET", target="/pay/6", params={"total": "6"}),
    spending(
        "an amount in the path and the query",
        method="GET",
        target="/pay/5?total=5",
        params={"total": "5"},
    ),
    spending(
        "an amount in the path and in the body",
        target="/pay/5",
        params={"total": "5"},
        body='{"TOTAL":6}',
    ),
    spending(
        "a path parameter with a capital", method="GET", target="/pay/5", params={"Total": "5"}
    ),
    # The same credential again.
    case("a credential used twice", sent=2),
    case("a credential used twice for a POST", method="POST", body='{"a":1}', sent=2),
    # A body that is not all there. Each language says no in its own words.
    case(
        "a POST that announces a body and brings none",
        method="POST",
        headers=[["Host", "api.example"], ["Content-Length", "7"]],
    ),
    case("a GET whose body breaks off", body='{"total":5}', bodyFails=True),
    case("a POST whose body breaks off", method="POST", body='{"total":5}', bodyFails=True),
    spending("an amount in a body that breaks off", body='{"total":5}', bodyFails=True),
    case("a credential longer than the policy takes", credential="long"),
    # The path a router matched. A router behind a prefix sees the end of it.
    case("a router that sees the whole path", target="/admin/x", routePath="/admin/x"),
    case("a router that sees the path decoded", target="/a%20b/x", routePath="/a b/x"),
    case("a router behind a prefix", target="/admin/x", routePath="/x"),
    case(
        "a router behind a prefix, and a credential for the shorter path",
        target="/admin/x",
        routePath="/x",
        sign="GET https://api.example/x",
    ),
    case(
        "a router behind a prefix, and a credential for another prefix",
        target="/admin/x",
        routePath="/x",
        sign="GET https://api.example/public/x",
    ),
    case("a router that sees another path", target="/public/x", routePath="/admin/x"),
    # A live pass and a session proof beside the credential.
    *(
        case(name, headers=[["Host", "api.example"], *lines])
        for name, lines in (
            ("a live pass that is not JSON", [["Vouch-Live-Pass", "{"]]),
            ("an empty live pass", [["Vouch-Live-Pass", ""]]),
            ("a live pass that is none", [["Vouch-Live-Pass", '{"a":1}']]),
            ("two live passes", [["Vouch-Live-Pass", '{"a":1}'], ["Vouch-Live-Pass", '{"a":1}']]),
            ("a session proof no job card asks for", [["Vouch-Session-Proof", '{"a":1}']]),
        )
    ),
]

#: Resource templates, and whether a route can be made with one.
TEMPLATES = [
    "reports",
    "reports/{name}",
    "{_a1}/b/{c}",
    "files/{path...}",
    "files/{path:path}",
    "files/{file-name}",
    "files/{0}",
    "files/{}",
    "files/{a}{b}",
    "files/{path",
    "files/path}",
    "files/{{path}}",
]


def makes_a_route(template):
    gate = RouteGuard(
        Guard(
            Policy.from_dict(
                {
                    "version": 1,
                    "target": TARGET,
                    "trust": {"issuers": ["did:web:example.org"]},
                    "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
                },
                env={},
            ),
            replay_store=MemoryReplayStore(),
            audit=False,
        )
    )
    try:
        gate(ACTION, template)
    except ValueError:
        return False
    return True


def scope_of(request):
    target = request["target"]
    path, _, query = target.partition("?")
    from urllib.parse import unquote_to_bytes

    return {
        "type": "http",
        "http_version": "1.1",
        "method": request["method"].upper(),
        "scheme": request["scheme"],
        "path": request.get("routePath") or unquote_to_bytes(path).decode("utf-8", "replace"),
        "raw_path": path.encode("latin-1"),
        "query_string": query.encode("latin-1"),
        "headers": [
            (n.lower().encode("latin-1"), v.encode("utf-8")) for n, v in request["headers"]
        ],
        "server": (request["server"]["host"], request["server"]["port"]),
        "path_params": {},
        "root_path": "",
    }


def default_resource(c):
    """What the case's credential names when the case does not say."""
    url, _ = request_url(scope_of(c["request"]))
    method = c["request"]["method"].upper()
    if url is None:
        return f"{method} https://api.example/items"
    body = (c["request"]["body"] or "").encode()
    if not c["route"]["bindBody"]:
        return f"{method} {url}"
    return http_resource(method, url, body)


async def decide(c):
    # The signer holds both keys, and the guard pins both, so each credential
    # carries an Ed25519 and an ML-DSA proof and the guard checks both.
    signer = Signer.from_keypair(generate_identity(post_quantum=True))
    pins = {
        signer.did: {
            "ed25519": signer.get_public_key_multikey(),
            "mldsa": signer.public_key_mldsa_multikey(),
        }
    }
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": TARGET,
            "trust": {"issuers": [signer.did], "keys": pins},
            "rules": [
                {"did": signer.did, "allow": [{"action": "*", "resource": r} for r in c["allow"]]}
            ],
            "checks": {"revocation": False},
            "credential": {"maxBytes": MAX_BYTES},
        },
        env={},
    )
    if c["peer"] is None:
        gate = RouteGuard(Guard(policy, replay_store=MemoryReplayStore(), audit=False))
    else:
        bindings = SpiffeBindings([issue_binding(signer, WORKLOAD)])
        guard = Guard(policy, replay_store=MemoryReplayStore(), audit=False, spiffe=bindings)
        reader = PeerCertificate(
            {domain: "".join(pems) for domain, pems in CERTIFICATES["bundles"].items()}
        )
        gate = RouteGuard(guard, peer_certificate=reader)
    sign = c["sign"] if c["sign"] is not None else default_resource(c)
    c["sign"] = sign
    intent = {"action": ACTION, "target": TARGET, "resource": sign}
    if "amount" in c:
        intent["amount"] = c["amount"]
    text = json.dumps(signer.sign(intent))
    scope = scope_of(c["request"])
    if c["peer"] is not None and c["peer"]["chain"] is not None:
        # What the TLS layer gives when it verified a client certificate.
        scope["extensions"] = {"tls": {"tls_used": True, "client_cert_chain": c["peer"]["chain"]}}
    if c["credential"] == "long":
        text = "x" * (MAX_BYTES + 1)
    if c["credential"] in ("header", "long", "twice"):
        line = (b"vouch-credential", text.encode())
        scope["headers"] += [line] if c["credential"] != "twice" else [line, line]
    body = (c["request"]["body"] or "").encode()
    scope["path_params"] = dict(c["route"]["params"])

    decision = None
    for _ in range(c.get("sent", 1)):
        assert decision is None or decision.allowed, c["name"]
        waiting = [{"type": "http.request", "body": body, "more_body": False}]
        if c["request"].get("bodyFails"):
            waiting = [{**waiting[0], "more_body": True}, {"type": "http.disconnect"}]

        async def receive(waiting=waiting):
            # A server says a client is gone every time it is asked.
            return waiting.pop(0) if len(waiting) > 1 else waiting[0]

        try:
            decision = await gate.check_request(
                Request(dict(scope), receive),
                action=ACTION,
                resource=c["route"]["resource"],
                bind_body=c["route"]["bindBody"],
                amount=c["route"].get("amount"),
            )
        except ClientDisconnect:
            return None
    return decision


def generate():
    out = []
    for c in CASES:
        c = json.loads(json.dumps(c))
        d = asyncio.run(decide(c))
        expect = {"allowed": d is not None and d.allowed}
        if c["request"].get("bodyFails"):
            assert not expect["allowed"], c["name"]
        elif not d.allowed:
            expect.update(reason=d.reason, detail=d.detail, status=status_for(d))
        c["expect"] = expect
        out.append(c)
    return {
        "description": "Guarding an HTTP request: a request as received, what the route asks for, "
        "and the answer of the Python guard. README.md says what each member is.",
        "version": "1.0",
        "action": ACTION,
        "target": TARGET,
        "maxBytes": MAX_BYTES,
        "peer": {
            "spiffeId": WORKLOAD,
            "bundles": CERTIFICATES["bundles"],
        },
        "cases": out,
        "templates": [{"resource": t, "works": makes_a_route(t)} for t in TEMPLATES],
    }


def main(argv):
    text = json.dumps(generate(), indent=2, ensure_ascii=True) + "\n"
    path = HERE / "vector.json"
    if "--check" in argv:
        if path.read_text(encoding="utf-8") != text:
            print("vector.json is out of date: run test-vectors/http-call/generate.py")
            return 1
        return 0
    path.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
