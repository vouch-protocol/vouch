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
    if "bodyHasNoAmount" in more:
        out["route"]["bodyHasNoAmount"] = more.pop("bodyHasNoAmount")
    if more.pop("bodyCredential", False):
        out["route"]["bodyCredential"] = True
    for name in ("amount", "sent"):
        if name in more:
            out[name] = more.pop(name)
    assert not more, more
    return out


def spending(name, spends="body:total", body=None, method="POST", **more):
    """A case whose credential states that it spends 5."""
    kind = more.pop("kind", None)
    headers = [["Host", "api.example"], *(["Content-Type", k] for k in kind or [])]
    headers += more.pop("lines", [])
    return case(name, method=method, body=body, headers=headers, spends=spends, amount=5, **more)


JSON = ["application/json"]
FORM = ["application/x-www-form-urlencoded"]
UPLOAD = ["multipart/form-data; boundary=b"]
UPLOADED = '--b\r\nContent-Disposition: form-data; name="total"\r\n\r\n1000\r\n--b--\r\n'


def in_query(name, query, spends="query:total", **more):
    return spending(name, spends, method="GET", target=f"/c?{query}", **more)


def asking(name, target, **more):
    """A case whose credential names exactly the address it asks for."""
    return case(
        name, target=target, sign=http_resource("GET", f"https://api.example{target}"), **more
    )


def in_path(name, target="/pay/5", params=None, spends="total", **more):
    return spending(name, spends, target=target, params=params or {"total": "5"}, **more)


def in_body(name, target="/pay/bob", body='{"total":5}', kind=JSON, spends="total", **more):
    return spending(name, spends, target=target, body=body, kind=kind, **more)


HELD = '"vouchProtocol":{"credential":@credential@}'


def held(name, body, rest=None, kind=JSON, credential="none", **more):
    """A request that carries its credential in the body, where ``body`` says
    ``@credential@``. The credential signs ``rest``, the other members."""
    if "sign" not in more and "resource" not in more:
        rest = body if rest is None else rest
        method = more.get("method", "POST")
        more["sign"] = http_resource(method, "https://api.example/items", rest.encode())
    lines = [["Host", "api.example"], *(["Content-Type", k] for k in kind)]
    more.setdefault("method", "POST")
    return case(
        name, body=body, credential=credential, headers=lines + more.pop("lines", []), **more
    )


ONLY_API = ["GET https://api.example/**", "POST https://api.example/**"]

CASES = [
    held("a credential in the body", '{%s,"b":1,"a":"é"}' % HELD, '{"a":"é","b":1}'),
    held("a credential in a body that holds nothing else", "{%s}" % HELD, "{}", method="PUT"),
    held("a credential in the body of a DELETE", "{%s}" % HELD, "{}", method="DELETE"),
    held("a credential in a body of no type", '{"a":1,%s}' % HELD, '{"a":1}', kind=[]),
    held("a credential in the body, for another body", '{"a":2,%s}' % HELD, '{"a":1}'),
    held("a credential in the body and in a header", "{%s}" % HELD, "{}", credential="header"),
    held(
        "a credential in the body beside a live pass in a header",
        "{%s}" % HELD,
        "{}",
        lines=[["Vouch-Live-Pass", "{}"]],
    ),
    held(
        "a credential in the body beside an empty session proof in a header",
        "{%s}" % HELD,
        "{}",
        lines=[["Vouch-Session-Proof", ""]],
    ),
    held("a body member with no credential in it", '{"vouchProtocol":{}}', "{}"),
    held("a body member that is text", '{"vouchProtocol":"x"}', "{}"),
    held(
        "a body member with a name nobody knows",
        '{"vouchProtocol":{"credential":@credential@,"more":{}}}',
        "{}",
    ),
    held("a credential below the top of the body", '{"a":{%s}}' % HELD, '{"a":{}}'),
    held("a name twice beside a credential in the body", '{"a":1,"a":2,%s}' % HELD, '{"a":2}'),
    held("a number no two readers agree on", '{"a":%d,%s}' % (2**70, HELD), '{"a":%d}' % 2**70),
    held("a body with a credential that breaks off", "{%s" % HELD, "{}"),
    held("a credential in a body past the limit", '{"a":"%s",%s}' % ("x" * MAX_BYTES, HELD), "{}"),
    held("a credential in a list", "[{%s}]" % HELD, "[{}]"),
    # Where the signature does not cover the body, the guard looks in it only
    # when the route says so, and then refuses a body it cannot read whole.
    *(
        held(
            f"{name}, on a route with its own resource{' that looks there' if looks else ''}",
            body,
            resource="files",
            sign="files",
            bodyCredential=looks,
            **more,
        )
        for looks in (False, True)
        for name, body, more in (
            ("a credential in the body", '{"a":1,%s}' % HELD, {}),
            ("a credential in text", '{"a":1,%s}' % HELD, {"kind": ["text/plain"]}),
            ("a credential in a body of no type", '{"a":1,%s}' % HELD, {"kind": []}),
            ("a credential in the body and in a header", "{%s}" % HELD, {"credential": "header"}),
            (
                "a credential in text and in a header",
                "{%s}" % HELD,
                {"credential": "header", "kind": ["text/plain"]},
            ),
            (
                "a credential in a body of no type and in a header",
                "{%s}" % HELD,
                {"credential": "header", "kind": []},
            ),
            (
                "a credential in the body past the limit",
                '{"a":"%s",%s}' % ("x" * MAX_BYTES, HELD),
                {"credential": "header"},
            ),
            ("text", "a=1", {"credential": "header", "kind": ["text/plain"]}),
            (
                "a member of the body in other letters",
                '{"VouchProtocol":{"credential":{}}}',
                {"credential": "header"},
            ),
            (
                "a packed body",
                "{}",
                {"credential": "header", "lines": [["Content-Encoding", "gzip"]]},
            ),
            ("JSON with no credential", '{"a":1,"a":2}', {"credential": "header"}),
            ("a list", "[1]", {"credential": "header"}),
            ("no body", None, {"credential": "header", "kind": []}),
            (
                "a body that never came",
                None,
                {"credential": "header", "lines": [["Content-Length", "7"]]},
            ),
        )
    ),
    *(
        case(
            f"a GET with no body, on a route that names its resource{more}",
            resource="files",
            sign="files",
            bodyCredential=bool(more),
        )
        for more in ("", " and looks in the body")
    ),
    case(
        "a GET with a body, on a route that names its resource and looks in the body",
        resource="files",
        sign="files",
        body="{}",
        bodyCredential=True,
    ),
    *(
        held(
            f"a credential in the body where the signature leaves the body out{more}",
            '{"a":1,%s}' % HELD,
            bindBody=False,
            sign="POST https://api.example/items",
            bodyCredential=bool(more),
        )
        for more in ("", ", on a route that looks there")
    ),
    held(
        "a credential in the body of a route that looks there and signs the body",
        '{"a":1,%s}' % HELD,
        '{"a":1}',
        bodyCredential=True,
    ),
    held(
        "an amount beside a credential in the body",
        '{"total":5,%s}' % HELD,
        '{"total":5}',
        spends="body:total",
        amount=5,
    ),
    held(
        "another amount beside a credential in the body",
        '{"total":6,%s}' % HELD,
        '{"total":6}',
        spends="body:total",
        amount=5,
    ),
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
        "a second amount with a long s",
        "body:cost",
        body='{"cost":5,"co\u017ft":1000000}',
        kind=JSON,
    ),
    spending(
        "a second amount with a Kelvin sign",
        "body:kilos",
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
    spending(
        "a path amount that no parameter holds",
        "path:total",
        method="GET",
        target="/pay/1000000?total=5",
    ),
    spending(
        "an amount in the path", "total", method="GET", target="/pay/5", params={"total": "5"}
    ),
    spending(
        "another amount in the path", "total", method="GET", target="/pay/6", params={"total": "6"}
    ),
    spending(
        "an amount in the path and the query",
        "total",
        method="GET",
        target="/pay/5?total=5",
        params={"total": "5"},
    ),
    spending(
        "an amount in the path and in the body",
        "total",
        target="/pay/5",
        params={"total": "5"},
        body='{"TOTAL":6}',
    ),
    spending(
        "a path parameter with a capital",
        "total",
        method="GET",
        target="/pay/5",
        params={"Total": "5"},
    ),
    # A plain name that no path parameter has is in the JSON body.
    in_body("a plain name in the body"),
    in_body("a plain name in the body of a PUT", method="PUT"),
    in_body("a plain name in a body of no type", kind=None),
    in_body("a plain name in text/plain", kind=["text/plain"]),
    in_body("a plain name in the body beside another path parameter", params={"to": "bob"}),
    in_body("a plain name in the body beside another query", target="/pay/bob?page=2"),
    in_body("a plain name in unpacked JSON", lines=[["Content-Encoding", "gzip"]]),
    in_body("another amount than the signed one under a plain name", body='{"total":6}'),
    in_body("a plain name that the body does not have", body='{"totl":5}'),
    in_body("a plain name in a form", body="total=5", kind=FORM),
    in_body("a plain name in an upload", body=UPLOADED, kind=UPLOAD),
    in_body("a plain name, and a path parameter with a capital", params={"Total": "1000000"}),
    in_body("a plain name, and a path parameter in brackets", params={"order.total": "9"}),
    in_body("a plain name, and a path parameter that is empty", params={"total": ""}),
    in_body("a plain name in the path and in the body", params={"total": "5"}),
    in_body("a plain name in the body and in the query", target="/pay/bob?total=5"),
    in_body("a plain name in the body, and in capitals in the query", target="/pay/bob?TOTAL=9"),
    in_body("a plain name in the body, and in brackets in the query", target="/pay/bob?[total]=9"),
    in_body("a plain name in the body, and after a dot in the query", target="/c?order.total=9"),
    in_body("a plain name in the body, and escaped twice in the query", target="/c?%2574otal=9"),
    in_body("a plain name in the body, and beside a part of the path", target="/pay/bob;total=9"),
    in_body("a plain name in the body, and with a capital there", body='{"total":5,"Total":9}'),
    in_body("a plain name in the body, and after a dot there", body='{"total":5,"order.total":9}'),
    in_body("a plain name on a route whose body has no amount", bodyHasNoAmount=True),
    # path:total is a path parameter, and nothing else.
    in_path("path: and a path parameter", spends="path:total"),
    in_path("path: and another amount in the path", spends="path:total", params={"total": "6"}),
    in_body("path: and no path parameter of that name", spends="path:total"),
    in_body(
        "path: and no path parameter of that name, beside an upload",
        body=UPLOADED,
        kind=UPLOAD,
        spends="path:total",
    ),
    in_body("path: and the body says it too", spends="path:total", params={"total": "5"}),
    in_body(
        "path: and a path parameter with a capital", spends="path:total", params={"Total": "5"}
    ),
    in_path("path: and a path parameter that is empty", spends="path:total", params={"total": ""}),
    spending(
        "an amount in the body beside another path parameter",
        target="/pay/bob",
        params={"to": "bob"},
        body='{"total":5}',
    ),
    spending(
        "an amount in the body and in the path",
        target="/pay/1000000",
        params={"total": "1000000"},
        body='{"total":5}',
    ),
    spending(
        "an amount in the body and in the path with a capital",
        target="/pay/1000000",
        params={"Total": "1000000"},
        body='{"total":5}',
    ),
    spending(
        "an amount in the query and in the path",
        "query:total",
        target="/pay/1000000?total=5",
        params={"total": "1000000"},
    ),
    # Escapes that readers differ about.
    asking(
        "a percent sign and a u in a name of the query",
        "/c?%u0074otal=1000&total=5",
        spends="query:total",
        amount=5,
    ),
    asking(
        "a percent sign and one digit in the query",
        "/c?note=%4&total=5",
        spends="query:total",
        amount=5,
    ),
    asking(
        "a percent sign at the end of the query",
        "/c?total=5&note=100%",
        spends="query:total",
        amount=5,
    ),
    in_query("a percent sign written as an escape", "total=5&note=100%25"),
    case("a percent sign at the end of the query of a route with no amount", target="/c?q=100%"),
    case("a percent sign and a u in the query of a route with no amount", target="/c?q=%u0041"),
    in_query("a name in the query escaped twice", "%2574otal=1000&total=5"),
    in_query("a value in the query escaped twice", "total=5&note=%2574"),
    in_query("an amount in the query with an escaped letter", "%74otal=5"),
    in_query("a name in the query that is not UTF-8", "%C1%B4otal=1000&total=5"),
    asking("a percent sign and a u in the path", "/a/%u0062"),
    asking("a percent sign and no digits in the path", "/a/%zz"),
    case("a percent sign written as an escape in the path", target="/a/100%25"),
    # Names that some readers take for the amount's.
    in_query("a second amount in the query in brackets", "[total]=1000&total=5"),
    in_query("a second amount in the query after a dot", "order.total=1000&total=5"),
    in_query("a second amount in the query inside another name", "order[Total]=1000&total=5"),
    in_query("a second amount in the query with a member", "total.value=1000&total=5"),
    in_query("other names with dots and brackets in the query", "order.id=7&page[size]=9&total=5"),
    in_query("a longer name in the query", "subtotal=1000&totals=1000&total=5"),
    in_query("a second amount in the query after a space", "+total=1000&total=5"),
    in_query(
        "a second amount in the query before a zero character",
        "total%00x=1000&total=5",
        resource="pay",
        sign="pay",
    ),
    in_query("a second amount in the query after a semicolon", "total=5&a=1;total=1000"),
    in_query("a semicolon in another value of the query", "total=5&a=1;b=2"),
    spending("an amount whose name has a dot", "query:order.total", target="/c?order.total=5"),
    spending(
        "a second amount in brackets, whose name has a dot",
        "query:order.total",
        target="/c?order.total=5&order[total]=1000",
    ),
    spending("a second amount in the body after a dot", body='{"total":5,"order.total":1000}'),
    spending("a second amount in the body in brackets", body='{"total":5,"[total]":1000}'),
    spending("another name with a dot in the body", body='{"total":5,"order.id":7}'),
    spending(
        "a second amount in the body before a zero character",
        body='{"total":5,"total\\u0000x":1000}',
    ),
    in_path("an amount in the path and in the body after a dot", body='{"order.total":1000}'),
    in_path("an amount in the path and in a form after a dot", body="order.total=1", kind=FORM),
    in_path("an amount in the path and in a form in brackets", body="[total]=1", kind=FORM),
    in_path("a form with other names beside a path amount", body="order.id=7&note=x", kind=FORM),
    in_path("a percent sign and a u in a form", body="%u0074otal=1000", kind=FORM),
    in_path("a name in a form that is not UTF-8", body="%C1%B4otal=1000", kind=FORM),
    in_path("a semicolon in a form", body="note=x;total=1000", kind=FORM),
    in_path("a form that starts with a byte order mark", body="\ufefftotal=1000", kind=FORM),
    in_path("a wide space in a name of a form", body="note=x&total%C2%A0=1000", kind=FORM),
    in_path("a byte order mark and another name in a form", body="\ufeffnote=x", kind=FORM),
    in_path("an amount beside a part of the path", target="/pay/5;total=1000"),
    in_path("another name beside a part of the path", target="/pay/5;v=2"),
    # Bodies beside an amount in the path.
    in_path("a JSON body beside a path amount", body='{"note":"x"}', kind=JSON),
    in_path("no body beside a path amount"),
    in_path("text/json with an amount", body='{"total":1000}', kind=["text/json"]),
    in_path("text/json with no amount", body='{"note":"x"}', kind=["text/json"]),
    in_path("JSON of another name", body='{"total":1000}', kind=["application/vnd.api+json"]),
    in_path("an upload beside a path amount", body=UPLOADED, kind=UPLOAD),
    in_path("an upload with no bytes beside a path amount", kind=UPLOAD),
    in_path(
        "an upload on a route whose body has no amount",
        body=UPLOADED,
        kind=UPLOAD,
        bodyHasNoAmount=True,
    ),
    in_path(
        "an amount in the query, on a route whose body has no amount",
        target="/pay/5?total=1000",
        body=UPLOADED,
        kind=UPLOAD,
        bodyHasNoAmount=True,
    ),
    in_path("XML beside a path amount", body="<total>1000</total>", kind=["application/xml"]),
    in_path(
        "a form in other letters than UTF-8",
        body="%A3%96%A3%81%93=1000",
        kind=["application/x-www-form-urlencoded; charset=ibm037"],
    ),
    in_path(
        "JSON in Latin letters beside a path amount",
        body='{"note":"x"}',
        kind=["application/json; charset=ISO-8859-1"],
    ),
    in_path(
        "a form in Latin letters with an amount",
        body="note=x&Total=1000",
        kind=["application/x-www-form-urlencoded; charset=windows-1252"],
    ),
    in_path(
        "a form that says it is UTF-8",
        body="note=x",
        kind=["application/x-www-form-urlencoded; charset=UTF-8"],
    ),
    in_path(
        "a packed body beside a path amount",
        body="packed",
        kind=JSON,
        lines=[["Content-Encoding", "gzip"]],
    ),
    in_path(
        "a body that says it is not packed",
        body="[1]",
        kind=JSON,
        lines=[["Content-Encoding", "identity"]],
    ),
    spending("an amount in text/json", body='{"total":5}', kind=["text/json; charset=utf-8"]),
    spending("an amount in an upload", body=UPLOADED, kind=UPLOAD),
    spending(
        "an amount in an upload, on a route whose body has no amount",
        body=UPLOADED,
        kind=UPLOAD,
        bodyHasNoAmount=True,
    ),
    spending("a byte order mark before the JSON", body='\ufeff{"total":5}', kind=JSON),
    spending("two byte order marks before the JSON", body='\ufeff\ufeff{"total":5}', kind=JSON),
    spending(
        "a byte order mark and a second amount", body='\ufeff{"total":5,"Total":9}', kind=JSON
    ),
    # A part of the path that starts with a semicolon.
    asking("a part of the path that is a semicolon", "/a/;/b"),
    asking("a part of the path that starts with a semicolon", "/a/;v=1/b"),
    asking("a part of the path that starts with an escaped semicolon", "/a/%3Bv/b"),
    asking("a last part of the path that starts with a semicolon", "/a/;v=1"),
    case("a semicolon inside a part of the path", target="/a;v=1/b"),
    # A header that names a method.
    *(
        case(name, method="POST", headers=[["Host", "api.example"], line])
        for name, line in (
            ("a header that names another method", ["X-HTTP-Method-Override", "DELETE"]),
            ("a second header that names another method", ["X-HTTP-Method", "PUT"]),
            ("a third header that names another method", ["X-Method-Override", "GET"]),
            ("a header that names the same method", ["X-HTTP-Method-Override", "post"]),
        )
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
    case(
        "a POST that announces a body and brings an empty one",
        method="POST",
        headers=[["Host", "api.example"], ["Content-Length", "7"]],
        body="",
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

#: A route that names its own resource, so that nothing else reads the body.
NAMED = {"resource": "pay", "sign": "pay"}

CASES += [
    # A plain name on a GET, which carries no body, is in the query.
    in_query("a plain name in the query of a GET", "total=5", spends="total"),
    in_query("another amount than the signed one in the query of a GET", "total=6", spends="total"),
    in_query("a plain name twice in the query of a GET", "total=5&total=5", spends="total"),
    in_query("a plain name and one in capitals in a GET", "total=5&TOTAL=9", spends="total"),
    in_query("a plain name that a GET does not say", "totl=5", spends="total"),
    in_query(
        "a plain name in a GET and in its path", "total=5", params={"total": "5"}, spends="total"
    ),
    spending("a plain name in the query of a HEAD", "total", method="HEAD", target="/c?total=5"),
    spending(
        "a plain name in the query of a DELETE", "total", method="DELETE", target="/c?total=5"
    ),
    in_body("a plain name in the body of a DELETE", method="DELETE"),
    spending("a plain name in the query of a POST", "total", target="/c?total=5"),
    # The route's parameters did not come, so even an honest request is refused.
    spending("a path amount without the route's parameters", "total", target="/pay/5"),
    spending(
        "a GET with a path amount without the route's parameters",
        "total",
        method="GET",
        target="/pay/5",
    ),
    in_body("a path amount without the route's parameters, and a note", body='{"note":"x"}'),
    # Servers stop reading a query or a form after a number of parts.
    in_query("an amount after 499 other parts", "a&" * 499 + "total=5"),
    in_query("an amount after 500 other parts", "a&" * 500 + "total=5"),
    in_query("an amount after 1000 other parts", "a&" * 1000 + "total=5"),
    in_query("an amount after 1000 empty parts", "&" * 1000 + "total=5"),
    in_body("an amount in the body beside a query of 501 parts", target="/c?" + "a&" * 500 + "a"),
    case("a query of 1001 parts on a route with no amount", target="/c?" + "a&" * 1000 + "a"),
    in_path("a path amount beside a form of 500 parts", body="a&" * 499 + "a", kind=FORM),
    in_path("a path amount beside a form of 501 parts", body="a&" * 500 + "a", kind=FORM),
    # A body that is not what its type says.
    in_path("a path amount beside JSON that is called a form", body='{"note":600}', kind=FORM),
    in_path("a path amount beside a list that is called a form", body=' [{"a":1}]', kind=FORM),
    spending(
        "a query amount beside JSON that is called a form",
        "query:total",
        target="/c?total=5",
        body='\n{"total":600}',
        kind=FORM,
    ),
    in_path("a path amount beside JSON after a comment", body='/**/{"total":600}', kind=JSON),
    in_path("a path amount beside JSON after a line comment", body='//\n{"total":600}', kind=JSON),
    in_path("a path amount beside JSON after a wide space", body='\u00a0{"total":600}', kind=JSON),
    in_path("a path amount beside text that starts with a slash", body="/start", kind=None),
    in_path("a path amount beside a list", body='[{"note":1}]', kind=JSON),
    # A body that the headers announce, and that never came.
    in_path("a path amount and a body that never came", lines=[["Content-Length", "7"]], **NAMED),
    in_path(
        "a path amount and a body in pieces that never came",
        lines=[["Transfer-Encoding", "chunked"]],
        **NAMED,
    ),
    in_path(
        "a path amount and an announced body of another kind that is empty",
        lines=[["Content-Type", "application/xml"], ["Content-Length", "7"]],
        body="",
        **NAMED,
    ),
    in_path("a path amount and a body of no length", lines=[["Content-Length", "0"]], **NAMED),
    in_path(
        "a path amount, a body that never came, and a route whose body has no amount",
        lines=[["Content-Length", "7"]],
        bodyHasNoAmount=True,
        **NAMED,
    ),
    in_path("a GET with a path amount and a body", method="GET", body='{"note":1}', **NAMED),
    in_path("a GET with a path amount and no body", method="GET", **NAMED),
    in_path(
        "a GET with a path amount and a body that has no amount",
        method="GET",
        body='{"note":1}',
        bodyHasNoAmount=True,
        **NAMED,
    ),
    case("a GET with a body on a route that names its resource", body="x", **NAMED),
    # A name after a second question mark.
    in_query("an amount after a second question mark", "?total=600&total=5"),
    in_query("another name after a second question mark", "?note=600&total=5"),
    # A router that leaves a slash in an escape as it is.
    *(
        case(f"a router that {what}", target=target, routePath=seen, **NAMED)
        for what, target, seen in (
            ("reads an escaped slash", "/a%2Fb/c%20d", "/a/b/c d"),
            ("keeps an escaped slash", "/a%2Fb/c%20d", "/a%2Fb/c d"),
            ("keeps an escaped slash in small letters", "/a%2fb", "/a%2fb"),
            ("keeps an escaped slash behind a prefix", "/x/a%2Fb", "/a%2Fb"),
            ("sees another escaped slash", "/a%2Fb", "/c%2Fb"),
        )
    ),
    # The same method said twice.
    *(
        case(name, method="POST", headers=[["Host", "api.example"], *lines])
        for name, lines in (
            ("the request's own method twice", [["X-HTTP-Method-Override", "POST"]] * 2),
            ("the request's own method twice on one line", [["X-HTTP-Method", "post, POST"]]),
            (
                "the request's own method and another",
                [["X-HTTP-Method-Override", "POST"], ["X-HTTP-Method-Override", "DELETE"]],
            ),
            ("the request's own method and another on one line", [["X-HTTP-Method", "POST, PUT"]]),
        )
    ),
]

#: Members beside the amount that have nothing to do with it, and whether they
#: keep the request from being read.
BESIDE = {
    "a whole number of 2^64": '"n":18446744073709551616',
    "a whole number of 300 digits": '"n":' + "9" * 300,
    "a number of more digits than every reader takes": '"n":' + "9" * 4301,
    "a number too large to be finite": '"n":1e400',
    "half of a surrogate pair": '"n":"\\ud800"',
    "half of a surrogate pair in a name": '"\\ud800":1',
    "half of a surrogate pair in a name inside another member": '"n":{"\\ud800":1}',
    "100 lists inside each other": '"n":' + "[" * 100 + "]" * 100,
    "255 lists inside each other": '"n":' + "[" * 255 + "]" * 255,
    "256 lists inside each other": '"n":' + "[" * 256 + "]" * 256,
    "a name twice inside another member": '"n":{"a":1,"a":2}',
    "a number that starts with a zero": '"n":01',
    "a word that is no JSON": '"n":NaN',
    "a tab in a text": '"n":"\t"',
    "a comma at the end": '"n":[1,]',
}
for what, member in BESIDE.items():
    CASES.append(in_body(f"an amount beside {what}", body='{"total":5,%s}' % member))
    CASES.append(in_path(f"a path amount beside {what}", body="{%s}" % member, kind=JSON))
CASES += [
    in_body("an amount of 2^64", body='{"total":18446744073709551616}'),
    in_body("an amount too large to be finite", body='{"total":1e400}'),
]


def acting(name, body=None, kind=FORM, allowed=True, params=None, reads="form", **more):
    """A request on a route whose framework may take a field over the path."""
    kinds = [["Content-Type", k] for k in kind or []]
    params = params or {"id": "1"}
    raw = body if isinstance(body, bytes) else None
    made = {
        **case(
            name,
            method=more.pop("method", "POST"),
            target=more.pop("target", "/invoices/1"),
            headers=[["Host", "api.example"], *kinds, *more.pop("lines", [])],
            body=None if raw is not None else body,
            resource=more.pop("resource", "invoices/{id}"),
            sign=more.pop("sign", "invoices/1"),
            params=params,
            **more,
        ),
        "reads": reads,
        "expect": {"allowed": allowed}
        if allowed
        else {
            "allowed": False,
            "reason": "invalid resource",
            "detail": "a query or form field of the request may change what its path names",
            "status": 403,
        },
    }
    if raw is not None:
        made["request"]["bodyB64"] = base64.b64encode(raw).decode("ascii")
    return made


def part(name, value, disposition='Content-Disposition: form-data; name="%s"'):
    return f"--b\r\n{disposition % name}\r\n\r\n{value}\r\n"


def upload(*parts):
    """An upload whose parts are bytes, for a file that is no text."""
    return b"".join(parts) + b"--b--\r\n"


def in_letters(name, value, charset, first=False):
    """A part that says which letters its value is in."""
    lines = [f'Content-Disposition: form-data; name="{name}"', f"Content-Type: {charset}"]
    head = "\r\n".join(reversed(lines) if first else lines)
    return f"--b\r\n{head}\r\n\r\n".encode("latin-1") + value + b"\r\n"


#: The first bytes of a JPEG and of a PNG, which are no UTF-8, with an empty
#: line among them.
PHOTO = (
    b'--b\r\nContent-Disposition: form-data; name="photo"; filename="a.jpg"\r\n'
    b"Content-Type: image/jpeg\r\n\r\n"
    b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\r\n\r\n\x89PNG\r\n\x1a\n\xff\xd9\r\n"
)


#: For the SDKs whose frameworks take a form field (ASP.NET Core and Spring) or
#: a query field (Spring) before the path. The guard reads the path alone in the
#: others, as their frameworks do.
OVER_PATH = [
    acting("a form that says nothing of the path's names", body="note=2"),
    acting("a form that says the same as the path", body="id=1&note=2"),
    acting("a form that names another one", body="id=2", allowed=False),
    acting("a form that names another one in capitals", body="ID=2", allowed=False),
    acting("a form that names another one in brackets", body="[id]=2", allowed=False),
    acting("a form that names another one in escapes", body="%69d=2", allowed=False),
    acting("a form that names the same one and another", body="id=1&id=2", allowed=False),
    acting("a form in other letters", body="x", kind=[FORM[0] + "; charset=utf-7"], allowed=False),
    acting("an empty form", body=""),
    acting("JSON that names another one", body='{"id":2}', kind=JSON),
    acting("an upload that says nothing of it", body=part("note", "2") + "--b--\r\n", kind=UPLOAD),
    acting("an upload that says the same", body=part("id", "1") + "--b--\r\n", kind=UPLOAD),
    acting(
        "an upload that names another one",
        body=part("note", "x") + part("id", "2") + "--b--\r\n",
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "an upload that names another one in capitals",
        body=part("ID", "2", 'CONTENT-DISPOSITION: form-data; NAME="%s"') + "--b--\r\n",
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "an upload that names another one without quotes",
        body=part("id", "2", "Content-Disposition: form-data; name=%s") + "--b--\r\n",
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "an upload that names another one on a second line",
        body=part("id", "2", 'Content-Disposition: form-data;\r\n name="%s"') + "--b--\r\n",
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "an upload whose file is called what the path is",
        body=part("photo", "2", 'Content-Disposition: form-data; name="%s"; filename="id"')
        + "--b--\r\n",
        kind=UPLOAD,
    ),
    acting("a photo and no field of the path's names", body=upload(PHOTO), kind=UPLOAD),
    acting(
        "a photo and the same one",
        body=upload(PHOTO, part("id", "1").encode()),
        kind=UPLOAD,
    ),
    acting(
        "a photo and another one",
        body=upload(PHOTO, part("id", "2").encode()),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "a photo before a field name that is no text",
        body=upload(PHOTO, part("i\u00ff", "2").encode("latin-1")),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "a photo and a value that is no text for the path's name",
        body=upload(PHOTO, part("id", "1\u00ff").encode("latin-1")),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "a photo whose file name is no text",
        body=upload(PHOTO.replace(b"a.jpg", b"caf\xe9.jpg")),
        kind=UPLOAD,
    ),
    acting(
        "a part in UTF-16 with the path's name",
        body=upload(in_letters("id", b"1", "text/plain; charset=utf-16")),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "a part in UTF-16 with the path's name, its letters said first",
        body=upload(in_letters("id", b"1", "text/plain; charset=utf-16", first=True)),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "a part in quoted UTF-7 with the path's name",
        body=upload(in_letters("ID", b"1", 'text/plain; charset="utf-7"')),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "a part in UTF-16 with a name that is no text",
        body=upload(in_letters("i\u00ff", b"1", "text/plain; charset=utf-16")),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "a part in UTF-16 with another name",
        body=upload(
            in_letters("note", "x".encode("utf-16-le"), "text/plain; charset=utf-16"),
            in_letters("id", b"1", "text/plain"),
        ),
        kind=UPLOAD,
    ),
    acting(
        "a part in UTF-8 with the path's name",
        body=upload(in_letters("id", b"1", 'Text/Plain; Charset="UTF-8"')),
        kind=UPLOAD,
    ),
    acting(
        "a part in US-ASCII with the path's name",
        body=upload(in_letters("id", b"1", "text/plain; charset=us-ascii")),
        kind=UPLOAD,
    ),
    acting(
        "a page in other letters before the path's name",
        body=upload(
            in_letters("page", b"<meta charset=iso-8859-1>", "text/html"), part("id", "1").encode()
        ),
        kind=UPLOAD,
    ),
    acting(
        "a part in US-ASCII whose value is not",
        body=upload(in_letters("id", "\u00e9".encode(), "text/plain; charset=us-ascii")),
        kind=UPLOAD,
        params={"id": "\u00e9"},
        target="/invoices/%C3%A9",
        sign="invoices/\u00e9",
        allowed=False,
    ),
    acting(
        "a line like the boundary in capitals among the headers",
        body=(
            b"--B\r\nContent-Type: text/plain; charset=utf-16\r\n--b\r\n"
            b'Content-Disposition: form-data; name="id"\r\n\r\n1\r\n--B--\r\n'
        ),
        kind=["multipart/form-data; boundary=B"],
        allowed=False,
    ),
    acting(
        "a longer line than the boundary among the headers",
        body=(
            b"--b\r\nContent-Type: text/plain; charset=utf-16\r\n--bx: 1\r\n"
            b'Content-Disposition: form-data; name="id"\r\n\r\n1\r\n--b--\r\n'
        ),
        kind=["multipart/form-data; boundary=b"],
        allowed=False,
    ),
    acting(
        "two bare line ends after the headers that say the letters",
        body=(
            b"--b\r\nContent-Type: text/plain; charset=utf-16\r\nX: a\n\nb\r\n"
            b'Content-Disposition: form-data; name="id"\r\n\r\n1\r\n--b--\r\n'
        ),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "two bare line ends among the headers",
        body=(
            b'--b\r\nContent-Disposition: form-data; name="id"\r\nX: a\n\n1\r\n--x\r\n\r\n'
            b"2\r\n--b--\r\n"
        ),
        kind=UPLOAD,
        allowed=False,
    ),
    acting(
        "a part in UTF-16 under a boundary in quotes",
        body=upload(in_letters("id", b"1", "text/plain; charset=utf-16", first=True)),
        kind=['multipart/form-data; boundary="b"'],
        allowed=False,
    ),
    acting(
        "a form with a value that is no text",
        body=b"note=caf\xe9&id=1",
    ),
    acting(
        "a form with a name that is no text",
        body=b"i\xffd=2",
        allowed=False,
    ),
    acting(
        "a form that names another one on a route that signs the whole request",
        body="id=2",
        resource=None,
        sign=http_resource("POST", "https://api.example/invoices/1", b"id=2"),
    ),
    acting(
        "a form that names another one on a route that leaves the body out",
        body="id=2",
        resource=None,
        bindBody=False,
        sign="POST https://api.example/invoices/1",
        allowed=False,
    ),
    acting(
        "a form that names another one, and a fixed resource", body="id=2", resource="invoices/1"
    ),
    acting("a query that says the same as the path", target="/invoices/1?id=1", reads="query"),
    acting(
        "a query that names another one", target="/invoices/1?id=2", reads="query", allowed=False
    ),
    acting(
        "a query of a GET that names another one",
        method="GET",
        target="/invoices/1?Id=2",
        reads="query",
        allowed=False,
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
    body = (c["request"]["body"] or "").replace("@credential@", text).encode()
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
                body_has_no_amount=c["route"].get("bodyHasNoAmount", False),
                body_credential=c["route"].get("bodyCredential", False),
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
        else:
            expect["lookedInBody"] = d.looked_in_body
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
        "overPath": OVER_PATH,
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
