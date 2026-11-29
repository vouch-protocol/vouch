"""Record what the Python sidecar answers, for the TypeScript parity test.

Run from the repository root:

    PYTHONPATH=. python3 packages/sdk-ts/tests/fixtures/sidecar/make_python_responses.py

Each case starts a fresh Python Sidecar (vouch/sidecar.py) with fixed keys, a
fixed clock and a fixed credential id, sends it one or more requests through
Sidecar.handle, and records the status, content type, challenge header, body
and log lines. The TypeScript test sends the same requests to its own sidecar
and compares. With the clock and the id fixed, an eddsa-jcs-2022 credential is
the same bytes in both; an ML-DSA-44 signature is not (signing it is
randomized), so the test checks that one by verifying it.

It writes python-responses.json next to this file.
"""

import base64
import io
import json
import os
from datetime import datetime, timezone

from vouch import data_integrity, data_integrity_hybrid, multikey, sidecar, vc
from vouch.signer import Signer

HERE = os.path.dirname(os.path.abspath(__file__))
KEYSTORE = os.path.join(HERE, "..", "keystore")

SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
DID = "did:web:sidecar.example"
NOW = "2026-01-02T03:04:05Z"
CREDENTIAL_ID = "urn:uuid:00000000-0000-4000-8000-000000000001"
TOKEN = "t0ken"


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):  # noqa: D102
        return datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def _patch_clock():
    for module in (vc, data_integrity, data_integrity_hybrid, sidecar):
        module.datetime = FixedClock
    vc._new_uuid_urn = lambda: CREDENTIAL_ID


def _mldsa44_pair():
    with open(os.path.join(KEYSTORE, "python-unlocked.json")) as f:
        row = json.load(f)["keys"][0]
    return multikey.decode(row["public_key"])[1], base64.b64decode(row["private_key"])


CONFIGS = {
    "default": {"post_quantum": "saved"},
    "token": {"post_quantum": "saved", "token": TOKEN},
    "allowlist": {"post_quantum": "saved", "allowed_actions": ["read.file"]},
    "validity": {"post_quantum": "saved", "default_valid_seconds": 120, "max_valid_seconds": 600},
    "hybrid": {"post_quantum": "saved", "hybrid": True},
    "no-pq": {"post_quantum": "none"},
    "wide": {"post_quantum": "saved", "token": TOKEN, "loopback_only": False},
}


def _sidecar(name, log):
    options = dict(CONFIGS[name])
    post_quantum = options.pop("post_quantum")
    allowed = options.pop("allowed_actions", None)
    seed = bytes.fromhex(SEED_HEX)
    jwk = json.dumps(
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "d": base64.urlsafe_b64encode(seed).rstrip(b"=").decode(),
        }
    )
    jwk = sidecar._checked_private_jwk(jwk)
    defaults = {"default_valid_seconds": 300, "max_valid_seconds": 3600}
    defaults.update(options)
    signer = Signer(
        private_key=jwk,
        did=DID,
        default_expiry_seconds=defaults["default_valid_seconds"],
        mldsa44_keypair=_mldsa44_pair() if post_quantum == "saved" else None,
    )
    config = sidecar.SidecarConfig(
        did=DID,
        key_source="keystore",
        post_quantum=post_quantum,
        allowed_actions=frozenset(allowed) if allowed else None,
        verbose=True,
        **defaults,
    )
    return sidecar.Sidecar(signer, config, log_stream=log)


LOCAL = {"Host": "127.0.0.1:8877"}
JSON_LOCAL = {"Host": "127.0.0.1:8877", "Content-Type": "application/json"}
INTENT = {"action": "read.file", "target": "report", "resource": "https://api.example.com/r/1"}
# A request whose intent carries one extra member written as raw JSON text.
INTENT_TEXT = (
    '{"intent": {"action": "read.file", "target": "report", '
    '"resource": "https://api.example.com/r/1", "n": %s}}'
)


def body(value):
    return {"text": json.dumps(value)}


def post(path, payload, headers=None, config="default"):
    return {
        "method": "POST",
        "target": path,
        "headers": JSON_LOCAL if headers is None else headers,
        "body": payload,
    }


def get(path, headers=None):
    return {
        "method": "GET",
        "target": path,
        "headers": LOCAL if headers is None else headers,
        "body": None,
    }


def with_intent(**extra):
    request = {"intent": dict(INTENT)}
    request.update(extra)
    return body(request)


CASES = (
    [
        # Read-only endpoints
        ("health", "default", [get("/health")]),
        ("did", "default", [get("/did")]),
        ("pubkey", "default", [get("/pubkey")]),
        ("did document", "default", [get("/.well-known/did.json")]),
        ("did document, hybrid", "hybrid", [get("/.well-known/did.json")]),
        ("pubkey, hybrid", "hybrid", [get("/pubkey")]),
        ("pubkey without a post-quantum key", "no-pq", [get("/pubkey")]),
        ("health, hybrid", "hybrid", [get("/health")]),
        ("health, no post-quantum key", "no-pq", [get("/health")]),
        ("health, validity settings", "validity", [get("/health")]),
        ("health with a query", "default", [get("/health?verbose=1")]),
        (
            "health by POST",
            "default",
            [{"method": "POST", "target": "/health", "headers": LOCAL, "body": None}],
        ),
        ("unknown path", "default", [get("/nope")]),
        ("trailing slash", "default", [get("/sign/")]),
        # Signing
        ("sign", "default", [post("/sign", with_intent())]),
        ("sign, then health", "default", [post("/sign", with_intent()), get("/health")]),
        (
            "sign an intent with more fields and text outside ASCII",
            "default",
            [
                post(
                    "/sign",
                    body(
                        {
                            "intent": {
                                "action": "write.file",
                                "target": "café \U0001f600",
                                "resource": "https://api.example.com/r/ ",
                                "note": 'a\nb\t"c" \\ \x7f',
                                "count": 3,
                                "ratio": 0.25,
                                "nested": {"z": [1, 2, {"y": None}], "a": True},
                            }
                        }
                    ),
                )
            ],
        ),
        (
            "sign with a charset",
            "default",
            [
                post(
                    "/sign",
                    with_intent(),
                    {**LOCAL, "Content-Type": "application/json; charset=utf-8"},
                )
            ],
        ),
        (
            "sign with an upper-case media type",
            "default",
            [post("/sign", with_intent(), {**LOCAL, "Content-Type": "APPLICATION/JSON"})],
        ),
        ("sign with the query string", "default", [post("/sign?x=1", with_intent())]),
        # Validity
        ("validSeconds 60", "default", [post("/sign", with_intent(validSeconds=60))]),
        ("valid_seconds 90", "default", [post("/sign", with_intent(valid_seconds=90))]),
        ("validSeconds 0 is the default", "validity", [post("/sign", with_intent(validSeconds=0))]),
        ("no validity is the default", "validity", [post("/sign", with_intent())]),
        ("validSeconds at the ceiling", "validity", [post("/sign", with_intent(validSeconds=600))]),
        (
            "validSeconds over the ceiling",
            "validity",
            [post("/sign", with_intent(validSeconds=601))],
        ),
        (
            "validSeconds over the default ceiling",
            "default",
            [post("/sign", with_intent(validSeconds=3601))],
        ),
        ("validSeconds negative", "default", [post("/sign", with_intent(validSeconds=-5))]),
        ("validSeconds text", "default", [post("/sign", with_intent(validSeconds="60"))]),
        ("validSeconds true", "default", [post("/sign", with_intent(validSeconds=True))]),
        ("validSeconds a fraction", "default", [post("/sign", with_intent(validSeconds=1.5))]),
        ("validSeconds a list", "default", [post("/sign", with_intent(validSeconds=[60]))]),
        (
            "validSeconds false falls back to valid_seconds",
            "default",
            [post("/sign", with_intent(validSeconds=False, valid_seconds=30))],
        ),
        ("validSeconds null", "default", [post("/sign", with_intent(validSeconds=None))]),
        # Caller-chosen dates and caller-built credentials are not read
        (
            "caller-set validFrom and created are not read",
            "default",
            [
                post(
                    "/sign",
                    with_intent(
                        validFrom="2020-01-01T00:00:00Z",
                        created="2020-01-01T00:00:00Z",
                        validUntil="2099-01-01T00:00:00Z",
                    ),
                )
            ],
        ),
        (
            "a caller-built credential alone is refused",
            "default",
            [
                post(
                    "/sign",
                    body(
                        {
                            "credential": {"@context": [], "issuer": DID},
                            "created": "2020-01-01T00:00:00Z",
                        }
                    ),
                )
            ],
        ),
        (
            "a caller-built credential next to an intent is not read",
            "default",
            [
                post(
                    "/sign",
                    with_intent(
                        credential={
                            "issuer": "did:web:other.example",
                            "validUntil": "2099-01-01T00:00:00Z",
                        }
                    ),
                )
            ],
        ),
        (
            "dates inside the intent stay in the intent",
            "default",
            [post("/sign", body({"intent": dict(INTENT, validFrom="2020-01-01T00:00:00Z")}))],
        ),
        # Other request fields
        ("reputation clamped high", "default", [post("/sign", with_intent(reputationScore=150))]),
        ("reputation clamped low", "default", [post("/sign", with_intent(reputationScore=-3))]),
        ("reputation 42", "default", [post("/sign", with_intent(reputationScore=42))]),
        ("reputation text", "default", [post("/sign", with_intent(reputationScore="high"))]),
        ("reputation true", "default", [post("/sign", with_intent(reputationScore=True))]),
        ("reputation a fraction", "default", [post("/sign", with_intent(reputationScore=50.5))]),
        ("reputation null", "default", [post("/sign", with_intent(reputationScore=None))]),
        (
            "delegation chain",
            "default",
            [
                post(
                    "/sign",
                    with_intent(
                        delegationChain=[
                            {"issuer": "did:web:boss.example", "subject": DID, "intent": INTENT}
                        ]
                    ),
                )
            ],
        ),
        ("delegation chain text", "default", [post("/sign", with_intent(delegationChain="abc"))]),
        (
            "delegation chain of numbers",
            "default",
            [post("/sign", with_intent(delegationChain=[1]))],
        ),
        ("delegation chain empty", "default", [post("/sign", with_intent(delegationChain=[]))]),
        (
            "delegation chain an empty object",
            "default",
            [post("/sign", with_intent(delegationChain={}))],
        ),
        (
            "delegation chain an object",
            "default",
            [post("/sign", with_intent(delegationChain={"a": 1}))],
        ),
        (
            "credential status",
            "default",
            [
                post(
                    "/sign",
                    with_intent(
                        credentialStatus={
                            "id": "https://status.example/1#5",
                            "type": "BitstringStatusListEntry",
                        }
                    ),
                )
            ],
        ),
        ("credential status text", "default", [post("/sign", with_intent(credentialStatus="x"))]),
        # Malformed requests
        ("payload form", "default", [post("/sign", body({"payload": {"action": "read.file"}}))]),
        ("payload next to an intent", "default", [post("/sign", with_intent(payload={"x": 1}))]),
        ("payload null next to an intent", "default", [post("/sign", with_intent(payload=None))]),
        ("no intent", "default", [post("/sign", body({}))]),
        (
            "flat fields",
            "default",
            [post("/sign", body({"issuer": "did:web:x", "action": "read.file", "args": {}}))],
        ),
        ("intent text", "default", [post("/sign", body({"intent": "read"}))]),
        ("intent a list", "default", [post("/sign", body({"intent": [INTENT]}))]),
        (
            "missing resource",
            "default",
            [post("/sign", body({"intent": {"action": "a", "target": "t"}}))],
        ),
        (
            "empty action",
            "default",
            [post("/sign", body({"intent": {"action": "", "target": "t", "resource": "r"}}))],
        ),
        (
            "non-string action",
            "default",
            [post("/sign", body({"intent": {"action": ["a"], "target": "t", "resource": "r"}}))],
        ),
        (
            "non-string target",
            "default",
            [post("/sign", body({"intent": {"action": "a", "target": 5, "resource": "r"}}))],
        ),
        ("not JSON", "default", [post("/sign", {"text": '{"intent":'})]),
        (
            "a cut-off body",
            "default",
            [
                post(
                    "/sign",
                    {
                        "text": '{"intent": {"action": "a", "target": "t", "resource": "r"}, "x": [1, 2'
                    },
                )
            ],
        ),
        (
            "a NaN outside the intent",
            "default",
            [
                post(
                    "/sign",
                    {
                        "text": '{"intent": {"action": "a", "target": "t", "resource": "r"}, "x": NaN}'
                    },
                )
            ],
        ),
        ("a JSON list", "default", [post("/sign", {"text": "[1, 2]"})]),
        ("a JSON string", "default", [post("/sign", {"text": '"hello"'})]),
        ("empty body", "default", [post("/sign", {"text": ""})]),
        (
            "not UTF-8",
            "default",
            [post("/sign", {"b64": base64.b64encode(b'{"intent": "\xff"}').decode()})],
        ),
        (
            "byte order mark",
            "default",
            [
                post(
                    "/sign",
                    {
                        "b64": base64.b64encode(
                            "﻿".encode() + json.dumps({"intent": INTENT}).encode()
                        ).decode()
                    },
                )
            ],
        ),
        ("body over the limit", "default", [post("/sign", {"big": 1 << 20})]),
        ("no content type", "default", [post("/sign", with_intent(), LOCAL)]),
        (
            "text content type",
            "default",
            [post("/sign", with_intent(), {**LOCAL, "Content-Type": "text/plain"})],
        ),
        (
            "form content type",
            "default",
            [
                post(
                    "/sign",
                    with_intent(),
                    {**LOCAL, "Content-Type": "application/x-www-form-urlencoded"},
                )
            ],
        ),
        ("GET /sign", "default", [get("/sign")]),
        (
            "PUT /sign/hybrid",
            "hybrid",
            [
                {
                    "method": "PUT",
                    "target": "/sign/hybrid",
                    "headers": JSON_LOCAL,
                    "body": with_intent(),
                }
            ],
        ),
        # Host header
        (
            "foreign host",
            "default",
            [
                post(
                    "/sign",
                    with_intent(),
                    {"Host": "evil.example:8877", "Content-Type": "application/json"},
                )
            ],
        ),
        ("foreign host without a port", "default", [get("/pubkey", {"Host": "evil.example"})]),
        (
            "loopback-looking foreign host",
            "default",
            [get("/health", {"Host": "127.0.0.1.evil.example:8877"})],
        ),
        ("private address host", "default", [get("/health", {"Host": "10.0.0.5:8877"})]),
        ("empty host", "default", [get("/health", {"Host": ""})]),
        ("no host", "default", [get("/health", {})]),
        (
            "localhost",
            "default",
            [
                post(
                    "/sign",
                    with_intent(),
                    {"Host": "localhost", "Content-Type": "application/json"},
                )
            ],
        ),
        ("localhost in capitals", "default", [get("/health", {"Host": "LOCALHOST:1"})]),
        ("bracketed IPv6", "default", [get("/health", {"Host": "[::1]:8877"})]),
        ("bare IPv6", "default", [get("/health", {"Host": "::1"})]),
        ("another loopback address", "default", [get("/health", {"Host": "127.0.0.2:80"})]),
        (
            "foreign host on a wide sidecar",
            "wide",
            [
                post(
                    "/sign",
                    with_intent(),
                    {
                        "Host": "vouch-sidecar:8877",
                        "Content-Type": "application/json",
                        "Authorization": "Bearer " + TOKEN,
                    },
                )
            ],
        ),
        # Token
        ("token missing", "token", [post("/sign", with_intent())]),
        (
            "token wrong",
            "token",
            [post("/sign", with_intent(), {**JSON_LOCAL, "Authorization": "Bearer wrong"})],
        ),
        (
            "token scheme in lower case",
            "token",
            [post("/sign", with_intent(), {**JSON_LOCAL, "Authorization": "bearer " + TOKEN})],
        ),
        (
            "token with a trailing space",
            "token",
            [
                post(
                    "/sign", with_intent(), {**JSON_LOCAL, "Authorization": "Bearer " + TOKEN + " "}
                )
            ],
        ),
        (
            "token right",
            "token",
            [post("/sign", with_intent(), {**JSON_LOCAL, "Authorization": "Bearer " + TOKEN})],
        ),
        (
            "token checked before the content type",
            "token",
            [post("/sign", with_intent(), {**LOCAL, "Authorization": "Bearer wrong"})],
        ),
        ("read-only endpoints need no token", "token", [get("/health"), get("/pubkey")]),
        ("hybrid endpoint needs the token too", "token", [post("/sign/hybrid", with_intent())]),
        # Allow-list
        ("allowed action", "allowlist", [post("/sign", with_intent())]),
        (
            "action not on the list",
            "allowlist",
            [post("/sign", body({"intent": dict(INTENT, action="delete.file")}))],
        ),
        (
            "hybrid endpoint keeps the allow-list",
            "allowlist",
            [post("/sign/hybrid", body({"intent": dict(INTENT, action="delete.file")}))],
        ),
        # Post-quantum
        ("sign/hybrid with a saved key", "default", [post("/sign/hybrid", with_intent())]),
        ("sign on a hybrid sidecar", "hybrid", [post("/sign", with_intent())]),
        (
            "sign/hybrid keeps the validity ceiling",
            "default",
            [post("/sign/hybrid", with_intent(validSeconds=3601))],
        ),
        (
            "sign/hybrid with credential status",
            "default",
            [
                post(
                    "/sign/hybrid",
                    with_intent(credentialStatus={"id": "https://status.example/1#5"}),
                )
            ],
        ),
        ("sign/hybrid without a saved key", "no-pq", [post("/sign/hybrid", with_intent())]),
        (
            "sign/hybrid without a saved key, bad intent",
            "no-pq",
            [post("/sign/hybrid", body({"intent": {"action": "a"}}))],
        ),
        ("classical sign without a saved key", "no-pq", [post("/sign", with_intent())]),
    ]
    + [
        # Numbers no sidecar can hold exactly are refused; the rest are signed as
        # written (a float stays a float in the answer).
        (f"number {name}", "default", [post("/sign", {"text": INTENT_TEXT % text})])
        for name, text in [
            ("1e21", "1e21"),
            ("12345678901234567890", "12345678901234567890"),
            ("2^53 + 1", "9007199254740993"),
            ("-(2^53)", "-9007199254740992"),
            ("2^53 - 1", "9007199254740991"),
            ("-(2^53 - 1)", "-9007199254740991"),
            ("2^53 - 1 as a float", "9007199254740991.0"),
            ("2^53 as a float", "9007199254740992.0"),
            ("1e400", "1e400"),
            ("1e-400", "1e-400"),
            ("2.0", "2.0"),
            ("-0.0", "-0.0"),
            ("1.5e3", "1.5e3"),
            ("0.1", "0.1"),
            ("-0", "-0"),
            ("in a list", "[1, 2, 99999999999999999999]"),
            ("in a nested object", '{"deep": {"n": -1e300}}'),
        ]
    ]
    + [
        ("number outside the intent", "default", [post("/sign", with_intent(note=10**20))]),
        (
            "validSeconds 1e30",
            "default",
            [post("/sign", {"text": '{"intent": %s, "validSeconds": 1e30}' % json.dumps(INTENT)})],
        ),
        (
            "validSeconds written as 60.0",
            "default",
            [post("/sign", {"text": '{"intent": %s, "validSeconds": 60.0}' % json.dumps(INTENT)})],
        ),
        (
            "validSeconds written as 0.0",
            "validity",
            [post("/sign", {"text": '{"intent": %s, "validSeconds": 0.0}' % json.dumps(INTENT)})],
        ),
        (
            "reputation written as 50.0",
            "default",
            [
                post(
                    "/sign",
                    {"text": '{"intent": %s, "reputationScore": 50.0}' % json.dumps(INTENT)},
                )
            ],
        ),
        (
            "a big number before a syntax error",
            "default",
            [post("/sign", {"text": '{"intent": {"n": 1e999, "x": }'})],
        ),
        (
            "a syntax error before a big number",
            "default",
            [post("/sign", {"text": '{"intent": {"x": , "n": 1e999}}'})],
        ),
        (
            "Infinity",
            "default",
            [post("/sign", {"text": '{"intent": %s, "x": Infinity}' % json.dumps(INTENT)})],
        ),
        # Text that is not valid Unicode (a lone surrogate) is refused anywhere.
        (
            "a lone surrogate in the intent",
            "default",
            [
                post(
                    "/sign",
                    {"text": '{"intent": {"action": "a", "target": "t\\ud800", "resource": "r"}}'},
                )
            ],
        ),
        (
            "a lone surrogate in a member name",
            "default",
            [
                post(
                    "/sign",
                    {
                        "text": '{"intent": {"action": "a", "target": "t", "resource": "r", "x\\udc00": 1}}'
                    },
                )
            ],
        ),
        (
            "a lone surrogate outside the intent",
            "default",
            [post("/sign", {"text": '{"intent": %s, "note": "\\udfff"}' % json.dumps(INTENT)})],
        ),
        (
            "a surrogate pair is signed",
            "default",
            [
                post(
                    "/sign",
                    {
                        "text": '{"intent": {"action": "a", "target": "\\ud83d\\ude00", "resource": "r"}}'
                    },
                )
            ],
        ),
        # Bracketed hosts: [::1] and [::1]:port only.
        (
            "bracketed host with trailing text",
            "default",
            [get("/health", {"Host": "[::1]evil.example"})],
        ),
        ("bracketed host with a long port", "default", [get("/health", {"Host": "[::1]:123456"})]),
        ("bracketed host with an empty port", "default", [get("/health", {"Host": "[::1]:"})]),
        ("bracketed host without a port", "default", [get("/health", {"Host": "[::1]"})]),
        ("bracketed host left open", "default", [get("/health", {"Host": "[::1"})]),
        ("a path that starts with two slashes", "default", [get("//evil.example/health")]),
    ]
)


def _nested(levels, open_="[", close="]", inner="1"):
    return open_ * levels + inner + close * levels


_I = json.dumps(INTENT)[1:-1]  # the intent members, to add more after them
CASES += [
    # Nesting: the body object is level 1 and the intent level 2, so k lists
    # inside the intent reach level 2 + k.
    (
        "nested 64 levels",
        "default",
        [post("/sign", {"text": '{"intent": {%s, "n": %s}}' % (_I, _nested(62))})],
    ),
    (
        "nested 65 levels",
        "default",
        [post("/sign", {"text": '{"intent": {%s, "n": %s}}' % (_I, _nested(63))})],
    ),
    (
        "nested 65 levels of objects outside the intent",
        "default",
        [
            post(
                "/sign",
                {
                    "text": '{"intent": %s, "x": %s}'
                    % (json.dumps(INTENT), _nested(64, '{"a": ', "}", "0"))
                },
            )
        ],
    ),
    (
        "nested 64 levels of objects outside the intent",
        "default",
        [
            post(
                "/sign",
                {
                    "text": '{"intent": %s, "x": %s}'
                    % (json.dumps(INTENT), _nested(63, '{"a": ', "}", "0"))
                },
            )
        ],
    ),
    (
        "too deep and not Unicode, deep member first",
        "default",
        [
            post(
                "/sign",
                {"text": '{"intent": {%s, "n": %s}, "note": "\\ud800"}' % (_I, _nested(70))},
            )
        ],
    ),
    (
        "too deep and not Unicode, text member first",
        "default",
        [
            post(
                "/sign",
                {"text": '{"note": "\\ud800", "intent": {%s, "n": %s}}' % (_I, _nested(70))},
            )
        ],
    ),
    (
        "too deep in a member name's object",
        "default",
        [
            post(
                "/sign",
                {"text": '{"intent": %s, "x\\udc00": %s}' % (json.dumps(INTENT), _nested(70))},
            )
        ],
    ),
    (
        "nested 9000 levels",
        "default",
        [post("/sign", {"text": '{"intent": %s, "x": %s}' % (json.dumps(INTENT), _nested(9000))})],
    ),
    (
        "nested 20000 levels",
        "default",
        [post("/sign", {"text": '{"intent": %s, "x": %s}' % (json.dumps(INTENT), _nested(20000))})],
    ),
    ("a long flat list", "default", [post("/sign", {"long_list": 520000})]),
    # Python keeps keys in the order they were written, numeric-looking ones too.
    (
        "keys that look like numbers keep their order",
        "default",
        [
            post(
                "/sign",
                {
                    "text": '{"intent": {"action": "a", "b": 1, "10": 2, "target": "t", "2": 3, "resource": "r"}}'
                },
            )
        ],
    ),
    # A target the handler is given that is not a path.
    ("a target that is not a path", "default", [get("*")]),
    ("an empty target", "default", [get("")]),
    ("sign/hybrid without a saved key, no intent", "no-pq", [post("/sign/hybrid", body({}))]),
    # A repeated member name is refused: readers differ on which copy wins.
    (
        "a repeated member at the top",
        "default",
        [
            post(
                "/sign",
                {
                    "text": '{"intent": %s, "validSeconds": 60, "validSeconds": 61}'
                    % json.dumps(INTENT)
                },
            )
        ],
    ),
    (
        "a repeated member in the intent",
        "default",
        [post("/sign", {"text": '{"intent": {%s, "action": "write.file"}}' % _I})],
    ),
    (
        "a repeated member deep inside",
        "default",
        [post("/sign", {"text": '{"intent": {%s, "x": [{"a": 1, "a": 1}]}}' % _I})],
    ),
    (
        "a repeated member, then a big number",
        "default",
        [
            post(
                "/sign",
                {"text": '{"x": {"a": 1, "a": 2}, "n": 1e400, "intent": %s}' % json.dumps(INTENT)},
            )
        ],
    ),
    (
        "a big number, then a repeated member",
        "default",
        [
            post(
                "/sign",
                {"text": '{"n": 1e400, "x": {"a": 1, "a": 2}, "intent": %s}' % json.dumps(INTENT)},
            )
        ],
    ),
    (
        "a repeated member, then a syntax error in its object",
        "default",
        [post("/sign", {"text": '{"intent": {"a": 1, "a": 2, }}'})],
    ),
    (
        "a repeated member, then a syntax error after it",
        "default",
        [post("/sign", {"text": '{"x": {"a": 1, "a": 2}, "intent": }'})],
    ),
    (
        "a repeated member with the same value",
        "default",
        [
            post(
                "/sign",
                {"text": '{"intent": %s, "intent": %s}' % (json.dumps(INTENT), json.dumps(INTENT))},
            )
        ],
    ),
    # Long integers get the number text, however long.
    ("a 17-digit integer", "default", [post("/sign", {"text": INTENT_TEXT % ("1" * 17)})]),
    ("a 5000-digit integer", "default", [post("/sign", {"text": INTENT_TEXT % ("9" * 5000)})]),
    (
        "a 5000-digit negative integer",
        "default",
        [post("/sign", {"text": INTENT_TEXT % ("-" + "9" * 5000)})],
    ),
    ("a 16-digit integer", "default", [post("/sign", {"text": INTENT_TEXT % "1000000000000000"})]),
    # Only the media type of Content-Type counts.
    (
        "a Content-Type with parameters",
        "default",
        [
            post(
                "/sign",
                with_intent(),
                {**LOCAL, "Content-Type": "application/json; charset=utf-8; boundary=x"},
            )
        ],
    ),
    (
        "a Content-Type with an empty parameter",
        "default",
        [post("/sign", with_intent(), {**LOCAL, "Content-Type": "application/json;"})],
    ),
    (
        "a Content-Type with spaces",
        "default",
        [post("/sign", with_intent(), {**LOCAL, "Content-Type": " Application/JSON ; x=1"})],
    ),
    (
        "a Content-Type naming another JSON type",
        "default",
        [post("/sign", with_intent(), {**LOCAL, "Content-Type": "application/ld+json"})],
    ),
]


def _host(host):
    return {"Host": host}


# The shared request rules: header values trimmed, exact Host forms, paths
# compared as sent, the order body problems are found in, and the members
# that count as absent.
CASES += [
    (
        "token with a trailing tab",
        "token",
        [post("/sign", with_intent(), {**JSON_LOCAL, "Authorization": "Bearer " + TOKEN + "\t"})],
    ),
    (
        "token with spaces around it",
        "token",
        [post("/sign", with_intent(), {**JSON_LOCAL, "Authorization": "  Bearer " + TOKEN + " "})],
    ),
    (
        "token after two spaces",
        "token",
        [post("/sign", with_intent(), {**JSON_LOCAL, "Authorization": "Bearer  " + TOKEN})],
    ),
    (
        "a host with spaces and tabs around it",
        "default",
        [get("/health", _host(" \t127.0.0.1:8877\t "))],
    ),
    ("a host after a vertical tab", "default", [get("/health", _host("\x0b127.0.0.1"))]),
    (
        "a Content-Type with tabs around it",
        "default",
        [post("/sign", with_intent(), {**LOCAL, "Content-Type": "\tapplication/json\t"})],
    ),
]
CASES += [
    ("host " + host, "default", [get("/health", _host(host))])
    for host in (
        "[::1%25lo]",
        "[::1%lo]:8877",
        "[::1]]",
        "[[::1]]",
        "[::1]:+80",
        "[::1]:65536",
        "[::1]:65535",
        "localhost:",
        "localhost:65536",
        "localhost:00080",
        "localhost:+80",
        "localhost:80:80",
        "localhost:٨٠",
        "127.0.0.1: 80",
        "::1",
        "localhost%25lo",
    )
]
CASES += [
    ("path " + target, "default", [post(target, with_intent())])
    for target in ("//sign", "/./sign", "/%73ign", "/sign#x", "/sign/../sign", "/sign/hybrid/")
]
CASES += [
    ("path " + target, "default", [get(target)])
    for target in ("/health#x", "/health?#", "/%68ealth", "?x", "#", "health")
]
CASES += [
    (
        "too deep, then NaN, in a body that never ends",
        "default",
        [post("/sign", {"text": "[" + "[" * 70 + " NaN"})],
    ),
    (
        "a repeated member, then too deep",
        "default",
        [post("/sign", {"text": '{"a": 1, "a": ' + "[" * 70})],
    ),
    ("a list holding a lone surrogate", "default", [post("/sign", {"text": '["\\ud800"]'})]),
    ("a string that is a lone surrogate", "default", [post("/sign", {"text": '"\\udfff"'})]),
    (
        "brackets inside a string are not nesting",
        "default",
        [post("/sign", {"text": '{"intent": {%s, "n": "%s"}}' % (_I, "[{" * 70)})],
    ),
    (
        "brackets after an escaped quote are still inside the string",
        "default",
        [post("/sign", {"text": '{"intent": {%s, "n": "\\"%s"}}' % (_I, "[" * 70)})],
    ),
    (
        "brackets in a string that never ends",
        "default",
        [post("/sign", {"text": '{"intent": "' + "[" * 70})],
    ),
    (
        "closing brackets first, then deep",
        "default",
        [post("/sign", {"text": "]" * 10 + "[" * 70})],
    ),
    ("just too deep", "default", [post("/sign", {"text": "[" * 65})]),
    ("validSeconds empty text is absent", "default", [post("/sign", with_intent(validSeconds=""))]),
    (
        "validSeconds an empty list is absent",
        "default",
        [post("/sign", with_intent(validSeconds=[]))],
    ),
    (
        "validSeconds an empty object falls back to valid_seconds",
        "default",
        [post("/sign", with_intent(validSeconds={}, valid_seconds=45))],
    ),
    ("valid_seconds a list", "default", [post("/sign", with_intent(valid_seconds=[60]))]),
    ("delegation chain empty text", "default", [post("/sign", with_intent(delegationChain=""))]),
    ("delegation chain zero", "default", [post("/sign", with_intent(delegationChain=0))]),
    ("delegation chain false", "default", [post("/sign", with_intent(delegationChain=False))]),
    ("delegation chain null", "default", [post("/sign", with_intent(delegationChain=None))]),
    (
        "delegation chain with a list link",
        "default",
        [post("/sign", with_intent(delegationChain=[{"iss": "did:web:a"}, []]))],
    ),
    ("delegation chain true", "default", [post("/sign", with_intent(delegationChain=True))]),
    (
        "payload-only members are not read for an intent",
        "default",
        [
            post(
                "/sign",
                with_intent(sensitive="yes", recipient_kem_public_key=5, expiry_seconds="soon"),
            )
        ],
    ),
    ("payload false next to an intent", "default", [post("/sign", with_intent(payload=False))]),
    ("payload zero next to an intent", "default", [post("/sign", with_intent(payload=0))]),
    ("payload empty next to an intent", "default", [post("/sign", with_intent(payload={}))]),
]

# Content-Type: only spaces and tabs are taken off.
CASES += [
    (
        "a Content-Type with %s around it" % name,
        "default",
        [post("/sign", with_intent(), {**LOCAL, "Content-Type": text})],
    )
    for name, text in (
        ("a no-break space", " application/json"),
        ("a vertical tab", "application/json\x0b"),
        ("a form feed", "\x0capplication/json"),
        ("an ideographic space", "application/json　"),
        ("spaces and tabs", " \t application/json \t"),
    )
]
# Every method gets the sidecar's own answer.
CASES += [
    (
        "%s %s" % (method, target),
        "default",
        [
            {
                "method": method,
                "target": target,
                "headers": JSON_LOCAL,
                "body": with_intent() if target.startswith("/sign") else None,
            }
        ],
    )
    for method in ("OPTIONS", "TRACE", "HEAD", "PROPFIND", "get", "DELETE", "PATCH")
    for target in ("/health", "/sign", "/sign/hybrid", "/nowhere")
]


def _request_body(spec):
    if spec is None:
        return b""
    if "text" in spec:
        return spec["text"].encode("utf-8")
    if "b64" in spec:
        return base64.b64decode(spec["b64"])
    if "long_list" in spec:
        # A long list, walked before the text that is not Unicode written before it.
        return ('{"note": "\\udfff", "x": [' + ",".join(["1"] * spec["long_list"]) + "]}").encode()
    return b'{"intent": "' + b"x" * spec["big"] + b'"}'


def record():
    _patch_clock()
    out = []
    for name, config, requests in CASES:
        log = io.StringIO()
        sc = _sidecar(config, log)
        responses = []
        for request in requests:
            response = sc.handle(
                request["method"],
                request["target"],
                request["headers"],
                _request_body(request["body"]),
            )
            responses.append(
                {
                    "status": response.status,
                    "contentType": response.content_type,
                    "wwwAuthenticate": response.www_authenticate,
                    "body": response.body.decode("utf-8"),
                }
            )
        out.append(
            {
                "name": name,
                "config": config,
                "requests": requests,
                "responses": responses,
                "log": log.getvalue().splitlines(),
            }
        )
    return out


if __name__ == "__main__":
    cases = record()
    with open(os.path.join(HERE, "python-responses.json"), "w") as f:
        json.dump(
            {
                "seedHex": SEED_HEX,
                "did": DID,
                "now": NOW,
                "credentialId": CREDENTIAL_ID,
                "token": TOKEN,
                "configs": CONFIGS,
                "cases": cases,
            },
            f,
            indent=1,
        )
        f.write("\n")
    for case in cases:
        print(case["name"], [r["status"] for r in case["responses"]])
