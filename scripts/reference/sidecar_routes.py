"""What each sidecar route does, for the generated OpenAPI document.

The route table itself is read from the Go code (``routeTable`` in
``go-sidecar/cmd/vouch-sidecar/server.go``). Every path there needs an entry
here, and every entry here must be a path there: ``gen_sidecar.py`` stops
otherwise, and so does the Go test that reads ``go-sidecar/openapi.json``.

Each example is sent to the real handler by that Go test
(``TestOpenAPIExamples``), which checks the status code written here.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

#: The fixed codes a refusal can carry, from the one help table.
REFUSAL_CODES: List[str] = list(
    json.loads((Path(__file__).resolve().parent / "help.json").read_text(encoding="utf-8"))[
        "refusalCodes"
    ]
)

INTENT = {"action": "read", "target": "reports-api", "resource": "reports/2026/q3"}

#: Members a /sign request may carry.
SIGN_REQUEST: Dict[str, Any] = {
    "type": "object",
    "required": ["intent"],
    "additionalProperties": False,
    "properties": {
        "intent": {
            "type": "object",
            "description": "What the credential allows: an action on a resource of a target service. "
            "An intent that names a delegatee is a grant, and the sidecar signs one only when the "
            "policy sets signing.allowGrants.",
            "required": ["action", "target", "resource"],
            "properties": {
                "action": {
                    "type": "string",
                    "minLength": 1,
                    "description": "The action, such as read or charge.",
                },
                "target": {
                    "type": "string",
                    "minLength": 1,
                    "description": "The service the call goes to.",
                },
                "resource": {
                    "type": "string",
                    "minLength": 1,
                    "description": "What the action is on.",
                },
                "delegatee": {
                    "type": "string",
                    "description": "The DID a grant hands authority to. Makes the request a grant.",
                },
            },
        },
        "validSeconds": {
            "type": "integer",
            "minimum": 1,
            "description": "How long the credential lasts, in seconds. Left out, the policy's "
            "signing.defaultValidity. At most signing.maxValidity. valid_seconds is the same field.",
        },
        "valid_seconds": {
            "type": "integer",
            "minimum": 1,
            "description": "Another name for validSeconds.",
        },
        "reputationScore": {
            "type": "integer",
            "description": "A reputation score to carry in the credential.",
        },
        "credentialStatus": {
            "type": "object",
            "description": "A credentialStatus entry (a status list position) to put in the credential, "
            "so it can be revoked.",
        },
        "parentCredential": {
            "description": "The grant this agent signs under: a grant object, or a grant chain (a list of "
            "grants, root first). The sidecar checks the intent against it and builds the chain links. "
            "parent_credential is the same field. Leave it out while the sidecar runs with VOUCH_GRANT: "
            "every credential is then signed under that grant.",
            "oneOf": [
                {"type": "object"},
                {"type": "array", "items": {"type": "object"}, "minItems": 1},
            ],
        },
        "parent_credential": {
            "description": "Another name for parentCredential.",
            "oneOf": [
                {"type": "object"},
                {"type": "array", "items": {"type": "object"}, "minItems": 1},
            ],
        },
    },
}

CREDENTIAL = {
    "type": "object",
    "description": "A Verifiable Credential (VC 2.0) with one eddsa-jcs-2022 proof, or for the "
    "post-quantum form a proof set of an eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof.",
    "required": [
        "@context",
        "type",
        "issuer",
        "validFrom",
        "validUntil",
        "credentialSubject",
        "proof",
    ],
}

#: What a signing route answers: a credential, or a chain for a sub-grant made
#: under the grant the operator set.
SIGNED = {
    "oneOf": [
        CREDENTIAL,
        {
            "type": "array",
            "minItems": 1,
            "items": {"type": "object"},
            "description": "A grant chain, root first. This is the answer to an intent that names a "
            "delegatee while VOUCH_GRANT is set. The delegatee signs under it as it is.",
        },
    ]
}

TEXT_ERROR = {"text/plain": {"schema": {"type": "string"}}}

#: The headers a refusal may carry. Each is sent only when there is one for the
#: refusal, so a client must not rely on it being there.
HELP_HEADER: Dict[str, Any] = {
    "Vouch-Help": {
        "description": "One or two plain sentences on what to do next, in plain ASCII, at most 300 "
        "characters. Fixed text; it never repeats what the request sent. Present only when there is "
        "help for this refusal. The body is the same with or without it.",
        "schema": {"type": "string", "maxLength": 300},
    },
    "Vouch-Code": {
        "description": "One fixed word for the refusal, spelled the same in every Vouch Protocol SDK. "
        "Present only when a grant, or a chain of grants, is the reason. The body is the same with or "
        "without it.",
        "schema": {"type": "string", "enum": REFUSAL_CODES},
    },
}

SIGN_ERRORS: Dict[str, Dict[str, Any]] = {
    "400": {
        "description": "The request is not one the sidecar signs: not JSON, an unknown member, no intent, or a "
        "lifetime outside the policy's window. The body says which.",
        "headers": HELP_HEADER,
        "content": TEXT_ERROR,
    },
    "401": {
        "description": "The sidecar has a token (VOUCH_SIDECAR_TOKEN) and the request did not send it as "
        "Authorization: Bearer <token>.",
        "headers": HELP_HEADER,
        "content": TEXT_ERROR,
    },
    "403": {
        "description": "Refused: the policy rules do not allow this intent, the Host or Origin is not one "
        "the sidecar answers, the person declined the consent question, the intent is a grant and the "
        "policy does not allow grants, the grant does not cover the intent, or VOUCH_GRANT is set and the "
        "request brings a grant of its own or the file cannot be used.",
        "headers": HELP_HEADER,
        "content": TEXT_ERROR,
    },
    "405": {
        "description": "Signing routes take POST only.",
        "headers": HELP_HEADER,
        "content": TEXT_ERROR,
    },
    "413": {
        "description": "The body is larger than 1 MiB.",
        "headers": HELP_HEADER,
        "content": TEXT_ERROR,
    },
    "415": {
        "description": "The Content-Type is not application/json.",
        "headers": HELP_HEADER,
        "content": TEXT_ERROR,
    },
    "500": {
        "description": "Signing failed (for a cloud key, the key service did not sign).",
        "headers": HELP_HEADER,
        "content": TEXT_ERROR,
    },
}

ROUTES: Dict[str, Dict[str, Any]] = {
    "/sign": {
        "method": "post",
        "summary": "Sign an intent",
        "description": "Signs a credential for the intent with the sidecar's key, after the policy's rules "
        "allow it. With signing.hybrid in the policy the credential carries the post-quantum proof too.",
        "auth": True,
        "request": SIGN_REQUEST,
        "responses": {
            "200": {
                "description": "The signed credential, or a whole grant chain when VOUCH_GRANT is set and the "
                "intent is a grant.",
                "content": {"application/json": {"schema": SIGNED}},
            },
            **SIGN_ERRORS,
        },
        "examples": [
            {"name": "sign an intent", "body": {"intent": INTENT}, "status": 200},
            {
                "name": "sign for one minute",
                "body": {"intent": INTENT, "validSeconds": 60},
                "status": 200,
            },
            {"name": "no intent", "body": {"validSeconds": 60}, "status": 400},
            {"name": "unknown member", "body": {"intent": INTENT, "lifetime": 60}, "status": 400},
        ],
    },
    "/sign/hybrid": {
        "method": "post",
        "summary": "Sign an intent with the post-quantum proof too",
        "description": "The same as /sign, and the credential always carries both proofs: eddsa-jcs-2022 and "
        "mldsa44-jcs-2024. Answers 409 when the identity has no post-quantum key.",
        "auth": True,
        "request": SIGN_REQUEST,
        "responses": {
            "200": {
                "description": "The signed credential, with both proofs, or a whole grant chain when "
                "VOUCH_GRANT is set and the intent is a grant.",
                "content": {"application/json": {"schema": SIGNED}},
            },
            "409": {
                "description": "This identity has no post-quantum key. The body says how to add one.",
                "headers": HELP_HEADER,
                "content": TEXT_ERROR,
            },
            **SIGN_ERRORS,
        },
        "examples": [
            {"name": "sign with both proofs", "body": {"intent": INTENT}, "status": 200},
        ],
    },
    "/sign/content": {
        "method": "post",
        "summary": "Sign a piece of text, after asking",
        "description": "For the browser extension: signs text the person approves. Served only when the "
        "policy's signing.consent asks the person (first-use or always); otherwise it answers 404. The "
        "signature covers the text, its SHA-256, the calling origin and the time.",
        "auth": True,
        "request": {
            "type": "object",
            "required": ["content"],
            "additionalProperties": False,
            "properties": {
                "content": {
                    "type": "string",
                    "minLength": 1,
                    "description": "The text to sign, at most 64 KiB.",
                }
            },
        },
        "responses": {
            "200": {
                "description": "The signature and what it covers.",
                "content": {"application/json": {"schema": {"type": "object"}}},
            },
            "404": {
                "description": "The policy does not ask for consent, so content signing is off.",
                "headers": HELP_HEADER,
                "content": TEXT_ERROR,
            },
            **SIGN_ERRORS,
        },
        "consent": True,
        "examples": [
            {"name": "sign text", "body": {"content": "I approve the Q3 report."}, "status": 200},
            {"name": "empty text", "body": {"content": ""}, "status": 400},
        ],
    },
    "/health": {
        "method": "get",
        "summary": "Is the sidecar up",
        "description": "Whether the sidecar is ready, which DID it signs as, where its key came from, whether "
        "it signs with the post-quantum proof, its validity window, when it last signed, and how its own "
        "heartbeats go.",
        "responses": {
            "200": {
                "description": "The sidecar's state.",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "status": {"type": "string", "const": "operational"},
                                "ready": {"type": "boolean"},
                                "mode": {"type": "string"},
                                "did": {"type": "string"},
                                "key": {
                                    "type": "string",
                                    "description": "Where the key came from.",
                                },
                                "hybrid": {"type": "boolean"},
                                "postQuantumKey": {
                                    "type": "string",
                                    "enum": ["saved", "per-run", "none"],
                                },
                                "defaultValiditySeconds": {"type": "integer"},
                                "maxValiditySeconds": {"type": "integer"},
                                "lastSignedAt": {"type": ["string", "null"], "format": "date-time"},
                                "heartbeat": {
                                    "type": ["object", "null"],
                                    "description": "The sidecar's own heartbeats (heartbeat.client in "
                                    "the policy), in facts; null when it sends none.",
                                    "properties": {
                                        "vitals": {
                                            "type": ["string", "null"],
                                            "description": "The vitals service's DID, once known.",
                                        },
                                        "sessionId": {"type": ["string", "null"]},
                                        "livePass": {
                                            "type": ["object", "null"],
                                            "description": "The current live pass while it is valid, "
                                            "for the agent to send with its calls.",
                                        },
                                        "intervalSeconds": {"type": "integer"},
                                        "lastBeatAt": {
                                            "type": ["string", "null"],
                                            "format": "date-time",
                                        },
                                        "lastPassAt": {
                                            "type": ["string", "null"],
                                            "format": "date-time",
                                        },
                                        "passValidUntil": {
                                            "type": ["string", "null"],
                                            "format": "date-time",
                                        },
                                        "sent": {"type": "integer"},
                                        "failed": {
                                            "type": "integer",
                                            "description": "Tries that got no live pass.",
                                        },
                                        "lastProblem": {"type": ["string", "null"]},
                                        "waitingToReport": {
                                            "type": "integer",
                                            "description": "Signatures not yet in a heartbeat.",
                                        },
                                    },
                                },
                            },
                        }
                    }
                },
            }
        },
        "examples": [{"name": "health", "status": 200}],
    },
    "/did": {
        "method": "get",
        "summary": "The DID it signs as",
        "description": "The sidecar's DID and the verification method its proofs name.",
        "responses": {
            "200": {
                "description": "The DID.",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "did": {"type": "string"},
                                "verificationMethod": {"type": "string"},
                            },
                        }
                    }
                },
            }
        },
        "examples": [{"name": "did", "status": 200}],
    },
    "/pubkey": {
        "method": "get",
        "summary": "The public keys",
        "description": "The Ed25519 public key as a Multikey and, when the sidecar has one, the ML-DSA-44 "
        "public key under mldsa44.",
        "responses": {
            "200": {
                "description": "The public keys.",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "verificationMethod": {"type": "string"},
                                "publicKeyMultibase": {"type": "string"},
                                "mldsa44": {"type": "object"},
                            },
                        }
                    }
                },
            },
            "500": {
                "description": "The public key is not available.",
                "headers": HELP_HEADER,
                "content": TEXT_ERROR,
            },
        },
        "examples": [{"name": "pubkey", "status": 200}],
    },
    "/.well-known/did.json": {
        "method": "get",
        "summary": "The DID document",
        "description": "The DID document for the signing key, with the key as a Multikey (and the ML-DSA-44 "
        "key in hybrid mode). Publish the same document at the DID's own address so verifiers can find it.",
        "responses": {
            "200": {
                "description": "The DID document.",
                "content": {"application/json": {"schema": {"type": "object"}}},
            },
            "500": {
                "description": "The public key is not available.",
                "headers": HELP_HEADER,
                "content": TEXT_ERROR,
            },
        },
        "examples": [{"name": "DID document", "status": 200}],
    },
}

#: Refusals any route can give before it runs.
COMMON_REFUSALS: List[Dict[str, Any]] = [
    {"status": 400, "message": "invalid request: the request has no Host header"},
    {"status": 400, "message": "invalid request: the request repeats the <name> header"},
    {"status": 400, "message": "invalid request: send the body with a Content-Length header"},
    {"status": 400, "message": "the request target must be a path"},
    {"status": 413, "message": "the request is too large"},
    {"status": 403, "message": "this sidecar only answers local requests"},
    {
        "status": 403,
        "message": "this sidecar does not answer for that host name (network.allowedHosts)",
    },
    {"status": 404, "message": "not found"},
]
