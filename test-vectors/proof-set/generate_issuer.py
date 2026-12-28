"""Write test-vectors/proof-set/issuer.json from the Python reference.

Run from the repository root:  python3 test-vectors/proof-set/generate_issuer.py

Who a proof speaks for. Every signature in this file is a real one: it was
made with the listed keys, over the document it is attached to, and nothing
changed afterwards. The cases differ in the names: the credential's `issuer`,
and the `verificationMethod` and `proofPurpose` of each proof.

The keys are those of test-vectors/hybrid-eddsa-mldsa44 (Ed25519, ML-DSA-44)
and test-vectors/slhdsa128-jcs-2024 (SLH-DSA). Ed25519 signatures are
deterministic; the post-quantum ones are not, so every run writes an equally
valid file with new post-quantum proof values.
"""

import base64
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from vouch import credential as vc  # noqa: E402
from vouch.crypto import data_integrity as di  # noqa: E402
from vouch.crypto import data_integrity_hybrid as H  # noqa: E402
from vouch.crypto import multikey  # noqa: E402
from vouch.crypto._proofcore import b64, proof_rules  # noqa: E402
from vouch.crypto.ed25519_check import raw_public_key  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = datetime(2026, 12, 24, 0, 0, 0, tzinfo=timezone.utc)
CREATED = NOW - timedelta(seconds=60)
CREATED_TEXT = CREATED.strftime("%Y-%m-%dT%H:%M:%SZ")
INTENT = {"action": "read", "target": "users", "resource": "https://api.example.com/v1/users"}

DID = "did:web:proof-set.example"
OTHER = "did:web:someone-else.example"
EDDSA, MLDSA, SLHDSA = H.CRYPTOSUITE_EDDSA, H.CRYPTOSUITE_MLDSA44, H.CRYPTOSUITE_SLHDSA128
SLOT = {EDDSA: "#key-1", MLDSA: "#key-2", SLHDSA: "#key-3"}
#: Marks a member that is left out of the proof or the credential.
LEFT_OUT = object()


class Keys:
    def __init__(self):
        def load(name):
            with open(os.path.join(HERE, "..", name, "vector.json"), encoding="utf-8") as f:
                return json.load(f)

        hybrid, slh = load("hybrid-eddsa-mldsa44"), load("slhdsa128-jcs-2024")
        self.ed = Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(hybrid["ed25519"]["seed_b64"])
        )
        self.ml_public = base64.b64decode(hybrid["mldsa"]["public_key_b64"])
        self.ml = base64.b64decode(hybrid["mldsa"]["secret_key_b64"])
        self.slh_public = base64.b64decode(slh["keys"]["publicKey_b64"])
        self.slh = base64.b64decode(slh["keys"]["secretKey_b64"])
        self.ed_multikey = multikey.encode_ed25519_public(raw_public_key(self.ed.public_key()))

    def sign(self, suite, data):
        if suite == EDDSA:
            return self.ed.sign(data)
        if suite == MLDSA:
            from vouch import _core

            return bytes(_core.mldsa_sign_proof(self.ml, data))
        return H.slhdsa128_sign(self.slh, data)


def document(number, issuer=DID, subject=DID):
    out = vc.build_vouch_credential(
        subject,
        dict(INTENT),
        credential_id="urn:uuid:00000000-0000-4000-8000-0000000001%02x" % number,
        valid_from=CREATED,
        valid_seconds=300,
    )
    if issuer is LEFT_OUT:
        del out["issuer"]
    else:
        out["issuer"] = issuer
    return out


def proof(keys, doc, suite, method, purpose="assertionMethod"):
    """One proof over ``doc`` as it stands, naming ``method``."""
    unsigned = {
        "@context": doc["@context"],
        "type": H.PROOF_TYPE,
        "cryptosuite": suite,
        "created": CREATED_TEXT,
        "verificationMethod": method,
        "proofPurpose": purpose,
    }
    for name in ("verificationMethod", "proofPurpose"):
        if unsigned[name] is LEFT_OUT:
            del unsigned[name]
    signature = keys.sign(suite, di.hash_data(doc, unsigned))
    return proof_rules("attach", proof=unsigned, signature=b64(signature))["proof"]


def set_cases(keys):
    out = []

    def add(name, note, valid, doc, *members):
        """``members``: (suite, method) or (suite, method, purpose)."""
        signed = dict(doc, proof=[proof(keys, doc, *m) for m in members])
        suites = [m[0] for m in members]
        out.append(
            {
                "name": name,
                "note": note,
                "keys": suites,
                "credential": signed,
                "valid": valid,
                "dual": valid and suites.count(SLHDSA) == 0,
            }
        )

    def pair(name, note, valid, method, issuer=DID, slot=SLOT):
        """Both proofs of a pair name ``method`` (a DID, or a DID per suite)."""
        dids = method if isinstance(method, dict) else {EDDSA: method, MLDSA: method}
        add(
            name,
            note,
            valid,
            document(len(out) + 1, issuer),
            *((suite, dids[suite] + slot[suite]) for suite in (EDDSA, MLDSA)),
        )

    def three(name, note, valid, methods):
        doc = document(len(out) + 1)
        add(name, note, valid, doc, *((s, methods.get(s, DID) + SLOT[s]) for s in SLOT))

    pair("both proofs name the issuer", "the ordinary case", True, DID)
    three("three proofs name the issuer", "the ordinary case with SLH-DSA", True, {})
    pair(
        "the issuer as an object",
        "the issuer is the object's id",
        True,
        DID,
        issuer={"id": DID, "name": "Example"},
    )
    pair(
        "the methods have no fragment",
        "a verificationMethod that is the issuer's DID itself",
        True,
        DID,
        slot={EDDSA: "", MLDSA: ""},
    )
    pair("another fragment", "any key of the issuer's", True, DID, slot=dict(SLOT, **{EDDSA: "#k"}))

    pair("both proofs name another DID", "neither proof is the issuer's", False, OTHER)
    pair("the Ed25519 proof names another DID", "", False, {EDDSA: OTHER, MLDSA: DID})
    pair("the ML-DSA-44 proof names another DID", "", False, {EDDSA: DID, MLDSA: OTHER})
    three("all three proofs name another DID", "", False, {s: OTHER for s in SLOT})
    three("the SLH-DSA proof names another DID", "", False, {SLHDSA: OTHER})
    three("the Ed25519 proof of three names another DID", "", False, {EDDSA: OTHER})
    doc = document(len(out) + 1)
    add(
        "the proof that names another DID comes first",
        "the order of the proofs does not matter",
        False,
        doc,
        (MLDSA, OTHER + "#key-2"),
        (EDDSA, DID + "#key-1"),
    )

    pair("a longer host name", "the issuer's DID is only its start", False, DID + ".test")
    pair("a path under the issuer", "a DID with a path is another DID", False, DID + ":users")
    pair("a shorter DID", "the start of the issuer's DID", False, DID[:-1])
    pair("the issuer after the #", "", False, OTHER, slot={EDDSA: "#" + DID, MLDSA: "#" + DID})
    pair("the issuer after a ?", "", False, OTHER, slot={EDDSA: "?" + DID, MLDSA: "?" + DID})
    pair("a space before the DID", "", False, " " + DID)

    # One DID has one spelling here, as in the full check: a name written
    # another way is refused.
    upper, port, dot = "did:web:Proof-Set.example", DID + "%3A443", DID + "."
    pair("the methods write the host in other letters", "Proof-Set and proof-set", False, upper)
    pair("the issuer writes the host in other letters", "", False, DID, issuer=upper)
    pair("the methods add the https port", "%3A443", False, port)
    pair("the issuer adds the https port", "%3A443", False, DID, issuer=port)
    pair("the methods end the host with a dot", "", False, dot)
    pair("the issuer ends the host with a dot", "", False, DID, issuer=dot)

    for name, method in (
        ("no verificationMethod", LEFT_OUT),
        ("an empty verificationMethod", ""),
        ("a verificationMethod that is null", None),
        ("a verificationMethod that is a list", [DID + "#key-1"]),
        ("a verificationMethod that is an object", {"id": DID + "#key-1"}),
    ):
        doc = document(len(out) + 1)
        add(
            name,
            "the Ed25519 proof names nobody",
            False,
            doc,
            (EDDSA, method),
            (MLDSA, DID + "#key-2"),
        )
    for name, purpose in (
        ("the proofs are for authentication", "authentication"),
        ("the proofs have no purpose", LEFT_OUT),
    ):
        doc = document(len(out) + 1)
        add(
            name,
            "a credential's proofs are for assertionMethod",
            False,
            doc,
            (EDDSA, DID + "#key-1", purpose),
            (MLDSA, DID + "#key-2", purpose),
        )

    for name, issuer in (
        ("no issuer", LEFT_OUT),
        ("an empty issuer", ""),
        ("an issuer that is null", None),
        ("an issuer that is a number", 7),
        ("an issuer that is a list", [DID]),
        ("an issuer object with no id", {"name": "Example"}),
        ("an issuer object whose id is a list", {"id": [DID]}),
    ):
        pair(name, "there is no issuer for the proofs to name", False, DID, issuer=issuer)

    mb = keys.ed_multikey
    did_key, value = "did:key:" + mb, "#" + mb
    for name, note, valid, method in (
        ("a did:key issuer named by its key value", "", True, did_key + value),
        ("a did:key issuer named by #key-1", "", True, did_key + "#key-1"),
        ("a did:key issuer with another fragment", "", False, did_key + "#key-9"),
        ("a did:key issuer with no fragment", "", False, did_key),
        (
            "another did:key",
            "",
            False,
            "did:key:z6MkmtWtY63GQVBrpMyRJWEzsnxfsGkemu6CtMDwGTv4RYj2#key-1",
        ),
    ):
        doc = document(len(out) + 1, did_key, did_key)
        add(name, note, valid, doc, (EDDSA, method), (MLDSA, did_key + "#key-2"))

    # The proofs name the issuer exactly, but the issuer is no DID: the full
    # check takes only an issuer that starts with "did:" and has more after it.
    for name, issuer in (
        ("an issuer that is not a DID", "https://proof-set.example"),
        ("did: alone", "did:"),
    ):
        pair(name, "the issuer must be a DID", False, issuer, issuer=issuer)
    return out


def single_cases(keys):
    """One proof, checked with the key of whoever signed. The check answers
    for the signature and the key; the names are the caller's to check."""
    out = []

    def add(name, note, credential, valid=True):
        out.append({"name": name, "note": note, "credential": credential, "valid": valid})

    def signed(doc, method):
        return dict(doc, proof=proof(keys, doc, EDDSA, method))

    own = signed(document(0x81), DID + "#key-1")
    add("the issuer's own proof", "", own)
    endorsed = signed(document(0x82, issuer=OTHER, subject=OTHER), DID + "#key-1")
    add("an endorsement", "someone who is not the issuer signs the issuer's document", endorsed)
    link = {
        "@context": own["@context"],
        "issuer": OTHER,
        "subject": DID,
        "intent": INTENT,
        "validFrom": own["validFrom"],
        "validUntil": own["validUntil"],
    }
    add("a delegation link signed by its receiver", "", signed(link, DID + "#key-1"))
    record = {"@context": own["@context"], "type": "Record", "agreedBy": [DID, OTHER]}
    add("a document with no issuer", "", signed(record, DID + "#key-1"))
    changed = json.loads(json.dumps(endorsed))
    changed["issuer"] = DID
    add(
        "an endorsement whose issuer was changed", "the signature covers the issuer", changed, False
    )
    renamed = json.loads(json.dumps(endorsed))
    renamed["proof"]["verificationMethod"] = OTHER + "#key-1"
    add("an endorsement whose signer was changed", "the signature covers the name", renamed, False)
    return out


def main() -> None:
    keys = Keys()
    vector = {
        "description": (
            "Who a proof speaks for. Every signature here is real, made with these keys over the "
            "document it is attached to; the cases differ in who the credential and its proofs "
            "name. `cases` are proof sets: hand the proof-set check (verify_proof_set and its "
            "bindings) the keys of the suites in `keys`, and the answer is `valid`; `dual` is the "
            "answer of the two-proof check given the Ed25519 and ML-DSA-44 keys. The full check "
            "at `now` with the same keys gives `valid` too. A proof set verifies only when the "
            "credential's issuer is a DID and every proof in it is for assertionMethod and names "
            "a key of that issuer, written the same way. `singleCases` carry one eddsa-jcs-2022 proof for the one-proof "
            "check (verify_proof and its bindings), which answers for the signature and the key "
            "it is given, whoever the issuer is. Written by "
            "test-vectors/proof-set/generate_issuer.py. The Ed25519 and ML-DSA-44 keys are those "
            "of test-vectors/hybrid-eddsa-mldsa44, the SLH-DSA key that of "
            "test-vectors/slhdsa128-jcs-2024."
        ),
        "version": "1.0",
        "now": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "publicKey": keys.ed_multikey,
        "mldsaPublicKey": multikey.encode_mldsa_public(keys.ml_public),
        "slhdsa128PublicKey": multikey.encode_slhdsa128_public(keys.slh_public),
        "cases": set_cases(keys),
        "singleCases": single_cases(keys),
    }
    path = os.path.join(HERE, "issuer.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    print(f"wrote {path}: {len(vector['cases'])} set cases, {len(vector['singleCases'])} single")


if __name__ == "__main__":
    main()
