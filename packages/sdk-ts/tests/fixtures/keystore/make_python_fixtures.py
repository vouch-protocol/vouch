"""Write the keystore interop fixtures with the Python reference keystore.

Run from the repository root:

    PYTHONPATH=. python3 packages/sdk-ts/tests/fixtures/keystore/make_python_fixtures.py

It writes, next to this file:

  python-unlocked.json  one identity saved without a passphrase by KeyManager,
                        with its ML-DSA-44 key in the "#key-2" row
  python-locked.json    the same identity saved with PASSPHRASE
  python-locked-unicode.json
                        a second locked identity whose DID holds characters
                        outside ASCII, so its row binding is escaped JSON
  python-identity.json  the values a reader must get back from these files
  tamper-cases.json     changes to those files, and what KeyManager.load_identity
                        says about each one (the TypeScript keystore must say
                        the same)

The tamper cases are re-run against the committed identity files on every run,
so the expected outcomes can be refreshed without making new keys: pass
--cases-only.
"""

import base64
import copy
import hashlib
import json
import os
import sys
import tempfile

from vouch.crypto import multikey
from vouch.keys import KeyManager, generate_identity, new_post_quantum_key

HERE = os.path.dirname(os.path.abspath(__file__))
DID = "did:web:python.example"
# Outside ASCII: an accented letter, a character above U+FFFF, a line
# separator, and DEL.
UNICODE_DID = "did:web:café.example:\U0001f600: :\x7f"
PASSPHRASE = "python fixture passphrase"
WRONG = "not the passphrase"


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _summary(keys):
    pq = keys.additional_keys[0]
    private_jwk = json.loads(keys.private_key_jwk)
    seed = base64.urlsafe_b64decode(private_jwk["d"] + "==")
    return {
        "did": keys.did,
        "private_key_jwk": keys.private_key_jwk,
        "public_key_jwk": keys.public_key_jwk,
        "ed25519_seed_hex": seed.hex(),
        "mldsa44_public_key": pq.public_key,
        "mldsa44_private_key_sha256": hashlib.sha256(pq.private_key).hexdigest(),
    }


def _save(keys, password, name):
    with tempfile.TemporaryDirectory() as tmp:
        km = KeyManager(tmp)
        km.save_identity(keys, password)
        with open(km._get_filename(keys.did)) as src, open(os.path.join(HERE, name), "w") as dst:
            dst.write(src.read())


def write_identity_files():
    keys = generate_identity("python.example", post_quantum=True)
    _save(keys, None, "python-unlocked.json")
    _save(keys, PASSPHRASE, "python-locked.json")
    unicode_keys = generate_identity("unused.example", post_quantum=True)
    unicode_keys.did = UNICODE_DID
    _save(unicode_keys, PASSPHRASE, "python-locked-unicode.json")
    with open(os.path.join(HERE, "python-identity.json"), "w") as f:
        json.dump(
            {"passphrase": PASSPHRASE, "main": _summary(keys), "unicode": _summary(unicode_keys)},
            f,
            indent=2,
        )
        f.write("\n")


# ---------------------------------------------------------------------------
# Changes to a file, as data, so the TypeScript test applies the same ones
# ---------------------------------------------------------------------------


def _walk(data, path):
    for step in path[:-1]:
        data = data[step]
    return data, path[-1]


_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _non_canonical(text):
    """The same bytes in base64, written with a non-zero bit in the padding position."""
    data = text.rstrip("=")
    if data == text:
        raise ValueError("pick base64 that ends in padding")
    changed = data[:-1] + _ALPHABET[_ALPHABET.index(data[-1]) + 1] + text[len(data) :]
    assert base64.b64decode(changed) == base64.b64decode(text) and changed != text
    return changed


def apply_ops(data, ops):
    """Apply the changes in ``ops`` to a parsed file. Returns the new file
    content: text, or bytes for the "raw_b64" change."""
    prefix = ""
    replacements = []
    for op in ops:
        kind = op[0]
        if kind == "raw":
            return op[1]
        if kind == "raw_b64":
            return base64.b64decode(op[1])
        if kind == "prefix":
            prefix = op[1]
        elif kind == "text_replace":
            replacements.append((op[1], op[2]))
        elif kind == "non_canonical":
            parent, last = _walk(data, op[1])
            parent[last] = _non_canonical(parent[last])
        elif kind in ("jwk_append", "jwk_nudge"):
            # Change the text of one member of a JWK held as a JSON string:
            # add text after it, or move its last character one place along
            # the base64url alphabet (the same bytes, written another way).
            parent, last = _walk(data, op[1])
            jwk_data = json.loads(parent[last])
            member = jwk_data[op[2]]
            if kind == "jwk_append":
                jwk_data[op[2]] = member + op[3]
            else:
                url = _ALPHABET.replace("+", "-").replace("/", "_")
                jwk_data[op[2]] = member[:-1] + url[url.index(member[-1]) + 1]
            parent[last] = json.dumps(jwk_data, separators=(",", ":"))
        elif kind == "set_jwk":
            # Change one member of a JWK held as a JSON string.
            parent, last = _walk(data, op[1])
            jwk_data = json.loads(parent[last])
            if len(op) > 3:
                jwk_data[op[2]] = op[3]
            else:
                del jwk_data[op[2]]
            parent[last] = json.dumps(jwk_data, separators=(",", ":"))
        elif kind == "set":
            parent, last = _walk(data, op[1])
            parent[last] = copy.deepcopy(op[2])
        elif kind == "delete":
            parent, last = _walk(data, op[1])
            del parent[last]
        elif kind == "append_copy":
            parent, last = _walk(data, op[1])
            parent[last].append(copy.deepcopy(parent[last][op[2]]))
        elif kind == "insert":
            parent, last = _walk(data, op[1])
            parent[last].insert(op[2], copy.deepcopy(op[3]))
        elif kind == "flip_byte":
            parent, last = _walk(data, op[1])
            raw = bytearray(base64.b64decode(parent[last]))
            raw[op[2]] ^= 0x01
            parent[last] = _b64(bytes(raw))
        elif kind == "drop_bytes":
            parent, last = _walk(data, op[1])
            parent[last] = _b64(base64.b64decode(parent[last])[: -op[2]])
        elif kind == "chop":
            parent, last = _walk(data, op[1])
            parent[last] = parent[last][: -op[2]]
        elif kind == "insert_text":
            parent, last = _walk(data, op[1])
            text = parent[last]
            parent[last] = text[: op[2]] + op[3] + text[op[2] :]
        elif kind == "upper":
            parent, last = _walk(data, op[1])
            parent[last] = parent[last].upper()
        elif kind == "fix_digest":
            row = data["keys"][0]
            row["private_key_sha256"] = hashlib.sha256(
                base64.b64decode(row["private_key"])
            ).hexdigest()
        else:
            raise ValueError(f"unknown op {kind}")
    text = json.dumps(data, indent=2)
    for old, new in replacements:
        assert old in text, old
        text = text.replace(old, new, 1)
    return prefix + text


def _other_mldsa_public():
    return new_post_quantum_key().public_key


def cases():
    other_pq = _other_mldsa_public()
    ed_multikey = multikey.encode_ed25519_public(bytes(range(32)))
    with open(os.path.join(HERE, "python-unlocked.json")) as f:
        pq_public = json.load(f)["keys"][0]["public_key"]
    short_pq = "z" + multikey._b58encode(b"\x87\x24" + multikey.decode(pq_public)[1][:-1])

    k0 = ["keys", 0]
    unlocked = [
        ("unchanged", []),
        (
            "unknown row first",
            [
                [
                    "insert",
                    ["keys"],
                    0,
                    {
                        "id": "#key-3",
                        "alg": "SLH-DSA-128s",
                        "public_key": "z",
                        "private_key": "AA==",
                    },
                ]
            ],
        ),
        (
            "unknown row last",
            [["insert", ["keys"], 1, {"id": "#key-7", "alg": "Future", "x": [1, 2]}]],
        ),
        ("keys removed", [["delete", ["keys"]]]),
        ("keys null", [["set", ["keys"], None]]),
        ("keys a string", [["set", ["keys"], "not a list"]]),
        ("keys an object", [["set", ["keys"], {"0": {}}]]),
        ("keys with a string row", [["set", ["keys"], ["not an object"]]]),
        ("keys with a list row", [["set", ["keys"], [[]]]]),
        ("keys emptied", [["set", ["keys"], []]]),
        ("version one without keys", [["delete", ["keys"]], ["set", ["v"], 1]]),
        ("no version and no keys", [["delete", ["keys"]], ["delete", ["v"]]]),
        ("version true without keys", [["delete", ["keys"]], ["set", ["v"], True]]),
        ("version text without keys", [["delete", ["keys"]], ["set", ["v"], "1"]]),
        ("version null without keys", [["delete", ["keys"]], ["set", ["v"], None]]),
        ("version two without keys", [["delete", ["keys"]], ["set", ["v"], 2]]),
        ("alg ML-DSA-65", [["set", k0 + ["alg"], "ML-DSA-65"]]),
        ("alg lower case", [["set", k0 + ["alg"], "ml-dsa-44"]]),
        ("alg removed", [["delete", k0 + ["alg"]]]),
        ("alg a number", [["set", k0 + ["alg"], 44]]),
        ("alg one byte longer", [["set", k0 + ["alg"], "ML-DSA-44x"]]),
        ("id #key-9", [["set", k0 + ["id"], "#key-9"]]),
        ("id removed", [["delete", k0 + ["id"]]]),
        ("public key a number", [["set", k0 + ["public_key"], 7]]),
        ("public key removed", [["delete", k0 + ["public_key"]]]),
        ("two post-quantum rows", [["append_copy", ["keys"], 0]]),
        (
            "cipher added to an unlocked row",
            [["set", k0 + ["cipher"], {"nonce": "AAAA", "ciphertext": "AAAA"}]],
        ),
        ("private key removed", [["delete", k0 + ["private_key"]]]),
        ("private key not base64", [["set", k0 + ["private_key"], "!!!"]]),
        ("private key a number", [["set", k0 + ["private_key"], 7]]),
        ("private key with a line break", [["insert_text", k0 + ["private_key"], 76, "\n"]]),
        ("private key unpadded", [["chop", k0 + ["private_key"], 2]]),
        ("private key with excess padding", [["insert_text", k0 + ["private_key"], 100000, "="]]),
        ("private key bit flipped", [["flip_byte", k0 + ["private_key"], 0]]),
        # The secret key is rho (0-31), K (32-63), tr (64-127), s1 (128-511),
        # s2 (512-895) and t0 (896-2559). A change to rho or tr always breaks
        # the key; a change to K never does (it only seeds signing), so both
        # keystores accept it and the check value beside the key is what
        # catches it. Changes to s1, s2 or t0 are left out: whether the probe
        # still verifies can depend on the random part of signing.
        (
            "private key rho flipped, digest fixed",
            [["flip_byte", k0 + ["private_key"], 0], ["fix_digest"]],
        ),
        (
            "private key K flipped, digest fixed",
            [["flip_byte", k0 + ["private_key"], 40], ["fix_digest"]],
        ),
        (
            "private key tr flipped, digest fixed",
            [["flip_byte", k0 + ["private_key"], 100], ["fix_digest"]],
        ),
        (
            "private key short, digest fixed",
            [["drop_bytes", k0 + ["private_key"], 1], ["fix_digest"]],
        ),
        ("digest removed", [["delete", k0 + ["private_key_sha256"]]]),
        ("digest in capitals", [["upper", k0 + ["private_key_sha256"]]]),
        ("digest wrong", [["set", k0 + ["private_key_sha256"], "00" * 32]]),
        ("digest a number", [["set", k0 + ["private_key_sha256"], 7]]),
        ("public key swapped", [["set", k0 + ["public_key"], other_pq]]),
        ("public key an Ed25519 Multikey", [["set", k0 + ["public_key"], ed_multikey]]),
        ("public key one byte short", [["set", k0 + ["public_key"], short_pq]]),
        ("public key not a Multikey", [["set", k0 + ["public_key"], "abc"]]),
        ("public key bad base58", [["set", k0 + ["public_key"], "z0OIl"]]),
        ("public key unknown prefix", [["set", k0 + ["public_key"], "z1111"]]),
        ("top private key removed", [["delete", ["private_key"]]]),
        ("top id removed", [["delete", ["id"]]]),
        ("top public key removed", [["delete", ["public_key"]]]),
        ("encrypted empty text", [["set", ["encrypted"], ""]]),
        ("encrypted zero", [["set", ["encrypted"], 0]]),
        ("encrypted yes", [["set", ["encrypted"], "yes"]]),
        ("not JSON", [["raw", "{not json"]]),
        ("NaN", [["raw", "NaN"]]),
        ("a list", [["raw", "[]"]]),
        ("a string", [["raw", '"text"']]),
        # The strict reader rules shared by every keystore reader.
        ("encrypted null", [["set", ["encrypted"], None]]),
        ("encrypted one", [["set", ["encrypted"], 1]]),
        ("encrypted true as text", [["set", ["encrypted"], "true"]]),
        ("encrypted removed", [["delete", ["encrypted"]]]),
        ("top public key empty", [["set", ["public_key"], ""]]),
        ("top public key an object", [["set", ["public_key"], {"kty": "OKP"}]]),
        ("top public key of another key", [["set_jwk", ["public_key"], "x", "A" * 43]]),
        ("top public key of another curve", [["set_jwk", ["public_key"], "crv", "X25519"]]),
        ("top public key without x", [["set_jwk", ["public_key"], "x"]]),
        ("top public key not JSON", [["set", ["public_key"], "{"]]),
        ("private JWK with another x", [["set_jwk", ["private_key"], "x", "A" * 43]]),
        ("private JWK without x", [["set_jwk", ["private_key"], "x"]]),
        ("private JWK without d", [["set_jwk", ["private_key"], "d"]]),
        ("private JWK with a short d", [["set_jwk", ["private_key"], "d", "AAAA"]]),
        ("private JWK with a number for d", [["set_jwk", ["private_key"], "d", 7]]),
        ("private JWK not JSON", [["set", ["private_key"], "{"]]),
        ("private JWK d with one padding character", [["jwk_append", ["private_key"], "d", "="]]),
        ("private JWK d with two padding characters", [["jwk_append", ["private_key"], "d", "=="]]),
        (
            "private JWK d with three padding characters",
            [["jwk_append", ["private_key"], "d", "==="]],
        ),
        ("private JWK d not canonical", [["jwk_nudge", ["private_key"], "d"]]),
        ("private JWK d in the standard alphabet", [["set_jwk", ["private_key"], "d", "+" * 43]]),
        ("private JWK d with a space", [["jwk_append", ["private_key"], "d", " "]]),
        ("private JWK x padded", [["jwk_append", ["private_key"], "x", "="]]),
        ("top public key x padded", [["jwk_append", ["public_key"], "x", "="]]),
        ("private JWK an object", [["set", ["private_key"], {"kty": "OKP"}]]),
        ("top private key a number", [["set", ["private_key"], 7]]),
        ("private key with non-canonical trailing bits", [["non_canonical", k0 + ["private_key"]]]),
        ("version written as 2.0", [["set", ["v"], 2.0]]),
        ("version one written as 1.0 without keys", [["delete", ["keys"]], ["set", ["v"], 1.0]]),
        ("a lone surrogate in a value", [["set", ["algo"], "Ed\ud80025519"]]),
        ("a lone surrogate in a member name", [["set", ["x\udc00"], 1]]),
        (
            "a lone surrogate in an unknown row",
            [["insert", ["keys"], 1, {"id": "#key-7", "alg": "\ud800"}]],
        ),
        ("a surrogate pair is fine", [["set", ["note"], "\U0001f600"]]),
        ("not UTF-8", [["raw_b64", base64.b64encode(b'{"id": "\xff"}').decode()]]),
        (
            "an encoded surrogate is not UTF-8",
            [["raw_b64", base64.b64encode(b'{"id": "\xed\xa0\x80"}').decode()]],
        ),
        ("a byte order mark", [["prefix", "\ufeff"]]),
        ("Infinity", [["raw", '{"v": Infinity}']]),
        ("a big number", [["set", ["v"], 10**30]]),
        (
            "a repeated member at the top",
            [["text_replace", '"algo": "Ed25519",', '"algo": "Ed25519",\n  "algo": "Ed25519",']],
        ),
        (
            "a repeated member with another value",
            [["text_replace", '"algo": "Ed25519",', '"algo": "X",\n  "algo": "Ed25519",']],
        ),
        (
            "a repeated member in a key row",
            [
                [
                    "text_replace",
                    '"alg": "ML-DSA-44",',
                    '"alg": "ML-DSA-44",\n      "alg": "ML-DSA-44",',
                ]
            ],
        ),
        (
            "a repeated member, then NaN",
            [
                [
                    "text_replace",
                    '"alg": "ML-DSA-44",',
                    '"alg": "ML-DSA-44",\n      "alg": "ML-DSA-44",',
                ],
                ["text_replace", '"v": 2,', '"v": NaN,'],
            ],
        ),
    ]

    locked = [
        ("unchanged", []),
        (
            "unknown row",
            [["insert", ["keys"], 0, {"id": "#key-3", "alg": "SLH-DSA-128s", "public_key": "z"}]],
        ),
        ("keys removed", [["delete", ["keys"]]]),
        ("keys emptied", [["set", ["keys"], []]]),
        ("two post-quantum rows", [["append_copy", ["keys"], 0]]),
        ("main ciphertext bit flipped", [["flip_byte", ["cipher", "ciphertext"], 3]]),
        ("main ciphertext truncated", [["chop", ["cipher", "ciphertext"], 8]]),
        ("main nonce changed", [["set", ["cipher", "nonce"], _b64(b"\x01" * 12)]]),
        ("main nonce eleven bytes", [["set", ["cipher", "nonce"], _b64(b"\x01" * 11)]]),
        ("main nonce with a stray character", [["insert_text", ["cipher", "nonce"], 4, "!"]]),
        ("main nonce with a line break", [["insert_text", ["cipher", "nonce"], 100, "\n"]]),
        ("salt changed", [["set", ["kdf", "params", "salt"], _b64(b"\x02" * 16)]]),
        ("salt with a line break", [["insert_text", ["kdf", "params", "salt"], 100, "\n"]]),
        ("salt a number", [["set", ["kdf", "params", "salt"], 5]]),
        ("scrypt n not a power of two", [["set", ["kdf", "params", "n"], 1000]]),
        ("scrypt n text", [["set", ["kdf", "params", "n"], "16384"]]),
        ("scrypt p two", [["set", ["kdf", "params", "p"], 2]]),
        ("kdf removed", [["delete", ["kdf"]]]),
        ("kdf params removed", [["delete", ["kdf", "params"]]]),
        ("cipher removed", [["delete", ["cipher"]]]),
        ("kdf algo changed", [["set", ["kdf", "algo"], "pbkdf2"]]),
        ("main cipher algo changed", [["set", ["cipher", "algo"], "aes"]]),
        ("row cipher algo changed", [["set", k0 + ["cipher", "algo"], "aes"]]),
        ("row public key swapped", [["set", k0 + ["public_key"], other_pq]]),
        ("row ciphertext zeroed", [["set", k0 + ["cipher", "ciphertext"], _b64(b"\x00" * 2576)]]),
        ("row ciphertext bit flipped", [["flip_byte", k0 + ["cipher", "ciphertext"], 100]]),
        ("row ciphertext truncated", [["chop", k0 + ["cipher", "ciphertext"], 8]]),
        ("row nonce changed", [["set", k0 + ["cipher", "nonce"], _b64(b"\x01" * 12)]]),
        ("row nonce not base64", [["set", k0 + ["cipher", "nonce"], "!!!"]]),
        ("row nonce with a line break", [["insert_text", k0 + ["cipher", "nonce"], 100, "\n"]]),
        ("row nonce eleven bytes", [["set", k0 + ["cipher", "nonce"], _b64(b"\x01" * 11)]]),
        ("row cipher removed", [["delete", k0 + ["cipher"]]]),
        ("row cipher a string", [["set", k0 + ["cipher"], "x"]]),
        ("row plaintext key added", [["set", k0 + ["private_key"], _b64(b"\x00" * 2560)]]),
        ("row digest added", [["set", k0 + ["private_key_sha256"], "00" * 32]]),
        ("row moved to another DID", [["set", ["id"], "did:web:other.example"]]),
        ("top id removed", [["delete", ["id"]]]),
        ("encrypted false", [["set", ["encrypted"], False]]),
        ("encrypted true as text", [["set", ["encrypted"], "true"]]),
        ("top public key removed", [["delete", ["public_key"]]]),
        ("top public key of another key", [["set_jwk", ["public_key"], "x", "A" * 43]]),
        ("salt non-canonical", [["non_canonical", ["kdf", "params", "salt"]]]),
        ("salt unpadded", [["chop", ["kdf", "params", "salt"], 2]]),
        ("salt removed", [["delete", ["kdf", "params", "salt"]]]),
        ("main nonce in URL-safe base64", [["set", ["cipher", "nonce"], "AAAAAAAAAAAAAA-_"]]),
        ("main nonce a number", [["set", ["cipher", "nonce"], 5]]),
        ("main ciphertext non-canonical", [["non_canonical", ["cipher", "ciphertext"]]]),
        (
            "main ciphertext with a line break",
            [["insert_text", ["cipher", "ciphertext"], 20, "\n"]],
        ),
        ("main ciphertext removed", [["delete", ["cipher", "ciphertext"]]]),
        ("cipher a string", [["set", ["cipher"], "x"]]),
        ("kdf a string", [["set", ["kdf"], "x"]]),
        ("kdf params a list", [["set", ["kdf", "params"], [1]]]),
        ("scrypt n zero", [["set", ["kdf", "params", "n"], 0]]),
        ("scrypt n one", [["set", ["kdf", "params", "n"], 1]]),
        ("scrypt n negative", [["set", ["kdf", "params", "n"], -16384]]),
        ("scrypt r zero", [["set", ["kdf", "params", "r"], 0]]),
        ("scrypt p zero", [["set", ["kdf", "params", "p"], 0]]),
        ("scrypt n true", [["set", ["kdf", "params", "n"], True]]),
        ("scrypt n written as a float", [["set", ["kdf", "params", "n"], 16384.0]]),
        ("scrypt n removed", [["delete", ["kdf", "params", "n"]]]),
        ("scrypt n a huge odd number", [["set", ["kdf", "params", "n"], 2**53 + 1]]),
        ("scrypt n a huge power of two", [["set", ["kdf", "params", "n"], 2**60]]),
        ("scrypt memory over the limit", [["set", ["kdf", "params", "n"], 2**20]]),
        ("scrypt memory at the limit", [["set", ["kdf", "params", "n"], 2**18]]),
        ("scrypt work over the limit", [["set", ["kdf", "params", "p"], 2**20]]),
        (
            "scrypt blocks over the limit",
            [
                ["set", ["kdf", "params", "n"], 2],
                ["set", ["kdf", "params", "r"], 2**16],
                ["set", ["kdf", "params", "p"], 128],
            ],
        ),
        (
            "a repeated scrypt setting",
            [["text_replace", '"n": 16384,', '"n": 16384,\n      "n": 16384,']],
        ),
        ("a lone surrogate in the DID", [["set", ["id"], "did:web:x\ud800"]]),
        # The same bytes, spelled another way: decrypting would work, so only the
        # canonical spelling rule refuses it.
        ("row ciphertext non-canonical", [["non_canonical", k0 + ["cipher", "ciphertext"]]]),
    ]

    out = []
    for name, ops in unlocked:
        out.append({"name": "unlocked: " + name, "base": "unlocked", "password": None, "ops": ops})
    out.append(
        {
            "name": "unlocked: passphrase given",
            "base": "unlocked",
            "password": PASSPHRASE,
            "ops": [],
        }
    )
    for name, ops in locked:
        out.append(
            {"name": "locked: " + name, "base": "locked", "password": PASSPHRASE, "ops": ops}
        )
    out.append({"name": "locked: no passphrase", "base": "locked", "password": None, "ops": []})
    out.append({"name": "locked: wrong passphrase", "base": "locked", "password": WRONG, "ops": []})
    out.append(
        {
            "name": "locked: no passphrase, damaged settings",
            "base": "locked",
            "password": None,
            "ops": [["set", ["kdf", "params", "n"], 0]],
        }
    )
    out.append(
        {
            "name": "locked: no passphrase, no public key",
            "base": "locked",
            "password": None,
            "ops": [["delete", ["public_key"]]],
        }
    )
    out.append(
        {
            "name": "locked: encrypted false, no passphrase",
            "base": "locked",
            "password": None,
            "ops": [["set", ["encrypted"], False]],
        }
    )
    return out


def outcome(case):
    with open(os.path.join(HERE, f"python-{case['base']}.json")) as f:
        data = json.load(f)
    text = apply_ops(data, case["ops"])
    with tempfile.TemporaryDirectory() as tmp:
        km = KeyManager(tmp)
        with open(km._get_filename(DID), "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode("utf-8"))
        try:
            keys = km.load_identity(DID, case["password"])
        except Exception as e:  # noqa: BLE001 - every outcome is recorded
            return {"error": type(e).__name__, "message": str(e)}
    pq = keys.key_for("ML-DSA-44")
    return {
        "ok": {
            "did": keys.did,
            "private_key_jwk": keys.private_key_jwk,
            "mldsa44_private_key_sha256": (
                hashlib.sha256(pq.private_key).hexdigest() if pq else None
            ),
            "other_keys": len(keys.other_keys),
        }
    }


def write_cases():
    table = []
    for case in cases():
        case["expect"] = outcome(case)
        table.append(case)
    with open(os.path.join(HERE, "tamper-cases.json"), "w") as f:
        json.dump(table, f, indent=1)
        f.write("\n")
    return table


if __name__ == "__main__":
    if "--cases-only" not in sys.argv:
        write_identity_files()
    for case in write_cases():
        print(f"{case['name']}: {case['expect']}"[:160])
