"""
Make the identity-file vectors (test-vectors/identity-file/vector.json) from
the Python reference.

    PYTHONPATH=. python test-vectors/identity-file/generate.py            # write it
    PYTHONPATH=. python test-vectors/identity-file/generate.py --check    # is it up to date?
    PYTHONPATH=. python test-vectors/identity-file/generate.py --new-keys # new saved files too

The saved files the cases start from are kept in the vector (``bases``), so a
run makes no new keys unless ``--new-keys`` says so. The 175 changes of
packages/sdk-ts/tests/fixtures/keystore/tamper-cases.json are made again here
to the same files, and new ones are added for the SLH-DSA key, a file that
names another DID, a passphrase outside ASCII, and the size limits.

README.md says what each member is. ``open_file``, ``file_name``,
``read_key_file``, ``write_key_file`` and ``opens_to`` below are also what
tests/test_identity_vectors.py runs.
"""

import base64
import copy
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = HERE / "vector.json"
FIXTURES = ROOT / "packages" / "sdk-ts" / "tests" / "fixtures" / "keystore"
GO_FIXTURES = ROOT / "go-sidecar" / "cmd" / "vouch-sidecar" / "testdata"

PASSPHRASE = "python fixture passphrase"
#: A passphrase outside ASCII. It is used as its UTF-8 bytes, as written.
WIDE_PASSPHRASE = "pässwörd ☃ 🔑"
TS_PASSPHRASE = "typescript fixture passphrase"
GO_PASSPHRASE = "correct horse battery staple"
LEGACY_PASSPHRASE = "legacy test passphrase"
DID = "did:web:python.example"
SLH_DID = "did:web:slh.python.example"
BOTH_DID = "did:web:both.python.example"

#: The words for a file that names another DID than the one asked for. The
#: check comes right after the file is read as JSON, as in fix/sidecar-client.
OTHER_DID = "the keystore file for {did} names a different identity"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _load_script(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tamper() -> Any:
    """The script that made the TypeScript keystore's tamper cases."""
    return _load_script(FIXTURES / "make_python_fixtures.py", "vectors_keystore_fixtures")


# ---------------------------------------------------------------------------
# The reference
# ---------------------------------------------------------------------------


def keys_of(pair: Any) -> Dict[str, Any]:
    """A KeyPair in the core's form K: every binary value in standard base64,
    and a member left out when there is nothing in it."""
    from vouch.keys import _load_json_text, _strict_b64url

    seed = _strict_b64url(_load_json_text(pair.private_key_jwk)["d"])
    x = _load_json_text(pair.public_key_jwk)["x"]
    out: Dict[str, Any] = {
        "did": pair.did,
        "ed25519Seed": _b64(seed),
        "ed25519PublicKey": _b64(_strict_b64url(x)),
    }
    ml = pair.mldsa44_keypair()
    if ml is not None:
        out["mldsa44SecretKey"] = _b64(ml[1])
        out["mldsa44PublicKey"] = _b64(ml[0])
    slh = pair.slhdsa128_keypair()
    if slh is not None:
        out["slhdsa128SecretKey"] = _b64(slh[1])
        out["slhdsa128PublicKey"] = _b64(slh[0])
    if pair.other_keys:
        out["other"] = copy.deepcopy(pair.other_keys)
    return out


def pair_of(keys: Dict[str, Any]) -> Any:
    """The KeyPair for a K."""
    from vouch.crypto import multikey
    from vouch.keys import (
        MLDSA44,
        MLDSA44_KEY_ID,
        SLHDSA128,
        SLHDSA128_KEY_ID,
        KeyPair,
        StoredKey,
        _ed25519_jwk_pair,
    )

    private_jwk, public_jwk = _ed25519_jwk_pair(base64.b64decode(keys["ed25519Seed"]))
    rows = []
    if "mldsa44SecretKey" in keys:
        rows.append(
            StoredKey(
                id=MLDSA44_KEY_ID,
                alg=MLDSA44,
                public_key=multikey.encode_mldsa44_public(
                    base64.b64decode(keys["mldsa44PublicKey"])
                ),
                private_key=base64.b64decode(keys["mldsa44SecretKey"]),
            )
        )
    if "slhdsa128SecretKey" in keys:
        rows.append(
            StoredKey(
                id=SLHDSA128_KEY_ID,
                alg=SLHDSA128,
                public_key=multikey.encode_slhdsa128_public(
                    base64.b64decode(keys["slhdsa128PublicKey"])
                ),
                private_key=base64.b64decode(keys["slhdsa128SecretKey"]),
            )
        )
    return KeyPair(
        private_key_jwk=private_jwk,
        public_key_jwk=public_jwk,
        did=keys["did"],
        additional_keys=rows,
        other_keys=copy.deepcopy(keys.get("other", [])),
    )


#: The kind of each problem a saved file can have.
KINDS = {
    "IdentityLockedError": "locked",
    "WrongPasswordError": "password",
    "IdentityDamagedError": "damaged",
}


def open_file(
    raw: bytes, did: str, passphrase: Optional[str], check_did: bool = True
) -> Dict[str, Any]:
    """What ``KeyManager.load_identity`` says of a saved file with these
    bytes, asked for ``did``: ``{"keys", "locked"}`` or ``{"problem"}``. A
    file that names another DID is refused right after it is read as JSON,
    as on fix/sidecar-client (``check_did``)."""
    from vouch.keys import (
        IdentityError,
        KeyManager,
        _identity_from_data,
        _is_locked_data,
    )

    with tempfile.TemporaryDirectory() as folder:
        km = KeyManager(folder)
        path = km._get_filename(did)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        try:
            data = km._read_file(did)
            if check_did and "id" in data and data["id"] != did:
                raise IdentityError(OTHER_DID.format(did=did))
            pair = _identity_from_data(data, did, passphrase)
            locked = _is_locked_data(data)
        except IdentityError as e:
            kind = KINDS.get(type(e).__name__, "other")
            if kind == "other" and str(e) != OTHER_DID.format(did=did):
                raise AssertionError(f"an unexpected refusal: {e}") from None
            return {"problem": {"kind": kind, "text": str(e)}}
    return {"keys": keys_of(pair), "locked": locked}


def file_name(did: str) -> Dict[str, Any]:
    """The name of the saved file for ``did``, or the refusal."""
    from vouch.keys import KeyManager

    with tempfile.TemporaryDirectory() as folder:
        try:
            return {"name": os.path.basename(KeyManager(folder)._path_named_for(did))}
        except ValueError as e:
            return {"errorStarts": str(e).split(":")[0]}


def read_key_file(text: str) -> Dict[str, Any]:
    from vouch.keys import keyfile

    try:
        return {"keys": keys_of(keyfile.to_key_pair(keyfile.loads(text)))}
    except keyfile.KeyFileError as e:
        return {"error": str(e)}


def write_key_file(keys: Dict[str, Any]) -> Dict[str, Any]:
    from vouch.keys import keyfile

    try:
        return {"text": keyfile.dumps(keyfile.from_key_pair(pair_of(keys)))}
    except keyfile.KeyFileError as e:
        return {"error": str(e)}


def opens_to(text: str, passphrase: str, did: str) -> Dict[str, Any]:
    """What a sealed file opens to in Python."""
    return open_file(text.encode("utf-8"), did, passphrase)


# ---------------------------------------------------------------------------
# The saved files the cases start from
# ---------------------------------------------------------------------------


def _saved(pair: Any, passphrase: Optional[str]) -> str:
    from vouch.keys import KeyManager, quiet_plaintext_log

    with tempfile.TemporaryDirectory() as folder:
        km = KeyManager(folder)
        with quiet_plaintext_log():
            km.save_identity(pair, passphrase)
        return Path(km._get_filename(pair.did)).read_text(encoding="utf-8")


def new_bases() -> Dict[str, Dict[str, Any]]:
    """Saved files with new keys, for the SLH-DSA cases."""
    from vouch.keys import generate_identity, new_slhdsa128_key

    slh = generate_identity("slh.python.example")
    slh.additional_keys.append(new_slhdsa128_key())
    both = generate_identity("both.python.example", post_quantum=True)
    both.additional_keys.append(new_slhdsa128_key())
    return {
        "unlocked-slh": {"text": _saved(slh, None), "did": SLH_DID, "passphrase": None},
        "locked-slh": {
            "text": _saved(slh, WIDE_PASSPHRASE),
            "did": SLH_DID,
            "passphrase": WIDE_PASSPHRASE,
        },
        "unlocked-both": {"text": _saved(both, None), "did": BOTH_DID, "passphrase": None},
        "locked-both": {
            "text": _saved(both, PASSPHRASE),
            "did": BOTH_DID,
            "passphrase": PASSPHRASE,
        },
        "other-slh-public": {"text": new_slhdsa128_key().public_key, "did": None},
    }


def fixed_bases() -> Dict[str, Dict[str, Any]]:
    """The files other languages saved, and Python's own of the TypeScript
    tests, as they are committed."""
    unicode_did = json.loads((FIXTURES / "python-identity.json").read_text())["unicode"]["did"]
    ts = json.loads((FIXTURES / "ts-identity.json").read_text())
    go = json.loads((GO_FIXTURES / "locked-expected.json").read_text())
    legacy = json.loads((FIXTURES / "legacy-ts-identity.json").read_text())

    def read(folder: Path, name: str) -> str:
        return (folder / name).read_text(encoding="utf-8")

    return {
        "unlocked": {"text": read(FIXTURES, "python-unlocked.json"), "did": DID},
        "locked": {
            "text": read(FIXTURES, "python-locked.json"),
            "did": DID,
            "passphrase": PASSPHRASE,
        },
        "locked-unicode": {
            "text": read(FIXTURES, "python-locked-unicode.json"),
            "did": unicode_did,
            "passphrase": PASSPHRASE,
        },
        "ts-unlocked": {"text": read(FIXTURES, "ts-unlocked.json"), "did": ts["main"]["did"]},
        "ts-locked": {
            "text": read(FIXTURES, "ts-locked.json"),
            "did": ts["main"]["did"],
            "passphrase": TS_PASSPHRASE,
        },
        "ts-locked-unicode": {
            "text": read(FIXTURES, "ts-locked-unicode.json"),
            "did": ts["unicode"]["did"],
            "passphrase": TS_PASSPHRASE,
        },
        "legacy-ts-locked": {
            "text": read(FIXTURES, "legacy-ts-locked.json"),
            "did": legacy["did"],
            "passphrase": LEGACY_PASSPHRASE,
        },
        "legacy-ts-unlocked": {
            "text": read(FIXTURES, "legacy-ts-unlocked.json"),
            "did": legacy["did"],
        },
        **{
            f"go-{name[:-5]}": {
                "text": read(GO_FIXTURES, name),
                "did": go[name]["did"] if name in go else go["locked-identity.json"]["did"],
                "passphrase": GO_PASSPHRASE,
            }
            for name in (
                "locked-identity.json",
                "locked-identity-unicode.json",
                "locked-identity-retired-code.json",
            )
        },
    }


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


def splice(base: str, changed: Any) -> Dict[str, Any]:
    """The change from ``base`` to ``changed``, as one cut and one insert at
    a byte offset of the base. Bytes that are not UTF-8 are given whole."""
    if isinstance(changed, bytes):
        try:
            changed = changed.decode("utf-8")
        except UnicodeDecodeError:
            return {"b64": _b64(changed)}
    old, new = base.encode("utf-8"), changed.encode("utf-8")
    start = 0
    while start < min(len(old), len(new)) and old[start] == new[start]:
        start += 1
    end = 0
    while end < min(len(old), len(new)) - start and old[-1 - end] == new[-1 - end]:
        end += 1
    put = new[start : len(new) - end]
    try:
        text = put.decode("utf-8")
    except UnicodeDecodeError:
        return {"b64": _b64(new)}
    return {"at": start, "cut": len(old) - start - end, "put": text}


def file_bytes(bases: Dict[str, Any], file: Dict[str, Any]) -> bytes:
    """The bytes of a case's file (README.md, "file")."""
    if "b64" in file:
        return base64.b64decode(file["b64"])
    base = bases[file["base"]]["text"].encode("utf-8")
    if "at" not in file:
        return base
    put = file["put"].encode("utf-8") * file.get("putTimes", 1)
    return base[: file["at"]] + put + base[file["at"] + file["cut"] :]


def _changed(tamper: Any, base: str, ops: List[Any]) -> Any:
    return tamper.apply_ops(json.loads(base), copy.deepcopy(ops))


def slh_ops(other_slh: str) -> List[Tuple[str, List[Any]]]:
    """Changes to a file that holds an Ed25519 and an SLH-DSA key (its row is
    the first one)."""
    k0 = ["keys", 0]
    return [
        ("unchanged", []),
        ("id #key-2", [["set", k0 + ["id"], "#key-2"]]),
        ("id #key-9", [["set", k0 + ["id"], "#key-9"]]),
        ("alg ML-DSA-44", [["set", k0 + ["alg"], "ML-DSA-44"]]),
        ("alg of an older name, kept as an unknown key", [["set", k0 + ["alg"], "SLH-DSA-128s"]]),
        ("two SLH-DSA rows", [["append_copy", ["keys"], 0]]),
        ("public key swapped", [["set", k0 + ["public_key"], other_slh]]),
        ("public key not a Multikey", [["set", k0 + ["public_key"], "abc"]]),
        (
            "public key an Ed25519 Multikey",
            [["set", k0 + ["public_key"], "z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"]],
        ),
    ]


def slh_unlocked_ops() -> List[Tuple[str, List[Any]]]:
    k0 = ["keys", 0]
    return [
        ("private key bit flipped", [["flip_byte", k0 + ["private_key"], 0]]),
        # The secret key is SK.seed, SK.prf, PK.seed and PK.root, 16 bytes
        # each. Only SK.prf does not make the public key.
        ("SK.seed flipped, digest fixed", [["flip_byte", k0 + ["private_key"], 3], ["fix_digest"]]),
        ("SK.prf flipped, digest fixed", [["flip_byte", k0 + ["private_key"], 20], ["fix_digest"]]),
        (
            "PK.seed flipped, digest fixed",
            [["flip_byte", k0 + ["private_key"], 40], ["fix_digest"]],
        ),
        (
            "PK.root flipped, digest fixed",
            [["flip_byte", k0 + ["private_key"], 60], ["fix_digest"]],
        ),
        (
            "private key short, digest fixed",
            [["drop_bytes", k0 + ["private_key"], 1], ["fix_digest"]],
        ),
        ("digest removed", [["delete", k0 + ["private_key_sha256"]]]),
        ("cipher added", [["set", k0 + ["cipher"], {"nonce": "AAAA", "ciphertext": "AAAA"}]]),
    ]


def slh_locked_ops() -> List[Tuple[str, List[Any]]]:
    k0 = ["keys", 0]
    return [
        ("row ciphertext bit flipped", [["flip_byte", k0 + ["cipher", "ciphertext"], 10]]),
        ("row nonce changed", [["set", k0 + ["cipher", "nonce"], _b64(b"\x01" * 12)]]),
        ("row plaintext key added", [["set", k0 + ["private_key"], _b64(b"\x00" * 64)]]),
        ("row cipher removed", [["delete", k0 + ["cipher"]]]),
    ]


def build_open_cases(bases: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[str]]:
    tamper = _tamper()
    cases: List[Dict[str, Any]] = []
    waiting: List[str] = []

    def add(
        name: str,
        base: str,
        passphrase: Any = "base",
        did: Optional[str] = None,
        file: Optional[Dict[str, Any]] = None,
    ) -> None:
        given = bases[base]
        file = file if file is not None else {"base": base}
        if "b64" not in file:
            file = dict(file, base=base)
        case = {
            "name": name,
            "file": file,
            "did": did or given["did"],
            "passphrase": given.get("passphrase") if passphrase == "base" else passphrase,
        }
        raw = file_bytes(bases, file)
        case["expect"] = open_file(raw, case["did"], case["passphrase"])
        if open_file(raw, case["did"], case["passphrase"], check_did=False) != case["expect"]:
            waiting.append(name)
        cases.append(case)

    # The 175 changes the TypeScript keystore is tested with, to the same files.
    for old in json.loads((FIXTURES / "tamper-cases.json").read_text()):
        base = bases[old["base"]]["text"]
        add(
            old["name"],
            old["base"],
            old["password"],
            file=splice(base, _changed(tamper, base, old["ops"])),
        )

    # The SLH-DSA key.
    other_slh = bases["other-slh-public"]["text"]
    for base, extra in (("unlocked-slh", slh_unlocked_ops()), ("locked-slh", slh_locked_ops())):
        text = bases[base]["text"]
        for name, ops in slh_ops(other_slh) + extra:
            add(f"{base}: {name}", base, file=splice(text, _changed(tamper, text, ops)))
    add("locked-slh: no passphrase", "locked-slh", None)
    add(
        "locked-slh: the passphrase in another Unicode form",
        "locked-slh",
        "pa\u0308sswo\u0308rd ☃ 🔑",
    )
    add("locked-slh: the passphrase in another letter case", "locked-slh", WIDE_PASSPHRASE.upper())
    for base in ("unlocked-both", "locked-both"):
        text = bases[base]["text"]
        for name, ops in (
            ("unchanged", []),
            (
                "rows in the other order",
                [["insert", ["keys"], 0, json.loads(text)["keys"][1]], ["delete", ["keys", 2]]],
            ),
            ("two SLH-DSA rows", [["append_copy", ["keys"], 1]]),
            ("SLH-DSA row removed", [["delete", ["keys", 1]]]),
            ("ML-DSA-44 row removed", [["delete", ["keys", 0]]]),
        ):
            add(f"{base}: {name}", base, file=splice(text, _changed(tamper, text, ops)))

    # A file that names another DID than the one asked for.
    for base in ("unlocked", "locked", "locked-slh"):
        add(f"{base}: asked for another DID", base, did="did:web:other.example")
        add(
            f"{base}: asked for another DID, no passphrase", base, None, did="did:web:other.example"
        )
    add("unlocked: asked for the DID in capitals", "unlocked", did=DID.upper())
    add("unlocked: asked for the DID with a slash at its end", "unlocked", did=DID + "/")
    text = bases["unlocked"]["text"]
    for name, value in (("a number", 5), ("null", None), ("another DID", "did:web:evil.example")):
        add(
            f"unlocked: its id is {name}",
            "unlocked",
            file=splice(text, _changed(tamper, text, [["set", ["id"], value]])),
        )

    # Passphrases.
    add("unlocked: an empty passphrase counts as none", "unlocked", "")
    add("locked: an empty passphrase counts as none", "locked", "")
    add("locked: the passphrase with a space at its end", "locked", PASSPHRASE + " ")

    # Size and depth.
    limit = 1 << 20
    for name, size in (("exactly 1 MiB", limit), ("one byte over 1 MiB", limit + 1)):
        fill = size - len(text.encode("utf-8"))
        add(
            f"unlocked: {name}",
            "unlocked",
            file={"at": len(text), "cut": 0, "put": " ", "putTimes": fill},
        )
    at = text.index('"v"')
    for depth in (64, 65):
        add(
            f"unlocked: a member nested {depth} deep",
            "unlocked",
            file={
                "at": at,
                "cut": 0,
                "put": '"deep": ' + "[" * (depth - 1) + "]" * (depth - 1) + ", ",
            },
        )

    # The files other languages saved.
    for base in bases:
        if base.startswith(("ts-", "legacy-ts-", "go-", "locked-unicode")) or base in (
            "unlocked-slh",
            "locked-slh",
        ):
            if not any(case["name"] == f"{base}: unchanged" for case in cases):
                add(f"{base}: unchanged", base)
    return cases, waiting


def build_name_cases() -> List[Dict[str, Any]]:
    dids = [
        "did:web:agent.example",
        "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
        "did:web:agent.example%3A8443",
        "did:web:example.com:users:alice",
        "did:web:a-b",
        "did:web:a:b",
        "did:webvh:QmHash:agent.example",
        "did:web:café.example",
        "did:web:\U0001f600.example",
        "did:web:a b\tc\nd",
        "did:web:a/b\\c",
        "../../etc/passwd",
        ".hidden.",
        "..did:web:x..",
        "not a DID",
        "did:web:" + "a" * 300,
        "...",
        ".",
        "",
        "///",
    ]
    return [{"did": did, "expect": file_name(did)} for did in dids]


def _key_file_texts(keys: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Key files, good and bad, made from one identity's key file."""
    good = write_key_file(keys)["text"]
    data = json.loads(good)
    did = data["id"]

    def changed(change: Any) -> str:
        copy_of = copy.deepcopy(data)
        change(copy_of)
        return json.dumps(copy_of, indent=2) + "\n"

    def method(n: int) -> Any:
        return lambda change: lambda d: change(d["verificationMethod"][n])

    first = method(0)
    out = [
        ("as written", good),
        ("compact", json.dumps(data, separators=(",", ":"))),
        (
            "with an @context",
            changed(lambda d: d.update({"@context": ["https://www.w3.org/ns/cid/v1"]})),
        ),
        ("an unknown member", changed(lambda d: d.update({"note": 1}))),
        ("no id", changed(lambda d: d.pop("id"))),
        ("an id that is not a DID", changed(lambda d: d.update({"id": "agent.example"}))),
        ("no verificationMethod", changed(lambda d: d.pop("verificationMethod"))),
        ("an empty verificationMethod", changed(lambda d: d.update({"verificationMethod": []}))),
        ("verificationMethod an object", changed(lambda d: d.update({"verificationMethod": {}}))),
        ("a method that is a string", changed(lambda d: d["verificationMethod"].insert(0, "x"))),
        (
            "the Ed25519 key twice",
            changed(
                lambda d: d["verificationMethod"].append(copy.deepcopy(d["verificationMethod"][0]))
            ),
        ),
        ("no Ed25519 key", changed(lambda d: d["verificationMethod"].pop(0))),
        ("the Ed25519 key in #key-2", changed(first(lambda m: m.update({"id": f"{did}#key-2"})))),
        ("a type other than Multikey", changed(first(lambda m: m.update({"type": "JsonWebKey"})))),
        (
            "another controller",
            changed(first(lambda m: m.update({"controller": "did:web:evil.example"}))),
        ),
        ("an unknown member in a method", changed(first(lambda m: m.update({"x": 1})))),
        (
            "the Ed25519 public key of another key",
            changed(
                first(
                    lambda m: m.update(
                        {"publicKeyMultibase": "z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"}
                    )
                )
            ),
        ),
        (
            "the Ed25519 secret key cut short",
            changed(
                first(lambda m: m.update({"secretKeyMultibase": m["secretKeyMultibase"][:-2]}))
            ),
        ),
        (
            "the Ed25519 secret key not multibase",
            changed(first(lambda m: m.update({"secretKeyMultibase": "abc"}))),
        ),
        ("an older key file: a JWK", json.dumps({"kty": "OKP", "crv": "Ed25519", "d": "AAAA"})),
        ("an identity file", json.dumps({"id": did, "public_key": "{}", "private_key": "{}"})),
        ("not JSON", "{"),
        ("a list", "[]"),
        ("a repeated member", good.replace('"id"', '"id": "x",\n  "id"', 1)),
        ("NaN", '{"id": NaN}'),
        ("nested 65 deep", '{"id": ' + "[" * 65 + "]" * 65 + "}"),
    ]
    if len(data["verificationMethod"]) > 1:
        second = method(1)
        out += [
            (
                "the second key in #key-3",
                changed(second(lambda m: m.update({"id": f"{did}#key-3"}))),
            ),
            (
                "the second public key swapped",
                changed(
                    second(
                        lambda m: m.update(
                            {
                                "publicKeyMultibase": data["verificationMethod"][0][
                                    "publicKeyMultibase"
                                ]
                            }
                        )
                    )
                ),
            ),
            (
                "the second key twice",
                changed(
                    lambda d: d["verificationMethod"].append(
                        copy.deepcopy(d["verificationMethod"][1])
                    )
                ),
            ),
        ]
    if len(data["verificationMethod"]) > 2:
        third = method(2)
        out += [
            (
                "the SLH-DSA key in #key-2",
                changed(third(lambda m: m.update({"id": f"{did}#key-2"}))),
            ),
            (
                "the SLH-DSA public key of another key",
                changed(
                    third(
                        lambda m: m.update(
                            {
                                "publicKeyMultibase": data["verificationMethod"][2][
                                    "publicKeyMultibase"
                                ][:-4]
                                + "AAAA"
                            }
                        )
                    )
                ),
            ),
            (
                "the SLH-DSA key twice",
                changed(
                    lambda d: d["verificationMethod"].append(
                        copy.deepcopy(d["verificationMethod"][2])
                    )
                ),
            ),
        ]
    return out


def build_key_file_cases(identities: Dict[str, Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    reads, writes = [], []
    for name, keys in identities.items():
        writes.append({"name": name, "keys": keys, "expect": write_key_file(keys)})
    for name in ("ed25519 only", "all three keys"):
        for what, text in _key_file_texts(identities[name]):
            reads.append({"name": f"{name}: {what}", "text": text, "expect": read_key_file(text)})
    for name in ("ML-DSA-44 too", "SLH-DSA too"):
        text = write_key_file(identities[name])["text"]
        reads.append({"name": f"{name}: as written", "text": text, "expect": read_key_file(text)})
    bad = dict(identities["ed25519 only"], did="agent.example")
    writes.append({"name": "a DID that is not one", "keys": bad, "expect": write_key_file(bad)})
    return {"readKeyFile": reads, "writeKeyFile": writes}


def identities_from(bases: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    both = open_file(bases["unlocked-both"]["text"].encode(), BOTH_DID, None)["keys"]
    slh = open_file(bases["unlocked-slh"]["text"].encode(), SLH_DID, None)["keys"]
    ml = open_file(bases["unlocked"]["text"].encode(), DID, None)["keys"]
    plain = {k: v for k, v in ml.items() if not k.startswith("mldsa44")}
    did_key = dict(
        plain, did="did:key:" + _ed25519_multikey(base64.b64decode(plain["ed25519PublicKey"]))
    )
    return {
        "ed25519 only": plain,
        "a did:key": did_key,
        "ML-DSA-44 too": ml,
        "SLH-DSA too": slh,
        "all three keys": both,
    }


def _ed25519_multikey(raw: bytes) -> str:
    from vouch.crypto import multikey

    return multikey.encode_ed25519_public(raw)


def build_seal_cases(identities: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Identities to seal, the form of the file, and what it opens to."""
    out = []
    unknown = {"id": "#key-7", "alg": "Future", "x": [1, 2]}
    sets = dict(identities)
    sets["an unknown key kept"] = dict(identities["ML-DSA-44 too"], other=[unknown])
    for name, keys in sets.items():
        for passphrase in (PASSPHRASE, WIDE_PASSPHRASE):
            text = _saved(pair_of(keys), passphrase)
            data = json.loads(text)
            assert opens_to(text, passphrase, keys["did"]) == {"keys": keys, "locked": True}
            out.append(
                {
                    "name": f"{name}, {'a passphrase outside ASCII' if passphrase == WIDE_PASSPHRASE else 'an ASCII passphrase'}",
                    "keys": keys,
                    "passphrase": passphrase,
                    "expect": {"form": form_of(data), "opens": {"keys": keys, "locked": True}},
                }
            )
    for passphrase in (None, ""):
        out.append(
            {
                "name": f"no passphrase ({json.dumps(passphrase)})",
                "keys": identities["ed25519 only"],
                "passphrase": passphrase,
                "expect": {"refused": True},
            }
        )
    return out


#: The members of a sealed file that are made new each time.
RANDOM = (("kdf", "params", "salt"), ("cipher", "nonce"), ("cipher", "ciphertext"))


def form_of(data: Dict[str, Any]) -> Dict[str, Any]:
    """A sealed file with what is made new each time set to null."""
    out = copy.deepcopy(data)
    for path in RANDOM:
        holder = out
        for step in path[:-1]:
            holder = holder[step]
        holder[path[-1]] = None
    for row in out.get("keys", []):
        if "cipher" in row and row.get("alg") in ("ML-DSA-44", "SLH-DSA-SHA2-128s"):
            row["cipher"]["nonce"] = None
            row["cipher"]["ciphertext"] = None
    return out


def build_bindings() -> List[Dict[str, Any]]:
    """What a sealed key row is bound to, as bytes (hex)."""
    from vouch.keys import _row_binding

    given = [
        ("did:web:a.example", "#key-2", "ML-DSA-44", "z123"),
        ("did:web:café.example:\U0001f600", "#key-2", "ML-DSA-44", 'z<>&/\\"\n\t\x01\x7f'),
        ("did:web:a.example", "#key-3", "SLH-DSA-SHA2-128s", "u" + "A" * 43),
        ("did:web:\u2028\u2029", "#key-3", "SLH-DSA-SHA2-128s", "u\ufeff"),
    ]
    return [{"in": list(one), "hex": _row_binding(*one).hex()} for one in given]


def build(new_keys: bool) -> Dict[str, Any]:
    old = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else None
    bases = fixed_bases()
    if new_keys or old is None:
        bases.update(new_bases())
    else:
        bases.update({k: v for k, v in old["bases"].items() if k not in bases})
    identities = identities_from(bases)
    opened, waiting = build_open_cases(bases)
    return {
        "description": (
            "Saved identities and key files, as the Python reference opens, reads, writes and "
            "seals them. README.md says what each member is."
        ),
        "version": "1.0",
        "bases": bases,
        "waiting": {
            "cases": waiting,
            "why": (
                "Here the vector refuses a file whose id is not the DID asked for, as "
                "fix/sidecar-client does. Python's KeyManager.load_identity gives another answer "
                "today. Take a case out of this list once it gives the vector's answer."
            ),
        },
        "openFile": opened,
        "fileName": build_name_cases(),
        **build_key_file_cases(identities),
        "sealFile": build_seal_cases(identities),
        "bindings": build_bindings(),
        "scryptSettings": {"n": 16384, "r": 8, "p": 1, "saltBytes": 16, "nonceBytes": 12},
    }


def main() -> None:
    os.environ.pop("VOUCH_KEY_PASSPHRASE", None)
    made = build("--new-keys" in sys.argv)
    text = json.dumps(made, indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{OUT} is out of date: run this script without --check")
        print(f"{OUT}: up to date")
        return
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}: {len(made['openFile'])} files opened")


if __name__ == "__main__":
    main()
