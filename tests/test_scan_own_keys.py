"""``vouch scan`` finds every key form this SDK writes, and prints none of it.

Every key here is made up for the test.
"""

from __future__ import annotations

import base64
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Tuple

import pytest

# Coverage measuring makes Python code many times slower, so a time limit
# that fits a plain run is stretched when coverage is on. A slow-down that
# grows with the input (minutes, not seconds) still fails.
_SLOW = 20 if ("coverage" in sys.modules or sys.gettrace() is not None) else 1

from vouch import generate_identity
from vouch.crypto import multikey
from vouch.keys import KeyManager, keyfile, new_post_quantum_key, new_slhdsa128_key
from vouch.tools.scan import Kind, Severity, scan_path, scan_text
from vouch.tools.scan.detector import findings_to_json, findings_to_text
from vouch.tools.scan.finders import hide_secrets

ROOT = Path(__file__).resolve().parent.parent


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


#: A made-up key: 32 bytes from a fixed random stream.
SEED = random.Random("a made-up key for vouch scan").getrandbits(256).to_bytes(32, "big")
D = _b64url(SEED)
X = _b64url(random.Random("a made-up public key").getrandbits(256).to_bytes(32, "big"))
MULTIKEY = keyfile.encode_secret("Ed25519", SEED)
MLDSA_SECRET = random.Random("made-up pq").getrandbits(2560 * 8).to_bytes(2560, "big")
SLH_SECRET = random.Random("made-up slh").getrandbits(64 * 8).to_bytes(64, "big")


def _parts(secret: str, size: int = 6):
    return {secret[i : i + size] for i in range(0, max(1, len(secret) - size + 1))}


def _assert_hidden(output: str, *secrets: str) -> None:
    for secret in secrets:
        size = 8 if all(c in "0123456789abcdefABCDEF" for c in secret) else 6
        shown = [part for part in _parts(secret, size) if part in output]
        assert not shown, "a part of the key is in the output"


def _outputs(findings):
    yield findings_to_text(findings)
    yield findings_to_json(findings)
    yield repr(findings)


def _critical(findings):
    return [f for f in findings if f.severity == Severity.CRITICAL]


# --------------------------------------------------------------------
# Nothing of a key is printed
# --------------------------------------------------------------------

LEAKS = {
    "seed": ("export VOUCH_ED25519_SEED=" + SEED.hex(), [SEED.hex()]),
    "short seed name": ("ED25519_SEED=" + SEED.hex(), [SEED.hex()]),
    "quoted seed": ('"ED25519_SEED": "' + SEED.hex() + '"', [SEED.hex()]),
    "jwk": (json.dumps({"kty": "OKP", "crv": "Ed25519", "d": D}), [D]),
    "jwk with x": (json.dumps({"kty": "OKP", "crv": "Ed25519", "x": X, "d": D}), [D]),
    "own order": (json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP", "x": X}), [D]),
    "multibase": ('{"privateKeyMultibase":"' + MULTIKEY + '"}', [MULTIKEY]),
    "key file": ('{"secretKeyMultibase": "' + MULTIKEY + '"}', [MULTIKEY]),
    "inline": ("VOUCH_KEY=" + MULTIKEY, [MULTIKEY]),
    "words": (
        "abandon ability able about above absent absorb abstract absurd abuse access account",
        ["abandon ability", "absent absorb", "access account"],
    ),
    "did document": (
        json.dumps(
            {
                "id": "did:web:agent.example.com",
                "verificationMethod": [
                    {"id": "#key-1", "privateKeyJwk": {"kty": "OKP", "crv": "Ed25519", "d": D}}
                ],
            }
        ),
        [D],
    ),
    "hybrid": (
        '{"privateKeyHybridMultibase": "u' + _b64url(MLDSA_SECRET) + '"}',
        [_b64url(MLDSA_SECRET)[:200], _b64url(MLDSA_SECRET)[-200:]],
    ),
}


@pytest.mark.parametrize("name", sorted(LEAKS))
def test_no_output_holds_any_part_of_a_key(name):
    text, secrets = LEAKS[name]
    findings = scan_text(text, file_label="f")
    assert findings, "the key was not found"
    for output in _outputs(findings):
        for secret in secrets:
            if name == "words":
                assert secret not in output
            else:
                _assert_hidden(output, secret)


@pytest.mark.parametrize("flags", [["scan"], ["scan", "--json"], ["-v", "scan"]])
def test_the_command_prints_no_part_of_a_key(flags, tmp_path):
    for name, (text, _secrets) in LEAKS.items():
        (tmp_path / f"{name}.txt").write_text(text, encoding="utf-8")
    env = dict(os.environ, HOME=str(tmp_path), PYTHONPATH=str(ROOT))
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", *flags, str(tmp_path)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert done.returncode == 1, done.stderr
    for name, (_text, secrets) in LEAKS.items():
        assert f"{name}.txt" in done.stdout
        for secret in secrets:
            if name == "words":
                assert secret not in done.stdout + done.stderr
            else:
                _assert_hidden(done.stdout + done.stderr, secret)


def test_a_finding_says_what_where_and_a_short_hash():
    text = "\n\n  " + json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP", "x": X})
    (found,) = scan_text(text, file_label="config/key.json")
    assert found.kind == Kind.ED25519_PRIVATE_JWK
    assert (found.file, found.line) == ("config/key.json", 3)
    assert found.snippet == '"d": [hidden]'
    assert found.matched_hash.startswith("sha256:") and len(found.matched_hash) == 23
    report = findings_to_text([found])
    assert "config/key.json:3:" in report and found.matched_hash in report


def test_a_key_in_a_file_name_is_hidden():
    text = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    findings = scan_text(text, file_label=f"keys/{MULTIKEY}.json")
    for output in _outputs(findings):
        _assert_hidden(output, MULTIKEY, D)


#: A file named after its own key, in the spellings a person may use.
_NAMED_AFTER_THE_KEY = {
    "bare d": D,
    "hex seed": SEED.hex(),
    "base64 seed": base64.b64encode(SEED).decode(),
    "base58": MULTIKEY[1:],
    "glued to words": "backup-" + D + "-old",
    "glued hex": "key" + SEED.hex(),
}


@pytest.mark.parametrize("name", sorted(_NAMED_AFTER_THE_KEY))
def test_a_file_named_after_its_own_key_shows_no_part_of_it(name, tmp_path):
    from vouch.tools.scan.detector import _filename_finding, _scan_bytes

    text = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    named = tmp_path / (_NAMED_AFTER_THE_KEY[name] + ".json")
    named.write_text(text, encoding="utf-8")
    secrets = (D, SEED.hex(), MULTIKEY[1:])
    for findings in (scan_path(tmp_path), _scan_bytes(text.encode(), named.name)):
        assert findings
        for output in _outputs(findings):
            _assert_hidden(output, *secrets)
    # The App checks the name on its own as well.
    vouch_named = "vouch-" + _NAMED_AFTER_THE_KEY[name] + ".key"
    finding = _filename_finding(vouch_named)
    if finding is not None:
        for output in _outputs([finding]):
            _assert_hidden(output, *secrets)
    done = _run_scan(str(tmp_path), "--json", home=tmp_path)
    assert done.returncode == 1
    _assert_hidden(done.stdout + done.stderr, *secrets)


def test_a_typed_key_in_its_own_file_name_is_hidden(tmp_path):
    # It does not look random, so only the key the file holds says it is one.
    typed = _b64url(b"\x01" * 32)
    text = json.dumps({"crv": "Ed25519", "d": typed, "kty": "OKP"})
    (tmp_path / (typed + ".json")).write_text(text, encoding="utf-8")
    findings = scan_path(tmp_path)
    assert findings
    for output in _outputs(findings):
        assert typed not in output


@pytest.mark.parametrize(
    "name",
    [
        "tests/test_tools_and_transport_checks.json",
        "src/ExampleServiceV2ControllerTests.json",
        "docs/disclosures/PAD-058-automated-key-rotation-on-leak-detection.json",
        "src/UserAccountServiceImplementationV2IntegrationTest.json",
        "db/20240101120000_CreateUsersTableWithIndexes.json",
        "objects/e3b0c44298fc1c149afbf4c8996fb92427ae41e4.json",
    ],
)
def test_a_file_name_made_of_words_is_shown(name):
    text = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    assert [f.file for f in scan_text(text, file_label=name)] == [name]


def test_a_key_in_the_name_of_a_file_not_read_or_a_link_is_hidden():
    from vouch.tools.scan.detector import _outside_to_text, _unread_to_text

    names = [SEED.hex() + ".log", "keys/" + D, base64.b64encode(SEED).decode() + ".txt"]
    for note in (_unread_to_text(names), _outside_to_text(names)):
        _assert_hidden(note, D, SEED.hex())


def test_a_pattern_added_by_a_caller_is_still_run(tmp_path):
    import re

    from vouch.tools.scan.patterns import VOUCH_PATTERNS, VouchPattern

    extra = VouchPattern(
        kind=Kind.SEED_ENV_VAR,
        pattern=re.compile(r"MY_SEED=[0-9a-f]{64}"),
        severity=Severity.CRITICAL,
        description="d",
        remediation="r",
    )
    VOUCH_PATTERNS.append(extra)
    try:
        text = "MY_SEED=" + "ab" * 32
        findings = scan_text(text)
        assert [f.kind for f in findings] == [Kind.SEED_ENV_VAR]
        assert findings[0].matched_hash == ""
        (tmp_path / "x.env").write_text(text)
        assert len(scan_path(tmp_path)) == 1
        for output in _outputs(findings):
            assert "ab" * 8 not in output
    finally:
        VOUCH_PATTERNS.remove(extra)
    assert scan_text("MY_SEED=" + "ab" * 32) == []


# --------------------------------------------------------------------
# The hash is there only when it cannot be used to find the key
# --------------------------------------------------------------------


@pytest.mark.parametrize(
    "seed",
    [
        bytes(32),
        b"\x01" * 32,
        bytes(range(32)),
        bytes(range(0, 64, 2)),
        bytes(range(32, 0, -1)),
        b"correct horse battery staple 123",
        b"password".ljust(32, b"\0"),
        b"abcdefghijklmnopqrstuvwxyz012345",
    ],
)
def test_a_guessable_key_gets_no_hash(seed):
    jwk = json.dumps({"crv": "Ed25519", "d": _b64url(seed), "kty": "OKP"})
    named = '{"secretKeyMultibase": "' + keyfile.encode_secret("Ed25519", seed) + '"}'
    for text in (jwk, named):
        findings = scan_text(text, file_label="f")
        assert _critical(findings)
        assert all(f.matched_hash == "" for f in findings)
        for output in _outputs(findings):
            assert "sha256:" not in output


#: Keys a person typed, in the letters a key is written in. Their bytes look
#: random, and their letters do not.
_TYPED_D = [
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
    "ThisIsMySuperSecretKeyForTheAgentDontShare1",
    "My-Agent-Secret-Key-2026-Do-Not-Share-00001",
    "qwertyuiopasdfghjklzxcvbnmqwertyuiopasdfghj",
    "thisisnotarealkeyitisjustaplaceholderfortst",
    "your_private_key_goes_here_replace_me_now_1",
    "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJkLmNoPq",
    "MYAGENTSECRETKEYDONOTSHAREWITHANYONEELSE123",
    "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp9Oo8Nn7Mm6L",
]


@pytest.mark.parametrize("written", _TYPED_D)
def test_a_typed_jwk_value_gets_no_hash(written):
    text = json.dumps({"crv": "Ed25519", "d": written, "kty": "OKP"})
    findings = scan_text(text, file_label="f")
    assert _critical(findings)
    assert all(f.matched_hash == "" for f in findings)
    for output in _outputs(findings):
        assert "sha256:" not in output


_TYPED_MULTIKEY = [
    "1" * 44,
    "2" * 44,
    "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUV"[:44],
    "thisisnotarea1keyitisjustap1aceho1derfortest",
    "qwertyuiopasdfghjkzxcvbnmqwertyuiopasdfghjkz",
    "MyAgentSecretKeyDoNotShareWithAnyoneE1se2126",
]


@pytest.mark.parametrize("body", _TYPED_MULTIKEY)
def test_a_typed_multikey_gets_no_hash(body):
    named = [
        '{"secretKeyMultibase": "z3u2' + body + '"}',
        '{"privateKeyMultibase": "z' + body + 'abcd"}',
    ]
    for text in named:
        findings = scan_text(text, file_label="f")
        assert _critical(findings), text[:30]
        assert all(f.matched_hash == "" for f in findings)
    for finding in scan_text("VOUCH_KEY=z3u2" + body, file_label="f"):
        assert finding.matched_hash == ""


def test_a_typed_post_quantum_key_gets_no_hash():
    row = '{"alg": "SLH-DSA-SHA2-128s", "private_key": "' + "PasswordPassword" * 5 + 'Passwo=="}'
    typed_u = '{"secretKeyMultibase": "unSY' + "correcthorsebatterystaple" * 3 + 'correcthor"}'
    for text in (row, typed_u):
        for finding in scan_text(text, file_label="f"):
            assert finding.matched_hash == ""


def test_random_keys_still_get_a_hash():
    stream = random.Random("many made-up keys")
    shown = 0
    for _ in range(300):
        seed = stream.getrandbits(256).to_bytes(32, "big")
        jwk = json.dumps({"crv": "Ed25519", "d": _b64url(seed), "kty": "OKP"})
        named = '{"secretKeyMultibase": "' + keyfile.encode_secret("Ed25519", seed) + '"}'
        shown += sum(bool(scan_text(text, "f")[0].matched_hash) for text in (jwk, named))
    assert shown >= 595


def test_the_hash_of_a_file_name_holds_no_key(tmp_path):
    # Two files named after two guessable keys: their findings look the same.
    hashes = set()
    for body in ("1" * 44, "2" * 44):
        path = tmp_path / f"z3u2{body}.vouch.json"
        path.write_text("{}", encoding="utf-8")
        (found,) = [f for f in scan_path(path) if f.kind == Kind.VOUCH_CONFIG_FILENAME]
        _assert_hidden(found.file + found.snippet, "z3u2" + body)
        hashes.add(found.matched_hash)
    assert len(hashes) == 1


def test_a_seed_in_a_setting_and_a_phrase_get_no_hash():
    # Both can be made by hand, from a password or a sentence.
    for text in (LEAKS["seed"][0], LEAKS["words"][0]):
        (found,) = scan_text(text, file_label="f")
        assert found.matched_hash == ""
        assert "hash" not in findings_to_text([found])


def test_the_hash_is_the_same_for_the_same_key_text():
    text = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP", "x": X})
    first = scan_text(text, file_label="a")[0]
    second = scan_text("  " + text + "  ", file_label="b")[0]
    assert first.matched_hash == second.matched_hash != ""


# --------------------------------------------------------------------
# A JWK in any order, spacing and quoting
# --------------------------------------------------------------------

_MEMBERS = {"kty": "OKP", "crv": "Ed25519", "d": D, "x": X}


def _orders():
    import itertools

    for order in itertools.permutations(_MEMBERS):
        yield {name: _MEMBERS[name] for name in order}


@pytest.mark.parametrize("jwk", list(_orders()), ids=lambda j: "-".join(j))
def test_finds_a_jwk_in_any_order(jwk):
    forms = [
        json.dumps(jwk),
        json.dumps(jwk, separators=(",", ":")),
        json.dumps(jwk, indent=4),
        json.dumps(jwk, indent="\t").replace("\n", "\r\n"),
        repr(jwk),
        json.dumps({"private_key": json.dumps(jwk)}),
        json.dumps({"outer": json.dumps({"private_key": json.dumps(jwk)})}),
        "export VOUCH_KEY='" + json.dumps(jwk) + "'",
        "const k = {" + ", ".join(f"{n}: '{v}'" for n, v in jwk.items()) + "};",
        "\n".join(f"{n}: {v}" for n, v in jwk.items()),
        "[key]\n" + "\n".join(f'{n} = "{v}"' for n, v in jwk.items()),
        "jwk.JWK(" + ", ".join(f'{n}="{v}"' for n, v in jwk.items()) + ")",
        json.dumps(jwk).replace('"', "&quot;"),
    ]
    for form in forms:
        found = _critical(scan_text(form, file_label="f"))
        assert [f.kind for f in found] == [Kind.ED25519_PRIVATE_JWK], form[:40]
        for output in _outputs(found):
            _assert_hidden(output, D)


@pytest.mark.parametrize(
    "extra",
    [
        {"kid": "a}b{c"},
        {"kid": "a]b)c"},
        {"key_ops": ["sign", "verify"], "ext": True},
        {"meta": {"note": "x", "more": {"a": [1, 2]}}},
        {"x5c": ["M" * 2000]},
    ],
)
def test_finds_a_jwk_with_other_members(extra):
    for jwk in (
        {"crv": "Ed25519", **extra, "d": D, "kty": "OKP"},
        {"d": D, **extra, "crv": "Ed25519", "kty": "OKP"},
    ):
        for text in (json.dumps(jwk), json.dumps({"keys": [jwk]}, indent=2)):
            assert [f.kind for f in scan_text(text, "f")] == [Kind.ED25519_PRIVATE_JWK]


@pytest.mark.parametrize(
    "text",
    [
        f"key:\n  crv: Ed25519\n  # a note\n  d: {D}\n",
        f"- kty: OKP\n  crv: Ed25519\n  d: {D}\n",
        f"{{ :crv => 'Ed25519', :d => '{D}' }}",
        f'Key{{Crv: "Ed25519", D: "{D}"}}',
        f'jwk.crv = "Ed25519"\njwk.d = "{D}"\n',
        f"crv=Ed25519&d={D}&kty=OKP",
        f'+  "crv": "Ed25519",\n+  "d": "{D}",\n+  "kty": "OKP"\n',
        f'-  "crv": "Ed25519",\n-  "d": "{D}",\n-  "kty": "OKP"\n',
        f'+{{\n+  "crv": "Ed25519",\n+  "d": "{D}"\n+}}\n',
        f'{{"crv":"Ed25519","\\u0064":"{D}"}}',
        f'{{"d":"{D}","d":"x","crv":"Ed25519"}}',
        json.dumps({"crv": "Ed25519", "d": D + "="}),
    ],
    ids=range(12),
)
def test_finds_a_jwk_in_other_shapes(text):
    findings = scan_text(text, "f")
    assert [f.kind for f in findings] == [Kind.ED25519_PRIVATE_JWK]
    for output in _outputs(findings):
        _assert_hidden(output, D)


def test_finds_every_key_in_a_set():
    keys = [
        {"crv": "Ed25519", "kty": "OKP", "x": X},
        {"crv": "Ed25519", "d": D, "kty": "OKP"},
        {"crv": "Ed25519", "d": _b64url(SEED[::-1]), "kty": "OKP"},
    ]
    assert len(scan_text(json.dumps({"keys": keys}, indent=1), "f")) == 2


# --------------------------------------------------------------------
# The files the SDK writes today
# --------------------------------------------------------------------


def _saved(folder: Path, password=None, rows=()):
    pair = generate_identity(domain="agent.example.com")
    pair.additional_keys.extend(rows)
    KeyManager(str(folder)).save_identity(pair, password=password, plain=password is None)
    return pair


def _rows():
    return [new_post_quantum_key(), new_slhdsa128_key()]


def test_finds_the_identity_vouch_init_saves(tmp_path):
    pair = _saved(tmp_path)
    findings = scan_path(tmp_path)
    assert [f.kind for f in _critical(findings)] == [Kind.ED25519_PRIVATE_JWK]
    for output in _outputs(findings):
        _assert_hidden(output, json.loads(pair.private_key_jwk)["d"])


def test_finds_a_saved_post_quantum_key(tmp_path):
    _saved(tmp_path, rows=_rows())
    kinds = [f.kind for f in _critical(scan_path(tmp_path))]
    assert kinds == [Kind.ED25519_PRIVATE_JWK] + 2 * [Kind.POST_QUANTUM_PRIVATE_KEY]


def test_a_locked_identity_is_named_but_not_a_leak(tmp_path):
    _saved(tmp_path, password="a made-up passphrase", rows=_rows())
    (found,) = scan_path(tmp_path)
    assert found.kind == Kind.LOCKED_IDENTITY_FILE
    assert found.severity == Severity.MEDIUM


def _key_file(did="did:web:agent.example.com"):
    return {
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#key-1",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
                "secretKeyMultibase": MULTIKEY,
            },
            {
                "id": f"{did}#key-2",
                "secretKeyMultibase": keyfile.encode_secret("ML-DSA-44", MLDSA_SECRET),
            },
            {
                "id": f"{did}#key-3",
                "secretKeyMultibase": keyfile.encode_secret("SLH-DSA-SHA2-128s", SLH_SECRET),
            },
        ],
    }


def test_finds_every_key_of_a_key_file():
    text = json.dumps(_key_file(), indent=2)
    findings = scan_text(text, "agent-key.json")
    assert sorted(f.kind.value for f in findings) == sorted(
        [
            Kind.ED25519_PRIVATE_MULTIBASE.value,
            Kind.POST_QUANTUM_PRIVATE_KEY.value,
            Kind.POST_QUANTUM_PRIVATE_KEY.value,
        ]
    )
    secrets = [m["secretKeyMultibase"] for m in _key_file()["verificationMethod"]]
    for output in _outputs(findings):
        _assert_hidden(output, *secrets)


@pytest.mark.parametrize(
    "text",
    [
        "VOUCH_KEY=" + MULTIKEY,
        "export VOUCH_KEY='" + MULTIKEY + "'",
        "key: " + MULTIKEY + "\n",
        MULTIKEY,
        json.dumps("first line\n" + MULTIKEY + "\nlast"),
        "secretKeyMultibase: " + MULTIKEY,
        '{\\"secretKeyMultibase\\": \\"' + MULTIKEY + '\\"}',
    ],
)
def test_finds_a_private_multikey_anywhere(text):
    (found,) = scan_text(text, "f")
    assert found.kind == Kind.ED25519_PRIVATE_MULTIBASE
    assert found.severity == Severity.CRITICAL


def test_finds_the_other_private_multibase_lengths():
    # The 64-byte form some tools write, and a key type we do not know.
    for body in ("A" * 48, "zrv" + "2" * 85, "42tj" + "k" * 45):
        text = '{"privateKeyMultibase": "z' + body + '"}'
        assert [f.kind for f in scan_text(text, "f")] == [Kind.ED25519_PRIVATE_MULTIBASE]


def _ed25519_private():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(SEED)


def _pem(form, password=None):
    from cryptography.hazmat.primitives import serialization as s

    lock = s.BestAvailableEncryption(password) if password else s.NoEncryption()
    return _ed25519_private().private_bytes(s.Encoding.PEM, form, lock).decode("ascii")


def test_finds_the_signing_key_file():
    from cryptography.hazmat.primitives.serialization import PrivateFormat

    for form in (PrivateFormat.OpenSSH, PrivateFormat.PKCS8):
        pem = _pem(form)
        for text in (pem, json.dumps({"key": pem}), pem.replace("\n", "\r\n")):
            (found,) = scan_text(text, "vouch_signing")
            assert found.kind == Kind.ED25519_PRIVATE_PEM
            assert found.severity == Severity.CRITICAL
            for output in _outputs([found]):
                _assert_hidden(
                    output, *[line for line in pem.split("\n") if line and "--" not in line]
                )


def test_a_locked_or_public_pem_is_not_a_leak():
    from cryptography.hazmat.primitives import serialization as s

    public = _ed25519_private().public_key()
    texts = [
        _pem(s.PrivateFormat.PKCS8, b"made-up"),
        public.public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo).decode(),
        public.public_bytes(s.Encoding.OpenSSH, s.PublicFormat.OpenSSH).decode(),
        "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
    ]
    for text in texts:
        assert scan_text(text, "f") == []


@pytest.mark.parametrize(
    "name",
    [
        "agent-key.json",
        "agent.jwk",
        "agent.key",
        "signing.pem",
        "agent.jwks",
        "agent-key",
        "did-web-agent.example.com",
        "did-web-agent.example.com.json.4242.0a1b2c3d.tmp",
        "run.log",
        ".vouch/keys/did-web-agent.example.com.json",
    ],
)
def test_a_key_is_found_whatever_the_file_is_called(name, tmp_path):
    path = tmp_path / "repo" / name
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"}), encoding="utf-8")
    found = _critical(scan_path(tmp_path / "repo"))
    assert [f.kind for f in found] == [Kind.ED25519_PRIVATE_JWK]


def test_finds_a_key_in_utf16_text(tmp_path):
    text = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    for number, encoding in enumerate(("utf-16", "utf-8-sig")):
        (tmp_path / f"{number}.txt").write_bytes(text.encode(encoding))
    assert len(_critical(scan_path(tmp_path))) == 2


# --------------------------------------------------------------------
# Few false alarms
# --------------------------------------------------------------------

_PUBLIC = [
    json.dumps({"crv": "Ed25519", "kty": "OKP", "x": X}),
    json.dumps({"publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": X}}, indent=2),
    # "d" is a digest here, next to a public key.
    json.dumps({"d": D, "key": {"crv": "Ed25519", "kty": "OKP", "x": X}}),
    json.dumps({"keys": [{"crv": "Ed25519", "kty": "OKP", "x": X}, {"d": D, "v": "ACDC10JSON"}]}),
    # Not an Ed25519 key.
    json.dumps({"kty": "EC", "crv": "P-256", "x": X, "y": X, "d": D}),
    json.dumps([{"kty": "EC", "crv": "P-256", "d": D}, {"kty": "OKP", "crv": "Ed25519", "x": X}]),
    json.dumps({"crv": "Ed25519", "kty": "OKP", "x": X, "kid": D, "id": D, "digest": D}),
    json.dumps({"kty": "OKP", "crv": "Ed25519", "x": X, "d": "..."}),
    json.dumps({"kty": "OKP", "crv": "Ed25519", "x": X, "d": "<your key>"}),
    json.dumps({"kty": "OKP", "crv": "Ed25519", "d": None, "x": X}),
    json.dumps({"secretKeyMultibase": "z3u2..."}),
    json.dumps({"secretKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}),
    json.dumps({"publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}),
    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    "ED25519_PUBLIC_KEY=" + SEED.hex(),
    "sha256:" + SEED.hex(),
    "z3u2" + "A" * 43 + "\n" + "z3u2" + "A" * 45,
    json.dumps({"private_key_sha256": D, "public_key": D}),
    "def f(d='" + "word" * 3 + "', crv='Ed25519'): pass",
    json.dumps({"proofValue": "z" + "3" * 87}),
    f"- crv: Ed25519\n  kty: OKP\n  x: {X}\n- d: {D}\n  v: 1\n",
    f"key:\n  crv: Ed25519\n  x: {X}\nd: {D}\n",
    json.dumps({"crv": "Ed25519", "kty": "OKP", "x": X}) + "\n" + json.dumps({"d": D}),
    json.dumps({"crv": "Ed25519", "kty": "OKP", "x": X, "note": {"d": D}}),
    json.dumps({"crv": "X25519", "kty": "OKP", "d": D}),
    "crv: Ed25519\n" + "line: 1\n" * 30 + f"d: {D}\n",
]


@pytest.mark.parametrize("text", _PUBLIC)
def test_public_material_is_not_reported(text):
    assert scan_text(text, "f") == []


def test_public_did_documents_are_not_reported():
    pq = multikey.encode_mldsa_public(MLDSA_SECRET[:1312])
    slh = multikey.encode_slhdsa128_public(SLH_SECRET[:32])
    ed = multikey.encode_ed25519_public(SEED)
    doc = {
        "id": "did:web:agent.example.com",
        "verificationMethod": [
            {"id": f"#key-{n}", "type": "Multikey", "publicKeyMultibase": key}
            for n, key in enumerate((ed, pq, slh), 1)
        ],
    }
    assert scan_text(json.dumps(doc, indent=2), "did.json") == []


def test_a_saved_public_identity_is_not_reported():
    pair = generate_identity(domain="agent.example.com")
    text = json.dumps({"id": pair.did, "public_key": pair.public_key_jwk, "encrypted": False})
    assert scan_text(text, "f.json") == []


# --------------------------------------------------------------------
# Hard input
# --------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "\n" * 400_000,
        "\\" * 400_000,
        "{" * 400_000,
        '{"crv":"Ed25519",' * 20_000,
        '"d" ' * 100_000,
        ('"d":"' + D + '",') * 8_000,
        ('"d":"' + D + '","crv":"Ed25519",') * 5_000,
        '"verificationMethod":[' * 20_000 + '"privateKeyJwk"',
        "[" * 100_000 + "]" * 100_000,
        "-----BEGIN PRIVATE KEY-----" * 15_000,
        ("z3u2" + "A" * 44 + " ") * 8_000,
        '"chacha20-poly1305"' * 20_000,
        "abc " * 100_000,
        '"private_key":' * 30_000,
        ("vouch-recovery-2:" + "A" * 30_000 + " ") * 150,
        "vouch-recovery-2:" * 100_000,
        "vouch-recovery-2:" + "A" * 2_000_000 + "===",
    ],
    ids=range(17),
)
def test_hard_input_is_read_quickly(text):
    begun = time.monotonic()
    scan_text(text, "f")
    assert time.monotonic() - begun < 20


def test_a_pipe_in_the_tree_is_left_alone(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("no named pipes here")
    os.mkfifo(tmp_path / "agent.jwk")
    os.mkfifo(tmp_path / "key")
    assert _critical(scan_path(tmp_path)) == []


# --------------------------------------------------------------------
# Folders whose names start with a dot
# --------------------------------------------------------------------


@pytest.mark.parametrize(
    "place",
    [
        ".github/workflows/ci.yml",
        ".gitlab/ci/build.yml",
        ".circleci/config.yml",
        ".devcontainer/devcontainer.json",
        ".vscode/mcp.json",
        ".vscode/launch.json",
        ".cursor/mcp.json",
        ".idea/workspace.xml",
        ".config/agent/key.json",
        ".secrets/agent",
        "deploy/.keys/signer.json",
    ],
)
def test_a_key_in_a_settings_folder_is_found(place, tmp_path):
    path = tmp_path / "repo" / place
    path.parent.mkdir(parents=True)
    path.write_text(
        'env:\n  VOUCH_KEY: \'{"crv":"Ed25519","d":"' + D + '","kty":"OKP"}\'\n', encoding="utf-8"
    )
    found = _critical(scan_path(tmp_path / "repo"))
    assert [(f.kind, f.file) for f in found] == [(Kind.ED25519_PRIVATE_JWK, place)]


@pytest.mark.parametrize(
    "folder",
    [".git", ".hg", "node_modules", ".venv", "venv", ".tox", ".cache", "__pycache__", ".npm"],
)
def test_the_folders_of_tools_are_left_alone(folder, tmp_path):
    path = tmp_path / "repo" / folder / "deep" / "key.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"}), encoding="utf-8")
    assert scan_path(tmp_path / "repo") == []


# --------------------------------------------------------------------
# A file that was not read is said
# --------------------------------------------------------------------


def _run_scan(*arguments, home):
    env = dict(os.environ, HOME=str(home), PYTHONPATH=str(ROOT))
    return subprocess.run(
        [sys.executable, "-m", "vouch.cli", "scan", *arguments],
        env=env,
        capture_output=True,
        text=True,
    )


def _large_text(name: str, folder: Path, last: str = "") -> Path:
    from vouch.tools.scan import detector

    path = folder / name
    line = "a line of a log that holds no key at all\n"
    path.write_text(line * (detector.MAX_FILE_BYTES // len(line) + 2) + last, encoding="utf-8")
    return path


_NO_PERMISSIONS = pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="needs file permissions"
)


def test_a_large_file_is_read_to_its_end(tmp_path):
    from vouch.tools.scan import detector

    repo = tmp_path / "repo"
    repo.mkdir()
    key = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    big = _large_text("big.json", repo, last=key + "\n")
    lines = big.read_text(encoding="utf-8").count("\n")
    _large_text("dump", repo, last="ED25519_SEED=" + "ab" * 32 + "\n")
    findings, unread = detector._scan_tree(repo)
    assert unread == []
    assert sorted((f.file, f.line, f.kind) for f in findings) == [
        ("big.json", lines, Kind.ED25519_PRIVATE_JWK),
        ("dump", lines, Kind.SEED_ENV_VAR),
    ]
    done = _run_scan(str(repo), home=tmp_path)
    assert (done.returncode, done.stderr) == (1, "")
    _assert_hidden(done.stdout, D)


def test_a_key_across_the_edge_of_a_part_is_found_once():
    import io

    from vouch.tools.scan import detector

    key = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    for before in (detector.MAX_FILE_BYTES - 30, detector.MAX_FILE_BYTES - 70_000):
        text = "x" * before + "\n" + key + "\n" + "y" * 100
        found: list = []
        detector._scan_stream(io.BytesIO(text.encode()), "f.json", True, found)
        assert [(f.kind, f.line) for f in found] == [(Kind.ED25519_PRIVATE_JWK, 2)]
        # The same key in a small file has the same hash.
        assert found[0].matched_hash == scan_text(key)[0].matched_hash


def test_a_large_utf16_file_is_read_to_its_end():
    import io

    from vouch.tools.scan import detector

    key = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    text = "a line\n" * (detector.MAX_FILE_BYTES // 7) + key
    found: list = []
    detector._scan_stream(io.BytesIO(b"\xff\xfe" + text.encode("utf-16-le")), "f.json", True, found)
    assert [f.kind for f in found] == [Kind.ED25519_PRIVATE_JWK]


def test_a_clean_scan_that_read_everything_says_nothing_more(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "notes.md").write_text("nothing here\n", encoding="utf-8")
    _large_text("run.log", repo)
    # A large file that is no text is not one to read, so it is not listed.
    (repo / "model.weights").write_bytes(bytes(range(256)) * (6 * 1024 * 4))
    (repo / "photo.png").write_bytes(b"\x89PNG" + bytes(6 * 1024 * 1024))
    done = _run_scan(str(repo), home=tmp_path)
    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout == "vouch scan: no Vouch-shaped key material detected.\n\n"


def _closed(path: Path) -> Path:
    path.chmod(0)
    return path


@_NO_PERMISSIONS
def test_a_file_or_folder_that_cannot_be_opened_fails_the_scan(tmp_path):
    repo = tmp_path / "repo"
    (repo / "closed").mkdir(parents=True)
    (repo / "closed" / "key.json").write_text("{}", encoding="utf-8")
    (repo / "notes.md").write_text("nothing here\n", encoding="utf-8")
    locked = repo / "locked.json"
    locked.write_text(json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"}), encoding="utf-8")
    _closed(locked)
    _closed(repo / "closed")
    try:
        done = _run_scan(str(repo), home=tmp_path)
        as_json = _run_scan("--json", str(repo), home=tmp_path)
    finally:
        (repo / "closed").chmod(0o700)
        locked.chmod(0o600)
    # Nothing was found, but the answer does not cover every file: status 3.
    assert done.returncode == 3 and as_json.returncode == 3
    assert "in the files that were read" in done.stdout
    assert "2 files or folders were not read" in done.stderr
    assert "locked.json" in done.stderr and "closed" in done.stderr
    assert "notes.md" not in done.stderr
    assert json.loads(as_json.stdout) == []
    _assert_hidden(done.stdout + done.stderr, D)


@_NO_PERMISSIONS
def test_a_key_found_beside_a_file_that_cannot_be_opened_exits_1(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "key.json").write_text(json.dumps({"crv": "Ed25519", "d": D}), encoding="utf-8")
    (repo / "other.json").write_text("{}", encoding="utf-8")
    locked = _closed(repo / "other.json")
    try:
        done = _run_scan(str(repo), home=tmp_path)
    finally:
        locked.chmod(0o600)
    assert done.returncode == 1
    assert "1 file or folder was not read" in done.stderr


@_NO_PERMISSIONS
def test_a_key_in_the_name_of_an_unread_file_is_hidden(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    locked = repo / (MULTIKEY + ".log")
    locked.write_text("x", encoding="utf-8")
    _closed(locked)
    try:
        done = _run_scan(str(repo), home=tmp_path)
    finally:
        locked.chmod(0o600)
    assert "1 file or folder was not read" in done.stderr
    _assert_hidden(done.stdout + done.stderr, MULTIKEY)


@_NO_PERMISSIONS
def test_a_long_list_of_unread_files_is_cut_short(tmp_path):
    from vouch.tools.scan import detector

    repo = tmp_path / "repo"
    repo.mkdir()
    for number in range(30):
        (repo / f"{number:03}.log").write_text("x", encoding="utf-8")
        _closed(repo / f"{number:03}.log")
    try:
        findings, unread = detector._scan_tree(repo)
        done = _run_scan(str(repo), home=tmp_path)
    finally:
        for number in range(30):
            (repo / f"{number:03}.log").chmod(0o600)
    assert findings == [] and len(unread) == 30
    assert "30 files or folders were not read" in done.stderr
    assert "and 10 more" in done.stderr
    assert done.stderr.count(".log") == 20


@pytest.mark.parametrize("folder", ["env", ".env"])
def test_a_settings_folder_called_env_is_read(folder, tmp_path):
    repo = tmp_path / "repo"
    (repo / folder).mkdir(parents=True)
    (repo / folder / "prod.json").write_text(
        json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"}), encoding="utf-8"
    )
    assert [f.file for f in scan_path(repo)] == [os.path.join(folder, "prod.json")]
    # The same folder holding a Python virtual environment is left alone.
    (repo / folder / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    assert scan_path(repo) == []


def test_a_link_that_leads_nowhere_is_not_a_file_to_read(tmp_path):
    from vouch.tools.scan import detector

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "gone.json").symlink_to(repo / "no-such-file")
    assert detector._scan_tree(repo) == ([], [])


# --------------------------------------------------------------------
# Recovery shares
# --------------------------------------------------------------------


def _shares(threshold=2, shares=3, post_quantum=False):
    from vouch.identity.recovery import split_identity

    pair = generate_identity(domain="agent.example.com", post_quantum=post_quantum)
    return split_identity(pair, threshold=threshold, shares=shares)


def _kinds(findings):
    return [(f.kind, f.severity) for f in findings]


_ONE_SHARE = (Kind.RECOVERY_SHARE, Severity.HIGH)
_ENOUGH = (Kind.RECOVERY_SHARE_SET, Severity.CRITICAL)


def test_one_recovery_share_is_named():
    for share in _shares() + _shares(post_quantum=True)[:1]:
        for text in (share, f'guardian_share = "{share}"\n', json.dumps({"share": share})):
            findings = scan_text(text, "f")
            assert _kinds(findings) == [_ONE_SHARE]
            assert findings[0].snippet == "recovery share: [hidden]"
            for output in _outputs(findings):
                _assert_hidden(output, share.split(":", 1)[1])


def test_enough_recovery_shares_in_one_text_are_the_key():
    shares = _shares(threshold=2, shares=3)
    assert _kinds(scan_text("\n".join(shares[:2]), "f")) == [_ENOUGH] * 2
    assert _kinds(scan_text(json.dumps(shares), "f")) == [_ENOUGH] * 3
    three = _shares(threshold=3, shares=5)
    assert _kinds(scan_text(" ".join(three[:2]), "f")) == [_ONE_SHARE] * 2
    assert _kinds(scan_text(" ".join(three[1:4]), "f")) == [_ENOUGH] * 3
    for output in _outputs(scan_text("\n".join(shares), "f")):
        for share in shares:
            _assert_hidden(output, share.split(":", 1)[1])


def test_a_real_share_gets_a_hash_and_a_typed_one_does_not():
    (real,) = scan_text(_shares()[0], "f")
    assert real.matched_hash.startswith("sha256:")
    typed = (
        "vouch-recovery-2:" + base64.b64encode(bytes(8) + b"\x02\x01" + b"example " * 12).decode()
    )
    (found,) = scan_text(typed, "f")
    assert (found.kind, found.matched_hash) == (Kind.RECOVERY_SHARE, "")


def test_a_long_share_is_named_too():
    # A share grows with the keys of its identity. This one holds 45,000 bytes.
    raw = os.urandom(8) + b"\x02\x01" + os.urandom(45_000)
    share = "vouch-recovery-2:" + base64.b64encode(raw).decode()
    findings = scan_text(f'share = "{share}"\n', "f")
    assert _kinds(findings) == [_ONE_SHARE]
    for output in _outputs(findings):
        _assert_hidden(output, share.split(":", 1)[1])


def test_shares_that_do_not_add_up_are_each_one_share():
    first, other = _shares(), _shares()
    # Shares of two backups, and the same share twice.
    assert _kinds(scan_text(first[0] + "\n" + other[0], "f")) == [_ONE_SHARE] * 2
    assert _kinds(scan_text(first[0] + "\n" + first[0], "f")) == [_ONE_SHARE] * 2
    # Enough of one backup beside one share of another.
    mixed = scan_text("\n".join([first[0], other[1], first[2]]), "f")
    assert sorted(f.severity.value for f in mixed) == ["critical", "critical", "high"]


@pytest.mark.parametrize(
    "text",
    [
        "Each share starts with vouch-recovery-2: and holds the whole identity.",
        "vouch-recovery-2:",
        "vouch-recovery-2:...",
        "vouch-recovery-2:<share>",
        "vouch-recovery-2:AAAA",
        "vouch-recovery-2:" + "not base64 at all !!" * 5,
        # A threshold below 2 and a share number 0 are no shares.
        "vouch-recovery-2:" + base64.b64encode(bytes(8) + b"\x01\x01" + bytes(80)).decode(),
        "vouch-recovery-2:" + base64.b64encode(bytes(8) + b"\x02\x00" + bytes(80)).decode(),
    ],
)
def test_words_about_shares_are_not_reported(text):
    assert scan_text(text, "f") == []


def test_a_share_typed_in_the_wrong_place_is_hidden_in_an_error():
    from vouch.tools.scan.finders import hide_secrets

    share = _shares()[0]
    shown = hide_secrets(f"no such file: {share}")
    assert shown == "no such file: vouch-recovery-2:[hidden]"


def test_a_share_cut_short_or_mistyped_is_still_named_and_hidden():
    from vouch.tools.scan.finders import hide_secrets

    share = _shares(post_quantum=True)[0]
    body = share.split(":", 1)[1]
    assert len(share) > 4000
    cut = [share[:size] for size in (60, 2002, 3003, 4000, len(share) - 1)]
    mistyped = share[:500] + ("A" if share[500] != "A" else "B") + share[501:]
    for text in cut + [mistyped, share[:500] + "!" + share[501:]]:
        findings = scan_text(text, "f")
        assert [f.kind for f in findings] == [Kind.RECOVERY_SHARE], len(text)
        for output in [*_outputs(findings), hide_secrets(f"no such file: {text}")]:
            _assert_hidden(output, body[:500])


def test_a_share_wrapped_over_lines_is_found_whole():
    # About one random share in 500 looks typed and shows no hash, by design
    # (see looks_random). This test compares hashes, so it takes shares that
    # show one.
    shares = _shares()
    while not scan_text(shares[0], "f")[0].matched_hash:
        shares = _shares()
    for width in (60, 64, 76):
        wrapped = [
            "vouch-recovery-2:"
            + "\n".join(s.split(":", 1)[1][i : i + width] for i in range(0, len(s), width))
            for s in shares[:2]
        ]
        findings = scan_text("\n\n".join(wrapped) + "\nthe end\n", "f")
        assert _kinds(findings) == [_ENOUGH] * 2
        for output in _outputs(findings):
            for share in shares[:2]:
                _assert_hidden(output, share.split(":", 1)[1])
        (one,) = scan_text(wrapped[0], "f")
        assert one.matched_hash == scan_text(shares[0], "f")[0].matched_hash != ""


# --------------------------------------------------------------------
# Review round: words, brackets, escapes and hashes
# --------------------------------------------------------------------


def test_a_block_of_import_lines_is_no_phrase():
    lines = [
        "import asyncio",
        "import hashlib",
        "import json",
        "import logging",
        "import time",
        "import types",
        "import base64",
        "import random",
        "import string",
        "import struct",
        "import socket",
        "import shutil",
        "import signal",
    ]
    assert scan_text("\n".join(lines) + "\n", "f.py") == []
    assert scan_text("from x import y\n" * 14, "f.py") == []
    # A phrase on one line, or one word on each line, is still found.
    words = "apple river stone cloud lamp horse table green yellow music happy window"
    for text in (words, "\n".join(words.split())):
        assert [f.kind for f in scan_text(text + "\n", "f.md")] == [Kind.MNEMONIC_NEAR_VOUCH_CONFIG]


def test_the_repos_own_code_has_no_phrase():
    for name in (
        "vouch/tools/ratelimit.py",
        "vouch/keys/__init__.py",
        "vouch/servers/vitals/server.py",
        "vouch/accountability/outcomes.py",
    ):
        path = ROOT / name
        if path.exists():
            text = path.read_text(encoding="utf-8")
            assert scan_text(text, name) == [], name


@pytest.mark.parametrize(
    "text",
    [
        f'KEY = {{"crv": "Ed25519", "kid": "a}}b", "d": "{D}"}}',
        f"KEY = {{'crv': 'Ed25519', 'kid': 'a]b', 'd': '{D}'}}",
        f'const k = {{crv: "Ed25519", kid: "x)", d: "{D}"}};',
        f'{{"kid": "{{", "crv": "Ed25519", "d": "{D}"}}',
    ],
)
def test_a_bracket_inside_a_string_does_not_hide_a_jwk(text):
    assert [f.kind for f in scan_text(text, "f")] == [Kind.ED25519_PRIVATE_JWK]


def test_a_jwk_written_with_escapes_has_its_line_and_no_shared_hash():
    def escaped(d: str) -> str:
        # One letter of the key is written as an escape.
        at = next(i for i, letter in enumerate(d) if letter.isalpha())
        letter = f"\\u{ord(d[at]):04x}"
        return '{"kid":"a}", "crv":"Ed25519","\\u0064":"' + d[:at] + letter + d[at + 1 :] + '"}'

    other = _b64url(SEED[::-1])
    hashes = set()
    for d in (D, other):
        (found,) = scan_text("\n\n" + escaped(d), "f")
        assert (found.kind, found.line) == (Kind.ED25519_PRIVATE_JWK, 3)
        hashes.add(found.matched_hash)
        for output in _outputs([found]):
            _assert_hidden(output, d[1:])
    assert hashes == {""}


def test_one_key_has_one_hash_in_every_format():
    forms = [
        json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"}),
        json.dumps({"servers": {"a": {"env": {"KEY": {"crv": "Ed25519", "d": D}}}}}, indent=2),
        f"key:\n  kty: OKP\n  crv: Ed25519\n  d: {D}\n",
        f"[key]\ncrv = 'Ed25519'\nd = '{D}'\n",
        json.dumps({"private_key": json.dumps({"crv": "Ed25519", "d": D})}),
    ]
    hashes = {scan_text(form, "f")[0].matched_hash for form in forms}
    assert len(hashes) == 1 and "" not in hashes


def test_every_kind_is_found_by_its_finder():
    from vouch.tools.scan import VOUCH_PATTERNS

    for pattern in VOUCH_PATTERNS:
        if pattern.kind == Kind.VOUCH_CONFIG_FILENAME:
            assert pattern.finder is None
        else:
            assert pattern.finder is not None, pattern.kind


def test_a_word_on_the_line_after_a_share_is_not_part_of_it():
    share = _shares()[0]
    alone = scan_text(share, "f")[0].matched_hash
    for after in ("\nhello\n", "\nabcd\n", "\nAAAAAAAA\n"):
        (found,) = scan_text(share + after, "f")
        assert found.matched_hash == alone


# --------------------------------------------------------------------
# Long lines, diffs, quoted text, escapes and cut rows
# --------------------------------------------------------------------


def _random_d(rng: random.Random) -> str:
    return _b64url(rng.getrandbits(256).to_bytes(32, "big"))


@pytest.mark.parametrize("shape", ["kty after a far curve", "curve and key pairs"])
def test_a_long_line_takes_little_time(shape):
    rng = random.Random(shape)
    if shape == "kty after a far curve":
        text = "crv=Ed25519 " + "x" * 9000
        text += "".join(f" kty=OKP d={_random_d(rng)}" for _ in range(19_000))
        want = 0
    else:
        text = "".join(f" crv=Ed25519 d={_random_d(rng)}" for _ in range(18_000))
        want = 18_000
    assert len(text) > 1_000_000 and "\n" not in text
    began = time.monotonic()
    assert len(scan_text(text)) == want
    assert time.monotonic() - began < 20


def test_a_long_line_before_a_block_takes_little_time():
    rng = random.Random("long line, then blocks")
    text = "x" * 1_000_000 + "".join(f" crv: Ed25519\n d: {_random_d(rng)}\n" for _ in range(2000))
    began = time.monotonic()
    assert len(scan_text(text)) == 1999
    assert time.monotonic() - began < 20


@pytest.mark.parametrize(
    "diff",
    [
        f"@@ -1,4 +0,0 @@\n-key:\n-  crv: Ed25519\n-  kty: OKP\n-  d: {D}\n",
        f"@@ -1,4 +1,4 @@\n key:\n   crv: Ed25519\n   kty: OKP\n-  d: {D}\n",
        f"@@\n key:\n   crv: Ed25519\n   kty: OKP\n-  d: {D}\n",
        f"@@ -0,0 +1,4 @@\n+key:\n+  crv: Ed25519\n+  kty: OKP\n+  d: {D}\n",
        f"@@ -1,3 +1,3 @@\n-- crv: Ed25519\n-  d: {D}\n",
    ],
    ids=["removed", "context and removed", "bare hunk mark", "added", "removed list item"],
)
def test_a_yaml_key_in_any_line_of_a_diff_is_found(diff):
    found = scan_text(diff)
    assert [f.kind for f in found] == [Kind.ED25519_PRIVATE_JWK]
    _assert_hidden(hide_secrets(diff), D)


def test_two_list_items_are_not_one_key():
    assert scan_text(f"- crv: Ed25519\n- d: {D}\n") == []
    assert scan_text(f"@@ -0,0 +1,2 @@\n+- crv: Ed25519\n+- d: {D}\n") == []


@pytest.mark.parametrize(
    "text",
    [
        f'<div data-jwk="{{&quot;crv&quot;:&quot;Ed25519&quot;,&quot;d&quot;:&quot;{D}&quot;}}"></div>',
        f"<div data-jwk='{{&#34;crv&#34;:&#34;Ed25519&#34;,&#34;d&#34;:&#34;{D}&#34;}}'></div>",
        f'url = "https://x.example/?crv=Ed25519&d={D}"',
        f'key: "{{crv: Ed25519, d: {D}}}"',
    ],
    ids=["html attribute", "html attribute, numbered quotes", "query", "flow in a string"],
)
def test_a_key_inside_a_quoted_string_is_found(text):
    assert [f.kind for f in scan_text(text)] == [Kind.ED25519_PRIVATE_JWK]
    _assert_hidden(hide_secrets(text), D)


def test_a_bracket_in_a_plain_string_still_does_not_hide_a_key():
    text = json.dumps({"kid": "a}b", "crv": "Ed25519", "kty": "OKP", "d": D})
    assert [f.kind for f in scan_text(text)] == [Kind.ED25519_PRIVATE_JWK]


@pytest.mark.parametrize("at", [0, 12, 42])
def test_a_key_with_an_escaped_letter_is_hidden_whole(at):
    escaped = D[:at] + "\\u%04x" % ord(D[at]) + D[at + 1 :]
    text = '{"crv":"Ed25519","kty":"OKP","d":"%s"}' % escaped
    assert [f.kind for f in scan_text(text)] == [Kind.ED25519_PRIVATE_JWK]
    shown = hide_secrets(text)
    _assert_hidden(shown, *[part for part in (D[:at], D[at + 1 :]) if len(part) >= 6])


@pytest.mark.parametrize("row", ["A" * 3414 + "=", "A" * 3415 + "==", "B" * 86 + "=="])
def test_a_cut_post_quantum_row_does_not_stop_the_scan(row, tmp_path):
    from vouch.tools.scan import detector

    jwk = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    text = f'private_key: "{row}"\n{jwk}\n'
    kinds = {f.kind for f in scan_text(text)}
    assert Kind.ED25519_PRIVATE_JWK in kinds
    assert {f.kind for f in detector._scan_bytes(text.encode(), "a_identity.yaml")} == kinds
    shown = hide_secrets(text)
    _assert_hidden(shown, D, row[40:80])
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "a_identity.yaml").write_text(text, encoding="utf-8")
    done = _run_scan("--json", str(tmp_path / "repo"), home=tmp_path)
    assert done.returncode == 1
    assert Kind.ED25519_PRIVATE_JWK.value in {f["kind"] for f in json.loads(done.stdout)}


def test_hiding_keys_never_fails(monkeypatch):
    from vouch.tools.scan import finders

    def broken(text):
        raise RuntimeError("a finder that fails")
        yield  # pragma: no cover

    monkeypatch.setattr(finders, "find_seed_settings", broken)
    assert finders.hide_secrets(f"a line with {D}") == finders.HIDDEN


# --------------------------------------------------------------------
# Large files read in parts
# --------------------------------------------------------------------


def _pretty_jwk() -> str:
    return json.dumps({"kty": "OKP", "crv": "Ed25519", "d": D}, indent=2)


@pytest.mark.parametrize("shift", range(0, 130, 3))
def test_a_key_across_a_cut_inside_its_lines_is_listed_once(shift, monkeypatch):
    import io

    from vouch.tools.scan import detector

    monkeypatch.setattr(detector, "MAX_FILE_BYTES", 40_000)
    monkeypatch.setattr(detector, "_OVERLAP_CHARS", 4_000)
    monkeypatch.setattr(detector, "_READ_BYTES", 8_192)
    line = "y" * 99 + "\n"
    jwk = _pretty_jwk()
    # The first part is 40,960 letters (five reads), and the next part starts
    # at the last line break 4,000 letters before its end: the key's lines sit
    # around that place.
    before = 40_960 - 4_000 - 100 + shift
    head = line * (before // len(line)) + "z" * (before % len(line))
    text = head + "\n" + jwk + "\n" + line * 500
    found: list = []
    detector._scan_stream(io.BytesIO(text.encode()), "f.json", True, found)
    first = text.count("\n", 0, text.index('"kty"')) + 1
    assert [(f.kind, f.line) for f in found] == [(Kind.ED25519_PRIVATE_JWK, first)]


def test_the_column_after_a_cut_inside_a_line_is_counted_from_the_line(monkeypatch):
    import io

    from vouch.tools.scan import detector

    monkeypatch.setattr(detector, "MAX_FILE_BYTES", 40_000)
    monkeypatch.setattr(detector, "_OVERLAP_CHARS", 4_000)
    monkeypatch.setattr(detector, "_READ_BYTES", 8_192)
    key = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})
    for at in (10, 37_000, 80_000, 123_457):
        text = "x" * at + " " + key + " " + "x" * 90_000
        found: list = []
        detector._scan_stream(io.BytesIO(text.encode()), "f.json", True, found)
        assert [(f.line, f.column) for f in found] == [(1, text.index('"crv"') + 1)], at


# --------------------------------------------------------------------
# What a clean answer covers
# --------------------------------------------------------------------


def test_a_link_to_a_folder_outside_the_scan_is_named(tmp_path):
    """The folder it leads to is not part of the scan, so the link does not
    fail it. The note says how to scan that folder."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "agent.json").write_text(
        json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"}), encoding="utf-8"
    )
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "secrets").symlink_to(outside, target_is_directory=True)
    # A link to a folder the scan reads anyway is not named.
    (repo / "manual").symlink_to(repo / "docs", target_is_directory=True)
    done = _run_scan(str(repo), home=tmp_path)
    assert done.returncode == 0
    assert "secrets" in done.stderr and str(outside) in done.stderr
    assert "run vouch scan on the folder it leads to" in done.stderr
    assert "not read" not in done.stderr
    assert "manual" not in done.stderr
    _assert_hidden(done.stdout + done.stderr, D)
    # Scanned on its own, the folder's key is found.
    assert _run_scan(str(outside), home=tmp_path).returncode == 1


def test_a_link_into_a_skipped_folder_does_not_fail_the_scan(tmp_path):
    repo = tmp_path / "repo"
    (repo / "build" / "api").mkdir(parents=True)
    (repo / "build" / "api" / "a.md").write_text("# api\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "api").symlink_to(repo / "build" / "api", target_is_directory=True)
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    done = _run_scan(str(repo), home=tmp_path)
    assert (done.returncode, done.stderr) == (0, "")


def test_a_link_to_a_folder_in_a_name_is_hidden(tmp_path):
    from vouch.tools.scan import detector

    outside = tmp_path / MULTIKEY
    outside.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "keys").symlink_to(outside, target_is_directory=True)
    left: list = []
    assert detector._scan_tree(repo, left) == ([], [])
    assert len(left) == 1
    _assert_hidden(detector._outside_to_text(left), MULTIKEY)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a named pipe")
def test_a_pipe_is_named_and_not_opened(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    os.mkfifo(repo / "pipe.env")
    done = _run_scan(str(repo), home=tmp_path)
    assert done.returncode == 3
    assert "pipe.env (not a plain file)" in done.stderr


@_NO_PERMISSIONS
def test_scan_path_names_what_it_did_not_read(tmp_path, caplog):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "secrets.json").write_text("{}", encoding="utf-8")
    locked = _closed(repo / "secrets.json")
    try:
        with caplog.at_level("WARNING", logger="vouch.tools.scan.detector"):
            assert scan_path(repo) == []
    finally:
        locked.chmod(0o600)
    assert "1 file or folder was not read" in caplog.text and "secrets" in caplog.text


def test_scan_path_names_a_link_out_of_the_scan(tmp_path, caplog):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "secrets").symlink_to(tmp_path, target_is_directory=True)
    with caplog.at_level("INFO", logger="vouch.tools.scan.detector"):
        assert scan_path(repo) == []
    assert "outside the scan" in caplog.text and "secrets" in caplog.text
    assert "not read" not in caplog.text


def test_every_kind_has_a_pattern_older_callers_can_run():
    from vouch.tools.scan import VOUCH_PATTERNS

    for pattern in VOUCH_PATTERNS:
        list(pattern.pattern.finditer("a line of text"))


# --------------------------------------------------------------------
# More ways of writing a JWK
# --------------------------------------------------------------------

_FLAT_FORMS = {
    "yaml in json": json.dumps({"config": "crv: Ed25519\nd: " + D}),
    "whole yaml in json": json.dumps({"c": "kty: OKP\ncrv: Ed25519\nd: " + D + "\nx: " + X + "\n"}),
    "toml in json": json.dumps({"c": '[jwk]\nkty = "OKP"\ncrv = "Ed25519"\nd = "' + D + '"\n'}),
    "settings in json": json.dumps({"c": "KTY: OKP\nCRV: Ed25519\nD: " + D}),
    "csv cell": 'name,key\nagent,"{""kty"":""OKP"",""crv"":""Ed25519"",""d"":""' + D + '""}"\n',
}


def _web_forms():
    from urllib.parse import quote, quote_plus

    compact = json.dumps({"kty": "OKP", "crv": "Ed25519", "d": D, "x": X}, separators=(",", ":"))
    return {
        "web address": "GET /cb?jwk=" + quote(compact) + " HTTP/1.1",
        "web address plus": "GET /cb?jwk=" + quote_plus(json.dumps({"crv": "Ed25519", "d": D})),
        "web address padded": "jwk=" + quote(json.dumps({"crv": "Ed25519", "d": D + "="})),
    }


@pytest.mark.parametrize("form", sorted(_FLAT_FORMS) + sorted(_web_forms()))
def test_a_jwk_in_more_ways_of_writing_is_found_and_hidden(form):
    text = {**_FLAT_FORMS, **_web_forms()}[form]
    found = scan_text(text, "f")
    assert [f.kind for f in found] == [Kind.ED25519_PRIVATE_JWK]
    # The same key has the same hash as in plain JSON.
    plain = scan_text(json.dumps({"crv": "Ed25519", "d": D}), "f")[0].matched_hash
    assert found[0].matched_hash == plain
    _assert_hidden(hide_secrets(text), D)
    _assert_hidden(found[0].snippet, D)


def test_a_percent_sign_with_no_quote_is_read_as_it_is():
    assert hide_secrets("progress 100%25 done") == "progress 100%25 done"
    assert scan_text("%22 and nothing else", "f") == []


def test_one_key_has_one_hash_with_or_without_padding():
    plain = scan_text(json.dumps({"crv": "Ed25519", "d": D}), "f")[0].matched_hash
    padded = scan_text(json.dumps({"crv": "Ed25519", "d": D + "="}), "f")[0].matched_hash
    assert plain == padded


def test_shares_far_apart_in_a_large_file_are_still_the_key(tmp_path):
    from vouch.tools.scan import detector

    shares = _shares(threshold=2, shares=3)
    line = "a line of a log that holds no key at all\n"
    filler = line * (2 * detector.MAX_FILE_BYTES // len(line) + 2)
    path = tmp_path / "big.log"
    path.write_text(shares[0] + "\n" + filler + shares[1] + "\n", encoding="utf-8")
    assert _ENOUGH in _kinds(scan_path(path))
    assert _run_scan(str(path), home=tmp_path).returncode == 1


def test_many_typed_keys_are_hidden_quickly():
    """Eight times the keys, in eight times the text, take about eight times
    as long to hide."""
    from _growth import TIMES, assert_grows_in_step

    from vouch.tools.scan.finders import bare_keys_in, hide_keys

    rng = random.Random("many typed keys")
    lines = [f"ED25519_SEED={rng.getrandbits(256):064x}\n" for _ in range(13_000)]
    text, few = "".join(lines), "".join(lines[: len(lines) // TIMES])
    keys, few_keys = bare_keys_in([text]), bare_keys_in([few])
    assert len(keys) == 13_000 and len(few_keys) == 13_000 // TIMES
    shown = hide_keys(text * 2, keys)
    assert not any(key in shown for key in keys[:200])
    assert_grows_in_step(lambda: hide_keys(few * 2, few_keys), lambda: hide_keys(text * 2, keys))


def _slashed_keys_case(count: int) -> Tuple[List[str], str, List[str]]:
    """``count`` base64 keys holding a ``/``, then a third as many typed
    seeds, and an answer that shows each key twice, once with every ``/``
    doubled."""
    from vouch.tools.scan.finders import bare_keys_in

    rng = random.Random(f"many keys with slashes {count}")
    keys: List[str] = []
    while len(keys) < count:
        text = base64.b64encode(rng.getrandbits(256).to_bytes(32, "big")).decode()
        if "/" in text:
            keys.append(text)
    argument = "\n".join(keys) + "\n"
    argument += "".join(f"ED25519_SEED={rng.getrandbits(256):064x}\n" for _ in range(count // 3))
    return keys, argument.replace("/", "//") + argument, bare_keys_in([argument])


def _fastest_hide(answer: str, typed: List[str], tries: int) -> Tuple[float, str]:
    from vouch.tools.scan.finders import hide_keys

    # The time this process worked. Time spent waiting for a busy machine is
    # not counted.
    best = float("inf")
    shown = ""
    for _ in range(tries):
        began = time.process_time()
        shown = hide_keys(answer, typed)
        best = min(best, time.process_time() - began)
    return best, shown


def test_many_typed_keys_split_by_slashes_are_hidden_quickly():
    # One key at a time took 1.7 s on a quiet machine, and its time grew
    # with the square of the input. A shared test machine can be several
    # times slower than that, and busy, so the test compares two sizes far
    # apart: eight times the keys takes about eight times as long when the
    # work grows in step with the input, and sixty-four times as long when
    # it grows with the square. Twenty-four sits well between the two.
    _, small_answer, small_typed = _slashed_keys_case(1_125)
    keys, answer, typed = _slashed_keys_case(9_000)
    small, _ = _fastest_hide(small_answer, small_typed, tries=5)
    large, shown = _fastest_hide(answer, typed, tries=3)
    assert large < 10 * _SLOW
    assert large < 24 * max(small, 0.01), (small, large)
    for key in keys[:300]:
        for piece in key.rstrip("=").split("/"):
            if len(piece) >= 8:
                assert piece not in shown


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58(raw: bytes) -> str:
    number = int.from_bytes(raw, "big")
    text = ""
    while number:
        number, rest = divmod(number, 58)
        text = _B58[rest] + text
    return text


def test_every_random_key_in_a_file_name_is_hidden():
    from vouch.tools.scan.finders import hide_name_keys

    rng = random.Random("keys in file names")
    missed = 0
    for _ in range(4_000):
        raw = rng.getrandbits(256).to_bytes(32, "big")
        for key in (
            _b64url(raw),
            _base58(raw),
            base64.b64encode(raw).decode().replace("/", "x"),
        ):
            for name in (f"{key}.json", f"agent-{key}.json"):
                missed += key[4:20] in hide_name_keys(name)
    assert missed == 0


def test_a_key_that_starts_inside_another_is_hidden_whole():
    from vouch.tools.scan.finders import HIDDEN, bare_keys_in, hide_keys

    # A made-up key typed whole and split by spaces gives pieces that overlap.
    key = "hULjR387b4FtHCf/Ek3ITxXcEa372R+n9AzFRqHPYFj="
    typed = bare_keys_in([key, key[:15] + " " + key[15:30] + " " + key[30:]])
    shown = hide_keys("file " + key.rstrip("=") + " done", typed)
    assert shown.startswith("file ") and shown.endswith(" done")
    for size in range(8, len(key)):
        assert not any(key[at : at + size] in shown for at in range(len(key) - size))
    assert HIDDEN in shown


def test_every_place_a_typed_key_is_found_is_hidden():
    from vouch.tools.scan.finders import HIDDEN, hide_keys

    rng = random.Random("overlapping keys")
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for _ in range(300):
        line = "".join(rng.choice(letters) for _ in range(rng.randrange(40, 90)))
        keys = []
        for _ in range(rng.randrange(2, 6)):
            at = rng.randrange(0, len(line) - 8)
            keys.append(line[at : at + rng.randrange(8, min(50, len(line) - at) + 1)])
        shown = hide_keys("x " + line + " y", keys)
        left = shown.split(HIDDEN)
        assert not any(key in part for key in keys for part in left)
        covered = [False] * len(line)
        for key in keys:
            at = line.find(key)
            while at != -1:
                covered[at : at + len(key)] = [True] * len(key)
                at = line.find(key, at + 1)
        # Every letter outside a key is still shown, in order.
        assert "".join(part for part in left).replace("x ", "", 1)[:-2] == "".join(
            letter for letter, hidden in zip(line, covered) if not hidden
        )


def test_many_keys_that_start_alike_are_hidden_quickly():
    from vouch.tools.scan.finders import hide_keys

    rng = random.Random("keys that start alike")
    keys = ["AAAAAAAA" + "".join(rng.choice("bcdefgh") for _ in range(36)) for _ in range(500)]
    text = " ".join(keys) + " " + "A" * 1_000_000

    def fastest(some):
        # The fastest of three runs, so a busy machine does not skew one run.
        best = None
        for _ in range(3):
            began = time.monotonic()
            out = hide_keys(text, some)
            took = time.monotonic() - began
            best = took if best is None else min(best, took)
        return best, out

    small, _ = fastest(keys[:50])
    large, shown = fastest(keys)
    # Trying each key in turn took 9 s, and ten times the keys took ten
    # times as long. Compare with fifty keys, so a slow machine does not fail.
    assert large < 8 * _SLOW
    assert large < 4 * max(small, 0.05), (small, large)
    assert not any(key in shown for key in keys)


def test_a_short_or_odd_key_given_by_hand_is_still_hidden():
    from vouch.tools.scan.finders import HIDDEN, hide_keys

    assert hide_keys("abcdefg here", ["abcdefg"]) == HIDDEN + " here"
    assert hide_keys("ab.cdefghijklmn", ["ab.cdefghijklmn", "cdefghijklmn"]) == HIDDEN
