"""A key pasted in the wrong place is not repeated by an error message.

Every key here is made up for the test.
"""

from __future__ import annotations

import io
import json
import logging
import sys

import pytest

from test_scan_own_keys import (
    D,
    MLDSA_SECRET,
    MULTIKEY,
    SEED,
    SLH_SECRET,
    _assert_hidden,
    _key_file,
)
from test_scan_own_keys import _pem
from vouch import cli
from vouch.keys import keyfile
from vouch.tools.scan.finders import HIDDEN, KeysHidden, hide_secrets

JWK = json.dumps({"crv": "Ed25519", "d": D, "kty": "OKP"})

#: What a person may paste: whole keys, and keys cut short or mistyped.
PASTED = {
    "multikey": MULTIKEY,
    "multikey cut": MULTIKEY[:-1],
    "multikey long": MULTIKEY + "x",
    "multikey mistyped": MULTIKEY[:20] + "0" + MULTIKEY[21:],
    "jwk": JWK,
    "jwk cut": JWK[:-1],
    "jwk no curve": json.dumps({"d": D, "kty": "OKP"}),
    "jwk in text": json.dumps(JWK),
    "jwk list": json.dumps({"d": [D]}),
    "keyring": "keyring:" + MULTIKEY,
    "named": "did:web:agent.example.com=" + MULTIKEY,
    "seed": "ED25519_SEED=" + SEED.hex(),
    # A key on its own looks the same as a hash. It is hidden because it was
    # typed in.
    "bare d": D,
    "bare seed": SEED.hex(),
    "bare seed 0x": "0x" + SEED.hex(),
    "bare d in a path": "/tmp/" + D + ".json",
}


def _run(argv, capsys):
    try:
        code = cli.main(argv)
    except SystemExit as stop:
        code = stop.code
    done = capsys.readouterr()
    return code, done.out + done.err


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    from vouch import autosign
    from vouch.keys import KeyManager

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vouch"))
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_POLICY", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    # The keystore folder is read when vouch.keys loads, so HOME alone does
    # not move it: a saved identity would land in the real one.
    keys = str(tmp_path / "vouch" / "keys")
    monkeypatch.setattr("vouch.keys.KEYS_DIR", keys)
    monkeypatch.setattr(KeyManager.__init__, "__defaults__", (keys,))
    autosign.reset_default_signer()
    yield
    autosign.reset_default_signer()


@pytest.mark.parametrize("name", sorted(PASTED))
@pytest.mark.parametrize(
    "command",
    [
        ["scan"],
        ["whoami", "--did"],
        ["sign", "a message", "--did"],
        ["verify"],
        ["trust"],
        ["bind"],
        ["delegate", "--to", "did:web:b.example.com", "--action", "a", "--max-spend"],
        ["trifecta"],
        ["grade"],
    ],
    ids=lambda c: c[0],
)
def test_an_error_does_not_repeat_a_pasted_key(command, name, capsys, monkeypatch):
    from vouch.profiles.reputation import grade

    def no_lookup(*_args, **_kwargs):
        raise AssertionError("a key was looked up as a domain")

    monkeypatch.setattr(grade, "grade_domain", no_lookup)
    code, output = _run([*command, PASTED[name]], capsys)
    assert code not in (0, None)
    assert output.strip()
    _assert_hidden(output, MULTIKEY[4:20], MULTIKEY[21:-1], D, SEED.hex())


def _std_with_marks() -> str:
    """A made-up key in standard base64 with a "+" and a "/" in it."""
    import base64
    import random

    for n in range(1000):
        text = base64.b64encode(random.Random(f"std {n}").getrandbits(256).to_bytes(32, "big"))
        if b"+" in text and b"/" in text:
            return text.decode()
    raise AssertionError("no such key")


def _more_typed():
    import base64

    std = _std_with_marks()
    return {
        "std on its own": (std, std),
        "std after a slash": ("/tmp/keys/" + std, std),
        "std after =": ("file=" + std, std),
        "std with no =": (std.rstrip("="), std.rstrip("=")),
        "64 bytes in hex": (SLH_SECRET.hex(), SLH_SECRET.hex()),
        "64 bytes in base64url": (
            base64.urlsafe_b64encode(SLH_SECRET).decode().rstrip("="),
            base64.urlsafe_b64encode(SLH_SECRET).decode().rstrip("="),
        ),
        "64 bytes in base64": (
            base64.b64encode(SLH_SECRET).decode(),
            base64.b64encode(SLH_SECRET).decode(),
        ),
    }


@pytest.mark.parametrize("name", sorted(_more_typed()))
@pytest.mark.parametrize("command", [["scan"], ["whoami", "--did"]], ids=lambda c: c[0])
def test_more_shapes_of_a_typed_key_are_hidden(command, name, capsys):
    value, secret = _more_typed()[name]
    code, output = _run([*command, value], capsys)
    assert code not in (0, None)
    assert output.strip()
    _assert_hidden(output, secret.rstrip("="))


@pytest.mark.parametrize("name", sorted(PASTED))
def test_git_verify_does_not_repeat_a_pasted_key(name, capsys):
    _code, output = _run(["git", "verify", PASTED[name]], capsys)
    assert output.strip()
    _assert_hidden(output, MULTIKEY[4:20], MULTIKEY[21:-1], D, SEED.hex())


def _std_with_two_slashes() -> str:
    """A made-up key in standard base64 with "//" in it."""
    import base64
    import random

    for n in range(100_000):
        text = base64.b64encode(random.Random(f"slashes {n}").getrandbits(256).to_bytes(32, "big"))
        if b"//" in text[1:-2]:
            return text.decode()
    raise AssertionError("no such key")


def test_a_key_whose_path_was_tidied_is_still_hidden(capsys, monkeypatch, caplog):
    from vouch import _operator_grant

    key = _std_with_two_slashes()
    code, output = _run(["scan", key], capsys)
    assert code == 2
    _assert_hidden(output, *[piece for piece in key.rstrip("=").split("/") if len(piece) >= 8])
    monkeypatch.setenv("VOUCH_GRANT", key)
    monkeypatch.setattr(_operator_grant, "_TOLD", set())
    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        with pytest.raises(_operator_grant.OperatorGrantError):
            _operator_grant.grant_for("did:web:agent.example.com")
    assert caplog.records
    _assert_hidden(caplog.text, *[piece for piece in key.rstrip("=").split("/") if len(piece) >= 8])


def test_a_public_did_key_is_still_shown(capsys):
    from vouch.tools.scan.finders import bare_keys_in

    did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    assert bare_keys_in([did]) == []


def test_a_whole_key_file_as_the_path_is_hidden(capsys):
    text = json.dumps(_key_file())
    code, output = _run(["scan", text], capsys)
    assert code == 2
    _assert_hidden(output, *[m["secretKeyMultibase"] for m in _key_file()["verificationMethod"]])


def test_the_error_stream_is_put_back(capsys):
    before = sys.stderr
    _run(["scan", "/nonexistent/here"], capsys)
    assert sys.stderr is before


def test_env_output_still_prints_the_key_it_is_asked_for(capsys, tmp_path):
    import vouch.keys

    code, output = _run(["init", "--env"], capsys)
    line = next(line for line in output.splitlines() if line.startswith("export VOUCH_KEY="))
    assert code == 0 and '"d":' in line and HIDDEN not in line
    # The identity init saves lands in this test's own folder.
    assert vouch.keys.KEYS_DIR.startswith(str(tmp_path))
    assert any((tmp_path / "vouch" / "keys").iterdir())


def test_the_hidden_stream_is_still_a_stream():
    under = io.StringIO()
    stream = KeysHidden(under)
    assert stream.write("plain") == 5 and stream.write(MULTIKEY) == len(MULTIKEY)
    handler = logging.StreamHandler(stream)
    handler.emit(logging.LogRecord("n", 30, "f", 1, "the key %s", (MULTIKEY,), None))
    stream.flush()
    assert under.getvalue() == f"plain{HIDDEN}the key {HIDDEN}\n"
    assert stream.isatty() is False


@pytest.mark.parametrize(
    "key",
    [
        keyfile.encode_secret("ML-DSA-44", MLDSA_SECRET),
        keyfile.encode_secret("ML-DSA-44", MLDSA_SECRET)[:200],
        keyfile.encode_secret("SLH-DSA-SHA2-128s", SLH_SECRET),
        keyfile.encode_secret("SLH-DSA-SHA2-128s", SLH_SECRET)[:-2],
        keyfile.encode_secret("ML-DSA-65", (MLDSA_SECRET * 2)[:4032]),
        keyfile.encode_secret("ML-DSA-87", (MLDSA_SECRET * 2)[:4896]),
        keyfile.encode_secret("ML-DSA-87", (MLDSA_SECRET * 2)[:4896])[:300],
    ],
    ids=("pq", "pq cut", "slh", "slh cut", "ml-dsa-65", "ml-dsa-87", "ml-dsa-87 cut"),
)
def test_hides_the_further_keys(key):
    assert hide_secrets(f"no file {key} here") == f"no file {HIDDEN} here"


def test_hides_a_pem_key():
    from cryptography.hazmat.primitives.serialization import PrivateFormat

    for form in (PrivateFormat.OpenSSH, PrivateFormat.PKCS8):
        for text in (_pem(form), repr(_pem(form)), _pem(form)[:120]):
            _assert_hidden(
                hide_secrets(text), *[t for t in text.split("\n") if t and "--" not in t]
            )


@pytest.mark.parametrize(
    "text",
    [
        "",
        "Error: there is no file agent.json",
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "sha256:" + SEED.hex(),
        json.dumps({"crv": "Ed25519", "kty": "OKP", "x": D}),
        "héllo \u2705 \udcff",
    ],
)
def test_other_text_is_left_as_it_is(text):
    assert hide_secrets(text) == text


@pytest.mark.parametrize("value", [D, SEED.hex()], ids=("d", "seed"))
@pytest.mark.parametrize(
    "command",
    [
        ["whoami"],
        ["sign", "a message"],
        ["delegate", "--to", "did:web:b.example.com", "--action", "a"],
    ],
    ids=lambda c: c[0],
)
def test_a_bare_key_given_as_the_did_is_not_shown(command, value, capsys):
    code, output = _run([*command, "--did", value], capsys)
    assert code not in (0, None)
    _assert_hidden(output, D, SEED.hex())


def test_a_bare_key_in_vouch_did_is_not_shown(monkeypatch, capsys):
    monkeypatch.setenv("VOUCH_DID", SEED.hex())
    code, output = _run(["whoami"], capsys)
    assert code not in (0, None)
    _assert_hidden(output, SEED.hex())


def test_a_did_given_is_shown(capsys):
    code, output = _run(["whoami", "--did", "did:web:agent.example.com"], capsys)
    assert code not in (0, None)
    assert "did:web:agent.example.com" in output


def test_a_hash_that_was_not_typed_in_is_left(capsys):
    """Only a bare key that was typed in is hidden: a hash the command prints
    is not."""
    under = io.StringIO()
    stream = KeysHidden(under, ["not-typed"])
    stream.write("sha256:" + SEED.hex() + " " + D)
    assert under.getvalue() == "sha256:" + SEED.hex() + " " + D


def test_an_uncaught_error_does_not_print_a_key(monkeypatch):
    """Python prints the traceback of an error no code caught after the
    command ends: the key in it is hidden."""
    import subprocess

    script = (
        "import vouch.cli as cli\n"
        "def boom(argv):\n"
        f"    raise RuntimeError('could not read {MULTIKEY} or ' + {SEED.hex()!r})\n"
        "cli._run_command = boom\n"
        f"cli.main(['--did', {SEED.hex()!r}])\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 1
    assert "RuntimeError: could not read [hidden] or [hidden]" in done.stderr
    _assert_hidden(done.stdout + done.stderr, MULTIKEY[4:20], SEED.hex())


def test_a_log_line_does_not_print_a_key(capsys):
    """A handler made before the command, which holds the old error stream,
    and one that wraps long lines, both show the key hidden."""
    before = io.StringIO()
    handler = logging.StreamHandler(before)
    log = logging.getLogger("vouch.test_hides")
    log.addHandler(handler)
    try:
        from vouch.tools.scan.finders import keys_hidden_on_stderr

        with keys_hidden_on_stderr(["--did", D]):
            log.warning("cannot read %s", "/tmp/ED25519_SEED=" + SEED.hex())
            log.warning("no identity for %s", D)
            try:
                raise ValueError("bad key " + MULTIKEY)
            except ValueError:
                log.exception("failed")
    finally:
        log.removeHandler(handler)
    said = before.getvalue()
    assert said.count(HIDDEN) >= 3
    _assert_hidden(said, MULTIKEY[4:20], SEED.hex(), D)
    # Outside the block, records are made as before.
    assert logging.getLogRecordFactory() is logging.LogRecord


def test_a_wrapped_log_line_does_not_split_a_key():
    rich = pytest.importorskip("rich.logging")
    from rich.console import Console

    from vouch.tools.scan.finders import keys_hidden_on_stderr

    out = io.StringIO()
    handler = rich.RichHandler(console=Console(file=out, width=40))
    log = logging.getLogger("vouch.test_hides_rich")
    log.addHandler(handler)
    try:
        with keys_hidden_on_stderr():
            log.warning("the grant cannot be used: /tmp/ED25519_SEED=%s", SEED.hex())
            log.warning("the grant cannot be used: %s", MULTIKEY)
    finally:
        log.removeHandler(handler)
    _assert_hidden(out.getvalue().replace("\n", "").replace(" ", ""), MULTIKEY[4:20], SEED.hex())


def test_bare_keys_are_read_out_of_what_was_typed():
    import base64

    from vouch.tools.scan.finders import bare_keys_in

    standard = base64.b64encode(SEED).decode()
    typed = [
        "--did",
        "https://example.com/r?k=" + D,
        "/tmp/" + SEED.hex() + ".txt",
        "0x" + SEED.hex(),
        standard,
        D[:20] + " " + D[20:],
        "sha256:" + "ab" * 32,
        "all-lowercase-and-long-enough-to-be-a-key-but-no",
        12345,
    ]
    keys = bare_keys_in(typed)
    assert {D, SEED.hex(), standard, D[:20], D[20:]} <= set(keys)
    assert "ab" * 32 not in keys
    assert all("lowercase" not in key for key in keys)
