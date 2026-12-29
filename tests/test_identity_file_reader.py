"""
How identity files and key files are read.

The same rules hold in the Python, Go and TypeScript readers: a path the user
names is followed through links (Kubernetes Secret volumes), files found in the
keystore never are, nesting is checked first on the raw text, numbers too long
for every reader are damage, and the JWK texts inside a file are read as
strictly as the file itself.
"""

import base64
import json
import os
import types

import pytest

from vouch.servers import common as server_common
from vouch.keys import (
    IdentityDamagedError,
    IdentityError,
    KeyManager,
    StoredKey,
    _check_stored_key,
    _ed25519_jwk_pair,
    _json_too_deep,
    _read_json_file,
    _scrypt_settings,
    generate_identity,
    load_identity_file,
)

DID = "did:web:agent.example.com"


@pytest.fixture(autouse=True)
def _private_files():
    """Files written here are the owner's alone, as the tools write them: a
    private key file others can read is refused."""
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)


def _seed(keys):
    d = json.loads(keys.private_key_jwk)["d"]
    return base64.urlsafe_b64decode(d + "=" * (-len(d) % 4))


def _identity_text(keys, **extra):
    data = {
        "v": 1,
        "id": keys.did or DID,
        "algo": "Ed25519",
        "public_key": keys.public_key_jwk,
        "encrypted": False,
        "private_key": keys.private_key_jwk,
    }
    data.update(extra)
    return json.dumps(data)


def _kubernetes_secret(tmp_path, name, text):
    """The layout a Secret volume has: every file is a link into a dated folder."""
    volume = tmp_path / "secret"
    dated = volume / "..2026_11_28_10_00_00.123456789"
    dated.mkdir(parents=True)
    (dated / name).write_text(text)
    # Mounted with defaultMode 0400: a key file must be private to its owner.
    os.chmod(dated / name, 0o400)
    os.symlink(dated.name, volume / "..data")
    os.symlink(f"..data/{name}", volume / name)
    return volume / name


# ---------------------------------------------------------------------------
# JWK text: the same bytes whichever jwcrypto release is installed
# ---------------------------------------------------------------------------


def test_jwk_pair_matches_generate_identity_byte_for_byte():
    for _ in range(5):
        keys = generate_identity("agent.example.com")
        private_jwk, public_jwk = _ed25519_jwk_pair(_seed(keys))
        assert private_jwk == keys.private_key_jwk
        assert public_jwk == keys.public_key_jwk
        assert "kid" not in json.loads(private_jwk) and "kid" not in json.loads(public_jwk)


def test_jwk_pair_refuses_a_seed_of_the_wrong_size():
    for bad in (b"", b"\x01" * 31, b"\x01" * 33, "x" * 32):
        with pytest.raises(ValueError):
            _ed25519_jwk_pair(bad)


def test_bare_jwk_file_gives_the_same_text_as_generate_identity(tmp_path):
    keys = generate_identity()
    path = tmp_path / "agent.jwk"
    path.write_text(keys.private_key_jwk)
    loaded = load_identity_file(str(path))
    assert loaded.private_key_jwk == keys.private_key_jwk
    assert loaded.public_key_jwk == keys.public_key_jwk


@pytest.mark.parametrize("x_form", ["padded", "standard alphabet", "other key"])
def test_bare_jwk_x_is_compared_as_exact_unpadded_text(tmp_path, x_form):
    keys = generate_identity()
    data = json.loads(keys.private_key_jwk)
    if x_form == "padded":
        data["x"] = data["x"] + "="
    elif x_form == "standard alphabet":
        data["x"] = data["x"].replace("-", "+").replace("_", "/") + "+"
    else:
        data["x"] = json.loads(generate_identity().public_key_jwk)["x"]
    path = tmp_path / "agent.jwk"
    path.write_text(json.dumps(data))
    with pytest.raises(IdentityDamagedError, match="does not match"):
        load_identity_file(str(path))


# ---------------------------------------------------------------------------
# Links: followed for a named path, never in the keystore
# ---------------------------------------------------------------------------


def test_named_path_follows_a_kubernetes_secret_volume(tmp_path):
    keys = generate_identity("agent.example.com")
    identity = _kubernetes_secret(tmp_path, "identity.json", _identity_text(keys))
    assert os.path.islink(identity)
    loaded = load_identity_file(str(identity))
    assert loaded.did == DID and loaded.private_key_jwk == keys.private_key_jwk

    bare = _kubernetes_secret(tmp_path / "b", "agent.jwk", keys.private_key_jwk)
    assert load_identity_file(str(bare)).public_key_jwk == keys.public_key_jwk


def test_server_key_follows_a_kubernetes_secret_volume(tmp_path):
    from vouch.keys import keyfile

    keys = generate_identity("agent.example.com")
    text = keyfile.dumps(keyfile.from_key_pair(keys))
    path = _kubernetes_secret(tmp_path, "agent-key.json", text)
    resolved = server_common.resolve_identity(key_path=str(path), did=DID, environ={})
    assert resolved.did == DID and resolved.source == server_common.KEY_FROM_FILE
    assert json.loads(resolved.private_jwk)["d"] == json.loads(keys.private_key_jwk)["d"]


def test_server_key_file_is_the_multikey_format_only(tmp_path):
    """--key takes the Multikey key file; an older JWK or identity file is
    refused with the command that converts it."""
    keys = generate_identity("agent.example.com")
    for name, text in (
        ("agent.jwk", keys.private_key_jwk),
        ("identity.json", _identity_text(keys)),
    ):
        path = tmp_path / name
        path.write_text(text)
        os.chmod(path, 0o600)
        with pytest.raises(server_common.SetupError, match="vouch keys convert"):
            server_common.resolve_identity(key_path=str(path), did=DID, environ={})


def test_vitals_key_follows_a_kubernetes_secret_volume(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from vouch.servers.vitals import server as vitals_server

    for name in (
        server_common.SEED_ENV,
        server_common.PRIVATE_KEY_ENV,
        server_common.PASSPHRASE_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    from vouch.keys import keyfile

    keys = generate_identity("agent.example.com")
    path = _kubernetes_secret(tmp_path, "key.json", keyfile.dumps(keyfile.from_key_pair(keys)))
    args = types.SimpleNamespace(key=str(path), dev=False, did=None, create_identity=False)
    did, private_jwk, created = vitals_server._vitals_identity(args)
    assert did == DID and created is None
    assert json.loads(private_jwk)["d"] == json.loads(keys.private_key_jwk)["d"]


def test_a_link_to_a_fifo_is_refused_without_blocking(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    link = tmp_path / "agent.jwk"
    os.symlink(fifo, link)
    with pytest.raises(IdentityDamagedError, match="not a regular file"):
        load_identity_file(str(link))
    with pytest.raises(server_common.SetupError, match="not a regular file"):
        server_common.resolve_identity(key_path=str(link), did=DID, environ={})


def test_a_link_to_a_file_over_one_mebibyte_is_refused(tmp_path):
    big = tmp_path / "big.json"
    big.write_bytes(b" " * ((1 << 20) + 1))
    os.chmod(big, 0o600)
    link = tmp_path / "agent.jwk"
    os.symlink(big, link)
    with pytest.raises(IdentityDamagedError, match="too large"):
        load_identity_file(str(link))
    with pytest.raises(server_common.SetupError, match="too large"):
        server_common.resolve_identity(key_path=str(link), did=DID, environ={})


def test_a_link_to_a_directory_or_nowhere_is_refused(tmp_path):
    (tmp_path / "folder").mkdir()
    os.symlink(tmp_path / "folder", tmp_path / "to-folder")
    os.symlink(tmp_path / "missing", tmp_path / "dangling")
    with pytest.raises(IdentityDamagedError, match="not a regular file"):
        load_identity_file(str(tmp_path / "to-folder"))
    with pytest.raises(FileNotFoundError):
        load_identity_file(str(tmp_path / "dangling"))


def test_a_file_swapped_after_it_was_resolved_is_refused(tmp_path, monkeypatch):
    keys = generate_identity()
    real = tmp_path / "real.jwk"
    real.write_text(keys.private_key_jwk)
    other = tmp_path / "other.jwk"
    other.write_text(generate_identity().private_key_jwk)
    resolved = os.path.realpath

    def resolve_then_swap(path):
        target = resolved(path)
        if target == str(real):
            os.replace(other, real)  # a different file now sits at the resolved path
        return target

    stat_of_old = os.lstat(real)
    monkeypatch.setattr(os.path, "realpath", resolve_then_swap)
    monkeypatch.setattr(os, "lstat", lambda p, _s=stat_of_old: _s)
    with pytest.raises(IdentityDamagedError, match="replaced"):
        _read_json_file(str(real), follow_links=True)


def test_keystore_files_are_never_read_through_a_link(tmp_path):
    km = KeyManager(str(tmp_path / "keys"))
    keys = generate_identity("agent.example.com")
    # A link to a file beside it, so the name still resolves inside the keystore.
    beside = tmp_path / "keys" / "identity.data"
    beside.write_text(_identity_text(keys))
    os.symlink(beside.name, km._path_named_for(DID))
    with pytest.raises(IdentityError, match="is a link, and links are not followed there"):
        km.load_identity(DID)
    assert km.get_public_key(DID) is None
    assert km.list_identities() == []


def test_listing_passes_over_anything_that_is_not_a_regular_file(tmp_path):
    km = KeyManager(str(tmp_path / "keys"))
    keys = generate_identity("agent.example.com")
    km.save_identity(keys)
    keystore = tmp_path / "keys"
    (keystore / "folder.json").mkdir()
    os.mkfifo(keystore / "pipe.json")
    os.symlink(km._get_filename(DID), keystore / "link.json")
    (keystore / ".hidden.json").write_text(_identity_text(generate_identity("x.example")))
    listed = km.list_identities()
    assert [entry["did"] for entry in listed] == [DID]


# ---------------------------------------------------------------------------
# The file is closed whatever goes wrong while it is read
# ---------------------------------------------------------------------------


def _open_fds():
    return len(os.listdir("/proc/self/fd"))


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
@pytest.mark.parametrize("failing", ["fstat", "read"])
def test_no_file_descriptor_is_left_open(tmp_path, monkeypatch, failing):
    path = tmp_path / "agent.jwk"
    path.write_text(generate_identity().private_key_jwk)
    real = getattr(os, failing)

    def broken(*args, **kwargs):
        raise OSError(5, "Input/output error")

    before = _open_fds()
    monkeypatch.setattr(os, failing, broken)
    for _ in range(20):
        with pytest.raises(OSError):
            _read_json_file(str(path))
    monkeypatch.setattr(os, failing, real)
    assert _open_fds() == before


# ---------------------------------------------------------------------------
# Depth first, numbers every reader can hold, strict JWK texts
# ---------------------------------------------------------------------------


def test_depth_scan_counts_brackets_outside_strings_only():
    assert not _json_too_deep("[" * 64 + "]" * 64)
    assert _json_too_deep("[" * 65 + "]" * 65)
    assert _json_too_deep(b"[" * 65)  # whatever else is wrong with it
    assert not _json_too_deep('{"a": "' + "[" * 100 + '"}')
    assert not _json_too_deep('{"a": "\\"' + "[" * 100 + '"}')  # escaped quote stays inside
    assert _json_too_deep('{"a": "\\\\"' + ", " + "[" * 65 + "]" * 65 + "}")
    assert not _json_too_deep('"' + "[" * 100)  # an unclosed string runs to the end
    assert _json_too_deep(b'{"a": "\xff", "b": ' + b"{" * 70)


def _write(tmp_path, text):
    path = tmp_path / "identity.json"
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    os.chmod(path, 0o600)
    return str(path)


def test_identity_file_nested_too_deeply_is_damaged_first(tmp_path):
    keys = generate_identity("agent.example.com")
    ok = _identity_text(keys)[:-1] + ', "extra": ' + "[" * 63 + "]" * 63 + "}"
    assert load_identity_file(_write(tmp_path, ok)).did == DID
    deep = _identity_text(keys)[:-1] + ', "extra": ' + "[" * 64 + "]" * 64 + "}"
    with pytest.raises(IdentityDamagedError, match=r"nested too deeply \(more than 64 levels\)"):
        load_identity_file(_write(tmp_path, deep))
    # Depth is decided before UTF-8, JSON and repeated names.
    for broken in (
        deep.encode()[:-1] + b"\xff",
        deep.replace('"algo"', '"id": "x", "algo"'),
        deep.replace('"extra"', '"n": NaN, "extra"'),
    ):
        with pytest.raises(IdentityDamagedError, match="nested too deeply"):
            load_identity_file(_write(tmp_path, broken))


@pytest.mark.parametrize("where", ["file", "private_key text", "public_key text"])
def test_numbers_longer_than_any_reader_holds_are_damage(tmp_path, where):
    keys = generate_identity("agent.example.com")
    long_number = "7" * 4301
    if where == "file":
        text = _identity_text(keys)[:-1] + ', "extra": ' + long_number + "}"
    else:
        member = "private_key" if where == "private_key text" else "public_key"
        jwk_text = getattr(keys, member + "_jwk")[:-1] + ', "n": ' + long_number + "}"
        text = _identity_text(keys, **{member: jwk_text})
    path = _write(tmp_path, text)
    with pytest.raises(IdentityDamagedError, match="holds a number that is too long"):
        load_identity_file(path)
    if where == "file":
        # A server's --key reads JSON as strictly (the JWK texts inside an
        # identity file never reach it: it reads only the Multikey key file).
        with pytest.raises(server_common.SetupError, match="holds a number that is too long"):
            server_common.resolve_identity(key_path=path, environ={})

    # The keystore readers answer too, without crashing.
    km = KeyManager(str(tmp_path / "keys"))
    with open(km._get_filename(DID), "w") as f:
        f.write(text)
    with pytest.raises(IdentityDamagedError, match="too long"):
        km.load_identity(DID)
    if where == "file":
        assert km.get_public_key(DID) is None
        assert km.list_identities() == []


def test_a_number_of_4300_digits_is_read(tmp_path):
    keys = generate_identity("agent.example.com")
    text = _identity_text(keys)[:-1] + ', "extra": -' + "7" * 4300 + "}"
    assert load_identity_file(_write(tmp_path, text)).did == DID


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
@pytest.mark.parametrize("member", ["private_key", "public_key"])
def test_jwk_texts_inside_a_file_are_strict_json(tmp_path, constant, member):
    keys = generate_identity("agent.example.com")
    jwk_text = getattr(keys, member + "_jwk")[:-1] + ', "n": ' + constant + "}"
    path = _write(tmp_path, _identity_text(keys, **{member: jwk_text}))
    with pytest.raises(IdentityDamagedError):
        load_identity_file(path)
    with pytest.raises(server_common.SetupError):
        server_common.resolve_identity(key_path=path, environ={})


def test_jwk_text_nested_too_deeply_inside_a_file_is_damage(tmp_path):
    keys = generate_identity("agent.example.com")
    jwk_text = keys.private_key_jwk[:-1] + ', "n": ' + "[" * 64 + "]" * 64 + "}"
    path = _write(tmp_path, _identity_text(keys, private_key=jwk_text))
    with pytest.raises(IdentityDamagedError, match="nested too deeply"):
        load_identity_file(path)


def test_environment_jwk_is_strict_json(monkeypatch):
    keys = generate_identity()
    for bad in (
        keys.private_key_jwk[:-1] + ', "n": NaN}',
        keys.private_key_jwk[:-1] + ', "n": ' + "1" * 5000 + "}",
    ):
        with pytest.raises(server_common.SetupError, match="VOUCH_KEY|not a JWK"):
            server_common.resolve_identity(did=DID, environ={server_common.KEY_ENV: bad})


# ---------------------------------------------------------------------------
# scrypt settings no reader can run
# ---------------------------------------------------------------------------


def _params(n, r, p=1):
    return {"n": n, "r": r, "p": p, "salt": base64.b64encode(b"s" * 16).decode()}


def test_scrypt_n_must_be_below_two_to_the_sixteen_r():
    for n, r in ((1 << 16, 1), (1 << 17, 1), (1 << 32, 2), (1 << 48, 3)):
        with pytest.raises(IdentityDamagedError, match="passphrase settings are malformed"):
            _scrypt_settings(_params(n, r))
    for n, r in ((1 << 15, 1), (1 << 14, 8), (1 << 16, 2)):
        assert _scrypt_settings(_params(n, r))[1:] == (n, r, 1)


def test_locked_file_with_impossible_scrypt_settings_is_damaged(tmp_path):
    km = KeyManager(str(tmp_path))
    keys = generate_identity("agent.example.com")
    km.save_identity(keys, password="pw")
    path = km._get_filename(DID)
    with open(path) as f:
        data = json.load(f)
    data["kdf"]["params"].update(n=1 << 16, r=1)
    with open(path, "w") as f:
        json.dump(data, f)
    with pytest.raises(IdentityDamagedError, match="malformed"):
        km.load_identity(DID, "pw")


# ---------------------------------------------------------------------------
# The ML-DSA-44 key check needs no post-quantum package
# ---------------------------------------------------------------------------


def _mldsa_key():
    pytest.importorskip("pqcrypto.sign.ml_dsa_44", reason="post-quantum package not installed")
    from vouch.keys import new_post_quantum_key

    return new_post_quantum_key()


def test_stored_key_check_finds_every_flipped_bit_region():
    from vouch.crypto import multikey

    key = _mldsa_key()
    _check_stored_key(key)
    public = multikey.decode(key.public_key)[1]
    # rho, K is not checked, tr, s1, s2 and t0 of the private key.
    for offset in (0, 31, 64, 127, 128, 128 + 383, 128 + 384, 128 + 767, 896, 2559):
        damaged = bytearray(key.private_key)
        damaged[offset] ^= 0x01
        bad = StoredKey(key.id, key.alg, key.public_key, bytes(damaged))
        with pytest.raises(IdentityDamagedError):
            _check_stored_key(bad)
    for offset in (0, 32, 700, 1311):
        damaged = bytearray(public)
        damaged[offset] ^= 0x01
        bad = StoredKey(
            key.id, key.alg, multikey.encode_mldsa44_public(bytes(damaged)), key.private_key
        )
        with pytest.raises(IdentityDamagedError, match="does not match"):
            _check_stored_key(bad)


def test_keystore_reads_and_checks_the_post_quantum_key_without_pqcrypto(tmp_path, monkeypatch):
    from vouch.crypto import data_integrity_hybrid, multikey

    keys = generate_identity("agent.example.com")
    keys.additional_keys.append(_mldsa_key())
    km = KeyManager(str(tmp_path))
    km.save_identity(keys, plain=True)

    def missing():
        raise ImportError("no pqcrypto")

    monkeypatch.setattr(data_integrity_hybrid, "_import_pqcrypto", missing)
    assert km.load_identity(DID).mldsa44_keypair() == keys.mldsa44_keypair()
    km.save_identity(km.load_identity(DID), plain=True)  # saving checks the key too

    # Damage is still found: a public key that is not this private key's.
    other = multikey.encode_mldsa44_public(bytes(1312))
    path = km._get_filename(DID)
    with open(path) as f:
        data = json.load(f)
    data["keys"][0]["public_key"] = other
    with open(path, "w") as f:
        json.dump(data, f)
    with pytest.raises(IdentityDamagedError, match="does not match"):
        km.load_identity(DID)


@pytest.mark.parametrize(
    "private_key", [None, 5, 100000000000, 10**4000, True, {"kty": "OKP"}, ["x"]]
)
def test_private_key_that_is_not_text_is_damage(tmp_path, private_key):
    keys = generate_identity("agent.example.com")
    data = json.loads(_identity_text(keys))
    data["private_key"] = private_key
    path = _write(tmp_path, json.dumps(data))
    with pytest.raises(IdentityDamagedError, match="its Ed25519 key cannot be read"):
        load_identity_file(path)
    km = KeyManager(str(tmp_path / "keys"))
    with open(km._get_filename(DID), "w") as f:
        json.dump(data, f)
    with pytest.raises(IdentityDamagedError, match="its Ed25519 key cannot be read"):
        km.load_identity(DID)
    with pytest.raises(server_common.SetupError):
        server_common.resolve_identity(key_path=path, environ={})


@pytest.mark.parametrize("value", [None, 5, 100000000000, {"a": 1}, ["["] * 100, 1.5])
def test_depth_scan_and_parser_take_only_text(value):
    from vouch.keys import _JSONProblem, _load_json_text

    assert _json_too_deep(value) is False
    with pytest.raises(_JSONProblem, match="not valid JSON"):
        _load_json_text(value)


# ---------------------------------------------------------------------------
# Round four: folder names that look like patterns, padding, link loops
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("folder", ["home[1]", "a*b", "q?x", "[!x]"])
def test_keystore_in_a_folder_whose_name_looks_like_a_pattern(tmp_path, folder):
    km = KeyManager(str(tmp_path / folder / ".vouch" / "keys"))
    keys = generate_identity("agent.example.com")
    km.create_identity(keys)
    assert [entry["did"] for entry in km.list_identities()] == [DID]


@pytest.mark.parametrize("padding, accepted", [("", True), ("=", True), ("==", False)])
def test_identity_file_d_takes_only_the_padding_its_length_needs(tmp_path, padding, accepted):
    keys = generate_identity("agent.example.com")
    private = json.loads(keys.private_key_jwk)
    private["d"] += padding
    text = _identity_text(keys, private_key=json.dumps(private))
    km = KeyManager(str(tmp_path / "keys"))
    with open(km._get_filename(DID), "w") as f:
        f.write(text)
    if accepted:
        loaded = km.load_identity(DID)
        # Handed on without padding, so every jwcrypto release takes it.
        assert json.loads(loaded.private_key_jwk) == json.loads(keys.private_key_jwk)
        from vouch.signer import Signer

        Signer(private_key=loaded.private_key_jwk, did=DID)
    else:
        with pytest.raises(IdentityDamagedError, match="cannot be read"):
            km.load_identity(DID)
    bare = tmp_path / "agent.jwk"
    bare.write_text(json.dumps(private))
    if accepted:
        assert load_identity_file(str(bare)).private_key_jwk == keys.private_key_jwk
    else:
        with pytest.raises(IdentityDamagedError, match="32-byte"):
            load_identity_file(str(bare))


def test_a_link_loop_is_not_a_regular_file(tmp_path):
    os.symlink("b.jwk", tmp_path / "a.jwk")
    os.symlink("a.jwk", tmp_path / "b.jwk")
    os.symlink("self.jwk", tmp_path / "self.jwk")
    for name in ("a.jwk", "self.jwk"):
        with pytest.raises(IdentityDamagedError, match="not a regular file"):
            load_identity_file(str(tmp_path / name))
        with pytest.raises(server_common.SetupError, match="not a regular file"):
            server_common.resolve_identity(key_path=str(tmp_path / name), did=DID, environ={})


def test_a_looping_keystore_folder_gives_a_clean_error(tmp_path):
    loop = tmp_path / "keys"
    os.symlink("keys/sub", loop)
    with pytest.raises(OSError) as error:
        KeyManager(str(loop))
    assert error.value.strerror.startswith(f"cannot use the keystore {loop}")
    dangling = tmp_path / "gone"
    os.symlink(tmp_path / "nowhere", dangling)
    with pytest.raises(OSError, match="cannot use the keystore"):
        KeyManager(str(dangling))
    # A link to a real folder is a usable keystore.
    (tmp_path / "real").mkdir()
    os.symlink(tmp_path / "real", tmp_path / "linked")
    assert KeyManager(str(tmp_path / "linked")).list_identities() == []


def test_named_path_with_a_trailing_slash_is_resolved_like_realpath(tmp_path):
    keys = generate_identity()
    path = tmp_path / "agent.jwk"
    path.write_text(keys.private_key_jwk)
    assert load_identity_file(str(path) + "/").public_key_jwk == keys.public_key_jwk
