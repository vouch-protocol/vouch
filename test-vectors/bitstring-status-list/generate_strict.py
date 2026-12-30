"""
Generate the strict-profile vector (test-vectors/bitstring-status-list/strict-profile.json).

Every implementation applies the same strict profile when it reads a status
bit, and the same full check when it decides a credential's status:

profile_cases (verify_status: structure and bit only)
  - statusListIndex is a string matching ^(0|[1-9][0-9]*)$, inside the list
  - statusPurpose is revocation, suspension or message, on both sides, equal
  - the list's type is an array containing "BitstringStatusListCredential"
  - the list's id equals the entry's statusListCredential (a string)
  - encodedList is "u" + base64url without padding, canonical trailing bits
  - exactly one gzip member (RFC 1952: CM 8, no reserved FLG bits, correct
    FHCRC when present, correct CRC-32 and ISIZE), nothing after it
  - decompressed size at most 16 MiB, bitstring at least 131,072 bits
  Expected: {"bit": true|false} or {"error": true}.

credential_cases (the full check: list signature, issuer, window, then bit)
  The status list is signed with eddsa-jcs-2022 by a fixed did:key issuer.
  Expected reason: status_ok, revoked, suspended or status_unavailable.

Expected values are written by hand below; the generator stops if the Python
reference disagrees with any of them.

Run from the repository root:

    PYTHONPATH=. python test-vectors/bitstring-status-list/generate_strict.py
"""

import base64
import copy
import json
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from vouch.crypto import data_integrity
from vouch.status.list import (
    StatusList,
    StatusListError,
    build_status_list_credential,
    build_status_list_entry,
    check_credential_status,
    verify_status,
)
from vouch.did.key import did_key_from_ed25519_public

URL = "https://issuer.example/status/1"
SET_BITS = [0, 1, 7, 8, 15, 100, 131071]
NOW = "2026-01-15T00:00:00Z"
# A fixed test seed: Ed25519 signatures are deterministic, so the vector is too.
SEED = bytes(range(32))


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def gz(raw: bytes) -> bytes:
    """One gzip member written the way every encoder writes it: the fixed
    header (MTIME 0, XFL 2, OS 255), zlib's level-9 raw deflate, CRC-32 and
    size. Written here with zlib, independently of the SDK's encoder."""
    deflate = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS, zlib.DEF_MEM_LEVEL, 0)
    body = deflate.compress(raw) + deflate.flush()
    header = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff"
    return header + body + struct.pack("<II", zlib.crc32(raw) & 0xFFFFFFFF, len(raw) & 0xFFFFFFFF)


def bits_with(n_bytes: int, set_bits) -> bytes:
    out = bytearray(n_bytes)
    for i in set_bits:
        out[i // 8] |= 1 << (7 - i % 8)
    return bytes(out)


RAW = bits_with(131072 // 8, SET_BITS)
GZ = gz(RAW)
ENC = "u" + b64u(GZ)

_lst = StatusList(status_list_id=URL)
for _i in SET_BITS:
    _lst.revoke(_i)
assert _lst.encode() == ENC

BASE_SL = build_status_list_credential(
    issuer_did="did:web:issuer.example",
    status_list=_lst,
    valid_from=datetime(2026, 1, 1, tzinfo=timezone.utc),
)
BASE_CS = build_status_list_entry(status_list_credential=URL, status_list_index=7)

_DEL = object()
_NULL = object()
profile = []


def add(name, expected, cs=None, sl=None):
    profile.append(
        {
            "name": name,
            "credentialStatus": copy.deepcopy(BASE_CS) if cs is None else cs,
            "statusListCredential": copy.deepcopy(BASE_SL) if sl is None else sl,
            "expected": expected,
        }
    )


def cs_with(**kv):
    c = copy.deepcopy(BASE_CS)
    for k, v in kv.items():
        if v is _DEL:
            c.pop(k, None)
        else:
            c[k] = v
    return c


def sl_with(enc=None, subject=None, **kv):
    s = copy.deepcopy(BASE_SL)
    if enc is not None:
        s["credentialSubject"]["encodedList"] = enc
    for k, v in (subject or {}).items():
        if v is _DEL:
            s["credentialSubject"].pop(k, None)
        else:
            s["credentialSubject"][k] = v
    for k, v in kv.items():
        if v is _DEL:
            s.pop(k, None)
        else:
            s[k] = v
    return s


BIT_T = {"bit": True}
BIT_F = {"bit": False}
ERR = {"error": True}

# ---- baseline ----
add("baseline_set_7", BIT_T)
add("baseline_clear_5", BIT_F, cs=cs_with(statusListIndex="5"))
add("index_zero", BIT_T, cs=cs_with(statusListIndex="0"))
add("last_index_131071", BIT_T, cs=cs_with(statusListIndex="131071"))
add("out_of_range_131072", ERR, cs=cs_with(statusListIndex="131072"))

# ---- index grammar ----
for label, val in [
    ("idx_space_7", " 7"),
    ("idx_plus_7", "+7"),
    ("idx_leading_zero_07", "07"),
    ("idx_underscore_0_7", "0_7"),
    ("idx_hex_0x7", "0x7"),
    ("idx_float_str_7.0", "7.0"),
    ("idx_exp_str_7e0", "7e0"),
    ("idx_empty_str", ""),
    ("idx_ws_only", " "),
    ("idx_neg_zero", "-0"),
    ("idx_neg_one", "-1"),
    ("idx_arabic_indic_7", "٧"),
    ("idx_fullwidth_7", "７"),
    ("idx_num_7", 7),
    ("idx_num_7.0", 7.0),
    ("idx_num_7.5", 7.5),
    ("idx_num_neg1", -1),
    ("idx_bool_true", True),
    ("idx_null", None),
    ("idx_list_7", ["7"]),
    ("idx_2pow64", "18446744073709551616"),
    ("idx_2pow64_plus7", str(2**64 + 7)),
    ("idx_huge_30_nines", "9" * 30),
    ("idx_trailing_nl", "7\n"),
]:
    add(label, ERR, cs=cs_with(statusListIndex=val))
add("idx_missing", ERR, cs=cs_with(statusListIndex=_DEL))

# ---- purpose ----
add(
    "purpose_both_missing",
    ERR,
    cs=cs_with(statusPurpose=_DEL),
    sl=sl_with(subject={"statusPurpose": _DEL}),
)
add(
    "purpose_both_unknown_foo",
    ERR,
    cs=cs_with(statusPurpose="foo"),
    sl=sl_with(subject={"statusPurpose": "foo"}),
)
add("purpose_case_mismatch", ERR, cs=cs_with(statusPurpose="Revocation"))
add("purpose_entry_suspension_list_revocation", ERR, cs=cs_with(statusPurpose="suspension"))
add(
    "purpose_both_suspension",
    BIT_T,
    cs=cs_with(statusPurpose="suspension"),
    sl=sl_with(subject={"statusPurpose": "suspension"}),
)
add(
    "purpose_both_message",
    BIT_T,
    cs=cs_with(statusPurpose="message"),
    sl=sl_with(subject={"statusPurpose": "message"}),
)
add("purpose_list_array", ERR, sl=sl_with(subject={"statusPurpose": ["revocation"]}))
add(
    "purpose_both_array",
    ERR,
    cs=cs_with(statusPurpose=["revocation"]),
    sl=sl_with(subject={"statusPurpose": ["revocation"]}),
)
add(
    "purpose_both_null",
    ERR,
    cs=cs_with(statusPurpose=None),
    sl=sl_with(subject={"statusPurpose": None}),
)

# ---- types ----
add("sl_type_string", ERR, sl=sl_with(type="BitstringStatusListCredential"))
add("sl_type_substring_string", ERR, sl=sl_with(type="NotABitstringStatusListCredentialAtAll"))
add(
    "sl_type_substring_in_array",
    ERR,
    sl=sl_with(type=["VerifiableCredential", "XBitstringStatusListCredential"]),
)
add("sl_type_object_key", ERR, sl=sl_with(type={"BitstringStatusListCredential": 1}))
add("sl_type_missing_bslc", ERR, sl=sl_with(type=["VerifiableCredential"]))
add("sl_type_only_bslc", BIT_T, sl=sl_with(type=["BitstringStatusListCredential"]))
add("cs_type_array", ERR, cs=cs_with(type=["BitstringStatusListEntry"]))
add("cs_type_missing", ERR, cs=cs_with(type=_DEL))
add("subject_type_array", ERR, sl=sl_with(subject={"type": ["BitstringStatusList"]}))
_s = sl_with()
_s["credentialSubject"] = [_s["credentialSubject"]]
add("subject_is_array", ERR, sl=_s)
_s = sl_with()
_s["credentialSubject"] = "x"
add("subject_is_string", ERR, sl=_s)
add("subject_missing", ERR, sl=sl_with(credentialSubject=_DEL))
add("encodedList_int", ERR, sl=sl_with(enc=5))
add("encodedList_list", ERR, sl=sl_with(enc=[ENC]))
add("encodedList_empty", ERR, sl=sl_with(enc=""))
add("encodedList_only_u", ERR, sl=sl_with(enc="u"))
add("encodedList_missing", ERR, sl=sl_with(subject={"encodedList": _DEL}))

# ---- id binding ----
add("id_trailing_slash", ERR, sl=sl_with(id=URL + "/"))
add("id_missing", ERR, sl=sl_with(id=_DEL))
add("id_case", ERR, sl=sl_with(id=URL.upper()))
add(
    "ref_nonstring_obj",
    ERR,
    cs=cs_with(statusListCredential={"id": URL}),
    sl=sl_with(id={"id": URL}),
)
add("ref_missing", ERR, cs=cs_with(statusListCredential=_DEL))

# ---- multibase / base64url ----
add("b64_std_alphabet", ERR, sl=sl_with(enc="u" + base64.b64encode(GZ).rstrip(b"=").decode()))
_mid = len(ENC) // 2
for label, ch in [("newline", "\n"), ("space", " "), ("bang", "!"), ("dot", "."), ("eq", "=")]:
    add(f"b64_{label}_inserted", ERR, sl=sl_with(enc=ENC[:_mid] + ch + ENC[_mid:]))
add("multibase_no_prefix", ERR, sl=sl_with(enc=ENC[1:]))
add("multibase_upper_U", ERR, sl=sl_with(enc="U" + ENC[1:]))
add("multibase_z_base58", ERR, sl=sl_with(enc="z" + ENC[1:]))
_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
# A member with a one-letter FNAME field, so its length leaves trailing bits.
_named = GZ[:3] + bytes([0x08]) + GZ[4:10] + b"a\x00" + GZ[10:]
assert len(_named) % 3, "the named member must leave trailing bits to flip"
_enc_named = "u" + b64u(_named)
add("gzip_fname_field", BIT_T, sl=sl_with(enc=_enc_named))
_v = _alpha.index(_enc_named[-1])
_v2 = _v | (0x0F if len(_named) % 3 == 1 else 0x03)
assert _v2 != _v
add("b64_noncanonical_trailing_bits", ERR, sl=sl_with(enc=_enc_named[:-1] + _alpha[_v2]))
_padded = "u" + base64.urlsafe_b64encode(_named).decode()
assert _padded.endswith("=")
add("b64_with_padding", ERR, sl=sl_with(enc=_padded))
add("b64_length_mod4_is_1", ERR, sl=sl_with(enc=ENC + "A"))

# ---- compression ----
add("zlib_wrapper_not_gzip", ERR, sl=sl_with(enc="u" + b64u(zlib.compress(RAW, 9))))
_co = zlib.compressobj(9, zlib.DEFLATED, -15)
_rawdef = _co.compress(RAW) + _co.flush()
add("raw_deflate_not_gzip", ERR, sl=sl_with(enc="u" + b64u(_rawdef)))
add("uncompressed_raw_bits", ERR, sl=sl_with(enc="u" + b64u(RAW)))
_second = gz(bits_with(131072 // 8, [3]))
add("multi_member_idx7_in_first", ERR, sl=sl_with(enc="u" + b64u(GZ + _second)))
add(
    "multi_member_idx_in_second",
    ERR,
    cs=cs_with(statusListIndex=str(131072 + 3)),
    sl=sl_with(enc="u" + b64u(GZ + _second)),
)
add("trailing_garbage_bytes", ERR, sl=sl_with(enc="u" + b64u(GZ + b"GARBAGE!")))
add("trailing_zero_bytes", ERR, sl=sl_with(enc="u" + b64u(GZ + b"\x00" * 16)))
add("truncated_no_trailer", ERR, sl=sl_with(enc="u" + b64u(GZ[:-8])))
add("truncated_half", ERR, sl=sl_with(enc="u" + b64u(GZ[: len(GZ) // 2])))
_bad = bytearray(GZ)
_bad[-8] ^= 0xFF
add("bad_crc32", ERR, sl=sl_with(enc="u" + b64u(bytes(_bad))))
_bad = bytearray(GZ)
_bad[-1] ^= 0x01
add("bad_isize", ERR, sl=sl_with(enc="u" + b64u(bytes(_bad))))
_body = zlib.compressobj(9, zlib.DEFLATED, -15)
_deflated = _body.compress(RAW) + _body.flush()
_extra = b"AB" + struct.pack("<H", 4) + b"wxyz"
_hdr = bytearray(b"\x1f\x8b\x08" + bytes([0x04 | 0x08 | 0x10]) + b"\x00\x00\x00\x00" + b"\x02\xff")
_hdr += struct.pack("<H", len(_extra)) + _extra + b"name\x00" + b"comment\x00"
_trailer = struct.pack("<II", zlib.crc32(RAW) & 0xFFFFFFFF, len(RAW) & 0xFFFFFFFF)
add(
    "gzip_header_flags_extra_name_comment",
    BIT_T,
    sl=sl_with(enc="u" + b64u(bytes(_hdr) + _deflated + _trailer)),
)
_hdr2 = bytearray(b"\x1f\x8b\x08\x02\x00\x00\x00\x00\x02\xff")
_hcrc = zlib.crc32(bytes(_hdr2)) & 0xFFFF
add(
    "gzip_fhcrc_valid",
    BIT_T,
    sl=sl_with(enc="u" + b64u(bytes(_hdr2) + struct.pack("<H", _hcrc) + _deflated + _trailer)),
)
add(
    "gzip_fhcrc_wrong",
    ERR,
    sl=sl_with(
        enc="u" + b64u(bytes(_hdr2) + struct.pack("<H", _hcrc ^ 0xFFFF) + _deflated + _trailer)
    ),
)
add("gzip_reserved_flag_bit", ERR, sl=sl_with(enc="u" + b64u(GZ[:3] + bytes([0x20]) + GZ[4:])))
add("gzip_cm_not_deflate", ERR, sl=sl_with(enc="u" + b64u(GZ[:2] + b"\x07" + GZ[3:])))
add("gzip_bad_magic", ERR, sl=sl_with(enc="u" + b64u(b"\x1f\x8c" + GZ[2:])))

# ---- list size ----
add("short_list_1KiB_idx7", ERR, sl=sl_with(enc="u" + b64u(gz(bits_with(1024, [7])))))
add(
    "list_131064_bits_one_byte_short",
    ERR,
    sl=sl_with(enc="u" + b64u(gz(bits_with(131072 // 8 - 1, [7])))),
)
add("empty_bitstring", ERR, sl=sl_with(enc="u" + b64u(gz(b""))))
add(
    "list_16KiB_plus_1_byte_idx_in_tail",
    BIT_T,
    cs=cs_with(statusListIndex=str(131072 + 5)),
    sl=sl_with(enc="u" + b64u(gz(bits_with(131072 // 8 + 1, [7, 131072 + 5])))),
)
_last = 16 * 1024 * 1024 * 8 - 1
add(
    "list_16MiB_exact_last_bit",
    BIT_T,
    cs=cs_with(statusListIndex=str(_last)),
    sl=sl_with(enc="u" + b64u(gz(bits_with(16 * 1024 * 1024, [7, _last])))),
)
add(
    "list_16MiB_plus_1_byte",
    ERR,
    sl=sl_with(enc="u" + b64u(gz(bits_with(16 * 1024 * 1024 + 1, [7])))),
)
add("list_17MiB", ERR, sl=sl_with(enc="u" + b64u(gz(bits_with(17 * 1024 * 1024, [7])))))
add("bomb_64MiB_of_zeros", ERR, sl=sl_with(enc="u" + b64u(gz(b"\x00" * (64 * 1024 * 1024)))))

# ---- verify_status reads structure only: window, issuer and proof are the full check's job ----
add(
    "structure_only_expired_list",
    BIT_T,
    sl=sl_with(validFrom="2000-01-01T00:00:00Z", validUntil="2001-01-01T00:00:00Z"),
)
add("structure_only_other_issuer", BIT_T, sl=sl_with(issuer="did:web:other.example"))

# ---- top-level shapes ----
add("cs_is_list", ERR, cs=[BASE_CS])
add("sl_is_list", ERR, sl=[BASE_SL])
add("cs_is_string", ERR, cs="x")

# ---- statusSize: one bit per credential only ----
add("status_size_1_on_entry", BIT_T, cs=cs_with(statusSize=1))
add("status_size_1_on_list", BIT_T, sl=sl_with(subject={"statusSize": 1}))
add("status_size_2_on_entry", ERR, cs=cs_with(statusSize=2))
add("status_size_2_on_list", ERR, sl=sl_with(subject={"statusSize": 2}))
add("status_size_string_1", ERR, cs=cs_with(statusSize="1"))
add("status_size_null", ERR, cs=cs_with(statusSize=None))
add("status_size_true", ERR, cs=cs_with(statusSize=True))
add("status_size_1_point_5", ERR, cs=cs_with(statusSize=1.5))
add("status_size_1_point_0", BIT_T, cs=cs_with(statusSize=1.0))


# --------------------------------------------------------------------------
# Full check with a signed list
# --------------------------------------------------------------------------

_priv = Ed25519PrivateKey.from_private_bytes(SEED)
_pub_raw = _priv.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
ISSUER = did_key_from_ed25519_public(_pub_raw)
VM = ISSUER + "#" + ISSUER[len("did:key:") :]
OTHER = did_key_from_ed25519_public(
    Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    .public_key()
    .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
)
CREATED = datetime(2026, 1, 1, tzinfo=timezone.utc)


def signed_list(
    purpose="revocation",
    bits=(7,),
    mutate=None,
    sign_vm=VM,
    purpose_field=None,
    issuer=ISSUER,
    key=_priv,
    valid_from="2026-01-01T00:00:00Z",
    valid_until="2026-01-31T00:00:00Z",
    list_url=URL,
    proof_fields=None,
):
    lst = StatusList(status_list_id=list_url, status_purpose=purpose)
    for b in bits:
        lst.revoke(b)
    doc = build_status_list_credential(issuer_did=issuer, status_list=lst, valid_from=CREATED)
    doc["validFrom"] = valid_from
    doc["validUntil"] = valid_until
    if valid_until is None:
        del doc["validUntil"]
    elif valid_until is _NULL:
        doc["validUntil"] = None
    if valid_from is _NULL:
        doc["validFrom"] = None
    if mutate:
        mutate(doc)
    proof = data_integrity.build_proof(doc, key, sign_vm, created=CREATED)
    if purpose_field is not None or proof_fields is not None:
        # Re-sign with the changed proof options, so only they are wrong.
        unsigned = {k: v for k, v in proof.items() if k != "proofValue"}
        if purpose_field is not None:
            unsigned["proofPurpose"] = purpose_field
        for name, value in (proof_fields or {}).items():
            if value is _DEL:
                unsigned.pop(name, None)
            else:
                unsigned[name] = value
        sig = key.sign(data_integrity.hash_data(doc, unsigned))
        from vouch.crypto.multikey import _b58encode

        proof = dict(unsigned, proofValue="z" + _b58encode(sig))
    signed = dict(doc)
    signed["proof"] = proof
    return signed


def credential(entries, issuer=ISSUER):
    return {"issuer": issuer, "credentialStatus": entries}


def entry(index, purpose="revocation", url=URL):
    return build_status_list_entry(
        status_list_credential=url, status_list_index=index, status_purpose=purpose
    )


credential_cases = []


def add_cred(name, expected, cred, lists):
    credential_cases.append(
        {"name": name, "credential": cred, "statusLists": lists, "expected": expected}
    )


OK = "status_ok"
REV = "revoked"
SUS = "suspended"
UNAV = "status_unavailable"
NONE = "no_status"

GOOD = signed_list()
add_cred("signed_list_bit_clear", OK, credential(entry(5)), {URL: GOOD})
add_cred("signed_list_bit_set_revoked", REV, credential(entry(7)), {URL: GOOD})
add_cred(
    "suspension_bit_set",
    SUS,
    credential(entry(7, "suspension")),
    {URL: signed_list(purpose="suspension")},
)
add_cred(
    "message_bit_set_does_not_refuse",
    OK,
    credential(entry(7, "message")),
    {URL: signed_list(purpose="message")},
)
add_cred("no_credential_status", NONE, {"issuer": ISSUER}, {})
add_cred("issuer_as_object", REV, credential(entry(7), issuer={"id": ISSUER}), {URL: GOOD})
_tampered = copy.deepcopy(GOOD)
_tampered["credentialSubject"]["encodedList"] = StatusList(status_list_id=URL).encode()
add_cred("list_tampered_after_signing", UNAV, credential(entry(7)), {URL: _tampered})
add_cred(
    "list_issued_by_someone_else",
    UNAV,
    credential(entry(7)),
    {
        URL: signed_list(
            issuer=OTHER,
            sign_vm=OTHER + "#" + OTHER[8:],
            key=Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))),
        )
    },
)
add_cred(
    "list_names_issuer_signed_by_other_key",
    UNAV,
    credential(entry(7)),
    {URL: signed_list(key=Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))))},
)
add_cred(
    "proof_vm_of_other_did",
    UNAV,
    credential(entry(7)),
    {URL: signed_list(sign_vm=OTHER + "#" + OTHER[8:])},
)
add_cred(
    "proof_purpose_authentication",
    UNAV,
    credential(entry(7)),
    {URL: signed_list(purpose_field="authentication")},
)
_noproof = copy.deepcopy(GOOD)
del _noproof["proof"]
add_cred("list_without_proof", UNAV, credential(entry(5)), {URL: _noproof})
add_cred(
    "list_expired",
    UNAV,
    credential(entry(5)),
    {URL: signed_list(valid_from="2025-01-01T00:00:00Z", valid_until="2025-12-31T00:00:00Z")},
)
add_cred(
    "list_not_yet_valid",
    UNAV,
    credential(entry(5)),
    {URL: signed_list(valid_from="2026-02-01T00:00:00Z", valid_until="2026-03-01T00:00:00Z")},
)
add_cred(
    "list_window_malformed",
    UNAV,
    credential(entry(5)),
    {URL: signed_list(valid_until="2026-01-31 00:00:00Z")},
)
add_cred("list_without_valid_until", OK, credential(entry(5)), {URL: signed_list(valid_until=None)})
add_cred("list_not_fetchable", UNAV, credential(entry(5)), {})
add_cred(
    "entry_strict_profile_failure",
    UNAV,
    credential(dict(entry(5), statusListIndex="05")),
    {URL: GOOD},
)
add_cred(
    "unknown_entry_type",
    UNAV,
    credential([entry(5), {"type": "SomeOtherStatus", "id": "urn:x"}]),
    {URL: GOOD},
)
add_cred(
    "array_second_entry_revoked",
    REV,
    credential([entry(5), entry(7, url=URL + "b")]),
    {URL: GOOD, URL + "b": signed_list(list_url=URL + "b")},
)
add_cred(
    "array_second_entry_unavailable",
    UNAV,
    credential([entry(5), entry(5, url=URL + "b")]),
    {URL: GOOD},
)
add_cred("credential_status_empty_array", UNAV, credential([]), {})
add_cred("credential_status_null", UNAV, credential(None), {})
add_cred("credential_status_string", UNAV, credential("x"), {})
add_cred("too_many_entries", UNAV, credential([entry(i) for i in range(9)]), {URL: GOOD})
add_cred("list_null_valid_until", UNAV, credential(entry(5)), {URL: signed_list(valid_until=_NULL)})
add_cred("list_null_valid_from", UNAV, credential(entry(5)), {URL: signed_list(valid_from=_NULL)})
add_cred(
    "list_proof_expired",
    UNAV,
    credential(entry(5)),
    {URL: signed_list(proof_fields={"expires": "2026-01-10T00:00:00Z"})},
)
add_cred(
    "list_proof_expires_later",
    OK,
    credential(entry(5)),
    {URL: signed_list(proof_fields={"expires": "2026-02-01T00:00:00Z"})},
)
add_cred(
    "list_proof_created_in_the_future",
    UNAV,
    credential(entry(5)),
    {URL: signed_list(proof_fields={"created": "2026-01-16T00:00:00Z"})},
)
add_cred(
    "list_proof_created_malformed",
    UNAV,
    credential(entry(5)),
    {URL: signed_list(proof_fields={"created": "2026-01-01 00:00:00Z"})},
)
add_cred(
    "list_proof_created_null",
    UNAV,
    credential(entry(5)),
    {URL: signed_list(proof_fields={"created": None})},
)
add_cred(
    "list_proof_without_created",
    OK,
    credential(entry(5)),
    {URL: signed_list(proof_fields={"created": _DEL})},
)


def _check_profile():
    for case in profile:
        try:
            got = {
                "bit": verify_status(
                    credential_status=case["credentialStatus"],
                    status_list_credential=case["statusListCredential"],
                )
            }
        except StatusListError:
            got = ERR
        if got != case["expected"]:
            raise SystemExit(
                f"profile case {case['name']}: python gives {got}, expected {case['expected']}"
            )


def _check_credentials():
    now = datetime(2026, 1, 15, tzinfo=timezone.utc)
    for case in credential_cases:
        lists = case["statusLists"]

        def fetch(url, lists=lists):
            if url not in lists:
                raise RuntimeError("not found")
            return copy.deepcopy(lists[url])

        got = check_credential_status(
            case["credential"],
            fetch,
            None,
            now,
            clock_skew_seconds=0,
            require_post_quantum=False,
        ).reason
        if got != case["expected"]:
            raise SystemExit(
                f"credential case {case['name']}: python gives {got}, expected {case['expected']}"
            )


def main() -> None:
    _check_profile()
    _check_credentials()
    vector = {
        "description": (
            "Strict BitstringStatusList profile shared by every Vouch Protocol implementation. "
            "profile_cases: apply the strict profile to (credentialStatus, statusListCredential) "
            'and read the bit; expected is {"bit": bool} or {"error": true}. A statusSize '
            "on the entry or the list other than a JSON number equal to 1 (1 or 1.0) is an error. "
            "credential_cases: the full status check for a credential at 'now' with clock skew 0 "
            "and requirePostQuantum false (the lists carry the Ed25519 proof alone): "
            "fetch each entry's list from statusLists (a URL that is missing there fails to fetch), "
            "require list.issuer == credential.issuer (string or {id}), the list's validity window, "
            "with no null bounds, and every proof with proofPurpose assertionMethod, a "
            "created (when present) no later than now and an expires (when present) not "
            "passed, both strict protocol times and never null, a verificationMethod of the issuer "
            "DID, and a valid eddsa-jcs-2022 signature by the issuer's key (the issuer is a did:key, "
            "so the key comes from the DID); then the strict profile and the bit. Expected reason: "
            "status_ok, no_status, revoked, suspended or status_unavailable."
        ),
        "version": "1.1",
        "now": NOW,
        "clockSkewSeconds": 0,
        "requirePostQuantum": False,
        "max_decoded_bytes": 16 * 1024 * 1024,
        "min_bits": 131072,
        "issuer": ISSUER,
        "profile_cases": profile,
        "credential_cases": credential_cases,
    }
    out = Path(__file__).parent / "strict-profile.json"
    out.write_text(json.dumps(vector, indent=1, ensure_ascii=True) + "\n", encoding="utf-8")
    print(
        f"wrote {out}: {len(profile)} profile cases, {len(credential_cases)} credential cases, "
        f"{out.stat().st_size} bytes"
    )


if __name__ == "__main__":
    main()
