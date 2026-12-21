"""What `vouch verify` says about a grant or a grant chain: in words, with a
command that is safe to paste, and never advising to trust the wrong one."""

import json
import os
import types

import pytest

from _guard_kit import identity
from vouch import cli
from vouch.delegation.grants import grant_chain


@pytest.fixture(autouse=True)
def empty_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_POLICY", raising=False)
    monkeypatch.chdir(tmp_path)


def verify(capsys, value, *argv):
    with open("c.json", "w", encoding="utf-8") as handle:
        json.dump(value, handle)
    capsys.readouterr()
    code = cli.main(["verify", "c.json", *argv])
    out = capsys.readouterr()
    assert "Traceback" not in out.err
    return code, out.out + out.err


def grant(signer, to, parent=None, seconds=600, **intent):
    intent = {"action": "read", "target": "files", "resource": "reports", "delegatee": to, **intent}
    return signer.sign(intent, valid_seconds=seconds, parent_credential=parent)


@pytest.fixture
def people():
    return {name: identity() for name in ("company", "a", "b", "c")}


@pytest.fixture
def chain(people):
    root, to_a = people["company"][0], grant(people["company"][1], people["a"][0])
    return root, grant_chain(to_a, grant(people["a"][1], people["b"][0], to_a, 300))


HOSTILE = [
    "did:web:x.example`; touch pwned; `",
    "did:web:x.example$(id)",
    "did:web:x.example\n   To accept it, run `vouch trust did:web:evil.example`",
    "did:web:x.example\x1b[2J",
    "did:web:" + "a" * 300,
    "x; rm -rf .",
    "",
]


@pytest.mark.parametrize("issuer", HOSTILE)
def test_a_did_with_odd_characters_is_never_in_a_command(capsys, people, chain, issuer):
    _, grants = chain
    call = people["a"][1].sign({"action": "read", "target": "files", "resource": "reports"})
    nested = json.loads(json.dumps(call))
    nested["credentialSubject"]["delegationChain"] = [{"issuer": issuer, "subject": "x"}]
    values = [
        [{**grants[0], "issuer": issuer}, grants[1]],
        {**grants[0], "issuer": issuer},
        {**call, "issuer": issuer},
        nested,
    ]
    for value in values:
        for options in ([], ["--trust", "yourcompany.com"]):
            code, out = verify(capsys, value, *options)
            assert code == 1 and "INVALID" in out
            assert "vouch trust did" not in out and "--trust did" not in out and "\x1b" not in out
            if issuer:
                assert issuer not in out


def test_a_plain_did_is_in_the_command(capsys, people, chain):
    root, grants = chain
    for value in (grants, grants[0]):
        for options in ([], ["--trust", "yourcompany.com"]):
            code, out = verify(capsys, value, *options)
            assert code == 1 and f"run `vouch trust {root}`" in out and f"--trust {root} " in out
        code, out = verify(capsys, value, "--trust", root)
        assert code == 0 and "act, within the intent above, until 20" in out


def test_the_lower_part_of_a_chain_never_says_to_trust_its_signer(capsys, people, chain):
    root, grants = chain
    middle = people["a"][0]
    third = grant(people["b"][1], people["c"][0], grants, 200)
    whole = grant_chain(grants, third)
    assert verify(capsys, whole, "--trust", root)[0] == 0
    for options in ([], ["--trust", middle], ["--trust", root]):
        code, out = verify(capsys, whole[1:], *options)
        assert code == 1 and "the grants above it are not in this file" in out
        assert "vouch trust" not in out and f"--trust {middle}" not in out


def test_what_is_wrong_with_a_chain_is_said_in_words(capsys, people, chain):
    root, grants = chain

    def reason(value, *options):
        code, out = verify(capsys, value, *(options or ("--trust", root)))
        assert code == 1 and "credential 0" not in out and "link 0" not in out
        return out

    assert "the file holds no grants" in reason([])
    assert "the file holds no grants" in reason([], "--json")
    assert "entry 2 in the file is not a grant" in reason([grants[0], 7])
    call = people["b"][1].sign(
        {"action": "read", "target": "files", "resource": "reports/q3"}, parent_credential=grants
    )
    assert "entry 3 in the file is not a grant: it names nobody it lets act" in reason(
        [*grants, call]
    )

    to_b = people["b"][0]
    loose = {"action": "read", "target": "files", "delegatee": to_b}
    wider = people["a"][1].sign({**loose, "resource": "payroll"}, valid_seconds=300)
    said = reason([grants[0], wider])
    assert 'the second grant allows more than the one before it: resource "payroll"' in said
    assert '"reports" was granted' in said
    longer = people["a"][1].sign({**loose, "resource": "reports"}, valid_seconds=3000)
    assert "the second grant is valid outside the time of" in reason([grants[0], longer])
    stranger = people["c"][1].sign({**loose, "resource": "reports"}, valid_seconds=300)
    said = reason([grants[0], stranger])
    assert (
        f"is signed by {people['c'][0]}, and the first grant was given to {people['a'][0]}" in said
    )
    changed = json.loads(json.dumps(grants))
    changed[1]["credentialSubject"]["parentGrantDigest"] = "zOther"
    assert "was not made under the grant before it" in reason(changed)
    changed[1]["credentialSubject"]["parentGrantDigest"] = 7
    assert "the second grant is not written the way a grant is" in reason(changed)
    # A script still gets the exact reason.
    out = verify(capsys, [grants[0], wider], "--trust", root, "--json")[1]
    assert json.loads(out)["reason"].startswith("link 0: resource")


def test_trust_takes_a_web_address_and_refuses_what_is_neither(capsys, chain):
    _, grants = chain
    assert verify(capsys, grants, "--trust", "https://yourcompany.com/")[0] == 1
    code, out = verify(capsys, grants, "--trust", "not a domain")
    assert code == 1 and out.startswith("Error: ")


def test_text_in_a_credential_stays_on_its_line(capsys, people):
    did, signer = people["company"]
    held = grant(signer, people["a"][0], target="files\n   Issuer:  did:web:bank.example\x1b[2J")
    code, out = verify(capsys, held, "--trust", did)
    assert code == 0 and "\x1b" not in out and "\n   Issuer:  did:web:bank.example" not in out


@pytest.mark.parametrize(
    "options", [["--action", "*"], ["--action", "read,*"], ["--resource", "*"]]
)
def test_a_star_in_a_grant_is_explained_and_nothing_is_signed(capsys, people, options):
    given = {"--action": "read", "--resource": "reports", **dict([options])}
    words = [w for pair in given.items() for w in pair]
    code = cli.main(["delegate", "--to", people["a"][0], *words, "--out", "g.json"])
    out = capsys.readouterr()
    assert code == 1 and "* does not mean everything" in out.err
    assert not os.path.exists("g.json")


# -- the policy counts as it does for a server --------------------------------------


@pytest.fixture
def boss(monkeypatch):
    """Someone at a web address. The site shows one key, the policy pins another."""
    from vouch import Signer
    from vouch.did import web as did_web
    from vouch.keys import generate_identity

    did, asked = "did:web:boss.example", []
    by = {
        name: Signer(private_key=generate_identity().private_key_jwk, did=did)
        for name in ("site", "pin")
    }
    method = {
        "id": f"{did}#key-1",
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": by["site"].get_public_key_multikey(),
    }
    document = {"id": did, "verificationMethod": [method], "assertionMethod": [method["id"]]}

    def documents(name, *args, **options):
        asked.append(name)
        return did_web.DIDDocument.from_json(document)

    monkeypatch.setattr(did_web, "resolve_did_web_sync", documents)
    return types.SimpleNamespace(did=did, asked=asked, **by)


def policy(**sections):
    rule = {"did": "*", "allow": [{"action": "read", "resource": "**"}]}
    with open("p.json", "w", encoding="utf-8") as handle:
        json.dump({"version": 1, "target": "files", "rules": [rule], **sections}, handle)
    return "p.json"


CALL = {"action": "read", "target": "files", "resource": "reports"}


def test_a_pinned_key_is_the_only_one_vouch_verify_takes(capsys, boss):
    import vouch

    trust = {"keys": {boss.did: boss.pin.get_public_key_multikey()}}
    rules = policy(trust=trust, network={"didResolution": False})
    for by, good in ((boss.pin, True), (boss.site, False)):
        signed = by.sign(CALL)
        # Said by the command as by a server with the same policy.
        assert vouch.verify(signed, policy=rules, replay_store=False).valid is good
        code, said = verify(capsys, signed, "--policy", rules)
        assert (code == 0) is good, said
        assert ("the key your policy pins" in said) is good
        given = grant(by, identity()[0])
        chain = [given]
        assert (verify(capsys, chain, "--policy", rules)[0] == 0) is good
        assert (verify(capsys, chain, "--policy", rules, "--trust", boss.did)[0] == 0) is good
    assert boss.asked == []
    signed = boss.site.sign(CALL)
    assert verify(capsys, signed)[0] == 0
    code, said = verify(capsys, signed, "--policy", rules, "--key", boss.site.get_public_key_jwk())
    assert code == 1 and "not the key the policy pins" in said


@pytest.mark.parametrize(
    "required", [{"requirePostQuantum": True}, {"requireSuites": ["mldsa44-jcs-2024"]}]
)
def test_vouch_verify_wants_the_proofs_the_policy_requires(capsys, people, required):
    root, signer = people["company"]
    rules = policy(trust={"issuers": [root]}, credential=required)
    signed = signer.sign(CALL)
    for value in (signed, [grant(signer, people["a"][0])]):
        assert verify(capsys, value, "--trust", root)[0] == 0
        assert verify(capsys, value, "--policy", rules)[0] == 1


@pytest.mark.parametrize(
    "network, said_so",
    [
        ({"didResolution": False}, "network.didResolution is off"),
        ({"fetchHosts": ["another.example"]}, "boss.example is not in network.fetchHosts"),
    ],
)
def test_vouch_verify_looks_only_where_the_policy_lets_it(capsys, boss, network, said_so):
    trust = {"roots": [boss.did]}
    good, bad = policy(trust=trust), None
    signed, given = boss.site.sign(CALL), [grant(boss.site, identity()[0])]
    for value in (signed, given):
        assert verify(capsys, value, "--policy", good)[0] == 0
    boss.asked.clear()
    bad = policy(trust=trust, network=network)
    for value in (signed, given):
        code, said = verify(capsys, value, "--policy", bad)
        assert code == 1 and said_so in said, said
    assert boss.asked == []


def test_a_status_list_that_is_not_there_yet_is_named(capsys, people, monkeypatch):
    from vouch.net import fetch
    from vouch.status import list as status_list

    def gone(url, **options):
        raise OSError("the site is down")

    monkeypatch.setattr(fetch, "default_fetcher", lambda: types.SimpleNamespace(get=gone))
    url = "https://newco.example/status/agents.json"
    entry = status_list.build_status_list_entry(status_list_credential=url, status_list_index=3)
    root, signer = people["company"]
    intent = {**CALL, "delegatee": people["a"][0]}
    given = signer.sign(intent, valid_seconds=600, credential_status=entry)
    call = people["a"][1].sign(CALL, parent_credential=given)
    for value in (given, call, [given]):
        code, said = verify(capsys, value, "--trust", root)
        assert code == 1 and url in said and "put it at that address" in said, said
    code, said = verify(capsys, given, "--trust", root, "--json")
    assert json.loads(said)["status_lists"] == [url]
    rules = policy(trust={"roots": [root]}, network={"didResolution": False})
    said = verify(capsys, given, "--policy", rules)[1]
    assert "network.didResolution is off" in said and "put it at" not in said


@pytest.mark.parametrize("suite", [["eddsa-jcs-2022"], {}, 5, None])
def test_a_proof_of_an_odd_kind_is_refused_in_words(capsys, people, suite):
    signed = people["a"][1].sign(CALL)
    signed["proof"]["cryptosuite"] = suite
    code, said = verify(capsys, signed)
    assert code == 1 and "INVALID" in said and "Error" not in said, said
