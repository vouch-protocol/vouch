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


def resigned(credential, signer):
    from vouch.crypto import data_integrity

    proof = data_integrity.build_proof(credential, signer._raw_priv, signer.did + "#key-1")
    return {**credential, "proof": proof}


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
    assert code == 1 and "wildcards belong in policy rules" in out.err
    assert not os.path.exists("g.json")


def test_a_star_resource_in_a_grant_prints_the_fix(capsys, people):
    code = cli.main(
        [
            "delegate",
            "--to",
            people["a"][0],
            "--action",
            "read",
            "--resource",
            "reports/**",
            "--out",
            "g.json",
        ]
    )
    out = capsys.readouterr()
    assert code == 1 and "wildcards belong in policy rules" in out.err
    assert "--resource reports " in out.err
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

    trust = {"keys": {boss.did: boss.pin.get_public_key_multikey()}, "roots": [boss.did]}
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


def server_says(value, rules):
    import vouch

    return vouch.verify(json.loads(json.dumps(value)), policy=rules, replay_store=False)


def test_vouch_verify_answers_as_a_server_does(capsys, people, monkeypatch):
    """Whatever the policy says, and whoever signed under whose grant."""
    from vouch.net import fetch
    from vouch.did import web as did_web
    from vouch.did.web import DIDWebFetchError
    from vouch.status import list as status_list

    def nothing(name, *args, **options):
        raise DIDWebFetchError("the tests ask nobody")

    monkeypatch.setattr(did_web, "resolve_did_web_sync", nothing)
    monkeypatch.setattr(fetch, "default_fetcher", lambda: types.SimpleNamespace(get=nothing))
    dids = {name: did for name, (did, _) in people.items()}
    signer = {name: one for name, (_, one) in people.items()}
    company, a, b = dids["company"], dids["a"], dids["b"]
    to_a = grant(signer["company"], a, seconds=1800)
    to_b = grant(signer["a"], b, to_a, 900)
    entry = status_list.build_status_list_entry(
        status_list_credential="https://nobody.example/s", status_list_index=1
    )

    def by(name, parent=None, resource="reports", seconds=600, **more):
        call = {**CALL, "resource": resource}
        return signer[name].sign(call, valid_seconds=seconds, parent_credential=parent, **more)

    calls = {
        "company": by("company"),
        "a": by("a"),
        "a, granted": by("a", to_a),
        "b, granted by a": by("b", grant_chain(to_a, to_b)),
        "b, granted by a alone": by("b", grant(signer["a"], b, seconds=900)),
        "no resource": by("company", resource="unspecified"),
        "for long": by("company", seconds=7200),
        "with a status": by("company", credential_status=entry),
    }
    keys = {company: people["company"][1].get_public_key_multikey()}
    trusts = [
        {"issuers": [company]},
        {"keys": keys},
        {"roots": [company]},
        {"roots": [company], "acceptDelegates": False},
        {"roots": [company], "acceptDelegates": False, "issuers": [a]},
        {"roots": [a], "issuers": [company]},
        {"issuers": [company, a, b]},
        {"allowAnyIssuer": True},
        {"allowAnyIssuer": True, "issuers": [company]},
        {"allowAnyIssuer": True, "roots": [company]},
    ]
    sections = [
        {},
        {"checks": {"revocation": False}},
        {"checks": {"chain": "required"}},
        {"checks": {"requireResource": False}},
        {"credential": {"maxLifetime": "10h"}},
        {"credential": {"requirePostQuantum": True}},
        {"credential": {"maxBytes": 1024}},
    ]
    answers = set()
    for trust in trusts:
        for more in sections:
            if "chain" in more.get("checks", {}) and "roots" not in trust:
                continue  # no such policy: nothing says where a chain starts
            rules = policy(trust=trust, **more)
            for name, call in calls.items():
                outcome = server_says(call, rules)
                code, said = verify(capsys, call, "--policy", rules)
                assert (code == 0) is outcome.valid, (trust, more, name, outcome.reason, said)
                answers.add((name, outcome.valid))
    # Each call is accepted somewhere, but one, and refused somewhere.
    assert {name for name, valid in answers if not valid} == set(calls)
    assert {name for name, valid in answers if valid} == set(calls)


def test_vouch_verify_says_of_a_grant_what_a_server_says_of_its_holder(capsys, people, boss):
    """VALID when the one who holds it may call, and INVALID when not."""
    names = dict(people, boss=(boss.did, boss.site))
    company, a, b, web = (names[name][0] for name in ("company", "a", "b", "boss"))
    held = []
    for giver in ("company", "boss"):
        to_a = grant(names[giver][1], a, seconds=1800)
        to_b = grant(names["a"][1], b, to_a, 900)
        held += [("a", to_a, to_a), ("a", [to_a], to_a), ("b", *[grant_chain(to_a, to_b)] * 2)]
    trusts = [
        {"roots": [company, web]},
        {"roots": [company, web], "acceptDelegates": False},
        {"roots": [company, a], "acceptDelegates": False},
        {"roots": [web], "issuers": [a], "acceptDelegates": False},
        {"issuers": [company, web]},
        {"issuers": [company, web, a]},
        {"issuers": [company, web, b], "acceptDelegates": False},
        {"allowAnyIssuer": True},
        {"allowAnyIssuer": True, "roots": [web]},
        {"allowAnyIssuer": True, "issuers": [web]},
    ]
    answers = set()
    for trust in trusts:
        rules = policy(trust=trust)
        for holder, value, parent in held:
            call = names[holder][1].sign(CALL, valid_seconds=60, parent_credential=parent)
            outcome = server_says(call, rules)
            code, said = verify(capsys, value, "--policy", rules)
            assert (code == 0) is outcome.valid, (trust, holder, outcome.reason, said)
            answers.add((holder, outcome.valid))
    assert len(answers) == 4


@pytest.mark.parametrize("trust", ["issuers", "keys", "acceptDelegates"])
def test_a_policy_that_takes_no_grants_says_so(capsys, people, chain, trust):
    root, grants = chain
    key = people["company"][1].get_public_key_multikey()
    rules = policy(
        trust={
            "issuers": {"issuers": [root]},
            "keys": {"keys": {root: key}},
            "acceptDelegates": {"roots": [root], "acceptDelegates": False},
        }[trust]
    )
    call = people["b"][1].sign(CALL, parent_credential=grants)
    assert not server_says(call, rules).valid
    for value in (call, grants, grants[:1], grants[0]):
        code, said = verify(capsys, value, "--policy", rules)
        assert code == 1 and "INVALID" in said, said
        if trust == "acceptDelegates":
            assert "trust.acceptDelegates is false" in said and "vouch trust" not in said
        else:
            assert "nobody who holds a grant from them" in said
            assert f"run `vouch trust {root} --policy p.json`" in said
        reason = json.loads(verify(capsys, value, "--policy", rules, "--json")[1])["reason"]
        assert reason.startswith("your policy ")
        assert verify(capsys, value, "--policy", rules, "--trust", root)[0] == 0
    # Who the policy names may still call.
    assert verify(capsys, people["company"][1].sign(CALL), "--policy", rules)[0] == 0
    # A command that would not help is not advised.
    rules = policy(trust={"issuers": [root], "acceptDelegates": False})
    code, said = verify(capsys, grants, "--policy", rules)
    assert code == 1 and "nobody who holds a grant" in said and "vouch trust" not in said


def test_the_trust_command_it_prints_changes_the_file_that_was_checked(capsys, people):
    import shlex

    root, signer = people["company"]
    given = grant(signer, people["a"][0])
    os.mkdir("my server")
    os.rename(policy(trust={"issuers": [people["b"][0]]}), "my server/p.json")
    code, said = verify(capsys, given, "--policy", "my server/p.json")
    assert code == 1
    command = said.split("run `", 1)[1].split("`", 1)[0]
    assert cli.main([*shlex.split(command)[1:], "--yes"]) == 0
    assert verify(capsys, given, "--policy", "my server/p.json")[0] == 0


def test_the_policy_in_the_home_folder_sets_no_limits_on_a_call(capsys, people):
    """It says whom you trust. A server's own policy is another file."""
    root, signer = people["company"]
    assert cli.main(["trust", root]) == 0
    loose = signer.sign({**CALL, "resource": "unspecified"}, valid_seconds=7200)
    assert verify(capsys, loose)[0] == 0
    os.rename(policy(trust={"roots": [root]}), "vouch-policy.json")
    code, said = verify(capsys, loose)
    assert code == 1 and "longer than the policy's credential.maxLifetime" in said


@pytest.mark.parametrize("how", ["--policy", "VOUCH_POLICY"])
def test_a_policy_you_name_sets_them_wherever_it_is(capsys, people, monkeypatch, how):
    root, signer = people["company"]
    assert cli.main(["trust", root]) == 0
    loose = signer.sign({**CALL, "resource": "unspecified"}, valid_seconds=7200)
    mine = os.path.join(os.environ["VOUCH_DIR"], "policy.json")
    if how == "VOUCH_POLICY":
        monkeypatch.setenv(how, mine)
    code, said = verify(capsys, loose, *(["--policy", mine] if how == "--policy" else []))
    assert code == 1 and "longer than the policy's credential.maxLifetime" in said


def test_a_saved_post_quantum_key_is_asked_only_of_its_own_proofs(capsys, monkeypatch):
    """A grant from here with one proof, and one from somebody else with two."""
    from vouch import Signer
    from vouch.did import web as did_web
    from vouch.keys import KeyManager, generate_identity

    keys, start = os.path.join(os.environ["VOUCH_DIR"], "keys"), KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=None: start(self, keys))
    mine = generate_identity("me.example", post_quantum=True)
    KeyManager().save_identity(mine)
    me = Signer(private_key=mine.private_key_jwk, did=mine.did)
    # Its owner publishes no post-quantum key.
    other = Signer.from_keypair(generate_identity("other.example", post_quantum=True))
    documents = {
        one.did: did_web.DIDDocument.from_json(
            {
                "id": one.did,
                "verificationMethod": [
                    {
                        "id": f"{one.did}#key-{n}",
                        "type": "Multikey",
                        "controller": one.did,
                        "publicKeyMultibase": key,
                    }
                    for n, key in enumerate(shown, 1)
                ],
                "assertionMethod": [f"{one.did}#key-{n}" for n, _ in enumerate(shown, 1)],
            }
        )
        for one, shown in (
            (other, [other.get_public_key_multikey(), other.public_key_mldsa44_multikey()]),
        )
    }
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda did, *a, **k: documents[did])
    to_other = grant(me, other.did)
    intent = {**CALL, "delegatee": "did:web:last.example"}
    on = other.sign_post_quantum(intent, valid_seconds=300, parent_credential=to_other)
    call = other.sign_post_quantum(CALL, valid_seconds=60, parent_credential=to_other)
    for value in (to_other, [to_other], grant_chain(to_other, on), call):
        code, said = verify(capsys, value, "--trust", mine.did)
        assert code == 0, said
        assert f"Key from your local keystore for {mine.did}; other machines" in said
    answer = json.loads(verify(capsys, [to_other], "--trust", mine.did, "--json")[1])
    assert answer["keys_from_local_keystore"] == [mine.did]


def test_a_key_the_document_does_not_list_is_not_called_unread(capsys, boss):
    signed = boss.pin.sign(CALL)
    signed["proof"]["verificationMethod"] = boss.did + "#key-9"
    code, said = verify(capsys, signed)
    assert code == 1 and "was read, and it does not list the key" in said
    assert "none could be read" not in said


def test_no_control_character_reaches_the_screen(capsys, people):
    from vouch.status import list as status_list

    root, signer = people["company"]
    entry = status_list.build_status_list_entry(
        status_list_credential="https://a.example/s", status_list_index=1
    )
    given = signer.sign(CALL, credential_status=entry)
    given["credentialStatus"]["statusListCredential"] = "https://a\x1bc.example/s"
    del given["proof"]
    given = resigned(given, signer)
    rules = policy(trust={"issuers": [root]}, network={"fetchHosts": ["b.example"]})
    code, said = verify(capsys, given, "--policy", rules)
    assert code == 1 and "network.fetchHosts" in said and "\x1b" not in said


def test_a_key_is_for_one_credential(capsys, people, chain):
    root, grants = chain
    key = people["company"][1].get_public_key_multikey()
    code, said = verify(capsys, grants, "--trust", root, "--key", key)
    assert code == 1 and "--key is for one credential" in said


def test_it_says_when_revocation_was_not_looked_up(capsys, people):
    from vouch.status import list as status_list

    root, signer = people["company"]
    entry = status_list.build_status_list_entry(
        status_list_credential="https://nobody.example/s", status_list_index=1
    )
    intent = {**CALL, "resource": "reports", "delegatee": people["a"][0]}
    listed = signer.sign(intent, valid_seconds=600, credential_status=entry)
    rules = policy(trust={"roots": [root]}, checks={"revocation": False})
    for value, said in (
        (listed, True),
        ([listed], True),
        (grant(signer, "did:web:a.example"), False),
    ):
        code, out = verify(capsys, value, "--policy", rules)
        assert code == 0, out
        assert ("Not checked: whether it was revoked" in out) is said
