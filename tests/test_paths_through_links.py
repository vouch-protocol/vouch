"""A path is read as the system reads it: a link is followed before the ``..``
after it. So the list, the policy, the keys and the grant are always the ones in
the folder the path means.

The folders in these tests::

    work/current  -> real/release        a link, as many deploys have one
    work/shared/...                      what "current/../shared" looks like as text
    real/shared/...                      what "current/../shared" is
"""

import json
import os
import shlex
from pathlib import Path

import pytest

from _guard_kit import identity
from vouch import _operator_grant, cli
from vouch._paths import path_as_found, path_as_written
from vouch.exceptions import PolicyError
from vouch.guard import Call, Guard
from vouch.policy import _edit, _revoked, load_policy
from vouch.policy._revoked import RevokedList
from vouch.replay import MemoryNonceTracker

pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="Windows takes a .. out of a path before it follows a link"
)

LIST = "vouch-revoked.json"
NAME = "vouch-policy.json"


class Deploy:
    def __init__(self, folder: Path) -> None:
        self.work, self.real = folder / "work", folder / "real"
        for place in (self.work / "shared", self.real / "shared", self.real / "release"):
            place.mkdir(parents=True)
        (self.work / "current").symlink_to(self.real / "release")
        self.company, self.company_signer = identity()
        self.agent, self.agent_signer = identity()

    def policy(self, folder: Path, target: str = "files", **checks) -> Path:
        path = folder / NAME
        document = {
            "version": 1,
            "target": target,
            "trust": {"roots": [self.company]},
            "rules": [{"did": "*", "allow": [{"action": "read", "resource": "**"}]}],
        }
        if checks:
            document["checks"] = checks
        path.write_text(json.dumps(document))
        path.chmod(0o600)
        return path

    def list(self, folder: Path, *dids: str) -> Path:
        path = folder / LIST
        path.write_text(json.dumps({"version": 1, "revoked": [{"did": did} for did in dids]}))
        path.chmod(0o600)
        return path

    def call(self):
        grant = self.company_signer.sign(
            {"action": "read", "target": "files", "resource": "r", "delegatee": self.agent}
        )
        return self.agent_signer.sign(
            {"action": "read", "target": "files", "resource": "r"}, parent_credential=grant
        )


@pytest.fixture
def deploy(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VOUCH_DIR", str(home / ".vouch"))
    for name in ("VOUCH_POLICY", "VOUCH_GRANT", "VOUCH_KEY", "VOUCH_DID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(_revoked, "_SEEN", set())
    monkeypatch.setattr(_revoked, "_TOLD", {})
    # Resolved: a temporary folder may itself lie behind a link.
    there = Deploy(tmp_path.resolve())
    monkeypatch.chdir(there.work)
    return there


THROUGH = os.path.join("current", "..", "shared", NAME)


def allowed(deploy, guard):
    return guard.check(deploy.call(), Call("read", "r")).allowed


# -- the path itself -----------------------------------------------------------


@pytest.mark.parametrize(
    "given, full",
    [
        ("p.json", "work/p.json"),
        ("./p.json", "work/p.json"),
        ("shared//./p.json", "work/shared/p.json"),
        ("shared/../p.json", "work/p.json"),
        ("../real/p.json", "real/p.json"),
        ("current/p.json", "work/current/p.json"),
        ("shared/../current/p.json", "work/current/p.json"),
        ("current/../p.json", "real/p.json"),
        ("current/../shared/p.json", "real/shared/p.json"),
        ("shared/../current/../p.json", "real/p.json"),
        ("current/..", "real"),
        ("shared/..", "work"),
        ("current/", "work/current"),
        # The system finds nothing there, so what is said is what was typed.
        ("missing/../p.json", "work/missing/../p.json"),
        ("shared/file/../p.json", "work/shared/file/../p.json"),
    ],
)
def test_a_full_path_names_the_same_file(deploy, given, full):
    (deploy.work / "shared" / "file").write_text("")
    root = str(deploy.work.parent)
    assert path_as_found(given) == os.path.join(root, full)
    assert path_as_found(os.path.join(str(deploy.work), given)) == os.path.join(root, full)
    whole = path_as_written(given)
    assert os.path.isabs(whole) and os.path.realpath(whole) == os.path.realpath(given)


def test_a_path_that_starts_with_dots_is_counted_from_this_folder(deploy, monkeypatch):
    monkeypatch.chdir(deploy.work / "current")
    assert path_as_written("../p.json") == str(deploy.real / "p.json")
    assert path_as_written("./.././shared/p.json") == str(deploy.real / "shared" / "p.json")
    assert path_as_written("../..") == str(deploy.real.parent)
    assert path_as_written("../" * 40 + "p.json") == "/p.json"
    assert path_as_written("") == str(deploy.real / "release")


def test_a_last_part_that_is_a_link_keeps_its_name(deploy):
    (deploy.real / "shared" / "data").write_text("x")
    (deploy.real / "file.json").symlink_to("shared/data")
    assert path_as_found("current/../file.json") == str(deploy.real / "file.json")


def test_two_folders_that_share_one_file_are_still_two_folders(deploy):
    """The same file by a link in each folder. What lies next to it differs."""
    (deploy.real / "data").write_text("x")
    (deploy.real / "p.json").symlink_to("data")
    (deploy.work / "p.json").symlink_to(deploy.real / "data")
    assert path_as_found("current/../p.json") == str(deploy.real / "p.json")


# -- the revoked list ------------------------------------------------------------


def test_the_list_is_the_one_next_to_the_policy_that_was_loaded(deploy, monkeypatch):
    deploy.policy(deploy.real / "shared")
    deploy.list(deploy.real / "shared", deploy.agent)
    policy = load_policy(THROUGH)
    assert RevokedList.of(policy).path == str(deploy.real / "shared" / LIST)
    assert not allowed(deploy, Guard(policy, replay_store=MemoryNonceTracker()))
    # By VOUCH_POLICY, and by a full path, too.
    monkeypatch.setenv("VOUCH_POLICY", os.path.join(str(deploy.work), THROUGH))
    assert not allowed(deploy, Guard(load_policy(), replay_store=MemoryNonceTracker()))


def test_a_list_in_the_folder_that_only_looks_right_does_not_count(deploy):
    deploy.policy(deploy.real / "shared")
    deploy.policy(deploy.work / "shared")
    deploy.list(deploy.work / "shared", deploy.agent)
    assert allowed(deploy, Guard(load_policy(THROUGH), replay_store=MemoryNonceTracker()))


def test_a_list_the_policy_names_and_that_is_not_there_refuses(deploy):
    deploy.policy(deploy.real / "shared", revokedList=LIST)
    deploy.list(deploy.work / "shared")
    with pytest.raises(PolicyError, match="the revoked list is not there"):
        Guard(load_policy(THROUGH), replay_store=MemoryNonceTracker())


@pytest.mark.parametrize("named", ["current/../shared/" + LIST, "missing/../shared/" + LIST])
def test_the_name_of_the_list_is_read_the_same_way(deploy, named):
    """The policy lies in work. The list its name means is in real, or nowhere."""
    deploy.policy(deploy.work, revokedList=named)
    deploy.list(deploy.work / "shared")
    if named.startswith("current"):
        deploy.list(deploy.real / "shared", deploy.agent)
        assert not allowed(deploy, Guard(load_policy(NAME), replay_store=MemoryNonceTracker()))
    else:
        with pytest.raises(PolicyError, match="the revoked list is not there"):
            Guard(load_policy(NAME), replay_store=MemoryNonceTracker())


def test_the_list_moves_with_the_link(deploy):
    """A new release: the link now leads elsewhere, and the command writes the
    list there. The running server reads it there too."""
    deploy.policy(deploy.real / "shared")
    guard = Guard(load_policy(THROUGH), replay_store=MemoryNonceTracker())
    assert allowed(deploy, guard)
    later = deploy.work.parent / "later"
    (later / "release").mkdir(parents=True)
    (later / "shared").mkdir()
    deploy.policy(later / "shared")
    (deploy.work / "current").unlink()
    (deploy.work / "current").symlink_to(later / "release")
    assert cli.main(["revoke", deploy.agent, "--policy", THROUGH]) == 0
    assert (later / "shared" / LIST).exists()
    assert not allowed(deploy, guard)


def test_a_list_that_is_gone_is_missed_however_the_policy_path_is_written(deploy):
    """One policy, loaded by two ways of writing its path. The link then leads
    to a release that has no list: the list is gone, it never was none."""
    deploy.policy(deploy.real / "release")
    deploy.list(deploy.real / "release", deploy.agent)
    assert RevokedList.of(load_policy(os.path.join("current", NAME))).read() is not None
    later = deploy.work.parent / "later"
    later.mkdir()
    deploy.policy(later)
    (deploy.work / "current").unlink()
    (deploy.work / "current").symlink_to(later)
    for written in (os.path.join("current", NAME), os.path.join("shared", "..", "current", NAME)):
        with pytest.raises(PolicyError, match="the revoked list is not there"):
            RevokedList.of(load_policy(written)).read()


def test_a_policy_is_not_taken_for_another_one_that_had_a_list(deploy):
    """Two different policies, one written with a ``..`` after a link. The one
    that never had a list is not taken for the one that had."""
    deploy.policy(deploy.real / "shared")
    deploy.list(deploy.real / "shared", deploy.agent)
    assert RevokedList.of(load_policy(THROUGH)).read() is not None
    deploy.policy(deploy.work / "shared")
    assert RevokedList.of(load_policy(os.path.join("shared", NAME))).read() is None


@pytest.mark.parametrize("later_has_shared", [True, False])
def test_a_list_that_is_gone_is_missed_after_a_link_before_the_dots_moves(deploy, later_has_shared):
    """The policy is loaded as current/../shared/... and its list revokes the
    agent. The link then leads to a release whose shared folder has no list.
    The policy that was loaded, a list held from before and one made anew all
    refuse: the list is gone, it never was none."""
    deploy.policy(deploy.real / "shared")
    deploy.list(deploy.real / "shared", deploy.agent)
    policy = load_policy(THROUGH)
    guard = Guard(policy, replay_store=MemoryNonceTracker())
    held = RevokedList.of(policy)
    assert held.read() is not None
    assert not allowed(deploy, guard)
    later = deploy.work.parent / "later"
    (later / "release").mkdir(parents=True)
    if later_has_shared:
        (later / "shared").mkdir()
        deploy.policy(later / "shared")
    (deploy.work / "current").unlink()
    (deploy.work / "current").symlink_to(later / "release")
    for revoked in (held, RevokedList.of(policy)):
        with pytest.raises(PolicyError, match="the revoked list is not there"):
            revoked.read()
    assert not allowed(deploy, guard)


def test_the_command_and_the_server_mean_one_list(deploy, capsys):
    deploy.policy(deploy.real / "shared")
    guard = Guard(load_policy(THROUGH), replay_store=MemoryNonceTracker())
    assert cli.main(["revoke", deploy.agent, "--policy", THROUGH]) == 0
    assert str(deploy.real / "shared" / LIST) in capsys.readouterr().out
    assert not (deploy.work / "shared" / LIST).exists()
    assert not allowed(deploy, guard)


@pytest.mark.parametrize("new", [True, False])
def test_a_list_named_with_a_link_is_written_in_the_policy_as_what_it_means(deploy, capsys, new):
    policy = deploy.policy(deploy.work)
    if new:
        done = _revoked.use_list(str(policy), os.path.join("current", "..", "shared", ""), new=True)
    else:
        deploy.list(deploy.real / "shared", deploy.agent)
        done = _revoked.use_list(str(policy), os.path.join("current", "..", "shared", LIST))
    assert done.path == str(deploy.real / "shared" / LIST)
    named = json.loads(policy.read_text())["checks"]["revokedList"]
    assert named == str(deploy.real / "shared" / LIST)
    assert not (deploy.work / "shared" / LIST).exists()
    if not new:
        assert not allowed(deploy, Guard(load_policy(NAME), replay_store=MemoryNonceTracker()))


def test_a_new_list_by_way_of_a_folder_that_is_not_there(deploy):
    policy = deploy.policy(deploy.work)
    done = _revoked.use_list(str(policy), "missing/../shared/" + LIST, new=True)
    assert done.path == str(deploy.work / "shared" / LIST)
    assert json.loads(policy.read_text())["checks"]["revokedList"] == "shared/" + LIST


def test_the_folders_a_container_needs(deploy):
    """A link in a link, and a .. after a link: both name the folder they reach."""
    policy = deploy.policy(deploy.work)
    (deploy.work / "lists").symlink_to("current/../shared")
    needed = _revoked.folders_to_mount(str(policy), "lists/" + LIST)
    assert needed == [str(deploy.real / "shared"), str(deploy.work)]
    assert _revoked.folders_to_mount(str(policy), "current/../shared/" + LIST)[0].startswith(
        str(deploy.real)
    )


# -- the personal policy and the identity folder ---------------------------------


def test_only_the_personal_policy_is_the_personal_one(deploy, monkeypatch):
    monkeypatch.setenv("VOUCH_DIR", str(deploy.work))
    (deploy.work / "policy.json").write_text('{"version": 1}')
    (deploy.real / "policy.json").write_text('{"version": 1}')
    assert _edit.policy_in_use("policy.json")[1] is True
    assert _edit.policy_in_use("shared/../policy.json")[1] is True
    assert _edit.policy_in_use("current/../policy.json")[1] is False
    monkeypatch.setenv("VOUCH_DIR", os.path.join(str(deploy.work), "current", ".."))
    assert _edit.policy_in_use("policy.json")[1] is False
    assert _edit.policy_in_use("current/../policy.json")[1] is True


def test_what_goes_next_to_the_keys_goes_next_to_them(deploy, monkeypatch):
    pytest.importorskip("fastapi")
    from vouch.keys import KeyManager, key_file_path
    from vouch.servers.validator import server

    keys = os.path.join(str(deploy.work), "current", "..", "keys")
    km = KeyManager(key_dir=keys)
    assert key_file_path(km, "did:web:a.example") == str(
        deploy.real / "keyfiles" / "did-web-a.example.json"
    )
    monkeypatch.setattr("vouch.keys.KeyManager", lambda: KeyManager(key_dir=keys))
    assert server._default_data_dir() == str(deploy.real / "validator")


def test_a_signer_started_elsewhere_is_told_the_same_folder(deploy, monkeypatch):
    from vouch.keys import KeyManager

    folder = os.path.join("current", "..", "identity")
    monkeypatch.setenv("VOUCH_DIR", folder)
    keys, start = os.path.join(folder, "keys"), KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=None: start(self, keys))
    monkeypatch.setattr("vouch.keys.KEYS_DIR", keys)
    from vouch.keys import generate_identity

    pair = generate_identity(None)
    KeyManager().save_identity(pair)
    assert (deploy.real / "identity" / "keys").is_dir()
    here = cli._settings_of_this_shell(pair.did)
    assert here.settings["VOUCH_DIR"] == str(deploy.real / "identity")


# -- a grant, and a saved connection ------------------------------------------------


def test_the_grant_is_the_one_the_path_means(deploy):
    (deploy.real / "grant.json").write_text('{"it": "real"}')
    (deploy.work / "grant.json").write_text('{"it": "text"}')
    path, grant = _operator_grant.read_operator_grant("current/../grant.json")
    assert grant == {"it": "real"}
    assert path == str(deploy.real / "grant.json")
    with pytest.raises(_operator_grant.OperatorGrantError):
        _operator_grant.read_operator_grant("missing/../grant.json")


def test_connect_signs_inside_the_policy_the_path_means(deploy, monkeypatch):
    from argparse import Namespace

    pytest.importorskip("mcp")
    from vouch.cli import _connect

    deploy.policy(deploy.real / "shared", target="real")
    deploy.policy(deploy.work / "shared", target="text")
    monkeypatch.setenv("VOUCH_POLICY", "")
    policy = _connect._policy(Namespace(policy=THROUGH))
    assert policy.target == "real"
    # From the root, and still by the link: it is read again when it changes.
    assert os.environ["VOUCH_POLICY"] == os.path.join(str(deploy.work), THROUGH)
    # A list the policy names and that is not there stops it here as well.
    deploy.policy(deploy.real / "shared", revokedList=LIST)
    deploy.list(deploy.work / "shared")
    with pytest.raises(PolicyError, match="the revoked list is not there"):
        _connect._policy(Namespace(policy=THROUGH))


def test_connect_starts_the_program_the_path_means(deploy):
    from vouch.cli import _connect

    for place in (deploy.real, deploy.work):
        (place / "serve").write_text("#!/bin/sh\n")
        (place / "serve").chmod(0o700)
    assert _connect._full_paths(["current/../serve", "x"]) == [str(deploy.real / "serve"), "x"]
    assert _connect._full_paths(["./serve"]) == [str(deploy.work / "serve")]


def test_connect_saves_the_certificates_the_path_means(deploy):
    from argparse import Namespace

    from vouch.cli import _connect

    given = Namespace(cert="current/../c.pem", cert_key="shared/../k.pem", ca=None)
    found = _connect._with_options({"url": "https://a.example/mcp"}, given)
    assert found["cert"] == str(deploy.real / "c.pem")
    assert found["certKey"] == str(deploy.work / "k.pem")


# -- what people see ----------------------------------------------------------------


def test_what_people_see_is_as_short_as_the_path_can_be(deploy, capsys):
    deploy.policy(deploy.work)
    assert cli.main(["revoke", deploy.agent, "--policy", os.path.join("shared", "..", NAME)]) == 0
    said = capsys.readouterr().out
    assert str(deploy.work / LIST) in said and str(deploy.work / "shared") not in said


def test_the_line_that_starts_a_server_names_the_policy_that_was_written(deploy, capsys):
    out = os.path.join("current", "..", "mine.json")
    assert cli.main(["policy", "init", out, "--root", "a.example"]) == 0
    line = next(s for s in capsys.readouterr().out.splitlines() if "VOUCH_POLICY=" in s)
    assert shlex.split(line)[-1] == f"VOUCH_POLICY={deploy.real / 'mine.json'}"
    assert (deploy.real / "mine.json").exists() and not (deploy.work / "mine.json").exists()


def test_the_fence_opens_the_folder_the_path_means(deploy):
    fence = pytest.importorskip("vouch.tools.fence")
    prepared = fence._open_grant("current/../shared", fence.KIND_READ_ONLY, True, 4)
    try:
        assert prepared.grant.path == str(deploy.real / "shared")
    finally:
        if prepared.fd is not None:
            os.close(prepared.fd)
    (deploy.real / "tool").write_text("")
    (deploy.work / "tool").write_text("")
    assert fence._resolve_executable("current/../tool", str(deploy.work), None) == str(
        deploy.real / "tool"
    )
    report = fence._checked_report_path("current/../report.json", [])
    assert report == str(deploy.real / "report.json")


@pytest.mark.skipif(os.name != "posix", reason="a POSIX list of users")
def test_a_leading_tilde_in_the_identity_folder_is_read_as_in_go_and_typescript(
    monkeypatch, tmp_path
):
    """~ and ~/ are the home folder, ~name/ is that user's home folder, and a user
    that is not known leaves the value as it is. Go reads it the same way;
    TypeScript, which can look up only its own user, refuses another one."""
    import pwd

    from vouch.policy._file import vouch_dir

    me = pwd.getpwuid(os.getuid())
    monkeypatch.setenv("HOME", str(tmp_path))
    for value, want in {
        "~": str(tmp_path),
        "~/current/../id": f"{tmp_path}/current/../id",
        f"~{me.pw_name}/vouch": f"{me.pw_dir}/vouch",
        "~no-such-user-here/id": "~no-such-user-here/id",
    }.items():
        assert vouch_dir({"VOUCH_DIR": value}) == want, value
