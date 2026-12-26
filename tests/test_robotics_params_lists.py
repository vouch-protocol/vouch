"""Every robotics params facade refuses a params member it does not read.

scripts/check_robotics_params.py lists the members each facade in
core/vouch-core/src/robotics_json.rs reads and checks that the facade's
known_params list holds every one of them.
"""

import importlib.util
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "core", "vouch-core", "src", "robotics_json.rs")
SCRIPT = os.path.join(ROOT, "scripts", "check_robotics_params.py")


def _checker():
    spec = importlib.util.spec_from_file_location("check_robotics_params", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(tmp_path, text):
    path = tmp_path / "robotics_json.rs"
    path.write_text(text)
    return _checker().main(["check", str(path)])


@pytest.fixture(scope="module")
def src():
    if not os.path.exists(SRC):
        pytest.skip("the Rust core is not in this checkout")
    with open(SRC, encoding="utf-8") as f:
        return f.read()


def test_every_params_facade_lists_every_member_it_reads(src, tmp_path, capsys):
    assert _run(tmp_path, src) == 0, capsys.readouterr().out


def test_the_scan_covers_the_robot_checks(src):
    names = {f.name for f, *_ in _checker().facades(src)}
    for name in (
        "authorize_access",
        "verify_odd_credential",
        "build_odd_credential",
        "verify_delegation_lease_params",
        "verify_lease_chain",
        "verify_wear_chain",
        "verify_control_handoff",
        "verify_conformance_attestation_params",
        "select_envelope",
        "autonomy_permits",
        "is_live_params",
    ):
        assert name in names, name


def test_a_list_with_a_member_left_out_is_caught(src, tmp_path, capsys):
    short = src.replace('"seenNonces",\n            "trustedOperators",', '"trustedOperators",', 1)
    assert short != src
    assert _run(tmp_path, short) == 1
    assert "authorize_access: known_params short ['seenNonces']" in capsys.readouterr().out


def test_a_facade_with_no_list_is_caught(src, tmp_path, capsys):
    m = re.search(
        r'\n\s*known_params\(&p, "attenuates_grant", &\["child", "parent", "now"\]\)\?;', src
    )
    assert m, "attenuates_grant list not found"
    gone = src[: m.start()] + src[m.end() :]
    assert _run(tmp_path, gone) == 1
    assert "attenuates_grant: known_params missing" in capsys.readouterr().out


def test_a_member_read_through_a_helper_is_found(src):
    found = {f.name: keys for f, _, _, keys, *_ in _checker().facades(src)}
    # now_or reads "now", pk_map reads "publicKeys", ReplayIn::from reads the
    # replay members.
    assert {"publicKeys", "robotDid", "trustedOperators", "now"} <= found[
        "verify_odd_credential"
    ]
    assert {"verifierEpoch", "maxEpochGap", "seenEpoch", "seenNonces"} <= found[
        "verify_bundle_trust"
    ]
