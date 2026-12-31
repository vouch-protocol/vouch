"""The Gemini Robotics guard checks both signatures, with keys from trust pins.

Grants, approvals and orders carry two proofs, Ed25519 and ML-DSA. The guard
finds each signer's ML-DSA key in its pin, ``{"ed25519": key, "mldsa": key}``,
as a policy's ``trust.keys`` has it. Each test here tries to get a call past
the guard, or a motor command past the controller, with a signature missing,
cut or under the wrong key.
"""

from __future__ import annotations

import copy
from typing import Any, Dict

import pytest

from vouch import AgentIdentity
from vouch.integrations.gemini_robotics import (
    check_motor_command,
    current_robot_order,
    guard_robot_tools,
    issue_robot_grant,
    robot_tool,
)
from vouch.profiles.robotics import build_action_approval

pytestmark = pytest.mark.post_quantum_default

AREA = {"type": "box", "minM": [0.0, 0.0, 0.0], "maxM": [1.0, 1.0, 1.0]}
LIMITS = {"maxForceN": 20, "maxSpeedMps": 0.5}
MOVE = {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}


def pin(identity: AgentIdentity) -> Dict[str, str]:
    return {
        "ed25519": identity.signer.get_public_key_multikey(),
        "mldsa": identity.signer.public_key_mldsa_multikey(),
    }


@pytest.fixture()
def world() -> Dict[str, Any]:
    operator = AgentIdentity(persist=False)
    robot = AgentIdentity(persist=False)
    person = AgentIdentity(persist=False)
    grant = issue_robot_grant(
        operator,
        robot=robot.did,
        tools=["move_arm", "grip", "run_instruction"],
        area=AREA,
        limits=LIMITS,
        valid_seconds=3600,
    )
    return {"operator": operator, "robot": robot, "person": person, "grant": grant}


def guard(world: Dict[str, Any], **options: Any) -> Any:
    calls = world.setdefault("calls", [])
    orders = world.setdefault("orders", [])

    @robot_tool(force=0)
    def move_arm(x: float, y: float, z: float, speed_mps: float) -> str:
        """Move the gripper to a point, in meters."""
        calls.append("move_arm")
        return "moved"

    @robot_tool(speed=0, needs_approval=True)
    def grip(force_n: float) -> str:
        """Close the gripper with this force, in newtons."""
        calls.append("grip")
        return "gripped"

    @robot_tool(instruction="instruction")
    def run_instruction(instruction: str) -> str:
        """Hand a step to the robot's own controller."""
        orders.append(current_robot_order())
        return "handed over"

    person = world["person"]
    options.setdefault("trust", {world["operator"].did: pin(world["operator"])})
    options.setdefault("approvers", {person.did: pin(person)})
    return guard_robot_tools(
        [move_arm, grip, run_instruction],
        robot=world["robot"],
        grant=options.pop("grant", world["grant"]),
        where=lambda: [0.5, 0.5, 0.5],
        near_humans=lambda: False,
        approve=options.pop(
            "approve",
            lambda request: [
                build_action_approval(
                    person.signer, action_id=request.action_id, robot_did=request.robot_did
                )
            ],
        ),
        approval_timeout_seconds=10,
        **options,
    )


def refused(tools: Any, name: str, args: Dict[str, Any]) -> bool:
    answer = tools.call(name, args)
    return "refused" in str(answer).lower()


def without_mldsa(credential: Dict[str, Any]) -> Dict[str, Any]:
    cut = copy.deepcopy(credential)
    cut["proof"] = [p for p in cut["proof"] if p.get("cryptosuite") == "eddsa-jcs-2022"][0]
    return cut


def test_the_grant_carries_both_signatures(world: Dict[str, Any]) -> None:
    for part in ("toolGrant", "areaGrant"):
        suites = sorted(p["cryptosuite"] for p in world["grant"][part]["proof"])
        assert suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


def test_a_call_runs_when_every_pin_names_both_keys(world: Dict[str, Any]) -> None:
    tools = guard(world)
    assert not refused(tools, "move_arm", MOVE)
    assert not refused(tools, "grip", {"force_n": 5})
    assert world["calls"] == ["move_arm", "grip"]


def test_an_operator_pinned_by_the_ed25519_key_alone_is_refused(world: Dict[str, Any]) -> None:
    operator = world["operator"]
    tools = guard(world, trust={operator.did: operator.signer.get_public_key_multikey()})
    assert refused(tools, "move_arm", MOVE)
    assert world["calls"] == []


@pytest.mark.parametrize("part", ["toolGrant", "areaGrant"])
def test_a_grant_with_its_mldsa_proof_cut_is_refused(world: Dict[str, Any], part: str) -> None:
    grant = copy.deepcopy(world["grant"])
    grant[part] = without_mldsa(grant[part])
    tools = guard(world, grant=grant)
    assert refused(tools, "move_arm", MOVE)
    assert world["calls"] == []


def test_a_wrong_mldsa_key_in_the_pin_is_refused(world: Dict[str, Any]) -> None:
    operator, stranger = world["operator"], AgentIdentity(persist=False)
    wrong = dict(pin(operator), mldsa=stranger.signer.public_key_mldsa_multikey())
    tools = guard(world, trust={operator.did: wrong})
    assert refused(tools, "move_arm", MOVE)


def test_an_approval_with_its_mldsa_proof_cut_does_not_count(world: Dict[str, Any]) -> None:
    person = world["person"]

    def cut_approval(request: Any) -> Any:
        approval = build_action_approval(
            person.signer, action_id=request.action_id, robot_did=request.robot_did
        )
        return [without_mldsa(approval)]

    tools = guard(world, approve=cut_approval)
    assert refused(tools, "grip", {"force_n": 5})
    assert world["calls"] == []


def test_a_pin_with_a_key_a_robot_check_does_not_read_is_refused(world: Dict[str, Any]) -> None:
    operator = world["operator"]
    with pytest.raises(ValueError, match="ed25519"):
        guard(world, trust={operator.did: dict(pin(operator), slhdsa128="u" + "A" * 43)})
    with pytest.raises(ValueError, match="Ed25519"):
        guard(world, trust={operator.did: {"mldsa": pin(operator)["mldsa"]}})


def motor(world: Dict[str, Any], order: Any, **options: Any) -> Any:
    options.setdefault("robot_key", pin(world["robot"]))
    options.setdefault("trust", {world["operator"].did: pin(world["operator"])})
    return check_motor_command(
        order,
        robot=world["robot"].did,
        point=[0.5, 0.5, 0.2],
        force_n=0,
        speed_mps=0.3,
        near_humans=False,
        **options,
    )


def test_the_controller_checks_both_signatures_of_the_order(world: Dict[str, Any]) -> None:
    tools = guard(world)
    assert not refused(tools, "run_instruction", {"instruction": "wipe the table"})
    order = world["orders"][-1]
    assert len(order["proof"]) == 2
    assert motor(world, order).ok
    # The robot's ML-DSA key comes only from its pin: without it, the order fails.
    robot = world["robot"]
    assert motor(world, order, robot_key=None).reasons == ["order_not_verified"]
    bare = robot.signer.get_public_key_multikey()
    assert motor(world, order, robot_key=bare).reasons == ["order_not_verified"]
    assert motor(world, without_mldsa(order)).reasons == ["order_not_verified"]
    operator = world["operator"]
    bare_trust = {operator.did: operator.signer.get_public_key_multikey()}
    assert not motor(world, order, trust=bare_trust).ok


def ed25519_grant(world: Dict[str, Any]) -> Dict[str, Any]:
    """A grant from an operator that signs with its Ed25519 key alone."""
    return issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=["move_arm", "grip", "run_instruction"],
        area=AREA,
        limits=LIMITS,
        valid_seconds=3600,
        post_quantum=False,
    )


def test_the_opt_out_accepts_an_ed25519_only_pin_and_logs_it(
    world: Dict[str, Any], caplog: Any
) -> None:
    operator = world["operator"]
    bare = {operator.did: operator.signer.get_public_key_multikey()}
    grant = ed25519_grant(world)
    assert isinstance(grant["toolGrant"]["proof"], dict)
    # The default refuses it.
    assert refused(guard(world, trust=bare, grant=grant), "move_arm", MOVE)
    with caplog.at_level("WARNING", logger="vouch.integrations.gemini_robotics"):
        tools = guard(world, trust=bare, grant=grant, post_quantum=False)
    assert "post_quantum=False" in caplog.text
    assert not refused(tools, "move_arm", MOVE)
    assert world["calls"] == ["move_arm"]


def test_the_opt_out_still_needs_a_pinned_mldsa_proof(world: Dict[str, Any]) -> None:
    grant = copy.deepcopy(world["grant"])
    grant["areaGrant"] = without_mldsa(grant["areaGrant"])
    tools = guard(world, grant=grant, post_quantum=False)
    assert refused(tools, "move_arm", MOVE)
    assert world["calls"] == []


def test_the_opt_out_takes_only_true_or_false(world: Dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="post_quantum"):
        guard(world, post_quantum="no")


def test_the_controller_opt_out_checks_an_ed25519_only_order(world: Dict[str, Any]) -> None:
    operator = world["operator"]
    bare = {operator.did: operator.signer.get_public_key_multikey()}
    tools = guard(world, trust=bare, grant=ed25519_grant(world), post_quantum=False)
    assert not refused(tools, "run_instruction", {"instruction": "wipe the table"})
    order = world["orders"][-1]
    assert isinstance(order["proof"], dict)  # the Ed25519 proof alone
    robot_key = world["robot"].signer.get_public_key_multikey()
    assert not motor(world, order, robot_key=robot_key, trust=bare).ok
    assert motor(world, order, robot_key=robot_key, trust=bare, post_quantum=False).ok


def as_one_item_list(credential: Dict[str, Any]) -> Dict[str, Any]:
    """``credential`` with its Ed25519 proof alone, in a one-item proof list."""
    listed = without_mldsa(credential)
    listed["proof"] = [listed["proof"]]
    return listed


def a_stop(world: Dict[str, Any], **changes: Any) -> Dict[str, Any]:
    from vouch.profiles.robotics import build_killswitch_credential

    stop = build_killswitch_credential(
        world["operator"].signer, target=world["robot"].did, reason="person in the cell"
    )
    stop = as_one_item_list(stop)
    stop["credentialSubject"].update(changes)
    return stop


def stop_authorities(world: Dict[str, Any]) -> Dict[str, Any]:
    return {world["operator"].did: pin(world["operator"])}


def test_a_stop_with_its_ed25519_proof_in_a_one_item_list_counts(world: Dict[str, Any]) -> None:
    stops = [a_stop(world)]
    tools = guard(world, stops=lambda: stops, stop_authorities=stop_authorities(world))
    assert refused(tools, "move_arm", MOVE)
    assert world["calls"] == []


def test_a_changed_stop_in_a_one_item_list_does_not_count(world: Dict[str, Any]) -> None:
    stops = [a_stop(world, reason="changed after signing")]
    tools = guard(world, stops=lambda: stops, stop_authorities=stop_authorities(world))
    assert not refused(tools, "move_arm", MOVE)
    assert world["calls"] == ["move_arm"]


@pytest.mark.parametrize("part", ["toolGrant", "areaGrant"])
def test_a_grant_with_its_ed25519_proof_in_a_one_item_list_is_refused(
    world: Dict[str, Any], part: str
) -> None:
    operator = world["operator"]
    bare = {operator.did: operator.signer.get_public_key_multikey()}
    grant = ed25519_grant(world)
    assert not refused(guard(world, trust=bare, grant=grant, post_quantum=False), "move_arm", MOVE)
    grant[part]["proof"] = [grant[part]["proof"]]
    tools = guard(world, trust=bare, grant=grant, post_quantum=False)
    assert refused(tools, "move_arm", MOVE)
    assert world["calls"] == ["move_arm"]


def test_a_one_item_proof_list_counts_for_the_kill_switch_check_alone(
    world: Dict[str, Any],
) -> None:
    from vouch.profiles.robotics import build_killswitch_credential, verify_killswitch_credential

    operator = world["operator"]
    bare = {operator.did: operator.signer.get_public_key_multikey()}
    stop = as_one_item_list(
        build_killswitch_credential(operator.signer, target=world["robot"].did, reason="stop")
    )
    ok, subject = verify_killswitch_credential(
        stop, bare, trusted_authorities={operator.did}, require_post_quantum=False
    )
    assert ok and subject["command"] == "emergency_stop"
    # A known ML-DSA key still asks for its proof, as for the single-object form.
    ok, _ = verify_killswitch_credential(
        stop,
        bare,
        trusted_authorities={operator.did},
        mldsa_keys={operator.did: operator.signer.public_key_mldsa_multikey()},
        require_post_quantum=False,
    )
    assert not ok


LIST_URL = "https://operator.example/status/robots/1"


def revocable_world(world: Dict[str, Any], revoked: bool) -> Any:
    from vouch.profiles.robotics import attach_credential_status
    from vouch.status.list import StatusList

    operator = world["operator"]
    grant = copy.deepcopy(world["grant"])
    attach_credential_status(
        grant["toolGrant"], operator.signer, status_list_credential=LIST_URL, status_list_index=7
    )
    lst = StatusList(status_list_id=LIST_URL)
    if revoked:
        lst.set_status(7, True)
    signed = operator.signer.sign_status_list(lst, valid_seconds=3600, post_quantum=True)
    return grant, signed


@pytest.mark.parametrize("revoked", [False, True])
def test_a_two_proof_status_list_is_read_with_the_pinned_key(
    world: Dict[str, Any], revoked: bool
) -> None:
    grant, signed = revocable_world(world, revoked)
    assert len(signed["proof"]) == 2
    tools = guard(world, grant=grant, status_lists=lambda url: signed)
    assert refused(tools, "move_arm", MOVE) is revoked
    cut = without_mldsa(signed)
    tools = guard(world, grant=grant, status_lists=lambda url: cut)
    answer = tools.call("move_arm", MOVE)
    assert "refused" in str(answer).lower()
    assert tools.trail.entries[-1].metadata["reasons"] == ["status_unknown"]


def test_the_status_check_takes_the_mldsa_key_from_the_pin_only(world: Dict[str, Any]) -> None:
    from vouch.profiles.robotics import check_robot_credential_status

    operator, stranger = world["operator"], AgentIdentity(persist=False)
    grant, signed = revocable_world(world, True)
    tool_grant = grant["toolGrant"]
    pins = {operator.did: operator.signer.public_key_mldsa_multikey()}

    def resolver(did: str, vm: Any = None) -> Any:
        # Answers the right key for every method: only the pin may decide ML-DSA.
        if str(vm).endswith("#key-2"):
            return operator.signer.public_key_mldsa()
        return operator.signer.get_public_key_multikey()

    assert check_robot_credential_status(tool_grant, signed, key_resolver=resolver, mldsa_keys=pins)
    wrong = {operator.did: stranger.signer.public_key_mldsa_multikey()}
    with pytest.raises(Exception, match="signature"):
        check_robot_credential_status(tool_grant, signed, key_resolver=resolver, mldsa_keys=wrong)
    with pytest.raises(Exception, match="signature"):
        check_robot_credential_status(
            tool_grant, without_mldsa(signed), key_resolver=resolver, mldsa_keys=pins
        )
