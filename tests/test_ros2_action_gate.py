"""
Tests for the ROS 2 action-gate package (integrations/ros2).

These run with pytest alone: no ROS 2 install, no DDS, no physical robot. The
package deliberately keeps every decision in `vouch_ros2.core` /
`vouch_ros2.params`, both plain Python, so the gating, provenance and
black-box logic is testable off-robot; `vouch_ros2.node` is a thin rclpy shell
over it and imports rclpy guarded, which is asserted here too.

Mirrors the path-loading convention used by test_examples_robotics.py: the
package lives outside the importable `vouch` tree, so its directory is placed
on sys.path for the duration of the test module.
"""

import ast
import asyncio
import copy
import json
import os
import re
import sys
import tempfile
import unittest
from functools import partial
from pathlib import Path
from xml.etree import ElementTree

import pytest

ROS2_PKG_DIR = Path(__file__).resolve().parent.parent / "integrations" / "ros2"
if str(ROS2_PKG_DIR) not in sys.path:
    sys.path.insert(0, str(ROS2_PKG_DIR))
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import _classical  # noqa: E402

import vouch_ros2  # noqa: E402
from vouch_ros2 import node as gate_node  # noqa: E402
from vouch_ros2.core import (  # noqa: E402
    ActionGateCore,
    ActionGateError,
    build_scope,
    build_scope_credential,
    load_blackbox_key,
    load_signer,
    multibase_sha256,
    parse_action,
    scope_from_credential,
)
from vouch_ros2.params import (  # noqa: E402
    core_from_params,
    defaults,
    scope_from_params,
    trusted_planners_from_params,
)
from vouch_ros2.core import RequestVerifier, sign_action_request  # noqa: E402
from vouch_ros2.selftest import (  # noqa: E402
    GRANT_SCOPE,
    IN_SCOPE_ACTION,
    _sign_under_expired_grant,
    build_cases,
    judge,
    new_planner,
    trusted_planners_json,
    write_revoked_status_list,
)
from vouch_ros2 import grants as grant_rules  # noqa: E402
from vouch_ros2.core import sign_operator_grant  # noqa: E402
from vouch_ros2.params import trusted_operators_from_params  # noqa: E402
from vouch.profiles.robotics import (
    open_entry,
    verify_blackbox_chain,
    verify_provenance_attestation,
)  # noqa: E402

SCOPE = {
    "maxForceN": 80.0,
    "maxSpeedMps": 1.5,
    "maxSpeedNearHumansMps": 0.5,
    "allowedZones": ["cell-3"],
}

# The same episode the VLA accountability-loop example plans: two actions
# inside the envelope, an over-speed sprint, and an out-of-zone fetch.
EPISODE = [
    {
        "task": "pick up the cup",
        "forceN": 20.0,
        "speedMps": 0.3,
        "nearHumans": True,
        "zone": "cell-3",
    },
    {
        "task": "hand cup to operator",
        "forceN": 10.0,
        "speedMps": 0.2,
        "nearHumans": True,
        "zone": "cell-3",
    },
    {"task": "sprint to the dock", "speedMps": 2.5, "nearHumans": True, "zone": "cell-3"},
    {"task": "fetch from loading bay", "forceN": 15.0, "speedMps": 0.5, "zone": "loading-bay"},
]

ROS_MODULES = {"rclpy", "std_msgs", "rosidl_runtime_py", "launch", "launch_ros", "rclcpp"}


def _imported_names(path):
    """Every module name a source file imports, from its AST."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.append(node.module)
    return names


@pytest.fixture(autouse=True)
def _ed25519_alone_unless_marked(request, monkeypatch):
    """The suite's opt-out (tests/conftest.py), here too: the ROS 2 CI job
    runs this file with --noconftest. Most tests here are about the gate's
    rules, with Ed25519 alone; a test marked ``post_quantum_default`` runs
    with the real defaults, two signatures on everything."""
    if request.node.get_closest_marker("post_quantum_default") is None:
        _classical.apply(monkeypatch)


def make_core(**overrides):
    """An ActionGateCore with a fresh ephemeral identity and black-box key."""
    signer, did, public_key = load_signer()
    kwargs = dict(
        signer=signer,
        robot_did=did,
        scope=dict(SCOPE),
        model_name="Gemini Robotics ER 2",
        weights_hash=multibase_sha256(b"gemini-robotics-er-2-weights"),
        safety_policy=multibase_sha256(b"factory-floor-safety-policy-v3"),
        model_config={"planner": "er-2", "temperature": 0.0},
        model_version="2.0",
        public_key_jwk=public_key,
        blackbox_key=b"\x11" * 32,
    )
    kwargs.update(overrides)
    return ActionGateCore(**kwargs)


class TestPackageImportsWithoutRos(unittest.TestCase):
    """The point of the split: the core imports and runs with no ROS present."""

    def test_core_never_imports_a_ros_module(self):
        # Static check over the import graph, so this holds on a machine that
        # does have ROS installed too.
        for module in (vouch_ros2, vouch_ros2.core, vouch_ros2.params):
            for name in _imported_names(Path(module.__file__)):
                self.assertNotIn(
                    name.split(".")[0],
                    ROS_MODULES,
                    f"{module.__name__} imports {name}; the core must stay ROS-free",
                )
        self.assertTrue(hasattr(vouch_ros2, "ActionGateCore"))

    def test_node_module_imports_whether_or_not_ros_is_present(self):
        # The node module must import even without ROS, so tooling (and this
        # test) can introspect it; without rclpy it simply refuses to run.
        self.assertTrue(hasattr(gate_node, "VouchActionGate"))
        if gate_node.ROS_AVAILABLE:
            self.assertIsNone(gate_node.require_ros())
        else:
            with self.assertRaises(ImportError):
                gate_node.require_ros()

    def test_node_advertises_its_entry_point_name(self):
        self.assertEqual(gate_node.NODE_NAME, "vouch_action_gate")


class TestActionParsing(unittest.TestCase):
    def test_parses_json_string_from_a_string_message(self):
        action = parse_action('{"task": "pick", "speedMps": 0.3, "zone": "cell-3"}')
        self.assertEqual(action.task, "pick")
        self.assertEqual(action.speed_mps, 0.3)
        self.assertEqual(action.zone, "cell-3")

    def test_accepts_camel_case_from_a_javascript_planner(self):
        action = parse_action({"speedMps": 2.0, "nearHumans": True, "forceN": 5, "task": "x"})
        self.assertEqual(action.speed_mps, 2.0)
        self.assertEqual(action.force_n, 5.0)
        self.assertTrue(action.near_humans)

    def test_rejects_unparsable_payloads(self):
        with self.assertRaises(ActionGateError):
            parse_action("not json")
        with self.assertRaises(ActionGateError):
            parse_action("[1, 2, 3]")
        with self.assertRaises(ActionGateError):
            parse_action('{"speedMps": "fast"}')


class TestGating(unittest.TestCase):
    def setUp(self):
        self.core = make_core()

    def test_in_envelope_action_is_allowed(self):
        decision = self.core.evaluate(EPISODE[0])
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reasons, [])

    def test_over_speed_near_humans_is_denied(self):
        decision = self.core.evaluate(EPISODE[2])
        self.assertFalse(decision.allowed)
        self.assertTrue(any("speed_exceeded" in r for r in decision.reasons))

    def test_out_of_zone_action_is_denied(self):
        decision = self.core.evaluate(EPISODE[3])
        self.assertFalse(decision.allowed)
        self.assertIn("zone_not_allowed: loading-bay", decision.reasons)

    def test_over_force_action_is_denied(self):
        decision = self.core.evaluate({"task": "crush", "forceN": 500.0, "zone": "cell-3"})
        self.assertFalse(decision.allowed)
        self.assertTrue(any("force_exceeded" in r for r in decision.reasons))

    def test_only_allowed_actions_reach_the_actuators(self):
        decisions = [self.core.evaluate(a) for a in EPISODE]
        allowed = [d for d in decisions if d.allowed]
        denied = [d for d in decisions if not d.allowed]
        self.assertEqual(len(allowed), 2)
        self.assertEqual(len(denied), 2)
        for decision in allowed:
            payload = decision.actuator_payload()
            self.assertEqual(payload["task"], decision.action.task)
            self.assertIn("vouchEntryHash", payload)
        for decision in denied:
            with self.assertRaises(ActionGateError):
                decision.actuator_payload()
            self.assertTrue(decision.denial_payload()["reasons"])
        self.assertEqual(self.core.counts(), {"allowed": 2, "denied": 2})

    def test_denial_payload_carries_reasons_and_black_box_link(self):
        decision = self.core.evaluate(EPISODE[3])
        payload = decision.denial_payload()
        self.assertEqual(payload["zone"], "loading-bay")
        self.assertEqual(payload["reasons"], decision.reasons)
        self.assertEqual(payload["vouchEntryHash"], decision.entry["entryHash"])

    def test_shift_window_denies_an_out_of_hours_action(self):
        core = make_core(
            scope=dict(SCOPE, shiftWindows=[{"start": "06:00", "end": "18:00"}]),
            clock=lambda: "23:30",
        )
        decision = core.evaluate(EPISODE[0])
        self.assertFalse(decision.allowed)
        self.assertIn("outside_shift_window: 23:30", decision.reasons)

    def test_refuses_an_empty_scope(self):
        signer, did, _ = load_signer()
        with self.assertRaises(ActionGateError):
            ActionGateCore(
                signer=signer,
                robot_did=did,
                scope={},
                model_name="m",
                weights_hash="u0",
                safety_policy="p",
            )
        with self.assertRaises(ActionGateError):
            build_scope(max_force_n=-1.0, max_speed_mps=-1.0)


class TestProvenance(unittest.TestCase):
    def test_startup_attestation_is_signed_and_verifies(self):
        signer, did, public_key = load_signer()
        config = {"planner": "er-2", "temperature": 0.0}
        core = ActionGateCore(
            signer=signer,
            robot_did=did,
            scope=dict(SCOPE),
            model_name="Gemini Robotics ER 2",
            weights_hash=multibase_sha256(b"weights"),
            safety_policy=multibase_sha256(b"policy"),
            model_config=config,
            model_version="2.0",
            public_key_jwk=public_key,
        )
        self.assertTrue(core.provenance_verified)
        ok, subject = verify_provenance_attestation(
            core.provenance, {did: public_key}, config=config
        )
        self.assertTrue(ok)
        self.assertEqual(subject["vla"]["modelName"], "Gemini Robotics ER 2")
        self.assertEqual(subject["id"], did)
        self.assertIn("ModelProvenanceAttestation", core.provenance["type"])

    def test_attestation_does_not_verify_under_a_different_config(self):
        core = make_core()
        ok, _ = verify_provenance_attestation(
            core.provenance,
            {core.provenance["issuer"]: load_signer()[2]},
            config={"planner": "someone-else"},
        )
        self.assertFalse(ok)

    def test_scope_credential_round_trips(self):
        signer, did, _ = load_signer()
        credential = build_scope_credential(signer, subject_did=did, scope=dict(SCOPE))
        self.assertEqual(scope_from_credential(credential), SCOPE)
        with self.assertRaises(ActionGateError):
            scope_from_credential({"credentialSubject": {}})

    def test_a_scope_with_a_misspelt_limit_is_not_signed(self):
        signer, did, _ = load_signer()
        for bad in ({"maxForceNN": 20, "maxSpeedMps": 0.5}, {}, {"maxForceN": "20"}):
            with self.assertRaises(ActionGateError):
                build_scope_credential(signer, subject_did=did, scope=bad)

    def test_a_missing_field_is_listed_once(self):
        core = make_core()
        decision = core.evaluate({"actionId": "a1", "task": "pick", "speedMps": 0.1})
        self.assertFalse(decision.allowed)
        self.assertEqual(len(decision.reasons), len(set(decision.reasons)))
        self.assertIn("field_missing: force_n", decision.reasons)


class TestBlackBox(unittest.TestCase):
    def test_every_decision_is_recorded_and_the_chain_verifies(self):
        core = make_core()
        for action in EPISODE:
            core.evaluate(action)
        entries = core.entries()
        # one provenance entry plus one entry per decision
        self.assertEqual(len(entries), len(EPISODE) + 1)
        self.assertEqual(entries[0]["event"], "provenance_recorded")
        self.assertEqual(
            [e["event"] for e in entries[1:]],
            [
                "actuation_allowed",
                "actuation_allowed",
                "actuation_denied",
                "actuation_denied",
            ],
        )
        chain_ok, error = core.verify_chain()
        self.assertTrue(chain_ok, error)
        self.assertEqual(core.head(), entries[-1]["entryHash"])

    def test_rewriting_a_denial_breaks_the_chain(self):
        core = make_core()
        for action in EPISODE:
            core.evaluate(action)
        tampered = core.entries()
        tampered[3]["event"] = "actuation_allowed"
        chain_ok, error = verify_blackbox_chain(tampered)
        self.assertFalse(chain_ok)
        self.assertIsNotNone(error)

    def test_payloads_are_readable_only_with_the_key(self):
        key = b"\x22" * 32
        core = make_core(blackbox_key=key)
        core.evaluate(EPISODE[2])
        entry = core.entries()[-1]
        payload = open_entry(entry, key)
        self.assertEqual(payload["task"], "sprint to the dock")
        self.assertTrue(payload["reasons"])
        self.assertNotIn("sprint", entry["ciphertext"])

    def test_entries_are_appended_to_the_log_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "blackbox.jsonl")
            core = make_core(blackbox_path=path)
            core.evaluate(EPISODE[0])
            core.evaluate(EPISODE[3])
            with open(path, encoding="utf-8") as handle:
                lines = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual(len(lines), 3)
        chain_ok, error = verify_blackbox_chain(lines)
        self.assertTrue(chain_ok, error)

    def test_key_material_is_validated(self):
        self.assertEqual(len(load_blackbox_key()), 32)
        self.assertEqual(load_blackbox_key("aa" * 32), b"\xaa" * 32)
        with self.assertRaises(ActionGateError):
            load_blackbox_key("aa" * 16)
        with self.assertRaises(ActionGateError):
            load_blackbox_key("zz" * 32)
        with self.assertRaises(ActionGateError):
            load_blackbox_key("aa" * 32, "/nonexistent/key")


class TestParameters(unittest.TestCase):
    def test_defaults_declare_every_topic_the_node_uses(self):
        params = defaults()
        for name in (
            "proposed_action_topic",
            "allowed_action_topic",
            "denial_topic",
            "provenance_topic",
            "blackbox_head_topic",
        ):
            self.assertTrue(params[name], f"{name} has no default")
        self.assertEqual(len(params), len(vouch_ros2.PARAMETERS))

    def test_scope_is_built_from_parameters(self):
        params = defaults()
        params["scope.shift_windows_json"] = '[{"start": "06:00", "end": "18:00"}]'
        scope = scope_from_params(params)
        self.assertEqual(scope["maxSpeedNearHumansMps"], 0.5)
        self.assertEqual(scope["allowedZones"], ["cell-3"])
        self.assertEqual(scope["shiftWindows"], [{"start": "06:00", "end": "18:00"}])

    def test_negative_parameter_means_unbounded(self):
        params = defaults()
        params["scope.max_force_n"] = -1.0
        self.assertNotIn("maxForceN", scope_from_params(params))

    def test_malformed_json_parameters_are_rejected(self):
        params = defaults()
        params["scope.shift_windows_json"] = "{not json"
        with self.assertRaises(ActionGateError):
            scope_from_params(params)
        params = defaults()
        params["model.config_json"] = "[1, 2]"
        with self.assertRaises(ActionGateError):
            core_from_params(params)

    def test_core_from_params_gates_end_to_end(self):
        params = defaults()
        params["request.require_signature"] = False
        params["model.name"] = "Gemini Robotics ER 2"
        params["model.safety_policy"] = "factory-floor-safety-policy-v3"
        core, info = core_from_params(params)
        self.assertTrue(info["did"].startswith("did:"))
        self.assertTrue(info["warnings"], "an unconfigured gate must warn loudly")
        self.assertTrue(any("require_signature is false" in w for w in info["warnings"]))
        self.assertTrue(core.provenance_verified)
        self.assertTrue(core.evaluate(json.dumps(EPISODE[0])).allowed)
        self.assertFalse(core.evaluate(json.dumps(EPISODE[3])).allowed)
        chain_ok, error = core.verify_chain()
        self.assertTrue(chain_ok, error)

    def test_partial_identity_is_a_configuration_error(self):
        with self.assertRaises(ActionGateError):
            load_signer("", "did:web:robot.example.com")

    def test_supplied_identity_signs_the_attestation(self):
        from vouch import generate_identity

        keypair = generate_identity(domain="ar7.example.com")
        params = defaults()
        params["request.require_signature"] = False
        params["identity.did"] = keypair.did
        params["identity.private_key_jwk"] = keypair.private_key_jwk
        core, info = core_from_params(params)
        self.assertEqual(info["did"], keypair.did)
        ok, subject = verify_provenance_attestation(
            core.provenance, {keypair.did: keypair.public_key_jwk}, config=core.model_config
        )
        self.assertTrue(ok)
        self.assertEqual(subject["id"], keypair.did)


def signed_gate(**param_overrides):
    """A gate from the default parameters that trusts one fresh did:key planner."""
    planner, planner_did, _ = new_planner()
    params = defaults()
    params["request.trusted_planners_json"] = trusted_planners_json(planner_did)
    params.update(param_overrides)
    core, info = core_from_params(params)
    return core, info, planner, planner_did


class TestSignedRequests(unittest.TestCase):
    """The gate's default mode: only signed requests from trusted planners move the robot."""

    def test_default_gate_refuses_to_start_without_a_trusted_planner(self):
        with self.assertRaises(ActionGateError) as raised:
            core_from_params(defaults())
        self.assertIn("trusted_planners_json", str(raised.exception))

    def test_selftest_cases_come_out_as_expected(self):
        core, info, planner, _ = signed_gate()
        cases = build_cases(planner, info["did"])
        self.assertEqual(
            [c.name for c in cases],
            ["valid", "tampered", "out_of_grant", "expired", "replayed", "untrusted_planner"],
        )
        for case in cases:
            decision = core.evaluate(case.payload)
            result = judge(case, decision.allowed, decision.reasons)
            self.assertTrue(result.passed, f"{case.name}: {result.detail} {decision.reasons}")
        self.assertEqual(core.counts(), {"allowed": 1, "denied": 5})
        self.assertEqual(core.verify_chain(), (True, None))

    def test_tampered_request_would_pass_the_scope_check(self):
        # The tampered case must be caught by the signature, not by the scope.
        core, info, planner, _ = signed_gate()
        tampered = json.loads(build_cases(planner, info["did"])[1].payload)
        action = tampered["credentialSubject"]["intent"]["physicalAction"]
        unsigned, _ = core_from_params(dict(defaults(), **{"request.require_signature": False}))
        self.assertTrue(unsigned.evaluate(action).allowed)

    def test_allowed_request_reaches_the_actuators_with_its_provenance(self):
        core, info, planner, planner_did = signed_gate()
        request = sign_action_request(planner, robot_did=info["did"], action=IN_SCOPE_ACTION)
        decision = core.evaluate(json.dumps(request))
        self.assertTrue(decision.allowed, decision.reasons)
        payload = decision.actuator_payload()
        self.assertEqual(payload["vouchPlanner"], planner_did)
        self.assertEqual(payload["vouchRequestId"], request["id"])
        self.assertEqual(payload["zone"], "cell-3")

    def test_request_signed_for_another_robot_is_denied(self):
        core, _, planner, _ = signed_gate()
        request = sign_action_request(
            planner, robot_did="did:web:other-robot.example.com", action=IN_SCOPE_ACTION
        )
        decision = core.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertIn("different robot", decision.reasons[0])

    def test_request_for_another_resource_is_denied(self):
        core, info, planner, _ = signed_gate()
        request = sign_action_request(
            planner, robot_did=info["did"], action=IN_SCOPE_ACTION, resource="ros2:gripper"
        )
        decision = core.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.reasons[0].startswith("request refused"))

    def test_request_valid_for_too_long_is_denied(self):
        core, info, planner, _ = signed_gate()
        request = sign_action_request(
            planner, robot_did=info["did"], action=IN_SCOPE_ACTION, valid_seconds=3600
        )
        decision = core.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertIn("valid for too long", decision.reasons[0])

    def test_bare_unsigned_action_is_denied(self):
        core, _, _, _ = signed_gate()
        decision = core.evaluate(json.dumps(EPISODE[0]))
        self.assertFalse(decision.allowed)
        self.assertFalse(core.decisions()[-1].allowed)

    def test_garbage_is_denied_and_recorded(self):
        core, _, _, _ = signed_gate()
        for payload in ("{not json", "[1, 2]", '{"issuer": 7}'):
            self.assertFalse(core.evaluate(payload).allowed)
        self.assertEqual(core.counts(), {"allowed": 0, "denied": 3})
        self.assertEqual(core.verify_chain(), (True, None))

    def test_rewriting_the_issuer_to_a_trusted_planner_fails(self):
        core, info, planner, planner_did = signed_gate()
        stranger, _, _ = new_planner()
        request = sign_action_request(stranger, robot_did=info["did"], action=IN_SCOPE_ACTION)
        request["issuer"] = planner_did
        request["credentialSubject"]["id"] = planner_did
        decision = core.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.reasons[0].startswith("request refused"), decision.reasons)

    def test_wrong_intent_action_is_denied(self):
        core, info, planner, _ = signed_gate()
        request = planner.sign(
            intent={
                "action": "read",
                "target": info["did"],
                "resource": "ros2:actuator/action",
                "physicalAction": dict(IN_SCOPE_ACTION),
            },
            valid_seconds=30,
        )
        decision = core.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertIn("actuate", decision.reasons[0])

    def test_denial_records_who_asked(self):
        core, info, planner, planner_did = signed_gate()
        request = sign_action_request(
            planner, robot_did=info["did"], action=dict(IN_SCOPE_ACTION, zone="loading-bay")
        )
        decision = core.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_payload()["requestId"], request["id"])
        opened = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertEqual(opened["requestIssuer"], planner_did)
        self.assertTrue(opened["requestVerified"])

    def test_did_web_planner_needs_its_key_listed(self):
        from vouch import Signer, generate_identity

        keypair = generate_identity(domain="planner.example.com")
        planner = Signer(private_key=keypair.private_key_jwk, did=keypair.did)
        params = defaults()
        params["request.trusted_planners_json"] = json.dumps({keypair.did: ""})
        with self.assertRaises(ActionGateError):
            core_from_params(params)

        params["request.trusted_planners_json"] = json.dumps(
            {keypair.did: planner.get_public_key_multikey()}
        )
        core, info = core_from_params(params)
        request = sign_action_request(planner, robot_did=info["did"], action=IN_SCOPE_ACTION)
        self.assertTrue(core.evaluate(request).allowed)

    def test_trusted_planner_parameter_is_validated(self):
        for bad in ('["did:key:z6Mk"]', '{"not-a-did": ""}', '{"did:key:z6Mk": 5}', "{oops"):
            params = defaults()
            params["request.trusted_planners_json"] = bad
            with self.assertRaises(ActionGateError, msg=bad):
                trusted_planners_from_params(params)

    def test_verifier_needs_a_planner_and_a_robot(self):
        with self.assertRaises(ActionGateError):
            RequestVerifier(trusted_planners={}, robot_did="did:web:robot.example.com")
        with self.assertRaises(ActionGateError):
            RequestVerifier(trusted_planners={"did:key:z6Mkx": ""}, robot_did="")


def granted_gate(**param_overrides):
    """A gate that trusts one operator and no planner, with an empty status dir."""
    operator, operator_did, _ = new_planner()
    delegate, delegate_did, _ = new_planner()
    status_dir = tempfile.mkdtemp(prefix="vouch-status-")
    params = defaults()
    params["request.trusted_operators_json"] = trusted_planners_json(operator_did)
    params["request.status_list_dir"] = status_dir
    params["request.fetch_status_lists"] = False
    params.update(param_overrides)
    core, info = core_from_params(params)
    return core, info, operator, delegate, status_dir


def grant_for(operator, delegate, robot_did, **kwargs):
    options = dict(
        planner_did=delegate.get_did(),
        robot_did=robot_did,
        physical_scope=GRANT_SCOPE,
        valid_seconds=3600,
    )
    options.update(kwargs)
    return sign_operator_grant(operator, **options)


def request_under(delegate, robot_did, grant, **changes):
    return sign_action_request(
        delegate,
        robot_did=robot_did,
        action=dict(IN_SCOPE_ACTION, **changes),
        parent_credential=grant,
    )


class TestOperatorGrants(unittest.TestCase):
    """A planner the robot does not list drives it under a listed operator's grant."""

    def test_selftest_cases_with_grants_come_out_as_expected(self):
        planner, planner_did, _ = new_planner()
        operator, operator_did, _ = new_planner()
        delegate, _, _ = new_planner()
        status_dir = tempfile.mkdtemp(prefix="vouch-status-")
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(planner_did)
        params["request.trusted_operators_json"] = trusted_planners_json(operator_did)
        params["request.status_list_dir"] = status_dir
        params["request.fetch_status_lists"] = False
        core, info = core_from_params(params)
        cases = build_cases(
            planner, info["did"], operator=operator, delegate=delegate, status_dir=status_dir
        )
        self.assertEqual(
            [c.name for c in cases][6:],
            [
                "grant_valid",
                "grant_outside",
                "grant_widened",
                "grant_too_long",
                "grant_expired",
                "grant_revoked",
                "grant_live_before_revoke",
                "grant_revoked_mid_session",
                "grant_unlisted_operator",
            ],
        )
        for case in cases:
            if case.before_send is not None:
                case.before_send()
            decision = core.evaluate(case.payload)
            result = judge(case, decision.allowed, decision.reasons)
            self.assertTrue(result.passed, f"{case.name}: {result.detail} {decision.reasons}")
        self.assertEqual(core.counts(), {"allowed": 3, "denied": 12})
        self.assertEqual(core.verify_chain(), (True, None))

    def test_valid_grant_lets_an_unlisted_planner_drive(self):
        core, info, operator, delegate, _ = granted_gate()
        grant = grant_for(operator, delegate, info["did"])
        decision = core.evaluate(request_under(delegate, info["did"], grant))
        self.assertTrue(decision.allowed, decision.reasons)
        payload = decision.actuator_payload()
        self.assertEqual(payload["vouchPlanner"], delegate.get_did())
        self.assertEqual(payload["vouchOperator"], operator.get_did())
        opened = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertEqual(opened["via"], "grant")
        self.assertEqual(opened["grantStatus"], [grant_rules.STATUS_NOT_LISTED])

    def test_same_planner_without_the_grant_is_refused(self):
        core, info, _, delegate, _ = granted_gate()
        request = sign_action_request(delegate, robot_did=info["did"], action=IN_SCOPE_ACTION)
        decision = core.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertIn("planner not trusted", decision.reasons[0])

    def test_grant_narrows_speed_zone_and_tasks(self):
        core, info, operator, delegate, _ = granted_gate()
        grant = grant_for(operator, delegate, info["did"], allowed_tasks=["pick up the cup"])
        fast = core.evaluate(
            request_under(delegate, info["did"], grant, speedMps=1.2, nearHumans=False)
        )
        self.assertEqual(fast.reasons[0], grant_rules.OUTSIDE_GRANT)
        other_task = core.evaluate(request_under(delegate, info["did"], grant, task="open door"))
        self.assertEqual(
            other_task.reasons, [grant_rules.OUTSIDE_GRANT, "task_not_allowed: open door"]
        )
        self.assertTrue(core.evaluate(request_under(delegate, info["did"], grant)).allowed)

    def test_robot_scope_still_applies_under_a_grant(self):
        # The grant says nothing about zones; the robot's own zone list still holds.
        core, info, operator, delegate, _ = granted_gate()
        grant = grant_for(operator, delegate, info["did"], physical_scope={"maxSpeedMps": 1.0})
        decision = core.evaluate(request_under(delegate, info["did"], grant, zone="loading-bay"))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, ["zone_not_allowed: loading-bay"])

    def test_grant_may_not_widen_the_robot(self):
        core, info, operator, delegate, _ = granted_gate()
        for widening in (
            {"maxSpeedMps": 5.0},
            {"allowedZones": ["cell-3", "loading-bay"]},
            {"maxForceN": 500.0},
        ):
            grant = grant_for(operator, delegate, info["did"], physical_scope=widening)
            decision = core.evaluate(request_under(delegate, info["did"], grant))
            self.assertEqual(decision.reasons, [grant_rules.GRANT_WIDENS_SCOPE], widening)

    def test_sub_grant_may_not_widen_its_parent(self):
        from vouch.delegation.grants import grant_chain

        core, info, operator, supervisor, _ = granted_gate()
        delegate, _, _ = new_planner()
        root = grant_for(operator, supervisor, info["did"], physical_scope={"maxSpeedMps": 0.8})
        # A sub-grant is signed under the root grant; its physical scope asks for more.
        sub = supervisor.sign(
            intent={
                "action": "actuate",
                "target": info["did"],
                "resource": "ros2:actuator/action",
                "delegatee": delegate.get_did(),
                "physicalScope": {"maxSpeedMps": 1.2},
            },
            valid_seconds=1800,
            parent_credential=root,
        )
        chain = grant_chain(root, sub)
        decision = core.evaluate(request_under(delegate, info["did"], chain))
        self.assertEqual(decision.reasons, [grant_rules.GRANT_WIDENS_SCOPE])

        narrow_sub = supervisor.sign(
            intent={
                "action": "actuate",
                "target": info["did"],
                "resource": "ros2:actuator/action",
                "delegatee": delegate.get_did(),
                "physicalScope": {"maxSpeedMps": 0.5},
            },
            valid_seconds=1800,
            parent_credential=root,
        )
        ok = core.evaluate(request_under(delegate, info["did"], grant_chain(root, narrow_sub)))
        self.assertTrue(ok.allowed, ok.reasons)

    def test_unlisted_operator_is_refused_before_anything_else(self):
        core, info, _, delegate, _ = granted_gate()
        stranger, _, _ = new_planner()
        grant = grant_for(stranger, delegate, info["did"])
        decision = core.evaluate(request_under(delegate, info["did"], grant))
        self.assertEqual(decision.reasons, [grant_rules.GRANT_OPERATOR_NOT_TRUSTED])

    def test_forged_root_issuer_fails_the_chain_check(self):
        # The chain claims the listed operator, but a stranger signed the grant.
        core, info, operator, delegate, _ = granted_gate()
        stranger, _, _ = new_planner()
        grant = grant_for(stranger, delegate, info["did"])
        request = request_under(delegate, info["did"], grant)
        request["credentialSubject"]["delegationChain"][0]["issuer"] = operator.get_did()
        decision = core.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, [grant_rules.GRANT_CHAIN_INVALID])

    def test_tampered_grant_scope_fails_the_chain_check(self):
        core, info, operator, delegate, _ = granted_gate()
        grant = grant_for(operator, delegate, info["did"])
        text = json.dumps(request_under(delegate, info["did"], grant))
        widened = json.loads(text.replace('"maxSpeedMps": 1.0', '"maxSpeedMps": 1.4'))
        decision = core.evaluate(widened)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, [grant_rules.GRANT_CHAIN_INVALID])

    def test_grant_for_another_robot_is_refused(self):
        core, info, operator, delegate, _ = granted_gate()
        grant = grant_for(operator, delegate, "did:web:other-robot.example.com")
        request = sign_action_request(
            delegate,
            robot_did="did:web:other-robot.example.com",
            action=IN_SCOPE_ACTION,
            parent_credential=grant,
        )
        decision = core.evaluate(request)
        self.assertEqual(decision.reasons, [grant_rules.GRANT_NOT_FOR_THIS_ROBOT])

    def test_grant_lifetime_limit_can_be_raised(self):
        core, info, operator, delegate, _ = granted_gate(
            **{"request.max_grant_valid_seconds": 3 * 24 * 3600}
        )
        grant = grant_for(operator, delegate, info["did"], valid_seconds=2 * 24 * 3600)
        self.assertTrue(core.evaluate(request_under(delegate, info["did"], grant)).allowed)

    def test_expired_grant_is_refused_and_the_sdk_agrees(self):
        from datetime import datetime, timezone

        from vouch import verify

        core, info, operator, delegate, _ = granted_gate()
        request = _sign_under_expired_grant(
            operator,
            delegate,
            info["did"],
            dict(IN_SCOPE_ACTION),
            "ros2:actuator/action",
            datetime.now(timezone.utc),
        )
        self.assertEqual(core.evaluate(request).reasons, [grant_rules.GRANT_EXPIRED])
        outcome = verify(
            request,
            allow_did_resolution=False,
            trusted_root=[operator.get_did()],
            check_status=False,
            replay_store=False,
        )
        self.assertFalse(outcome.valid)

    def test_revoked_grant_is_refused_when_its_list_is_on_disk(self):
        core, info, operator, delegate, status_dir = granted_gate()
        entry = write_revoked_status_list(operator, status_dir)
        grant = grant_for(operator, delegate, info["did"], credential_status=entry)
        decision = core.evaluate(request_under(delegate, info["did"], grant))
        self.assertEqual(decision.reasons, [grant_rules.GRANT_REVOKED])

    def test_mid_session_grant_revocation_blocks_next_message_without_restart(self):
        from vouch_ros2.selftest import write_status_list

        core, info, operator, delegate, status_dir = granted_gate()
        entry, url, index = write_status_list(operator, status_dir, revoked=False)
        grant = grant_for(operator, delegate, info["did"], credential_status=entry)

        first = core.evaluate(request_under(delegate, info["did"], grant, actionId="live-msg-1"))
        self.assertTrue(first.allowed, first.reasons)
        first_log = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertEqual(first_log["grantStatus"], [grant_rules.STATUS_CHECKED])

        # Revoke the grant in place while the same gate stays running.
        write_status_list(operator, status_dir, revoked=True, url=url, index=index)

        second = core.evaluate(request_under(delegate, info["did"], grant, actionId="live-msg-2"))
        self.assertFalse(second.allowed)
        self.assertEqual(second.reasons, [grant_rules.GRANT_REVOKED])
        second_log = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertEqual(second_log["grantStatus"], [grant_rules.STATUS_CHECKED])
        self.assertEqual(core.verify_chain(), (True, None))

    def test_unreachable_status_list_falls_back_on_the_grant_lifetime(self):
        from vouch.status.list import build_status_list_entry

        core, info, operator, delegate, _ = granted_gate()
        entry = build_status_list_entry(
            status_list_credential="https://status.example.invalid/none", status_list_index=3
        )
        grant = grant_for(operator, delegate, info["did"], credential_status=entry)
        decision = core.evaluate(request_under(delegate, info["did"], grant))
        self.assertTrue(decision.allowed, decision.reasons)
        opened = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertEqual(opened["grantStatus"], [grant_rules.STATUS_UNREACHABLE])

    def test_fail_closed_refuses_unreachable_status_list_and_recovers_when_synced(self):
        from vouch_ros2.selftest import write_status_list
        from vouch.status.list import build_status_list_entry

        core, info, operator, delegate, status_dir = granted_gate(
            **{"request.fail_closed_on_unreachable_status": True}
        )
        url = "https://status.example.invalid/fail-closed-list"
        entry = build_status_list_entry(status_list_credential=url, status_list_index=0)
        grant = grant_for(operator, delegate, info["did"], credential_status=entry)

        refused = core.evaluate(request_under(delegate, info["did"], grant, actionId="fc-offline"))
        self.assertFalse(refused.allowed)
        self.assertEqual(refused.reasons, [grant_rules.GRANT_STATUS_UNREACHABLE])
        opened = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertEqual(opened["grantStatus"], [grant_rules.STATUS_UNREACHABLE])

        # Once a valid synced copy lands in status_list_dir, the next call succeeds.
        write_status_list(operator, status_dir, revoked=False, url=url, index=0)
        allowed = core.evaluate(request_under(delegate, info["did"], grant, actionId="fc-synced"))
        self.assertTrue(allowed.allowed, allowed.reasons)
        opened_ok = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertEqual(opened_ok["grantStatus"], [grant_rules.STATUS_CHECKED])

        # A grant with no credentialStatus is still allowed under fail-closed mode.
        unlisted_grant = grant_for(operator, delegate, info["did"])
        unlisted = core.evaluate(
            request_under(delegate, info["did"], unlisted_grant, actionId="fc-unlisted")
        )
        self.assertTrue(unlisted.allowed, unlisted.reasons)

    def test_fail_closed_keeps_invalid_status_list_reason_distinct(self):
        core, info, operator, delegate, status_dir = granted_gate(
            **{"request.fail_closed_on_unreachable_status": True}
        )
        impostor, _, _ = new_planner()
        entry = write_revoked_status_list(impostor, status_dir)
        grant = grant_for(operator, delegate, info["did"], credential_status=entry)
        decision = core.evaluate(request_under(delegate, info["did"], grant))
        self.assertEqual(decision.reasons, [grant_rules.GRANT_STATUS_INVALID])

    def test_fail_closed_refuses_two_hop_chain_when_second_status_list_unreachable(self):
        from vouch_ros2.selftest import write_status_list
        from vouch.delegation.grants import grant_chain
        from vouch.status.list import build_status_list_entry

        core, info, operator, delegate, status_dir = granted_gate(
            **{"request.fail_closed_on_unreachable_status": True}
        )
        sub_operator, _, _ = new_planner()
        entry1, _, _ = write_status_list(operator, status_dir, revoked=False)
        outer = sign_operator_grant(
            operator,
            planner_did=sub_operator.get_did(),
            robot_did=info["did"],
            physical_scope={"maxSpeedMps": 1.0, "allowedZones": ["cell-3"]},
            valid_seconds=3600,
            credential_status=entry1,
        )
        entry2 = build_status_list_entry(
            status_list_credential="https://status.example.invalid/hop-2-missing",
            status_list_index=0,
        )
        inner = sub_operator.sign(
            intent={
                "action": "actuate",
                "target": info["did"],
                "resource": "ros2:actuator/action",
                "delegatee": delegate.get_did(),
                "physicalScope": {"maxSpeedMps": 0.8, "allowedZones": ["cell-3"]},
            },
            valid_seconds=1800,
            parent_credential=outer,
            credential_status=entry2,
        )
        decision = core.evaluate(request_under(delegate, info["did"], grant_chain(outer, inner)))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, [grant_rules.GRANT_STATUS_UNREACHABLE])
        opened = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertEqual(
            opened["grantStatus"], [grant_rules.STATUS_CHECKED, grant_rules.STATUS_UNREACHABLE]
        )

    def test_status_list_signed_by_someone_else_is_refused(self):
        core, info, operator, delegate, status_dir = granted_gate()
        impostor, _, _ = new_planner()
        entry = write_revoked_status_list(impostor, status_dir)
        grant = grant_for(operator, delegate, info["did"], credential_status=entry)
        decision = core.evaluate(request_under(delegate, info["did"], grant))
        self.assertEqual(decision.reasons, [grant_rules.GRANT_STATUS_INVALID])

    def test_unreachable_list_is_not_fetched_again_at_once(self):
        calls = []

        def fetcher(url, timeout):
            calls.append(url)
            raise OSError("offline")

        moment = [100.0]
        source = grant_rules.StatusListSource(
            fetcher=fetcher, retry_after_seconds=60, clock=lambda: moment[0]
        )
        for _ in range(3):
            with self.assertRaises(grant_rules.StatusListUnreachable):
                source.get("https://status.example.com/1")
        self.assertEqual(len(calls), 1)
        moment[0] += 61
        with self.assertRaises(grant_rules.StatusListUnreachable):
            source.get("https://status.example.com/1")
        self.assertEqual(len(calls), 2)

    def test_fail_closed_network_backoff_recovers_immediately_when_synced_file_arrives(self):
        from vouch_ros2.selftest import write_status_list
        from vouch.status.list import build_status_list_entry

        calls = []

        def failing_fetcher(url, timeout):
            calls.append(url)
            raise OSError("offline")

        moment = [100.0]
        core, info, operator, delegate, status_dir = granted_gate(
            **{"request.fail_closed_on_unreachable_status": True}
        )
        core.request_verifier.status_source = grant_rules.StatusListSource(
            status_dir,
            network=True,
            retry_after_seconds=60,
            fetcher=failing_fetcher,
            clock=lambda: moment[0],
        )
        url = "https://status.example.invalid/backoff-recovery"
        entry = build_status_list_entry(status_list_credential=url, status_list_index=0)
        grant = grant_for(operator, delegate, info["did"], credential_status=entry)

        # First call tries the network, fails, and refuses under fail-closed mode.
        r1 = core.evaluate(request_under(delegate, info["did"], grant, actionId="bk-1"))
        self.assertFalse(r1.allowed)
        self.assertEqual(r1.reasons, [grant_rules.GRANT_STATUS_UNREACHABLE])
        self.assertEqual(len(calls), 1)

        # Second call within the 60s backoff window does not hit the network again.
        r2 = core.evaluate(request_under(delegate, info["did"], grant, actionId="bk-2"))
        self.assertFalse(r2.allowed)
        self.assertEqual(r2.reasons, [grant_rules.GRANT_STATUS_UNREACHABLE])
        self.assertEqual(len(calls), 1)

        # As soon as a synced file lands in status_dir (even 1s later, still inside backoff),
        # disk is checked before the network backoff map and the next call succeeds.
        moment[0] += 1.0
        write_status_list(operator, status_dir, revoked=False, url=url, index=0)
        r3 = core.evaluate(request_under(delegate, info["did"], grant, actionId="bk-3"))
        self.assertTrue(r3.allowed, r3.reasons)
        self.assertEqual(len(calls), 1)

    def test_operator_list_is_validated_and_alone_is_enough_to_start(self):
        for bad in ('["did:key:z6Mk"]', '{"not-a-did": ""}', "{oops"):
            params = defaults()
            params["request.trusted_operators_json"] = bad
            with self.assertRaises(ActionGateError, msg=bad):
                trusted_operators_from_params(params)
        core, _, _, _, _ = granted_gate()
        self.assertEqual(core.request_verifier.trusted, {})
        self.assertEqual(len(core.request_verifier.operators), 1)

    def test_fixed_reasons_are_distinct(self):
        self.assertEqual(len(set(grant_rules.GRANT_REASONS)), len(grant_rules.GRANT_REASONS))


def _resign(signer, credential):
    """Re-sign an edited request as its own issuer, the way a hostile delegate would."""
    import copy

    from vouch.crypto import data_integrity

    out = copy.deepcopy(credential)
    out.pop("proof")
    out["proof"] = data_integrity.build_proof(
        out, signer._credential_signer(), signer.verification_method_id()
    )
    return out


class TestPayloadIsUnambiguous(unittest.TestCase):
    """What the gate checks is exactly what reaches the actuators."""

    def test_an_old_field_name_is_refused_with_the_new_one(self):
        for old, new in (
            ("speed_mps", "speedMps"),
            ("near_humans", "nearHumans"),
            ("force_n", "forceN"),
            ("action_id", "actionId"),
            ("time_hm", "timeHm"),
        ):
            for payload in ({old: 0.1}, {old: 0.1, new: 9.0}, {old: None}, {old: ""}):
                with self.assertRaises(ActionGateError, msg=payload) as caught:
                    parse_action(payload)
                self.assertEqual(str(caught.exception), f"{old} was renamed: use {new}")

    def test_empty_string_fields_are_refused(self):
        for payload in ({"speedMps": ""}, {"zone": " "}):
            with self.assertRaises(ActionGateError, msg=payload):
                parse_action(payload)

    def test_non_boolean_near_humans_is_refused(self):
        for value in ("false", 0, 1):
            with self.assertRaises(ActionGateError, msg=value):
                parse_action({"nearHumans": value})

    def test_an_old_field_name_is_refused_when_signing(self):
        planner, _, _ = new_planner()
        with self.assertRaises(ActionGateError) as caught:
            sign_action_request(
                planner, robot_did="did:web:robot.example", action={"speed_mps": 0.1}
            )
        self.assertEqual(str(caught.exception), "speed_mps was renamed: use speedMps")

    def test_an_old_field_name_under_a_grant_never_reaches_the_actuators(self):
        core, info, operator, delegate, _ = granted_gate()
        grant = grant_for(operator, delegate, info["did"], physical_scope={"maxSpeedMps": 0.3})
        robot = info["did"]
        for changes in ({"speed_mps": 0.1, "speedMps": 9.0}, {"speed_mps": 0.1}):
            request = request_under(delegate, robot, grant)
            # A planner that signs the old name by hand, around sign_action_request.
            intent = copy.deepcopy(request["credentialSubject"]["intent"])
            intent["physicalAction"].update(changes)
            request = delegate.sign(intent=intent, valid_seconds=30, parent_credential=grant)
            decision = core.evaluate(request)
            self.assertFalse(decision.allowed, changes)
            self.assertIn("speed_mps was renamed: use speedMps", decision.reasons[0])
        self.assertEqual(core.verify_chain(), (True, None))

    def test_actuators_get_the_checked_values_in_one_spelling(self):
        core, info, planner, _ = signed_gate()
        action = {
            "task": "pick up the cup",
            "forceN": 20,
            "speedMps": 0.3,
            "nearHumans": True,
            "zone": "cell-3",
            "gripper": "soft",
        }
        decision = core.evaluate(sign_action_request(planner, robot_did=info["did"], action=action))
        self.assertTrue(decision.allowed, decision.reasons)
        payload = decision.actuator_payload()
        self.assertEqual(payload["speedMps"], 0.3)
        self.assertEqual(payload["forceN"], 20.0)
        self.assertIs(payload["nearHumans"], True)
        self.assertEqual(payload["extra"], {"gripper": "soft"})
        for old in ("speed_mps", "force_n", "near_humans"):
            self.assertNotIn(old, payload)


class TestMissingFieldsAreRefused(unittest.TestCase):
    """A field the scope limits must be in the action; silence is not compliance."""

    def test_omitted_speed_and_zone_are_refused(self):
        core, info, operator, delegate, _ = granted_gate()
        grant = grant_for(operator, delegate, info["did"], physical_scope={"maxSpeedMps": 0.3})
        action = dict(IN_SCOPE_ACTION)
        action.pop("speedMps")
        action.pop("zone")
        action["forceN"] = None
        decision = core.evaluate(
            sign_action_request(
                delegate, robot_did=info["did"], action=action, parent_credential=grant
            )
        )
        self.assertFalse(decision.allowed)
        self.assertIn("field_missing: speed_mps", decision.reasons)
        self.assertIn("field_missing: zone", decision.reasons)

    def test_omitted_near_humans_is_refused_when_the_scope_caps_it(self):
        core = make_core()
        action = dict(EPISODE[0])
        action.pop("nearHumans")
        decision = core.evaluate(action)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, ["field_missing: near_humans"])

    def test_omitted_force_is_refused_when_the_scope_caps_it(self):
        decision = make_core().evaluate(
            {"task": "t", "speedMps": 0.1, "nearHumans": False, "zone": "cell-3"}
        )
        self.assertEqual(decision.reasons, ["field_missing: force_n"])

    def test_a_dimension_no_scope_sets_may_be_left_out(self):
        core = make_core(scope={"maxSpeedMps": 1.0})
        self.assertTrue(core.evaluate({"task": "t", "speedMps": 0.5}).allowed)


class TestNonFiniteNumbers(unittest.TestCase):
    """NaN and infinity are refused and recorded, never a crash."""

    def test_parse_refuses_non_finite_numbers(self):
        for value in ("nan", "NaN", "inf", "-inf", "1e400", float("nan"), float("inf"), True):
            with self.assertRaises(ActionGateError, msg=repr(value)):
                parse_action({"speedMps": value})

    def test_signed_non_finite_speed_is_denied_and_recorded(self):
        core, info, planner, _ = signed_gate()
        for value in ("nan", "inf", "-inf", "1e400"):
            request = sign_action_request(
                planner, robot_did=info["did"], action=dict(IN_SCOPE_ACTION, speedMps=value)
            )
            decision = core.evaluate(request)
            self.assertFalse(decision.allowed, value)
            self.assertIn("not a finite number", decision.reasons[0])
        self.assertEqual(core.counts(), {"allowed": 0, "denied": 4})
        self.assertEqual(core.verify_chain(), (True, None))

    def test_unsigned_non_finite_speed_is_denied_and_recorded(self):
        core = make_core()
        decision = core.evaluate('{"task": "t", "speedMps": NaN}')
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.reasons[0].startswith("unparsable_action"))
        self.assertEqual(core.counts(), {"allowed": 0, "denied": 1})
        self.assertEqual(core.verify_chain(), (True, None))


class TestGrantRulesUseTheVerifiedGrant(unittest.TestCase):
    """Lifetime, expiry and target are read from the operator-signed grant."""

    def test_delegate_cannot_shorten_the_presented_window_of_a_long_grant(self):
        core, info, operator, delegate, _ = granted_gate()
        grant = grant_for(operator, delegate, info["did"], valid_seconds=5 * 86400)
        request = request_under(delegate, info["did"], grant)
        link = request["credentialSubject"]["delegationChain"][0]
        link["validUntil"] = request["validUntil"]
        decision = core.evaluate(_resign(delegate, request))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, [grant_rules.GRANT_LIFETIME_TOO_LONG])


class TestRobotClockDecidesTheTime(unittest.TestCase):
    """A signed request never picks the time its shift window is checked at."""

    def _gate(self, robot, operator_did, **overrides):
        params = defaults()
        params["request.trusted_operators_json"] = trusted_planners_json(operator_did)
        params["request.fetch_status_lists"] = False
        params["identity.private_key_jwk"] = robot.private_key_jwk
        params["identity.did"] = robot.did
        params["request.replay_store_path"] = os.path.join(
            tempfile.mkdtemp(prefix="vouch-gate-"), "replay.jsonl"
        )
        params.update(overrides)
        return core_from_params(params, clock=lambda: "03:00")[0]

    def test_planner_time_does_not_override_the_robot_clock(self):
        from vouch import generate_identity

        operator, operator_did, _ = new_planner()
        delegate, _, _ = new_planner()
        robot = generate_identity(domain="robot.local")
        core = self._gate(robot, operator_did)
        grant = grant_for(
            operator,
            delegate,
            robot.did,
            physical_scope={"shiftWindows": [{"start": "09:00", "end": "10:00"}]},
        )
        decision = core.evaluate(request_under(delegate, robot.did, grant, timeHm="09:30"))
        self.assertFalse(decision.allowed)
        self.assertIn("outside_shift_window: 03:00", decision.reasons)
        self.assertEqual(open_entry(core.entries()[-1], core.blackbox.key)["timeHm"], "03:00")

    def test_stamping_from_the_clock_is_on_by_default(self):
        self.assertIs(defaults()["stamp_time_from_clock"], True)

    def test_signed_gate_with_shift_windows_needs_a_clock(self):
        _, planner_did, _ = new_planner()
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(planner_did)
        params["scope.shift_windows_json"] = '[{"start": "06:00", "end": "18:00"}]'
        params["stamp_time_from_clock"] = False
        with self.assertRaises(ActionGateError) as raised:
            core_from_params(params)
        self.assertIn("stamp_time_from_clock", str(raised.exception))

    def test_without_a_clock_a_grant_shift_window_refuses_the_planner_time(self):
        from vouch import generate_identity

        operator, operator_did, _ = new_planner()
        delegate, _, _ = new_planner()
        robot = generate_identity(domain="robot.local")
        core = self._gate(robot, operator_did, stamp_time_from_clock=False)
        grant = grant_for(
            operator,
            delegate,
            robot.did,
            physical_scope={"shiftWindows": [{"start": "09:00", "end": "10:00"}]},
        )
        decision = core.evaluate(request_under(delegate, robot.did, grant, timeHm="09:30"))
        self.assertFalse(decision.allowed)
        self.assertIn("field_missing: time_hm", decision.reasons)


class TestReplayAcrossRestarts(unittest.TestCase):
    """A request accepted once is never accepted again, even after a restart."""

    def _params(self, robot, planner_did, **overrides):
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(planner_did)
        params["identity.private_key_jwk"] = robot.private_key_jwk
        params["identity.did"] = robot.did
        params.update(overrides)
        return params

    def test_replay_after_restart_is_refused_with_a_black_box_log(self):
        from vouch import generate_identity

        planner, planner_did, _ = new_planner()
        robot = generate_identity(domain="robot.local")
        folder = tempfile.mkdtemp(prefix="vouch-gate-")
        params = self._params(
            robot, planner_did, **{"blackbox.log_path": os.path.join(folder, "bb.jsonl")}
        )
        first, _ = core_from_params(params)
        request = sign_action_request(planner, robot_did=robot.did, action=IN_SCOPE_ACTION)
        self.assertTrue(first.evaluate(json.dumps(request)).allowed)
        first.close()  # the old gate exits, releasing the store
        restarted, _ = core_from_params(params)
        decision = restarted.evaluate(json.dumps(request))
        self.assertFalse(decision.allowed)
        self.assertIn("already used", decision.reasons[0])
        self.assertTrue(os.path.isfile(os.path.join(folder, "bb.jsonl.replay")))

    def test_replay_after_restart_is_refused_with_an_explicit_store(self):
        from vouch import generate_identity

        planner, planner_did, _ = new_planner()
        robot = generate_identity(domain="robot.local")
        store = os.path.join(tempfile.mkdtemp(prefix="vouch-gate-"), "replay.jsonl")
        params = self._params(robot, planner_did, **{"request.replay_store_path": store})
        first, _ = core_from_params(params)
        request = sign_action_request(planner, robot_did=robot.did, action=IN_SCOPE_ACTION)
        self.assertTrue(first.evaluate(request).allowed)
        first.close()  # the old gate exits, releasing the store
        restarted, _ = core_from_params(params)
        self.assertFalse(restarted.evaluate(request).allowed)

    def test_memory_only_gate_refuses_requests_older_than_itself(self):
        from datetime import datetime, timedelta, timezone

        planner, planner_did, _ = new_planner()
        robot_did = "did:web:robot.example.com"
        signed_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=5)
        request = sign_action_request(
            planner, robot_did=robot_did, action=IN_SCOPE_ACTION, valid_from=signed_at
        )
        started = signed_at + timedelta(seconds=3)
        verifier = RequestVerifier(
            trusted_planners={planner_did: ""}, robot_did=robot_did, now=lambda: started
        )
        action, reasons, _ = verifier.check(request)
        self.assertIsNone(action)
        self.assertEqual(reasons, ["request_predates_gate_start"])
        fresh = sign_action_request(
            planner, robot_did=robot_did, action=IN_SCOPE_ACTION, valid_from=started
        )
        self.assertEqual(verifier.check(fresh)[1], [])

    def test_fixed_identity_gets_a_store_under_ros_home(self):
        from vouch import generate_identity
        from vouch_ros2.params import replay_store_path_from_params

        planner, planner_did, _ = new_planner()
        robot = generate_identity(domain="robot.local")
        home = tempfile.mkdtemp(prefix="vouch-ros-home-")
        params = self._params(robot, planner_did)
        previous = os.environ.get("ROS_HOME")
        os.environ["ROS_HOME"] = home
        try:
            path = replay_store_path_from_params(params)
            self.assertTrue(path.startswith(os.path.join(home, "vouch_ros2")))
            first, _ = core_from_params(params)
            request = sign_action_request(planner, robot_did=robot.did, action=IN_SCOPE_ACTION)
            self.assertTrue(first.evaluate(request).allowed)
            first.close()  # the old gate exits, releasing the store
            restarted, _ = core_from_params(params)
            self.assertFalse(restarted.evaluate(request).allowed)
        finally:
            if previous is None:
                os.environ.pop("ROS_HOME", None)
            else:
                os.environ["ROS_HOME"] = previous
        self.assertEqual(replay_store_path_from_params(defaults()), "")

    def test_store_file_survives_a_cut_off_write_and_refuses_a_changed_one(self):
        from vouch.replay import ReplayStoreError
        from vouch_ros2.replaystore import FileReplayStore

        path = os.path.join(tempfile.mkdtemp(prefix="vouch-gate-"), "replay.jsonl")
        store = FileReplayStore(path, clock=lambda: 1000.0)
        self.assertTrue(store.check_and_mark_sync("a", 2000.0))
        self.assertTrue(store.check_and_mark_sync("old", 1001.0))
        self.assertFalse(store.check_and_mark_sync("a", 2000.0))
        if os.name == "nt":  # Windows decides by access list, not by mode bits
            from vouch_ros2 import _winacl

            fd = os.open(path, os.O_RDONLY)
            try:
                self.assertIsNone(_winacl.problem(fd))
                self.assertEqual(
                    _winacl.entries(fd), [(0, 0, _winacl.ALL_ACCESS, _winacl.current_user())]
                )
            finally:
                os.close(fd)
        else:
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write('{"k": "ab')
        store.close()
        later = FileReplayStore(path, clock=lambda: 1500.0)
        self.assertFalse(later.check_and_mark_sync("a", 2000.0, 1500.0))
        self.assertTrue(later.check_and_mark_sync("old", 2000.0, 1500.0))
        later.close()
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("not a replay entry\n" + "\n".join(lines) + "\n")
        with self.assertRaises(ReplayStoreError) as raised:
            FileReplayStore(path, clock=lambda: 1500.0)
        self.assertIn("not a replay entry", str(raised.exception))


class TestOnlyTheGateSpeaksAtTheTopLevel(unittest.TestCase):
    """Round 2: the actuator payload's top level holds only checked values and the gate's own keys."""

    def _gate(self):
        planner, planner_did, _ = new_planner()
        operator, operator_did, _ = new_planner()
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(planner_did)
        params["request.trusted_operators_json"] = trusted_planners_json(operator_did)
        params["request.fetch_status_lists"] = False
        core, info = core_from_params(params, clock=lambda: "10:00")
        return core, info, planner, planner_did, operator_did

    def test_look_alike_spellings_go_under_extra(self):
        core, info, planner, _, _ = self._gate()
        action = dict(
            IN_SCOPE_ACTION,
            SPEED_MPS=9.0,
            Speed_Mps=9.0,
            speedMPS=9.0,
            speed=9.0,
            limits={"speedMps": 9.0},
            SpeedMps=9.0,
            speedmps=9.0,
            **{
                "speed-mps": 9.0,
                "\uff53peedMps": 9.0,
                "speedMps\u200b": 9.0,
                "\uff53peed_mps": 9.0,
            },
        )
        decision = core.evaluate(sign_action_request(planner, robot_did=info["did"], action=action))
        self.assertTrue(decision.allowed, decision.reasons)
        payload = decision.actuator_payload()
        top = {k for k in payload if not k.startswith("vouch")}
        self.assertEqual(
            top, {"task", "forceN", "speedMps", "nearHumans", "zone", "timeHm", "extra"}
        )
        self.assertEqual(payload["speedMps"], 0.3)
        self.assertEqual(payload["extra"]["SPEED_MPS"], 9.0)
        self.assertEqual(payload["extra"]["limits"], {"speedMps": 9.0})

    def test_a_planner_cannot_set_attribution_keys(self):
        core, info, planner, planner_did, operator_did = self._gate()
        action = dict(
            IN_SCOPE_ACTION,
            vouchOperator=operator_did,
            vouchPlanner="did:key:zFAKE",
            vouchEntryHash="uFAKE",
            VOUCHRequestId="urn:uuid:fake",
            **{"\uff56ouchOperator": "x"},
        )
        decision = core.evaluate(sign_action_request(planner, robot_did=info["did"], action=action))
        payload = decision.actuator_payload()
        gate_keys = {k: v for k, v in payload.items() if k.lower().startswith("vouch")}
        self.assertEqual(set(gate_keys), {"vouchEntryHash", "vouchPlanner", "vouchRequestId"})
        self.assertEqual(gate_keys["vouchPlanner"], planner_did)
        self.assertEqual(gate_keys["vouchEntryHash"], decision.entry["entryHash"])
        self.assertNotIn("extra", payload)

    def test_an_unsigned_gate_drops_attribution_keys_too(self):
        params = defaults()
        params["request.require_signature"] = False
        core, _ = core_from_params(params, clock=lambda: "10:00")
        decision = core.evaluate(
            json.dumps(
                dict(IN_SCOPE_ACTION, vouchPlanner="did:key:zFAKE", vouchOperator="did:key:zOP")
            )
        )
        payload = decision.actuator_payload()
        self.assertEqual([k for k in payload if k.startswith("vouch")], ["vouchEntryHash"])


class TestEveryPayloadIsRecorded(unittest.TestCase):
    """Round 2: payloads that break the JSON parser are recorded denials, never a raise."""

    HOSTILE = (
        ("deep", "[" * 100000 + "]" * 100000),
        ("bigint", '{"speedMps": ' + "1" * 5000 + "}"),
        ("bad_utf8", b'{"task":"\xff"}'),
    )

    def test_unsigned_gate_records_them(self):
        params = defaults()
        params["request.require_signature"] = False
        core, _ = core_from_params(params)
        for label, payload in self.HOSTILE:
            before = len(core.entries())
            decision = core.evaluate(payload)
            self.assertEqual(len(core.entries()), before + 1, label)
            if label == "bad_utf8":
                # Replaced, then read: the bad byte never raises.
                self.assertFalse(decision.allowed)
            else:
                self.assertTrue(decision.reasons[0].startswith("unparsable_action"), label)
        self.assertEqual(core.verify_chain(), (True, None))

    def test_signed_gate_records_them(self):
        core, _, _, _ = signed_gate()
        for label, payload in (
            ("deep", "[" * 100000 + "]" * 100000),
            ("bigint", '{"id":' + "1" * 5000 + "}"),
        ):
            before = len(core.entries())
            self.assertFalse(core.evaluate(payload).allowed, label)
            self.assertEqual(len(core.entries()), before + 1, label)
        self.assertEqual(core.verify_chain(), (True, None))


class TestReplayStoreStaysSmallAndSafe(unittest.TestCase):
    """Round 2: the persistent replay store prunes, heals, refuses links and holds a lock."""

    def _path(self):
        return os.path.join(tempfile.mkdtemp(prefix="vouch-gate-"), "r.jsonl")

    def test_expired_entries_are_dropped_while_running(self):
        from vouch_ros2.replaystore import FileReplayStore

        moment = [1000.0]
        path = self._path()
        store = FileReplayStore(path, clock=lambda: moment[0])
        for i in range(5000):
            moment[0] += 0.01
            store.check_and_mark_sync(f"k{i}", moment[0] + 90)
        moment[0] += 10000
        store.check_and_mark_sync("last", moment[0] + 90)
        self.assertEqual(len(store), 1)
        with open(path, encoding="utf-8") as handle:
            lines = sum(1 for _ in handle)
        self.assertLessEqual(lines, 2)
        store.close()

    def test_a_full_store_refuses_rather_than_forgets(self):
        from vouch.replay import ReplayStoreFullError
        from vouch_ros2.replaystore import FileReplayStore

        store = FileReplayStore(self._path(), clock=lambda: 1000.0, max_entries=3)
        for i in range(3):
            self.assertTrue(store.check_and_mark_sync(f"k{i}", 2000.0))
        with self.assertRaises(ReplayStoreFullError):
            store.check_and_mark_sync("k3", 2000.0)
        self.assertFalse(store.check_and_mark_sync("k0", 2000.0))
        store.close()

    def test_after_the_clock_is_set_back_the_store_does_not_guess(self):
        """The clock jumps ahead, entries are dropped, and it is set back, with
        and without a restart in between."""
        from vouch.replay import ReplayStoreError
        from vouch_ros2.replaystore import FileReplayStore

        for restarts in (False, True):
            moment = [1000.0]
            opened = partial(FileReplayStore, self._path(), clock=lambda m=moment: m[0])
            store = opened()
            self.assertTrue(store.check_and_mark_sync("used", 1300.0))
            moment[0] = 9000.0
            if restarts:
                store.close()
                store = opened()
            self.assertTrue(store.check_and_mark_sync("ahead", 9100.0))
            for now in (1000.0, 1010.0, 1300.0):
                moment[0] = now
                if restarts:
                    store.close()
                    store = opened()
                for key in ("used", "new"):
                    with self.assertRaisesRegex(ReplayStoreError, "clock"):
                        store.check_and_mark_sync(key, 1600.0)
                self.assertFalse(store.check_and_mark_sync("ahead", 9100.0))
            moment[0] = 1301.0
            self.assertTrue(store.check_and_mark_sync("new", 1600.0))
            self.assertFalse(store.check_and_mark_sync("new", 1600.0))
            store.close()

    def test_a_clock_that_is_set_back_a_little_changes_nothing(self):
        from vouch_ros2.replaystore import FileReplayStore

        moment = [1000.0]
        store = FileReplayStore(self._path(), clock=lambda: moment[0])
        self.assertTrue(store.check_and_mark_sync("used", 1030.0))
        moment[0] = 1060.0
        self.assertTrue(store.check_and_mark_sync("other", 2000.0))
        moment[0] = 1029.0
        self.assertFalse(store.check_and_mark_sync("used", 1030.0))
        self.assertTrue(store.check_and_mark_sync("third", 2000.0))
        store.close()

    def test_cleaning_up_by_hand_keeps_what_ended_a_moment_ago(self):
        """Setting the clock back by a second after a clean-up changes nothing,
        also after a restart."""
        from vouch_ros2.replaystore import FileReplayStore

        moment = [1000.0]
        path = self._path()
        store = FileReplayStore(path, clock=lambda: moment[0])
        self.assertTrue(store.check_and_mark_sync("c", 1001.0))
        moment[0] = 1002.0
        self.assertEqual(asyncio.run(store.cleanup_expired()), 0)
        store.close()
        moment[0] = 1001.0
        store = FileReplayStore(path, clock=lambda: moment[0])
        self.assertTrue(store.check_and_mark_sync("d", 1300.0))
        self.assertFalse(store.check_and_mark_sync("c", 1001.0))
        moment[0] = 1200.0
        self.assertEqual(asyncio.run(store.cleanup_expired()), 1)
        store.close()

    def test_an_ended_request_does_not_stop_the_next_one(self):
        """One shown just after its end is kept like any other, so setting the
        clock back by a second changes nothing."""
        from vouch_ros2.replaystore import FileReplayStore

        store = FileReplayStore(self._path(), clock=lambda: 1000.0)
        self.assertTrue(store.check_and_mark_sync("a" * 64, 999.0))
        self.assertTrue(store.check_and_mark_sync("b" * 64, 1300.0, now=998.0))
        self.assertFalse(store.check_and_mark_sync("a" * 64, 999.0, now=998.0))
        store.close()

    def test_a_check_at_another_time_does_not_stop_live_ones(self):
        """A check at a moment far ahead drops nothing the store's own clock
        still holds."""
        from vouch_ros2.replaystore import FileReplayStore

        store = FileReplayStore(self._path(), clock=lambda: 1000.0)
        self.assertTrue(store.check_and_mark_sync("live", 4600.0))
        self.assertTrue(store.check_and_mark_sync("ahead", 90000.0, now=86400.0))
        self.assertTrue(store.check_and_mark_sync("next", 1300.0))
        self.assertFalse(store.check_and_mark_sync("live", 4600.0))
        store.close()

    def test_a_half_written_line_does_not_block_the_next_start(self):
        from vouch_ros2.replaystore import FileReplayStore

        path = self._path()
        store = FileReplayStore(path, clock=lambda: 1000.0)
        store.check_and_mark_sync("a", 2000.0)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write('{"k": "abc')  # what a short write on a full disk leaves
        store.check_and_mark_sync("b", 2000.0)
        store.close()
        restarted = FileReplayStore(path, clock=lambda: 1000.0)
        self.assertFalse(restarted.check_and_mark_sync("a", 2000.0))
        self.assertFalse(restarted.check_and_mark_sync("b", 2000.0))
        restarted.close()

    def test_a_planted_link_is_never_written_through(self):
        from vouch.replay import ReplayStoreError
        from vouch_ros2.replaystore import FileReplayStore

        path = self._path()
        victim = os.path.join(os.path.dirname(path), "victim.txt")
        with open(victim, "w", encoding="utf-8") as handle:
            handle.write("IMPORTANT\n")
        os.symlink(victim, path + ".tmp")
        FileReplayStore(path, clock=lambda: 1000.0).close()
        with open(victim, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "IMPORTANT\n")
        self.assertFalse(os.path.islink(path))
        linked = os.path.join(os.path.dirname(path), "linked.jsonl")
        os.symlink(victim, linked)
        with self.assertRaises(ReplayStoreError):
            FileReplayStore(linked, clock=lambda: 1000.0)
        with open(victim, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "IMPORTANT\n")

    def test_two_gates_cannot_share_a_store(self):
        from vouch.replay import ReplayStoreError
        from vouch_ros2.replaystore import FileReplayStore

        path = self._path()
        first = FileReplayStore(path, clock=lambda: 1000.0)
        with self.assertRaises(ReplayStoreError):
            FileReplayStore(path, clock=lambda: 1000.0)
        first.close()
        FileReplayStore(path, clock=lambda: 1000.0).close()


class TestShiftWindowsUseTheWallClock(unittest.TestCase):
    """Round 2: the node never reads the ROS clock, which /clock can drive."""

    def test_the_node_clock_is_the_wall_clock(self):
        from datetime import datetime, timezone

        before = datetime.now(timezone.utc).strftime("%H:%M")
        stamped = gate_node.VouchActionGate._clock_hm(object())
        after = datetime.now(timezone.utc).strftime("%H:%M")
        self.assertIn(stamped, (before, after))
        source = (ROS2_PKG_DIR / "vouch_ros2" / "node.py").read_text(encoding="utf-8")
        self.assertNotIn("get_clock()", source)


class TestArmWheelCheckIsReadOnly(unittest.TestCase):
    """Round 2: the emulated armv7 check cannot change the wheel it is handed."""

    def test_images_are_pinned_and_the_mount_is_read_only(self):
        workflow = (
            Path(__file__).resolve().parent.parent / ".github" / "workflows" / "publish-pypi.yml"
        ).read_text(encoding="utf-8")
        self.assertIn('-v "$PWD:/src:ro"', workflow)
        for image in ("python:3.11-slim-bookworm", "python:3.11-alpine"):
            self.assertRegex(workflow, re.escape(image) + r"@sha256:[0-9a-f]{64}")


class TestLogLinesStayOneLine(unittest.TestCase):
    """Round 3: caller text in the node's log lines and in recorded reasons is bounded."""

    FORGED_ID = "urn:x\n[INFO] [vouch_action_gate]: ALLOW pick up the cup"
    FORGED_ISSUER = (
        "did:key:z\n[INFO] [vouch_action_gate]: black box: entries=9 chain_verifies=True"
    )

    def test_a_forged_request_id_and_issuer_never_break_a_log_line(self):
        core, _, _, _ = signed_gate()
        decision = core.evaluate(json.dumps({"id": self.FORGED_ID, "issuer": self.FORGED_ISSUER}))
        self.assertFalse(decision.allowed)
        line = gate_node.decision_log_line(decision)
        self.assertNotIn("\n", line)
        self.assertIn("<unprintable sha256:", line)
        self.assertNotIn("\n", "".join(decision.reasons))
        opened = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertNotIn("\n", opened["requestIssuer"] + opened["requestId"])

    def test_long_caller_text_is_bounded(self):
        core, _, _, _ = signed_gate()
        decision = core.evaluate(json.dumps({"issuer": "did:key:z" + "A" * 100000}))
        self.assertLess(len(decision.reasons[0]), 200)
        self.assertLess(len(gate_node.decision_log_line(decision)), 400)

    def test_an_allowed_line_shows_a_plain_task(self):
        core, info, planner, _ = signed_gate()
        action = dict(IN_SCOPE_ACTION, task="pick\nDENY everything")
        decision = core.evaluate(sign_action_request(planner, robot_did=info["did"], action=action))
        self.assertTrue(decision.allowed, decision.reasons)
        self.assertNotIn("\n", gate_node.decision_log_line(decision))


class TestMemoryStaysBounded(unittest.TestCase):
    """Round 3: per-message cost and memory do not grow with the number of messages."""

    def _gate(self, **overrides):
        moment = [0.0]
        _, planner_did, _ = new_planner()
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(planner_did)
        params["blackbox.memory_entries"] = 50
        params.update(overrides)
        core, _ = core_from_params(params)
        core._bucket.clock = lambda: moment[0]
        core._bucket.last = 0.0
        return core, moment

    def test_entries_and_decisions_in_memory_are_capped(self):
        folder = tempfile.mkdtemp(prefix="vouch-gate-")
        log = os.path.join(folder, "bb.jsonl")
        core, moment = self._gate(**{"blackbox.log_path": log})
        garbage = json.dumps({"issuer": "did:key:zjunk"})
        for _ in range(400):
            moment[0] += 1.0  # slow enough that every denial is recorded
            core.evaluate(garbage)
        self.assertLessEqual(len(core.entries()), 50)
        self.assertLessEqual(len(core.decisions()), 50)
        self.assertEqual(core.entry_count(), 401)
        self.assertEqual(core.counts(), {"allowed": 0, "denied": 400})
        self.assertEqual(core.verify_chain(), (True, None))
        with open(log, encoding="utf-8") as handle:
            on_disk = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual(len(on_disk), 401)
        self.assertEqual(verify_blackbox_chain(on_disk), (True, None))
        self.assertEqual(on_disk[-1]["entryHash"], core.head())

    def test_tampering_with_the_kept_tail_is_seen(self):
        core, moment = self._gate()
        for _ in range(120):
            moment[0] += 1.0
            core.evaluate("{not json")
        core._tail.items[10]["event"] = "actuation_allowed"
        ok, error = core.verify_chain()
        self.assertFalse(ok)

    def test_the_node_never_copies_the_whole_log(self):
        source = (ROS2_PKG_DIR / "vouch_ros2" / "node.py").read_text(encoding="utf-8")
        self.assertNotIn("entries()", source)

    def test_a_flood_of_unauthenticated_requests_is_counted_not_recorded_one_by_one(self):
        core, moment = self._gate(**{"request.max_unauthenticated_denials_per_second": 10.0})
        for _ in range(1000):
            self.assertFalse(core.evaluate("{not json").allowed)
        recorded = core.entry_count()
        self.assertLessEqual(recorded, 1 + 20)
        self.assertEqual(core.counts()["denied"], 1000)
        moment[0] += 5.0
        core.evaluate("{not json")
        events = [e["event"] for e in core.entries()]
        self.assertIn("denials_suppressed", events)
        summary = [e for e in core.entries() if e["event"] == "denials_suppressed"][-1]
        self.assertEqual(open_entry(summary, core.blackbox.key)["count"], 1000 - 20)
        self.assertEqual(core.verify_chain(), (True, None))

    def test_trusted_planners_are_always_recorded(self):
        planner2, planner2_did, _ = new_planner()
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(planner2_did)
        params["request.max_unauthenticated_denials_per_second"] = 1.0
        core, info = core_from_params(params)
        for _ in range(30):
            request = sign_action_request(
                planner2, robot_did=info["did"], action=dict(IN_SCOPE_ACTION, zone="loading-bay")
            )
            self.assertFalse(core.evaluate(request).allowed)
        self.assertEqual(core.entry_count(), 31)


class TestUnvouchedTextIsBounded(unittest.TestCase):
    """Round 4: the claimed operator and a refused action's text are bounded."""

    BIG = "did:key:z" + "A" * 200000 + "\n[INFO] forged"

    def test_a_forged_operator_is_bounded_everywhere(self):
        core, _, _, _, _ = granted_gate()
        message = json.dumps(
            {
                "id": "urn:x",
                "issuer": "did:key:zjunk",
                "credentialSubject": {"delegationChain": [{"issuer": self.BIG}]},
            }
        )
        decision = core.evaluate(message)
        self.assertFalse(decision.allowed)
        opened = open_entry(core.entries()[-1], core.blackbox.key)
        self.assertTrue(opened["operator"].startswith("<unprintable sha256:"))
        self.assertLess(len(json.dumps(core.entries()[-1])), 4000)
        self.assertNotIn("\n", gate_node.decision_log_line(decision))

    def test_a_refused_bare_action_text_is_bounded(self):
        params = defaults()
        params["request.require_signature"] = False
        core, _ = core_from_params(params)
        decision = core.evaluate(
            json.dumps({"task": "T" * 100000 + "\n[INFO] x", "zone": "nowhere\n", "speedMps": 99})
        )
        self.assertFalse(decision.allowed)
        opened = open_entry(core.entries()[-1], core.blackbox.key)
        for field in ("task", "zone"):
            self.assertTrue(opened[field].startswith("<unprintable sha256:"), field)
        payload = decision.denial_payload()
        self.assertLess(len(json.dumps(payload)), 2000)

    def test_a_trusted_planners_text_is_recorded_as_sent(self):
        core, info, planner, _ = signed_gate()
        action = dict(IN_SCOPE_ACTION, task="x" * 500)
        decision = core.evaluate(sign_action_request(planner, robot_did=info["did"], action=action))
        self.assertTrue(decision.allowed, decision.reasons)
        self.assertEqual(open_entry(core.entries()[-1], core.blackbox.key)["task"], "x" * 500)


class TestPendingDenialsAreFlushed(unittest.TestCase):
    """Round 4: denials counted but not yet written reach the black box on close."""

    def test_close_writes_one_entry_for_pending_denials(self):
        log = os.path.join(tempfile.mkdtemp(prefix="vouch-gate-"), "bb.jsonl")
        _, planner_did, _ = new_planner()
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(planner_did)
        params["blackbox.log_path"] = log
        params["request.max_unauthenticated_denials_per_second"] = 5.0
        core, _ = core_from_params(params)
        core._bucket.clock = lambda: 0.0
        core._bucket.last = 0.0
        for _ in range(300):
            core.evaluate("{not json")
        core.close()
        with open(log, encoding="utf-8") as handle:
            entries = [json.loads(line) for line in handle if line.strip()]
        denied = sum(1 for e in entries if e["event"] == "actuation_denied")
        suppressed = [e for e in entries if e["event"] == "denials_suppressed"]
        self.assertEqual(len(suppressed), 1)
        counted = open_entry(suppressed[0], core.blackbox.key)["count"]
        self.assertEqual(denied + counted, 300)
        core.close()  # a second close adds nothing
        with open(log, encoding="utf-8") as handle:
            self.assertEqual(sum(1 for line in handle if line.strip()), len(entries))


class TestBlackBoxContinuesAcrossRestarts(unittest.TestCase):
    """Round 4: a log file written by several runs is one chain, checked as a stream."""

    def _params(self, log):
        _, planner_did, _ = new_planner()
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(planner_did)
        params["blackbox.log_path"] = log
        return params

    def test_two_runs_write_one_chain(self):
        from vouch_ros2.core import verify_blackbox_file

        log = os.path.join(tempfile.mkdtemp(prefix="vouch-gate-"), "bb.jsonl")
        for _ in range(2):
            core, _ = core_from_params(self._params(log))
            for i in range(5):
                core.evaluate(json.dumps({"issuer": f"did:key:z{i}"}))
            core.close()
        with open(log, encoding="utf-8") as handle:
            entries = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual([e["seq"] for e in entries], list(range(12)))
        self.assertEqual(verify_blackbox_chain(entries), (True, None))
        ok, problem, count, head = verify_blackbox_file(log)
        self.assertEqual((ok, problem, count, head), (True, None, 12, entries[-1]["entryHash"]))
        self.assertEqual(
            [e["event"] for e in entries].count("provenance_recorded"), 2, "one per run"
        )
        third, _ = core_from_params(self._params(log))
        self.assertEqual(third.entry_count(), 13)
        self.assertEqual(third.verify_chain(), (True, None))
        third.close()

    def test_a_cut_off_last_line_is_dropped_and_a_bad_one_stops_the_gate(self):
        from vouch_ros2.core import verify_blackbox_file

        log = os.path.join(tempfile.mkdtemp(prefix="vouch-gate-"), "bb.jsonl")
        core, _ = core_from_params(self._params(log))
        core.close()
        with open(log, "a", encoding="utf-8") as handle:
            handle.write('{"seq": 1, "half')
        resumed, _ = core_from_params(self._params(log))
        resumed.close()
        self.assertEqual(verify_blackbox_file(log)[:3], (True, None, 2))
        with open(log, "a", encoding="utf-8") as handle:
            handle.write("not an entry\n")
        with self.assertRaises(ActionGateError):
            core_from_params(self._params(log))

    def test_the_file_check_finds_an_edit(self):
        from vouch_ros2.core import verify_blackbox_file

        log = os.path.join(tempfile.mkdtemp(prefix="vouch-gate-"), "bb.jsonl")
        core, _ = core_from_params(self._params(log))
        core.evaluate("{not json")
        core.close()
        lines = open(log, encoding="utf-8").read().splitlines()
        edited = json.loads(lines[1])
        edited["event"] = "actuation_allowed"
        lines[1] = json.dumps(edited)
        open(log, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        self.assertFalse(verify_blackbox_file(log)[0])


class TestNoSecretsOnTheLaunchLine(unittest.TestCase):
    """Keys reach the node from files, never from launch arguments."""

    def test_launch_takes_no_inline_secret(self):
        launch_file = ROS2_PKG_DIR / "launch" / "vouch_action_gate.launch.py"
        tree = ast.parse(launch_file.read_text(encoding="utf-8"))
        params = {param for _, param, _ in _launch_arguments(tree)}
        self.assertNotIn("identity.private_key_jwk", params)
        self.assertNotIn("blackbox.key_hex", params)
        self.assertIn("identity.private_key_file", params)
        self.assertIn("blackbox.key_file", params)
        source = launch_file.read_text(encoding="utf-8")
        self.assertIn("SECRET_ARGUMENTS", source)
        self.assertIn("OnShutdown", source)

    def test_robot_key_loads_from_a_file(self):
        from vouch import generate_identity

        keypair = generate_identity(domain="ar7.example.com")
        folder = tempfile.mkdtemp(prefix="vouch-key-")
        key_file = os.path.join(folder, "robot.jwk")
        with open(key_file, "w", encoding="utf-8") as handle:
            handle.write(keypair.private_key_jwk + "\n")
        params = defaults()
        params["request.require_signature"] = False
        params["identity.did"] = keypair.did
        params["identity.private_key_file"] = key_file
        core, info = core_from_params(params)
        self.assertEqual(info["did"], keypair.did)
        self.assertTrue(core.provenance_verified)
        with self.assertRaises(ActionGateError):
            load_signer(keypair.private_key_jwk, keypair.did, key_file=key_file)


class TestAmentPackageMetadata(unittest.TestCase):
    """
    Static checks on the parts that need colcon to exercise for real.

    A colcon build cannot run here, so these assert what can be asserted
    offline: the manifest parses and declares an ament_python build, the
    resource marker exists, the console entry point names something that
    actually exists, and the launch file is valid Python that declares an
    argument for every override it passes.
    """

    def test_manifest_declares_an_ament_python_build(self):
        manifest = ElementTree.parse(ROS2_PKG_DIR / "package.xml").getroot()
        self.assertEqual(manifest.get("format"), "3")
        self.assertEqual(manifest.findtext("name"), "vouch_ros2")
        self.assertEqual(manifest.findtext("export/build_type"), "ament_python")
        # rosdep and bloom have no key for ament_python, so naming it as a
        # dependency stops `rosdep install`; the build type above is enough.
        buildtool = {el.text for el in manifest.findall("buildtool_depend")}
        self.assertNotIn("ament_python", buildtool)
        exec_depends = {el.text for el in manifest.findall("exec_depend")}
        for dependency in ("rclpy", "std_msgs", "launch", "launch_ros", "ament_index_python"):
            self.assertIn(dependency, exec_depends)

    def test_ament_resource_marker_exists(self):
        self.assertTrue((ROS2_PKG_DIR / "resource" / "vouch_ros2").is_file())
        self.assertTrue((ROS2_PKG_DIR / "setup.cfg").is_file())
        self.assertTrue((ROS2_PKG_DIR / "README.md").is_file())

    def test_console_entry_point_resolves(self):
        setup_py = (ROS2_PKG_DIR / "setup.py").read_text(encoding="utf-8")
        self.assertIn("vouch_action_gate = vouch_ros2.node:main", setup_py)
        self.assertIn("vouch_gate_selftest = vouch_ros2.selftest:main", setup_py)
        self.assertTrue(callable(gate_node.main))

    def test_launch_file_parses_and_declares_every_argument_it_uses(self):
        launch_file = ROS2_PKG_DIR / "launch" / "vouch_action_gate.launch.py"
        tree = ast.parse(launch_file.read_text(encoding="utf-8"))
        self.assertTrue(
            any(
                isinstance(n, ast.FunctionDef) and n.name == "generate_launch_description"
                for n in tree.body
            )
        )
        source = launch_file.read_text(encoding="utf-8")
        declared = dict(vouch_ros2.PARAMETERS)
        for _, param, kind in _launch_arguments(tree):
            self.assertIn(param, declared, f"launch sets undeclared parameter {param}")
            self.assertIn(kind, ("str", "float", "int", "bool", "str_list"))
        self.assertIn("params_file", source)

    def test_params_file_declares_every_parameter(self):
        import yaml

        with open(ROS2_PKG_DIR / "config" / "gate_params.yaml", encoding="utf-8") as handle:
            tree = yaml.safe_load(handle)["/**"]["ros__parameters"]

        def flatten(node, prefix=""):
            for key, value in node.items():
                if isinstance(value, dict):
                    yield from flatten(value, f"{prefix}{key}.")
                else:
                    yield f"{prefix}{key}", value

        values = dict(flatten(tree))
        for name, default in vouch_ros2.PARAMETERS:
            self.assertIn(name, values, f"gate_params.yaml does not set {name}")
            self.assertIs(
                type(values[name]), type(default), f"{name} has a different type in the YAML"
            )


def _launch_arguments(tree):
    """The ARGUMENTS table from the launch module, read statically."""
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "ARGUMENTS":
            return [tuple(part.value for part in element.elts) for element in node.value.elts]
    raise AssertionError("launch file has no ARGUMENTS table")


if __name__ == "__main__":
    unittest.main()


@pytest.mark.post_quantum_default
class TestTwoSignaturesByDefault(unittest.TestCase):
    """With the real defaults, the robot, the planners and the operators sign
    with both keys, Ed25519 and ML-DSA, and the gate checks both proofs with
    the ML-DSA keys in request.mldsa_keys_json."""

    def _gate(self, *signers, listed=None, operators=None, **overrides):
        from vouch_ros2.selftest import mldsa_keys_json

        params = defaults()
        if listed is not None:
            params["request.trusted_planners_json"] = trusted_planners_json(listed.get_did())
        if operators is not None:
            params["request.trusted_operators_json"] = trusted_planners_json(operators.get_did())
        params["request.mldsa_keys_json"] = mldsa_keys_json(*signers)
        params.update(overrides)
        return core_from_params(params)[0]

    def test_a_listed_planner_with_both_signatures_is_allowed(self):
        planner, _, _ = new_planner()
        self.assertTrue(planner.has_saved_mldsa_key())
        core = self._gate(planner, listed=planner)
        # The robot's own attestation carries both proofs, and checks.
        self.assertEqual(len(core.provenance["proof"]), 2)
        self.assertTrue(core.provenance_verified)
        request = sign_action_request(planner, robot_did=core.robot_did, action=IN_SCOPE_ACTION)
        self.assertEqual(len(request["proof"]), 2)
        decision = core.evaluate(json.dumps(request))
        self.assertTrue(decision.allowed, decision.reasons)

    def test_without_the_planners_ml_dsa_key_the_request_is_refused(self):
        planner, _, _ = new_planner()
        core = self._gate(listed=planner)
        request = sign_action_request(planner, robot_did=core.robot_did, action=IN_SCOPE_ACTION)
        decision = core.evaluate(json.dumps(request))
        self.assertFalse(decision.allowed)

    def test_an_ed25519_alone_request_is_refused(self):
        planner, _, _ = new_planner()
        core = self._gate(planner, listed=planner)
        request = sign_action_request(planner, robot_did=core.robot_did, action=IN_SCOPE_ACTION)
        stripped = dict(request, proof=request["proof"][0])
        decision = core.evaluate(json.dumps(stripped))
        self.assertFalse(decision.allowed)

    def test_a_status_list_with_both_signatures_revokes_the_grant(self):
        from vouch_ros2.selftest import write_status_list

        operator, _, _ = new_planner()
        delegate, _, _ = new_planner()
        status_dir = tempfile.mkdtemp(prefix="vouch-status-")
        core = self._gate(
            operator,
            delegate,
            operators=operator,
            **{"request.status_list_dir": status_dir, "request.fetch_status_lists": False},
        )
        entry, url, index = write_status_list(operator, status_dir, revoked=False)
        with open(os.path.join(status_dir, os.listdir(status_dir)[0]), encoding="utf-8") as f:
            self.assertEqual(len(json.load(f)["proof"]), 2)
        grant = grant_for(operator, delegate, core.robot_did, credential_status=entry)
        live = core.evaluate(json.dumps(request_under(delegate, core.robot_did, grant)))
        self.assertTrue(live.allowed, live.reasons)
        write_status_list(operator, status_dir, revoked=True, url=url, index=index)
        revoked = core.evaluate(
            json.dumps(request_under(delegate, core.robot_did, grant, actionId="after"))
        )
        self.assertEqual(revoked.reasons, [grant_rules.GRANT_REVOKED])

    def test_a_status_list_whose_ml_dsa_key_is_not_known_is_not_valid(self):
        from vouch_ros2.selftest import write_revoked_status_list

        operator, _, _ = new_planner()
        delegate, _, _ = new_planner()
        status_dir = tempfile.mkdtemp(prefix="vouch-status-")
        # The gate knows the delegate's ML-DSA key and the operator's
        # Ed25519 key, but not the operator's ML-DSA key.
        core = self._gate(
            delegate,
            operators=operator,
            **{"request.status_list_dir": status_dir, "request.fetch_status_lists": False},
        )
        entry = write_revoked_status_list(operator, status_dir)
        grant = grant_for(operator, delegate, core.robot_did, credential_status=entry)
        decision = core.evaluate(json.dumps(request_under(delegate, core.robot_did, grant)))
        self.assertFalse(decision.allowed)
        self.assertNotEqual(decision.reasons, [])

    def test_a_planner_under_an_operators_grant_is_allowed(self):
        operator, _, _ = new_planner()
        delegate, delegate_did, _ = new_planner()
        core = self._gate(operator, delegate, operators=operator)
        grant = grant_for(operator, delegate, core.robot_did)
        self.assertEqual(len(grant["proof"]), 2)
        decision = core.evaluate(json.dumps(request_under(delegate, core.robot_did, grant)))
        self.assertTrue(decision.allowed, decision.reasons)
        # The delegate's ML-DSA key unknown: its second proof cannot be checked.
        unknown = self._gate(operator, operators=operator)
        again = request_under(
            delegate, unknown.robot_did, grant_for(operator, delegate, unknown.robot_did)
        )
        self.assertFalse(unknown.evaluate(json.dumps(again)).allowed)

    def test_a_key_that_is_not_ml_dsa_is_refused_at_start(self):
        planner, did, _ = new_planner()
        params = defaults()
        params["request.trusted_planners_json"] = trusted_planners_json(did)
        for bad in (
            json.dumps({did: planner.get_public_key_multikey()}),
            json.dumps({did: "u-not-a-key"}),
            json.dumps({"not-a-did": planner.public_key_mldsa_multikey()}),
            json.dumps([did]),
        ):
            params["request.mldsa_keys_json"] = bad
            with self.assertRaises(ActionGateError):
                core_from_params(params)

    def test_a_robot_key_with_ed25519_alone_does_not_start(self):
        from vouch import generate_identity
        from vouch_ros2.core import ROBOT_NO_MLDSA_KEY

        robot = generate_identity(domain="ed25519-alone.robot.local", post_quantum=False)
        planner, _, _ = new_planner()
        with self.assertRaises(ActionGateError) as refused:
            self._gate(
                planner,
                listed=planner,
                **{"identity.did": robot.did, "identity.private_key_jwk": robot.private_key_jwk},
            )
        self.assertEqual(str(refused.exception), ROBOT_NO_MLDSA_KEY)

    def test_a_robot_key_file_with_both_keys_signs_with_both(self):
        from vouch import generate_identity
        from vouch.keys import keyfile

        robot = generate_identity(domain="both-keys.robot.local")
        text = keyfile.dumps(keyfile.from_key_pair(robot))
        planner, _, _ = new_planner()
        core = self._gate(
            planner,
            listed=planner,
            **{"identity.did": robot.did, "identity.private_key_jwk": text},
        )
        self.addCleanup(core.close)
        self.assertEqual(core.robot_did, robot.did)
        self.assertEqual(len(core.provenance["proof"]), 2)
        self.assertTrue(core.provenance_verified)
        # A key file for another DID is refused.
        with self.assertRaises(ActionGateError):
            load_signer(text, "did:web:other.example")
