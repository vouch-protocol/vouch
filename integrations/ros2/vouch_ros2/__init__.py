"""
Vouch accountability gate for ROS 2.

``vouch_ros2.node`` puts the Vouch Protocol loop between a planner and a
robot's actuators: a signed model-provenance attestation on startup, a check
that every proposed action is a signed request from a trusted planner, a
pre-actuation PhysicalCapabilityScope gate on every proposed action, and a
tamper-evident black box over every allow/deny decision.

Importing this package pulls in **no** ROS dependency: everything here is plain
Python, so the gating logic can be exercised with pytest on a machine without
ROS. ``vouch_ros2.node`` is the only module that imports rclpy, and it does so
lazily.
"""

from .core import (
    ALLOWED_EVENT,
    DEFAULT_REQUEST_RESOURCE,
    DENIED_EVENT,
    PROVENANCE_EVENT,
    ActionGateCore,
    ActionGateError,
    Decision,
    ProposedAction,
    RequestVerifier,
    build_scope,
    build_scope_credential,
    load_blackbox_key,
    load_signer,
    multibase_sha256,
    parse_action,
    scope_from_credential,
    sign_action_request,
    sign_operator_grant,
)
from .params import (
    PARAMETERS,
    core_from_params,
    defaults,
    scope_from_params,
    trusted_operators_from_params,
    trusted_planners_from_params,
    warnings_for,
)

__version__ = "2.3.0"

__all__ = [
    "ALLOWED_EVENT",
    "DEFAULT_REQUEST_RESOURCE",
    "DENIED_EVENT",
    "PARAMETERS",
    "PROVENANCE_EVENT",
    "ActionGateCore",
    "ActionGateError",
    "Decision",
    "ProposedAction",
    "RequestVerifier",
    "__version__",
    "build_scope",
    "build_scope_credential",
    "core_from_params",
    "defaults",
    "load_blackbox_key",
    "load_signer",
    "multibase_sha256",
    "parse_action",
    "scope_from_credential",
    "scope_from_params",
    "sign_action_request",
    "sign_operator_grant",
    "trusted_operators_from_params",
    "trusted_planners_from_params",
    "warnings_for",
]
