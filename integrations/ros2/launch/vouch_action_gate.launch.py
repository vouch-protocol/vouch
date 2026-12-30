# Copyright 2026 Vouch Protocol Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Launch the Vouch Protocol action gate between a planner and a robot's actuators.

    ros2 launch vouch_ros2 vouch_action_gate.launch.py \
        trusted_planners_json:='{"did:key:z6Mk...": ""}' \
        proposed_action_topic:=/planner/proposed_action \
        allowed_action_topic:=/actuator/action \
        blackbox_log_path:=/var/log/robot/blackbox.jsonl

The gate reads its parameters from ``params_file`` (by default the package's
config/gate_params.yaml) first. Each launch argument below then overrides the
matching node parameter, but only when you set it: an argument left empty
keeps the value from the file. Argument names are the parameter names with
the dotted prefixes flattened to underscores, because launch argument names
cannot contain dots.

The overrides are written to a small YAML parameter file with real types
(floats, integers, booleans, lists of strings, strings), so a JSON string such
as ``trusted_planners_json`` or a version such as ``2.0`` reaches the node as
the string it is.

To set a parameter to an empty value, or for anything richer, use a YAML file:

    ros2 launch vouch_ros2 vouch_action_gate.launch.py params_file:=my_gate.yaml

See config/gate_params.yaml for the shape.
"""

import os
import tempfile

from ament_index_python.packages import get_package_share_directory
from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument, OpaqueFunction, RegisterEventHandler
from launch.event_handlers import OnShutdown
from launch.substitutions import LaunchConfiguration
from launch_ros.actions import Node
import yaml

PACKAGE = 'vouch_ros2'

# (launch argument, node parameter, kind). Every default is "" (not set).
ARGUMENTS = [
    ('proposed_action_topic', 'proposed_action_topic', 'str'),
    ('allowed_action_topic', 'allowed_action_topic', 'str'),
    ('denial_topic', 'denial_topic', 'str'),
    ('provenance_topic', 'provenance_topic', 'str'),
    ('blackbox_head_topic', 'blackbox_head_topic', 'str'),
    ('max_force_n', 'scope.max_force_n', 'float'),
    ('max_speed_mps', 'scope.max_speed_mps', 'float'),
    ('max_speed_near_humans_mps', 'scope.max_speed_near_humans_mps', 'float'),
    ('allowed_zones', 'scope.allowed_zones', 'str_list'),
    ('shift_windows_json', 'scope.shift_windows_json', 'str'),
    ('robot_did', 'identity.did', 'str'),
    ('robot_private_key_file', 'identity.private_key_file', 'str'),
    ('blackbox_key_file', 'blackbox.key_file', 'str'),
    ('blackbox_log_path', 'blackbox.log_path', 'str'),
    ('model_name', 'model.name', 'str'),
    ('model_version', 'model.version', 'str'),
    ('model_weights_hash', 'model.weights_hash', 'str'),
    ('model_weights_file', 'model.weights_file', 'str'),
    ('model_safety_policy', 'model.safety_policy', 'str'),
    ('model_config_json', 'model.config_json', 'str'),
    ('require_signature', 'request.require_signature', 'bool'),
    ('trusted_planners_json', 'request.trusted_planners_json', 'str'),
    ('request_resource', 'request.resource', 'str'),
    ('max_request_valid_seconds', 'request.max_valid_seconds', 'int'),
    ('trusted_operators_json', 'request.trusted_operators_json', 'str'),
    ('mldsa_keys_json', 'request.mldsa_keys_json', 'str'),
    ('max_grant_valid_seconds', 'request.max_grant_valid_seconds', 'int'),
    ('status_list_dir', 'request.status_list_dir', 'str'),
    ('fetch_status_lists', 'request.fetch_status_lists', 'bool'),
    (
        'fail_closed_on_unreachable_status',
        'request.fail_closed_on_unreachable_status',
        'bool',
    ),
    ('replay_store_path', 'request.replay_store_path', 'str'),
    ('stamp_time_from_clock', 'stamp_time_from_clock', 'bool'),
]

# Secrets are never launch arguments: the overrides below go to a parameter
# file on disk, and launch arguments show up in process listings. Pass a key
# file path instead, or set the key in your own params_file.
SECRET_ARGUMENTS = {
    'robot_private_key_jwk': 'robot_private_key_file',
    'blackbox_key_hex': 'blackbox_key_file',
}

DESCRIPTIONS = {
    'proposed_action_topic': 'Topic the planner publishes signed action requests on.',
    'allowed_action_topic': 'Topic allowed actions are republished on, for the actuators.',
    'denial_topic': 'Topic deny reasons are published on.',
    'allowed_zones': 'Zone ids the robot may operate in, as a YAML list or comma separated.',
    'blackbox_log_path': 'Append each black-box entry to this JSONL file.',
    'model_weights_file': 'Weights artifact to hash into the provenance attestation.',
    'require_signature': 'true (default) to accept only signed requests from trusted planners.',
    'trusted_planners_json': (
        'JSON object {"<planner DID>": "<public key>"}; a did:key may map to "".'
    ),
    'trusted_operators_json': 'Operators whose grants let unlisted planners in; same format.',
    'mldsa_keys_json': (
        'JSON object {"<DID>": "<ML-DSA public key>"} for every planner, operator and '
        'delegated planner: their post-quantum proofs are checked with these keys.'
    ),
    'max_grant_valid_seconds': 'Longest grant lifetime accepted, in seconds (default 86400).',
    'status_list_dir': 'Directory of synced status lists, read before the network.',
    'fail_closed_on_unreachable_status': (
        'true to refuse a revocable grant when its status list cannot be reached.'
    ),
    'robot_private_key_file': (
        "The robot's Vouch Protocol key file, with both of its keys (keep it 0600)."
    ),
    'blackbox_key_file': 'File holding the 64-hex-character black-box key (keep it 0600).',
    'replay_store_path': 'File the gate remembers accepted requests in, across restarts.',
}


def _coerce(name, raw, kind):
    """Turn one launch argument string into the typed parameter value."""
    if kind == 'str':
        return raw
    if kind == 'float':
        return float(raw)
    if kind == 'int':
        return int(raw)
    if kind == 'bool':
        lowered = raw.strip().lower()
        if lowered in ('true', '1', 'yes', 'on'):
            return True
        if lowered in ('false', '0', 'no', 'off'):
            return False
        raise ValueError(f'launch argument {name} must be true or false, got {raw!r}')
    if kind == 'str_list':
        value = yaml.safe_load(raw)
        if isinstance(value, str):
            value = [part.strip() for part in value.split(',') if part.strip()]
        if not isinstance(value, list) or not value:
            raise ValueError(f'launch argument {name} must be a non-empty list, got {raw!r}')
        return [str(item) for item in value]
    raise ValueError(f'unknown kind {kind}')


def _nest(flat):
    """{"scope.max_force_n": 1.0} -> {"scope": {"max_force_n": 1.0}}."""
    nested = {}
    for dotted, value in flat.items():
        node = nested
        *parents, leaf = dotted.split('.')
        for part in parents:
            node = node.setdefault(part, {})
        node[leaf] = value
    return nested


def _gate(context, *args, **kwargs):
    for secret, instead in SECRET_ARGUMENTS.items():
        if context.launch_configurations.get(secret):
            raise RuntimeError(
                f'launch argument {secret} is not accepted: it would put a secret in a '
                f'parameter file and the process list. Use {instead}:=<path> instead.'
            )
    overrides = {}
    for arg, param, kind in ARGUMENTS:
        raw = LaunchConfiguration(arg).perform(context)
        if raw != '':
            overrides[param] = _coerce(arg, raw, kind)

    parameters = [LaunchConfiguration('params_file').perform(context)]
    actions = []
    if overrides:
        handle, path = tempfile.mkstemp(prefix='vouch_gate_overrides_', suffix='.yaml')
        with os.fdopen(handle, 'w', encoding='utf-8') as out:
            yaml.safe_dump({'/**': {'ros__parameters': _nest(overrides)}}, out)
        parameters.append(path)
        actions.append(RegisterEventHandler(OnShutdown(on_shutdown=lambda *_: _remove(path))))

    return actions + [
        Node(
            package=PACKAGE,
            executable='vouch_action_gate',
            name='vouch_action_gate',
            output='screen',
            emulate_tty=True,
            parameters=parameters,
        )
    ]


def _remove(path):
    """Delete the overrides file when the launch shuts down."""
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    return None


def generate_launch_description():
    """Build the launch description for a single gate node."""
    default_params = os.path.join(
        get_package_share_directory(PACKAGE), 'config', 'gate_params.yaml'
    )

    declarations = [
        DeclareLaunchArgument(arg, default_value='', description=DESCRIPTIONS.get(arg, ''))
        for arg, _, _ in ARGUMENTS
    ]
    declarations.append(
        DeclareLaunchArgument(
            'params_file',
            default_value=default_params,
            description='YAML parameter file applied before the launch-argument overrides.',
        )
    )
    return LaunchDescription(declarations + [OpaqueFunction(function=_gate)])
