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
The node's ROS parameter table, and the parameters-to-core factory.

Kept free of rclpy so the whole configuration path -- scope, key material,
topic names -- is unit testable without ROS installed. ``PARAMETERS`` is the
single source of truth: the node declares exactly these, and
:func:`core_from_params` consumes exactly these.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from .core import (
    ActionGateCore,
    ActionGateError,
    build_scope,
    DEFAULT_MAX_REQUEST_SECONDS,
    DEFAULT_REQUEST_RESOURCE,
    load_blackbox_key,
    load_signer,
    multibase_sha256,
    RequestVerifier,
)
from .grants import DEFAULT_MAX_GRANT_SECONDS, StatusListSource

#: (name, default) for every parameter the node declares. Order is declaration
#: order. A negative numeric default means "this dimension is unbounded".
PARAMETERS: Tuple[Tuple[str, Any], ...] = (
    # Topics
    ('proposed_action_topic', 'planner/proposed_action'),
    ('allowed_action_topic', 'actuator/action'),
    ('denial_topic', 'vouch/denials'),
    ('provenance_topic', 'vouch/provenance'),
    ('blackbox_head_topic', 'vouch/blackbox_head'),
    ('queue_depth', 10),
    # Physical capability scope
    ('scope.max_force_n', 80.0),
    ('scope.max_speed_mps', 1.5),
    ('scope.max_speed_near_humans_mps', 0.5),
    ('scope.allowed_zones', ['cell-3']),
    ('scope.shift_windows_json', ''),
    # Robot key material
    ('identity.did', ''),
    ('identity.private_key_jwk', ''),
    ('identity.private_key_file', ''),
    # Black box
    ('blackbox.key_hex', ''),
    ('blackbox.key_file', ''),
    ('blackbox.log_path', ''),
    ('blackbox.memory_entries', 1000),
    # Planner / model provenance
    ('model.name', 'unnamed-planner'),
    ('model.version', ''),
    ('model.weights_hash', ''),
    ('model.weights_file', ''),
    ('model.safety_policy', ''),
    ('model.config_json', '{}'),
    # Signed action requests
    ('request.require_signature', True),
    ('request.trusted_planners_json', ''),
    ('request.resource', DEFAULT_REQUEST_RESOURCE),
    ('request.max_valid_seconds', DEFAULT_MAX_REQUEST_SECONDS),
    ('request.clock_skew_seconds', 30),
    ('request.trusted_operators_json', ''),
    ('request.mldsa_keys_json', ''),
    ('request.max_grant_valid_seconds', DEFAULT_MAX_GRANT_SECONDS),
    ('request.status_list_dir', ''),
    ('request.fetch_status_lists', True),
    ('request.fail_closed_on_unreachable_status', False),
    ('request.replay_store_path', ''),
    ('request.max_unauthenticated_denials_per_second', 50.0),
    # Behaviour
    ('stamp_time_from_clock', True),
)

PARAMETER_DEFAULTS: Dict[str, Any] = dict(PARAMETERS)


def defaults() -> Dict[str, Any]:
    """Return a fresh copy of the default parameter set."""
    return {
        name: (list(value) if isinstance(value, list) else value) for name, value in PARAMETERS
    }


def _json_param(params: Dict[str, Any], name: str, fallback: Any) -> Any:
    raw = params.get(name, PARAMETER_DEFAULTS.get(name, ''))
    if raw in ('', None):
        return fallback
    try:
        return json.loads(raw) if isinstance(raw, str) else raw
    except json.JSONDecodeError as exc:
        raise ActionGateError(f'parameter {name!r} is not valid JSON: {exc}') from exc


def _shift_windows(params: Dict[str, Any]) -> Optional[List[Dict[str, str]]]:
    windows = _json_param(params, 'scope.shift_windows_json', None)
    if windows is None:
        return None
    if not isinstance(windows, list) or not all(isinstance(w, dict) for w in windows):
        raise ActionGateError(
            'scope.shift_windows_json must be a JSON list of '
            '{"start": "HH:MM", "end": "HH:MM"} objects'
        )
    return [{str(k): str(v) for k, v in w.items()} for w in windows]


def scope_from_params(params: Dict[str, Any]) -> Dict[str, Any]:
    """Build the physicalScope object the gate checks against."""
    return build_scope(
        max_force_n=params.get('scope.max_force_n'),
        max_speed_mps=params.get('scope.max_speed_mps'),
        max_speed_near_humans_mps=params.get('scope.max_speed_near_humans_mps'),
        allowed_zones=params.get('scope.allowed_zones'),
        shift_windows=_shift_windows(params),
    )


def _trusted_dids(params: Dict[str, Any], name: str, role: str) -> Dict[str, Any]:
    entries = _json_param(params, name, {})
    if not isinstance(entries, dict):
        raise ActionGateError(
            f'{name} must be a JSON object of {{"<{role} DID>": "<public key Multikey or JWK>"}}'
        )
    trusted: Dict[str, Any] = {}
    for did, key in entries.items():
        if not isinstance(did, str) or not did.startswith('did:'):
            raise ActionGateError(f'trusted {role} {did!r} is not a DID')
        if isinstance(key, dict):
            key = json.dumps(key)
        if key is not None and not isinstance(key, str):
            raise ActionGateError(f'trusted {role} {did}: the key must be a string or a JWK')
        trusted[did] = key or ''
    return trusted


def trusted_planners_from_params(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Return the planners whose signed requests the gate accepts.

    The result is ``{did: public_key}``. ``request.trusted_planners_json`` is a
    JSON object mapping each planner DID to its public key (a Multikey string or
    a public JWK). A did:key planner may map to an empty string, since the DID
    carries its own key.
    """
    return _trusted_dids(params, 'request.trusted_planners_json', 'planner')


def trusted_operators_from_params(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Return the operators whose grants the gate accepts.

    The result is ``{did: public_key}``, in the same format as
    ``request.trusted_planners_json``. A planner that is not listed itself is
    accepted when it signs under a grant chain that starts at one of these
    operators.
    """
    return _trusted_dids(params, 'request.trusted_operators_json', 'operator')


def mldsa_keys_from_params(params: Dict[str, Any]) -> Dict[str, str]:
    """
    Return the ML-DSA public keys the gate checks post-quantum proofs with.

    The result is ``{did: ML-DSA Multikey}``. ``request.mldsa_keys_json`` is a
    JSON object mapping each planner, operator or delegated planner DID to
    its ML-DSA public key (a Multikey that starts with ``u``, as ``vouch
    whoami --mldsa-key`` prints it). A did:key names only its Ed25519 key, so
    every signer's ML-DSA key is listed here: requests and grants carry two
    proofs, Ed25519 and ML-DSA, and both are checked. Listing a key trusts
    nobody new: a planner still needs to be listed, or to hold a grant.
    """
    from vouch.crypto import multikey

    name = 'request.mldsa_keys_json'
    entries = _json_param(params, name, {})
    if not isinstance(entries, dict):
        raise ActionGateError(f'{name} must be a JSON object of {{"<DID>": "<ML-DSA Multikey>"}}')
    keys: Dict[str, str] = {}
    for did, key in entries.items():
        if not isinstance(did, str) or not did.startswith('did:'):
            raise ActionGateError(f'{name}: {did!r} is not a DID')
        try:
            algorithm, _raw = multikey.decode(key) if isinstance(key, str) else ('', b'')
        except ValueError:
            algorithm = ''
        if not isinstance(key, str) or algorithm not in multikey.MLDSA_ALGORITHMS:
            raise ActionGateError(
                f'{name}: the key for {did} must be its ML-DSA public key, a Multikey '
                'that starts with u (vouch whoami --mldsa-key prints it)'
            )
        keys[did] = key
    return keys


def weights_hash_from_params(params: Dict[str, Any]) -> str:
    """
    Resolve the model weights hash.

    ``model.weights_hash`` wins when set. Otherwise ``model.weights_file`` is
    hashed here, so the attestation covers the bytes actually on disk. With
    neither, the model name is hashed as a placeholder -- enough to make the
    attestation well formed, not enough to prove which weights ran, so the node
    warns.
    """
    recorded = params.get('model.weights_hash') or ''
    if recorded:
        return str(recorded)
    weights_file = params.get('model.weights_file') or ''
    if weights_file:
        import hashlib

        digest = hashlib.sha256()
        with open(weights_file, 'rb') as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b''):
                digest.update(chunk)
        import base64

        return 'u' + base64.urlsafe_b64encode(digest.digest()).rstrip(b'=').decode('ascii')
    return multibase_sha256(f'unverified-weights:{params.get("model.name", "")}'.encode('utf-8'))


def replay_store_path_from_params(params: Dict[str, Any]) -> str:
    """
    Return where the gate remembers the requests it has accepted.

    This is what lets a restart not forget them.
    ``request.replay_store_path`` wins when set. Otherwise, with a
    ``blackbox.log_path``, the store sits next to the log as
    ``<log path>.replay``. Otherwise, for a robot with a fixed
    ``identity.did``, it sits under the ROS home directory (``$ROS_HOME``, or
    ``~/.ros``) as ``vouch_ros2/replay-<hash of the DID>.jsonl``.

    Only a robot with an ephemeral identity keeps the memory in-process: its
    DID changes on every start, so a request signed for the old DID is
    refused anyway, and the gate also refuses any request signed before it
    started.
    """
    explicit = str(params.get('request.replay_store_path') or '')
    if explicit:
        return explicit
    log_path = str(params.get('blackbox.log_path') or '')
    if log_path:
        return f'{log_path}.replay'
    did = str(params.get('identity.did') or '')
    if not did:
        return ''
    import hashlib
    import os

    home = os.environ.get('ROS_HOME') or os.path.join(os.path.expanduser('~'), '.ros')
    digest = hashlib.sha256(did.encode('utf-8')).hexdigest()[:16]
    return os.path.join(home, 'vouch_ros2', f'replay-{digest}.jsonl')


def _utc_hm() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime('%H:%M')


def warnings_for(params: Dict[str, Any]) -> List[str]:
    """Operational warnings the node should log at startup. Never fatal."""
    notes: List[str] = []
    has_key = params.get('identity.private_key_jwk') or params.get('identity.private_key_file')
    if not has_key or not params.get('identity.did'):
        notes.append(
            'no identity.did / identity.private_key_jwk set: signing the provenance '
            'attestation with an ephemeral key, which nobody can verify after this '
            'process exits'
        )
    if not params.get('blackbox.key_hex') and not params.get('blackbox.key_file'):
        notes.append(
            'no blackbox.key_hex / blackbox.key_file set: the black box is sealed with '
            'an ephemeral key, so the chain stays verifiable but the payloads become '
            'unreadable after this process exits'
        )
    if not params.get('model.weights_hash') and not params.get('model.weights_file'):
        notes.append(
            'no model.weights_hash / model.weights_file set: the provenance attestation '
            'records a placeholder digest and does not bind the weights actually loaded'
        )
    if not params.get('model.safety_policy'):
        notes.append('no model.safety_policy set: recording a placeholder policy identifier')
    if not params.get('blackbox.log_path'):
        notes.append(
            'no blackbox.log_path set: only the newest blackbox.memory_entries black-box '
            'entries are kept, in memory'
        )
    if not params.get('request.require_signature', True):
        notes.append(
            'request.require_signature is false: any node on the ROS graph can propose '
            'actions, and only the physical scope stands between it and the actuators'
        )
    return notes


def core_from_params(
    params: Dict[str, Any], *, clock: Any = None
) -> Tuple[ActionGateCore, Dict[str, Any]]:
    """
    Build an :class:`ActionGateCore` from a flat parameter mapping.

    Returns ``(core, info)`` where ``info`` carries the resolved DID, scope,
    and startup warnings the node logs.
    """
    merged = defaults()
    merged.update({k: v for k, v in params.items() if v is not None})

    scope = scope_from_params(merged)
    signer, did, public_key_jwk = load_signer(
        str(merged.get('identity.private_key_jwk') or ''),
        str(merged.get('identity.did') or ''),
        key_file=str(merged.get('identity.private_key_file') or ''),
    )
    blackbox_key = load_blackbox_key(
        str(merged.get('blackbox.key_hex') or ''),
        str(merged.get('blackbox.key_file') or ''),
    )
    model_config = _json_param(merged, 'model.config_json', {})
    if not isinstance(model_config, dict):
        raise ActionGateError('model.config_json must be a JSON object')

    safety_policy = str(merged.get('model.safety_policy') or '') or multibase_sha256(
        b'unspecified-safety-policy'
    )

    request_verifier = None
    if merged.get('request.require_signature', True):
        trusted = trusted_planners_from_params(merged)
        operators = trusted_operators_from_params(merged)
        if not trusted and not operators:
            raise ActionGateError(
                'request.require_signature is true but neither '
                'request.trusted_planners_json nor request.trusted_operators_json lists '
                'anyone: list the planners (or the operators whose grants) this gate '
                'accepts, or set request.require_signature to false for an unsigned bench run'
            )
        request_verifier = RequestVerifier(
            trusted_planners=trusted,
            trusted_operators=operators,
            robot_did=did,
            resource=str(merged.get('request.resource') or DEFAULT_REQUEST_RESOURCE),
            max_valid_seconds=int(merged.get('request.max_valid_seconds')),
            clock_skew_seconds=int(merged.get('request.clock_skew_seconds')),
            max_grant_valid_seconds=int(merged.get('request.max_grant_valid_seconds')),
            robot_scope=scope,
            status_source=StatusListSource(
                str(merged.get('request.status_list_dir') or ''),
                network=bool(merged.get('request.fetch_status_lists')),
            ),
            fail_closed_on_unreachable_status=bool(
                merged.get('request.fail_closed_on_unreachable_status')
            ),
            replay_store_path=replay_store_path_from_params(merged),
            post_quantum_keys=mldsa_keys_from_params(merged),
        )

    try:
        core = ActionGateCore(
            signer=signer,
            robot_did=did,
            scope=scope,
            model_name=str(merged.get('model.name') or 'unnamed-planner'),
            weights_hash=weights_hash_from_params(merged),
            safety_policy=safety_policy,
            model_config=model_config,
            model_version=str(merged.get('model.version') or '') or None,
            public_key_jwk=public_key_jwk,
            blackbox_key=blackbox_key,
            blackbox_path=str(merged.get('blackbox.log_path') or ''),
            clock=(clock or _utc_hm) if merged.get('stamp_time_from_clock') else None,
            request_verifier=request_verifier,
            memory_entries=int(merged.get('blackbox.memory_entries')),
            unauthenticated_denials_per_second=float(
                merged.get('request.max_unauthenticated_denials_per_second')
            ),
        )
    except Exception:
        # A gate that does not start lets go of its replay store at once.
        if request_verifier is not None:
            request_verifier.close()
        raise
    info = {
        'did': did,
        'scope': scope,
        'warnings': warnings_for(merged),
        'params': merged,
    }
    return core, info


__all__ = [
    'PARAMETERS',
    'PARAMETER_DEFAULTS',
    'core_from_params',
    'defaults',
    'mldsa_keys_from_params',
    'replay_store_path_from_params',
    'scope_from_params',
    'trusted_operators_from_params',
    'trusted_planners_from_params',
    'warnings_for',
    'weights_hash_from_params',
]
