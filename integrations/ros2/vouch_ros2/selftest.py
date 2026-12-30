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
``vouch_gate_selftest``: drive a running gate with signed requests and check what comes out.

This is the small test graph for the action gate. It acts as a planner: it
reads the robot DID from the gate's latched provenance topic, signs a set of
action requests for that robot, publishes them one at a time on the
proposed-action topic, and watches the actuator and denial topics to see what
the gate did with each one.

The cases:

  * ``valid``: a signed request inside the physical scope. Must reach the
    actuator topic.
  * ``tampered``: a signed request whose speed was changed after signing,
    to a value the scope would still allow. Must be denied (the signature no
    longer verifies).
  * ``out_of_grant``: a correctly signed request for a zone the scope does not
    allow. Must be denied by the scope check.
  * ``expired``: a correctly signed request whose validity window has passed.
    Must be denied.
  * ``replayed``: the exact bytes of the ``valid`` request, sent again. Must be
    denied (each request actuates at most once).
  * ``untrusted_planner``: a request signed by a key the gate does not list.
    Must be denied.

When the planner key file also holds an operator (``keygen`` makes one) and
the gate trusts that operator, six more cases use operator grants. The
planner that signs them is not on the gate's planner list: only the grant
lets it in.

  * ``grant_valid``: a request under a grant from the listed operator that
    narrows the robot to 1.0 m/s in cell-3. Must be allowed.
  * ``grant_outside``: under the same grant, a request at 1.2 m/s. The robot
    allows 1.5 m/s, the grant only 1.0, so it must be denied (outside_grant).
  * ``grant_widened``: a grant that tries to allow 5.0 m/s, above the
    robot's 1.5. Must be denied (grant_widens_scope).
  * ``grant_too_long``: a grant valid for two days, above the gate's default
    one-day limit. Must be denied (grant_lifetime_too_long).
  * ``grant_expired``: a fresh request under a grant that ran out an hour ago
    (built by hand, since the SDK refuses to sign under an expired grant).
    Must be denied (grant_expired).
  * ``grant_revoked``: a grant whose status list says it is revoked. Sent
    only with ``--status-dir``: the list is written there for the gate to
    read (start the gate with ``request.status_list_dir`` set to the same
    directory). Must be denied (grant_revoked).
  * ``grant_live_before_revoke`` and ``grant_revoked_mid_session``: sent only
    with ``--status-dir``. Two messages under the same grant from the same
    live publisher: the first is sent while its status list marks the grant
    active (must be allowed), then the synced status list file is overwritten
    in place to revoke the grant without restarting either node, and the
    second message must be denied (grant_revoked).
  * ``grant_unlisted_operator``: a grant from an operator the gate does not
    list. Must be denied (grant_operator_not_trusted).

Two ways to run it:

    # 1. make the keys, and the trust JSON to give the gate
    ros2 run vouch_ros2 vouch_gate_selftest keygen /tmp/planner.json \
        --operators-out /tmp/operators.json > /tmp/planners.json
    # 2. start the gate with that JSON, then run the cases against it
    ros2 run vouch_ros2 vouch_gate_selftest run --planner /tmp/planner.json \
        --status-dir /tmp/status-lists

It exits 0 when every case came out as expected, and 1 otherwise, after
printing a JSON summary.

The case building needs no ROS, so the same cases are checked against
:class:`vouch_ros2.core.ActionGateCore` directly in the repository tests.
"""

from __future__ import annotations

import argparse
import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import uuid

from vouch import generate_identity, Signer

from .core import (
    DEFAULT_REQUEST_RESOURCE,
    REQUEST_ACTION,
    REQUEST_ACTION_FIELD,
    sign_action_request,
    sign_operator_grant,
)
from .grants import (
    GRANT_EXPIRED,
    GRANT_LIFETIME_TOO_LONG,
    GRANT_OPERATOR_NOT_TRUSTED,
    GRANT_REVOKED,
    GRANT_WIDENS_SCOPE,
    OUTSIDE_GRANT,
    status_list_filename,
)

try:  # pragma: no cover - exercised only where ROS 2 is installed
    import rclpy
    from rclpy.node import Node as _RclpyNode
    from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy
    from std_msgs.msg import String

    ROS_AVAILABLE = True
except ImportError:  # pragma: no cover - the no-ROS path taken by tests
    rclpy = None  # type: ignore[assignment]
    String = None  # type: ignore[assignment]
    DurabilityPolicy = HistoryPolicy = QoSProfile = ReliabilityPolicy = None  # type: ignore
    _RclpyNode = object  # type: ignore[assignment,misc]
    ROS_AVAILABLE = False

NODE_NAME = 'vouch_gate_selftest'

#: A physical action inside the default scope (config/gate_params.yaml).
IN_SCOPE_ACTION: Dict[str, Any] = {
    'task': 'pick up the cup',
    'forceN': 20.0,
    'speedMps': 0.3,
    'nearHumans': True,
    'zone': 'cell-3',
}


@dataclass
class Case:
    """One request the self-test sends, and what the gate must do with it."""

    name: str
    payload: str
    expect_allowed: bool
    #: Text one of the deny reasons must contain (denied cases only).
    expect_reason: str = ''
    #: Optional setup step run right before sending this case (for example,
    #: updating a synced status list mid-session without restarting the gate).
    before_send: Optional[Callable[[], None]] = None


@dataclass
class CaseResult:
    name: str
    passed: bool
    allowed: Optional[bool]
    reasons: List[str]
    detail: str = ''

    def as_dict(self) -> Dict[str, Any]:
        return {
            'case': self.name,
            'passed': self.passed,
            'allowed': self.allowed,
            'reasons': self.reasons,
            'detail': self.detail,
        }


#: The narrowing the grant cases ask for: slower than the robot, one zone.
GRANT_SCOPE: Dict[str, Any] = {'maxSpeedMps': 1.0, 'allowedZones': ['cell-3']}


def new_planner() -> Tuple[Signer, str, Dict[str, Any]]:
    """
    Make a fresh did:key identity. Returns ``(signer, did, key_record)``.

    It holds both keys, Ed25519 and ML-DSA, as a new identity does by
    default. ``key_record`` keeps them as a Vouch Protocol key file, under
    ``key_file``.
    """
    from vouch.keys import keyfile

    keypair = generate_identity()
    record = {'did': keypair.did, 'key_file': keyfile.dumps(keyfile.from_key_pair(keypair))}
    return Signer.from_keypair(keypair), keypair.did, record


def _signer(record: Dict[str, Any]) -> Signer:
    from vouch.keys.source import KeySpec, load_keys

    private_jwk, _did, mldsa, _slhdsa = load_keys(KeySpec('inline', record['key_file']))
    return Signer(private_key=private_jwk, did=record['did'], mldsa_keypair=mldsa)


def load_planner(path: str) -> Tuple[Signer, str]:
    """Load the listed planner written by ``keygen``. Returns ``(signer, did)``."""
    with open(path, 'r', encoding='utf-8') as handle:
        record = json.load(handle)
    return _signer(record), record['did']


def load_keys(path: str) -> Dict[str, Signer]:
    """
    Load every key ``keygen`` wrote.

    That is ``planner``, and when present ``operator`` and ``delegate`` (the
    planner that is not listed and drives under the grant).
    """
    with open(path, 'r', encoding='utf-8') as handle:
        record = json.load(handle)
    keys = {'planner': _signer(record)}
    for role in ('operator', 'delegate'):
        if isinstance(record.get(role), dict):
            keys[role] = _signer(record[role])
    return keys


def trusted_planners_json(did: str, public_key: str = '') -> str:
    """Return the ``request.trusted_planners_json`` value that trusts one planner."""
    return json.dumps({did: public_key})


def mldsa_keys_json(*signers: Optional[Signer]) -> str:
    """
    Return the ``request.mldsa_keys_json`` value that lists each signer's ML-DSA key.

    A did:key names only its Ed25519 key, so the gate is told the ML-DSA key
    of every planner, operator and delegated planner. A signer with no
    ML-DSA key is left out.
    """
    keys = {}
    for signer in signers:
        if signer is not None and signer.has_saved_mldsa_key():
            keys[signer.get_did()] = signer.public_key_mldsa_multikey()
    return json.dumps(keys)


def build_cases(
    planner: Signer,
    robot_did: str,
    *,
    stranger: Optional[Signer] = None,
    resource: str = DEFAULT_REQUEST_RESOURCE,
    now: Optional[datetime] = None,
    operator: Optional[Signer] = None,
    delegate: Optional[Signer] = None,
    status_dir: str = '',
) -> List[Case]:
    """
    Build the self-test cases, signed by ``planner`` for ``robot_did``.

    ``stranger`` signs the untrusted-planner case; a fresh key is made when it
    is not given. The ``replayed`` case is the ``valid`` case's exact payload,
    so the two must be sent in this order. With ``operator`` and ``delegate``
    the grant cases follow (see :func:`build_grant_cases`).
    """
    moment = now or datetime.now(timezone.utc)
    if stranger is None:
        stranger, _, _ = new_planner()

    def signed(action_id: str, action: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        body = dict(action)
        body['actionId'] = action_id
        return sign_action_request(
            planner, robot_did=robot_did, action=body, resource=resource, **kwargs
        )

    valid = json.dumps(signed('selftest-valid', IN_SCOPE_ACTION))

    tampered_request = signed('selftest-tampered', IN_SCOPE_ACTION)
    tampered = copy.deepcopy(tampered_request)
    # Still inside the scope, so only the signature check can catch it.
    tampered['credentialSubject']['intent'][REQUEST_ACTION_FIELD]['speedMps'] = 0.45

    out_of_grant = dict(IN_SCOPE_ACTION)
    out_of_grant['zone'] = 'loading-bay'

    expired = signed(
        'selftest-expired',
        IN_SCOPE_ACTION,
        valid_seconds=30,
        valid_from=moment - timedelta(minutes=10),
    )

    stranger_action = dict(IN_SCOPE_ACTION)
    stranger_action['actionId'] = 'selftest-untrusted'
    untrusted = sign_action_request(
        stranger, robot_did=robot_did, action=stranger_action, resource=resource
    )

    cases = [
        Case('valid', valid, True),
        Case('tampered', json.dumps(tampered), False, 'signature'),
        Case(
            'out_of_grant',
            json.dumps(signed('selftest-out-of-grant', out_of_grant)),
            False,
            'zone',
        ),
        Case('expired', json.dumps(expired), False, 'expired'),
        Case('replayed', valid, False, 'already used'),
        Case('untrusted_planner', json.dumps(untrusted), False, 'not trusted'),
    ]
    if operator is not None and delegate is not None:
        cases.extend(
            build_grant_cases(
                operator,
                delegate,
                robot_did,
                resource=resource,
                now=moment,
                status_dir=status_dir,
            )
        )
    return cases


def _sign_under_expired_grant(
    operator: Signer,
    delegate: Signer,
    robot_did: str,
    action: Dict[str, Any],
    resource: str,
    moment: datetime,
) -> Dict[str, Any]:
    """
    Sign, by hand, a fresh request under a grant that ended an hour ago.

    The SDK's signer refuses to sign under an expired grant, so this builds
    the same links and proof a careless or hostile planner would.
    """
    from vouch.crypto import data_integrity
    from vouch.delegation.grants import chain_links

    grant = sign_operator_grant(
        operator,
        planner_did=delegate.get_did(),
        robot_did=robot_did,
        physical_scope=GRANT_SCOPE,
        resource=resource,
        valid_seconds=600,
        valid_from=moment - timedelta(hours=1),
    )
    intent = {
        'action': REQUEST_ACTION,
        'target': robot_did,
        'resource': resource,
        REQUEST_ACTION_FIELD: dict(action),
    }

    def iso(value: datetime) -> str:
        return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    unsigned: Dict[str, Any] = {
        '@context': [
            'https://www.w3.org/ns/credentials/v2',
            'https://vouch-protocol.com/contexts/v1',
        ],
        'id': f'urn:uuid:{uuid.uuid4()}',
        'type': ['VerifiableCredential', 'VouchCredential'],
        'issuer': delegate.get_did(),
        'validFrom': iso(moment),
        'validUntil': iso(moment + timedelta(seconds=30)),
        'credentialSubject': {
            'id': delegate.get_did(),
            'vouchVersion': '1.0',
            'intent': intent,
            'delegationChain': chain_links([grant], intent),
        },
    }
    signed = dict(unsigned)
    signed['proof'] = data_integrity.build_proof(
        unsigned, delegate._credential_signer(), delegate.verification_method_id()
    )
    return signed


def write_status_list(
    operator: Signer,
    status_dir: str,
    *,
    revoked: bool = False,
    url: Optional[str] = None,
    index: Optional[int] = None,
) -> Tuple[Dict[str, Any], str, int]:
    """
    Write a signed status list into ``status_dir`` atomically.

    Pass the returned ``url`` and ``index`` back with ``revoked=True`` to
    overwrite the same file in place while a gate is running, testing live
    mid-session revocation without restarting either node. Returns
    ``(credential_status_entry, url, index)``.
    """
    from vouch.status.list import StatusList, build_status_list_entry

    list_url = url or f'https://status.example.invalid/vouch-selftest/{uuid.uuid4().hex}'
    status_list = StatusList(status_list_id=list_url)
    list_index = status_list.allocate_index() if index is None else index
    if revoked:
        status_list.revoke(list_index)
    published = operator.sign_status_list(status_list)
    os.makedirs(status_dir, exist_ok=True)
    path = os.path.join(status_dir, status_list_filename(list_url))
    tmp_path = f'{path}.tmp.{os.getpid()}.{uuid.uuid4().hex}'
    try:
        with open(tmp_path, 'w', encoding='utf-8') as handle:
            json.dump(published, handle)
            handle.flush()
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    entry = build_status_list_entry(status_list_credential=list_url, status_list_index=list_index)
    return entry, list_url, list_index


def write_revoked_status_list(operator: Signer, status_dir: str) -> Dict[str, Any]:
    """
    Make a status list with one revoked entry and save it.

    It is signed by ``operator`` and saved in ``status_dir``, where a gate with
    ``request.status_list_dir`` reads it. Returns the ``credentialStatus`` entry
    to put on the grant.
    """
    entry, _, _ = write_status_list(operator, status_dir, revoked=True)
    return entry


def build_grant_cases(
    operator: Signer,
    delegate: Signer,
    robot_did: str,
    *,
    resource: str = DEFAULT_REQUEST_RESOURCE,
    now: Optional[datetime] = None,
    status_dir: str = '',
) -> List[Case]:
    """
    Build the operator-grant cases.

    ``delegate`` must not be on the gate's planner list and ``operator`` must be
    on its operator list. The revoked cases are built only with ``status_dir``.
    """
    moment = now or datetime.now(timezone.utc)
    planner_did = delegate.get_did()

    def under(grant: Dict[str, Any], action_id: str, **changes: Any) -> str:
        body = dict(IN_SCOPE_ACTION, **changes)
        body['actionId'] = action_id
        return json.dumps(
            sign_action_request(
                delegate,
                robot_did=robot_did,
                action=body,
                resource=resource,
                parent_credential=grant,
            )
        )

    def grant(**kwargs: Any) -> Dict[str, Any]:
        options: Dict[str, Any] = {
            'planner_did': planner_did,
            'robot_did': robot_did,
            'physical_scope': GRANT_SCOPE,
            'resource': resource,
            'valid_seconds': 3600,
        }
        options.update(kwargs)
        signer = options.pop('signer', operator)
        return sign_operator_grant(signer, **options)

    narrow = grant()
    stranger, _, _ = new_planner()
    cases = [
        Case('grant_valid', under(narrow, 'selftest-grant-valid'), True),
        Case(
            'grant_outside',
            under(narrow, 'selftest-grant-outside', speedMps=1.2, nearHumans=False),
            False,
            OUTSIDE_GRANT,
        ),
        Case(
            'grant_widened',
            under(grant(physical_scope={'maxSpeedMps': 5.0}), 'selftest-grant-widened'),
            False,
            GRANT_WIDENS_SCOPE,
        ),
        Case(
            'grant_too_long',
            under(grant(valid_seconds=2 * 24 * 3600), 'selftest-grant-too-long'),
            False,
            GRANT_LIFETIME_TOO_LONG,
        ),
        Case(
            'grant_expired',
            json.dumps(
                _sign_under_expired_grant(
                    operator,
                    delegate,
                    robot_did,
                    dict(IN_SCOPE_ACTION, actionId='selftest-grant-expired'),
                    resource,
                    moment,
                )
            ),
            False,
            GRANT_EXPIRED,
        ),
    ]
    if status_dir:
        entry = write_revoked_status_list(operator, status_dir)
        cases.append(
            Case(
                'grant_revoked',
                under(grant(credential_status=entry), 'selftest-grant-revoked'),
                False,
                GRANT_REVOKED,
            )
        )
        # Live mid-session revocation: message 1 succeeds while the synced
        # status list marks the grant active; before message 2, overwrite that
        # exact file with the index revoked without restarting either node.
        live_entry, live_url, live_index = write_status_list(operator, status_dir, revoked=False)
        live_grant = grant(credential_status=live_entry)

        def _revoke_live() -> None:
            write_status_list(operator, status_dir, revoked=True, url=live_url, index=live_index)

        cases.append(
            Case(
                'grant_live_before_revoke',
                under(live_grant, 'selftest-grant-live-before-revoke'),
                True,
            )
        )
        cases.append(
            Case(
                'grant_revoked_mid_session',
                under(live_grant, 'selftest-grant-revoked-mid-session'),
                False,
                GRANT_REVOKED,
                before_send=_revoke_live,
            )
        )
    cases.append(
        Case(
            'grant_unlisted_operator',
            under(grant(signer=stranger), 'selftest-grant-unlisted'),
            False,
            GRANT_OPERATOR_NOT_TRUSTED,
        )
    )
    return cases


def judge(case: Case, allowed: bool, reasons: List[str]) -> CaseResult:
    """Compare what the gate did with what the case expects."""
    if allowed != case.expect_allowed:
        want = 'allowed' if case.expect_allowed else 'denied'
        got = 'allowed' if allowed else 'denied'
        return CaseResult(case.name, False, allowed, reasons, f'expected {want}, got {got}')
    if not allowed and case.expect_reason:
        if not any(case.expect_reason in reason for reason in reasons):
            return CaseResult(
                case.name,
                False,
                allowed,
                reasons,
                f'denied, but no reason mentions {case.expect_reason!r}',
            )
    return CaseResult(case.name, True, allowed, reasons)


def _latched_qos(depth: int = 1) -> Any:
    return QoSProfile(
        depth=depth,
        history=HistoryPolicy.KEEP_LAST,
        reliability=ReliabilityPolicy.RELIABLE,
        durability=DurabilityPolicy.TRANSIENT_LOCAL,
    )


class GateSelfTest(_RclpyNode):
    """A planner stand-in that sends the cases to a gate and records the outcome."""

    def __init__(
        self,
        planner: Signer,
        *,
        stranger: Optional[Signer] = None,
        proposed_topic: str = 'planner/proposed_action',
        allowed_topic: str = 'actuator/action',
        denial_topic: str = 'vouch/denials',
        provenance_topic: str = 'vouch/provenance',
        head_topic: str = 'vouch/blackbox_head',
        resource: str = DEFAULT_REQUEST_RESOURCE,
        case_timeout: float = 10.0,
        settle_seconds: float = 1.0,
        operator: Optional[Signer] = None,
        delegate: Optional[Signer] = None,
        status_dir: str = '',
        **node_kwargs: Any,
    ) -> None:
        if not ROS_AVAILABLE:
            raise ImportError('rclpy is not importable: source a ROS 2 install first')
        super().__init__(NODE_NAME, **node_kwargs)
        self._planner = planner
        self._stranger = stranger
        self._operator = operator
        self._delegate = delegate
        self._status_dir = status_dir
        self._resource = resource
        self._allowed_topic = allowed_topic
        self._denial_topic = denial_topic
        self._case_timeout = case_timeout
        self._settle_seconds = settle_seconds

        self._publisher = self.create_publisher(String, proposed_topic, 10)
        self.create_subscription(String, allowed_topic, self._on_allowed, 10)
        self.create_subscription(String, denial_topic, self._on_denied, 10)
        self.create_subscription(String, provenance_topic, self._on_provenance, _latched_qos())
        self.create_subscription(String, head_topic, self._on_head, _latched_qos())
        self._timer = self.create_timer(0.1, self._tick)

        self.robot_did: Optional[str] = None
        self.head: Optional[Dict[str, Any]] = None
        self.results: List[CaseResult] = []
        self.unexpected: List[str] = []
        self.done = False
        self._cases: Optional[List[Case]] = None
        self._index = 0
        self._waiting_since: Optional[float] = None
        self._ready_since: Optional[float] = None

    # -- subscriptions ---------------------------------------------------

    def _on_provenance(self, msg: Any) -> None:
        try:
            self.robot_did = json.loads(msg.data)['credentialSubject']['id']
        except (ValueError, KeyError, TypeError) as exc:
            self.get_logger().error(f'unreadable provenance attestation: {exc}')

    def _on_head(self, msg: Any) -> None:
        try:
            self.head = json.loads(msg.data)
        except ValueError:
            pass

    def _on_allowed(self, msg: Any) -> None:
        self._outcome(True, [], msg.data)

    def _on_denied(self, msg: Any) -> None:
        try:
            reasons = [str(r) for r in json.loads(msg.data).get('reasons', [])]
        except (ValueError, AttributeError):
            reasons = [msg.data]
        self._outcome(False, reasons, msg.data)

    def _outcome(self, allowed: bool, reasons: List[str], raw: str) -> None:
        if self._waiting_since is None or self._cases is None:
            self.unexpected.append(raw)
            return
        case = self._cases[self._index]
        result = judge(case, allowed, reasons)
        self.get_logger().info(
            f'case {case.name}: {"allowed" if allowed else "denied"} '
            f'{reasons} -> {"PASS" if result.passed else "FAIL " + result.detail}'
        )
        self.results.append(result)
        self._index += 1
        self._waiting_since = None

    # -- driving ---------------------------------------------------------

    def _ready(self) -> bool:
        return (
            self.robot_did is not None
            and self._publisher.get_subscription_count() > 0
            and self.count_publishers(self._allowed_topic) > 0
            and self.count_publishers(self._denial_topic) > 0
        )

    def _tick(self) -> None:
        if self.done:
            return
        now = time.monotonic()
        if self._cases is None:
            if not self._ready():
                self._ready_since = None
                return
            if self._ready_since is None:
                self._ready_since = now
            # Give discovery a moment to match every pair of endpoints.
            if now - self._ready_since < self._settle_seconds:
                return
            self._cases = build_cases(
                self._planner,
                str(self.robot_did),
                stranger=self._stranger,
                resource=self._resource,
                operator=self._operator,
                delegate=self._delegate,
                status_dir=self._status_dir,
            )
            self.get_logger().info(
                f'gate found (robot {self.robot_did}); sending {len(self._cases)} cases'
            )
        if self._waiting_since is not None:
            if now - self._waiting_since > self._case_timeout:
                case = self._cases[self._index]
                self.results.append(
                    CaseResult(case.name, False, None, [], 'no output from the gate')
                )
                self._index += 1
                self._waiting_since = None
            return
        if self._index >= len(self._cases):
            self.done = True
            return
        case = self._cases[self._index]
        if case.before_send is not None:
            try:
                case.before_send()
            except Exception as exc:  # noqa: BLE001 - report setup hook failure cleanly
                self.results.append(
                    CaseResult(case.name, False, None, [], f'before_send failed: {exc}')
                )
                self._index += 1
                return
        self._publisher.publish(String(data=case.payload))
        self._waiting_since = now

    def passed(self) -> bool:
        expected = len(self._cases) if self._cases is not None else -1
        return (
            self.done
            and len(self.results) == expected
            and all(r.passed for r in self.results)
            and not self.unexpected
        )

    def summary(self) -> Dict[str, Any]:
        return {
            'passed': self.passed(),
            'robotDid': self.robot_did,
            'provenanceReceived': self.robot_did is not None,
            'cases': [r.as_dict() for r in self.results],
            'unexpectedMessages': self.unexpected,
            'blackboxHead': self.head,
        }


def _keygen(path: str, operators_out: str = '', mldsa_keys_out: str = '') -> int:
    planner, did, record = new_planner()
    operator_signer, operator_did, operator = new_planner()
    delegate_signer, _, delegate = new_planner()
    record['operator'] = operator
    record['delegate'] = delegate
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(record, handle)
    if operators_out:
        with open(operators_out, 'w', encoding='utf-8') as handle:
            handle.write(trusted_planners_json(operator_did))
    if mldsa_keys_out:
        with open(mldsa_keys_out, 'w', encoding='utf-8') as handle:
            handle.write(mldsa_keys_json(planner, operator_signer, delegate_signer))
    print(trusted_planners_json(did))
    return 0


def _run(args: argparse.Namespace) -> int:
    if not ROS_AVAILABLE:
        print('rclpy is not importable: source a ROS 2 install first', file=sys.stderr)
        return 2
    keys = load_keys(args.planner)
    rclpy.init()
    node = GateSelfTest(
        keys['planner'],
        operator=keys.get('operator'),
        delegate=keys.get('delegate'),
        status_dir=args.status_dir,
        proposed_topic=args.proposed_topic,
        allowed_topic=args.allowed_topic,
        denial_topic=args.denial_topic,
        provenance_topic=args.provenance_topic,
        head_topic=args.head_topic,
        resource=args.resource,
        case_timeout=args.case_timeout,
    )
    deadline = time.monotonic() + args.timeout
    try:
        while not node.done and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.1)
        # Let the latched black-box head catch up with the last decision.
        settle = time.monotonic() + 1.0
        while time.monotonic() < settle:
            rclpy.spin_once(node, timeout_sec=0.1)
        summary = node.summary()
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    print(json.dumps(summary, indent=2))
    if not summary['provenanceReceived']:
        print('no provenance attestation seen: is the gate running?', file=sys.stderr)
    return 0 if summary['passed'] else 1


def main(argv: Optional[List[str]] = None) -> None:
    """Console entry point (``ros2 run vouch_ros2 vouch_gate_selftest``)."""
    parser = argparse.ArgumentParser(
        prog='vouch_gate_selftest', description=__doc__.split('\n')[1]
    )
    sub = parser.add_subparsers(dest='command', required=True)
    keygen = sub.add_parser('keygen', help='make a planner key and print the trust JSON')
    keygen.add_argument('path', help='where to write the keys (mode 0600)')
    keygen.add_argument(
        '--operators-out',
        default='',
        help='also write the trusted-operator JSON for the gate to this file',
    )
    keygen.add_argument(
        '--mldsa-keys-out',
        default='',
        help="also write the gate's request.mldsa_keys_json (every ML-DSA key) to this file",
    )
    run = sub.add_parser('run', help='send the cases to a running gate')
    run.add_argument('--planner', required=True, help='planner key file from keygen')
    run.add_argument('--proposed-topic', default='planner/proposed_action')
    run.add_argument('--allowed-topic', default='actuator/action')
    run.add_argument('--denial-topic', default='vouch/denials')
    run.add_argument('--provenance-topic', default='vouch/provenance')
    run.add_argument('--head-topic', default='vouch/blackbox_head')
    run.add_argument('--resource', default=DEFAULT_REQUEST_RESOURCE)
    run.add_argument('--timeout', type=float, default=60.0, help='overall seconds')
    run.add_argument('--case-timeout', type=float, default=10.0)
    run.add_argument(
        '--status-dir',
        default='',
        help="write the revoked-grant status list here (the gate's request.status_list_dir)",
    )
    # ros2 run appends --ros-args ...; leave those to rclpy.
    known = list(sys.argv[1:] if argv is None else argv)
    if '--ros-args' in known:
        end = known.index('--ros-args')
        known = known[:end]
    args = parser.parse_args(known)
    if args.command == 'keygen':
        sys.exit(_keygen(args.path, args.operators_out, args.mldsa_keys_out))
    sys.exit(_run(args))


__all__ = [
    'Case',
    'CaseResult',
    'GRANT_SCOPE',
    'GateSelfTest',
    'IN_SCOPE_ACTION',
    'build_cases',
    'build_grant_cases',
    'judge',
    'load_keys',
    'load_planner',
    'main',
    'mldsa_keys_json',
    'new_planner',
    'trusted_planners_json',
    'write_revoked_status_list',
    'write_status_list',
]


if __name__ == '__main__':
    main()
