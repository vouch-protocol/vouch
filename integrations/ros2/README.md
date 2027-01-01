# vouch_ros2: the Vouch Protocol action gate for ROS 2

`vouch_ros2` is a ROS 2 node that sits between a planner and a robot's
actuators. The planner proposes an action. The gate decides whether it may
move the robot. Only actions the gate allows reach the actuator topic.

It is the ROS 2 packaging of
[`examples/robotics_vla_accountability_loop.py`](../../examples/robotics_vla_accountability_loop.py).
For each proposed action, the gate does this, in order:

1. **Checks the request is signed.** Each proposed action arrives as a signed
   action request: a Vouch Protocol credential from a planner you trust, or
   from a planner holding a grant from an operator you trust. The gate refuses
   a request that was changed after signing, one signed by a key it does not
   trust, one that has expired or is valid for too long, one signed for a
   different robot, and one it has already seen.
2. **Checks the action is inside the robot's physical scope.** Force, speed,
   speed near people, allowed zones and shift hours, checked with
   `check_physical_action` against a `PhysicalCapabilityScope`.
3. **Records the decision.** Every decision, allowed or denied, goes into an
   encrypted, hash-linked black box. Anyone can check the chain was not
   edited. Only the key holder can read the entries.

On startup the gate also signs a `ModelProvenanceAttestation` (the planner
model, weights hash, safety policy and config in use) and publishes it on a
latched topic, so anything that joins later can see what is running.

```
  planner ──▶ /planner/proposed_action ──▶ ┌──────────────────┐ ──▶ /actuator/action ──▶ actuators
             (signed action requests)      │ vouch_action_gate│ ──▶ /vouch/denials
                                           │ request check    │ ──▶ /vouch/provenance   (latched)
                                           │ scope check      │ ──▶ /vouch/blackbox_head (latched)
                                           └──────────────────┘
                                                    │
                                                    ▼
                                            black box (JSONL)
```

## Tested on a real ROS 2 graph

Every change to this package runs through
[`.github/workflows/ros2.yml`](../../.github/workflows/ros2.yml). On Ubuntu, on
amd64 and arm64, in the official `ros:jazzy` and `ros:humble` containers, the
job:

1. builds the `vouch-protocol` wheel from the same commit and installs it;
2. runs `colcon build` and `colcon test` on this package (the test starts the
   gate and a test planner as two nodes and checks every decision);
3. starts the gate with `ros2 launch`, runs the self-test planner against it
   as a separate process, and checks the output topics: the valid request is
   allowed, and the tampered, out-of-grant, expired, replayed and
   untrusted-planner requests are each denied for their own reason. Then a
   planner the gate does not list drives under an operator's grant: allowed
   inside the grant, and denied outside it, and when the grant widens the
   robot, lasts too long, has expired, is revoked, or comes from an operator
   the gate does not list;
4. reads the black-box log the gate wrote and checks its hash chain.

On Windows, a job for each distribution builds the package and runs
`colcon test` and the gate logic tests against the official release archive.

## Which ROS 2

ROS 2 **Jazzy** (Ubuntu 24.04, Windows) and **Humble** (Ubuntu 22.04,
Windows), all covered by the CI jobs above. The package is pure `ament_python` and depends only on
`rclpy`, `std_msgs`, `launch`, `launch_ros` and `ament_index_python`, so it
needs no message generation.

## Install from source with rosdep

The gate needs the `vouch-protocol` Python package in the same Python that ROS
uses. rosdep does not install it, so install it with pip:

```bash
source /opt/ros/jazzy/setup.bash    # or humble
# Ubuntu 24.04 needs --break-system-packages for a system-wide pip install.
# Leave that flag out on Ubuntu 22.04.
python3 -m pip install --break-system-packages vouch-protocol
```

Then get the source, install the ROS dependencies and build:

```bash
git clone https://github.com/vouch-protocol/vouch.git ~/vouch
mkdir -p ~/robot_ws/src
cp -r ~/vouch/integrations/ros2 ~/robot_ws/src/vouch_ros2
cd ~/robot_ws
sudo rosdep init    # only once on a new machine
rosdep update
rosdep install --from-paths src --ignore-src -y
colcon build --packages-select vouch_ros2
source install/setup.bash
```

## Try it in two terminals

The package ships the self-test planner the CI job uses. It is the quickest
way to see the gate work.

```bash
# Terminal 1: make the test keys, then start the gate trusting them.
ros2 run vouch_ros2 vouch_gate_selftest keygen /tmp/planner.json \
    --operators-out /tmp/operators.json --mldsa-keys-out /tmp/mldsa.json > /tmp/trusted.json
mkdir -p /tmp/status-lists
ros2 launch vouch_ros2 vouch_action_gate.launch.py \
    trusted_planners_json:="$(cat /tmp/trusted.json)" \
    trusted_operators_json:="$(cat /tmp/operators.json)" \
    mldsa_keys_json:="$(cat /tmp/mldsa.json)" \
    status_list_dir:=/tmp/status-lists

# Terminal 2: send the test requests and see what the gate did.
ros2 run vouch_ros2 vouch_gate_selftest run --planner /tmp/planner.json \
    --status-dir /tmp/status-lists
```

The second command sends fifteen requests (including a live mid-session grant
revocation on one running publisher), prints one line per request and a JSON
summary, and exits 0 when every request came out as expected.

## Signing requests from your planner

A request is a Vouch Protocol credential. Its intent says `actuate`, names the
robot's DID as the target and the gate's resource, and carries the physical
action under `physicalAction`. Publish its JSON as a `std_msgs/msg/String` on
the proposed-action topic.

In Python, `sign_action_request` builds one:

```python
import json
from vouch import Signer, generate_identity
from vouch_ros2 import sign_action_request

planner_id = generate_identity()          # a did:key; save it, do not regenerate
planner = Signer.from_keypair(planner_id)  # both keys: Ed25519 and ML-DSA

request = sign_action_request(
    planner,
    robot_did="did:web:robot-7.example.com",   # the gate's identity.did
    action={"actionId": "a-17", "task": "pick up the cup", "forceN": 20.0,
            "speedMps": 0.3, "nearHumans": True, "zone": "cell-3"},
    valid_seconds=30,
)
publisher.publish(String(data=json.dumps(request)))
```

The robot's DID is the gate's `identity.did`. If you leave the gate's identity
empty for a bench run, it makes a new DID each start; read it from the
`credentialSubject.id` of the attestation on `/vouch/provenance`.

Each action field has one name, in `camelCase`: `actionId`, `task`, `forceN`,
`speedMps`, `nearHumans`, `zone` and `timeHm`. A field sent under its old
`snake_case` name is refused with the name to use, for example
`speed_mps was renamed: use speedMps`. So is an empty string, a number that is
not finite (NaN, infinity) or a `nearHumans` that is not `true` or `false`.

A field is optional only when no scope limits it. If the robot's scope or a
grant sets a cap or a list, the action must say the value it limits: no
`forceN` under a force cap, no `speedMps` under a speed cap, no
`nearHumans` under a near-humans speed cap, or no `zone` under a zone list
is refused with `field_missing: <field>` (for example
`field_missing: speed_mps`). An action that says nothing about
its speed is not slow enough, it is unchecked.

`timeHm` comes from the robot's own clock (`stamp_time_from_clock`, on by
default). A signed request never chooses the time its shift window is
checked at; a `timeHm` it carries is ignored.


```json
{
  "actionId": "a-17",
  "task": "pick up the cup",
  "forceN": 20.0,
  "speedMps": 0.3,
  "nearHumans": true,
  "zone": "cell-3",
  "timeHm": "09:30"
}
```

To tell the gate which planners to trust, set `request.trusted_planners_json`
to a JSON object that maps each planner DID to its public key (a Multikey or a
public JWK). A `did:key` carries its own key, so its value can be empty:

```json
{"did:key:z6Mk...": "", "did:web:planner.example.com": "z6Mk..."}
```

The gate refuses to start while it requires signatures and trusts no planner
and no operator. For an unsigned bench run you can set
`request.require_signature` to `false`.
The gate then accepts the bare action JSON above and logs a warning, because
any node on the ROS graph could then move the robot.

## Letting a planner in through an operator's grant

Listing every planner on every robot does not scale. A fleet owner or site
supervisor (an operator) can instead give a planner a grant, and the robot
only has to trust the operator.

It works like a signed work order. The operator signs a grant that says
"this planner may drive this robot, at most this fast, in these zones, until
this time". The planner signs each request under that grant. The gate checks
the grant chain with the same Vouch Protocol code every SDK uses: it starts at
the operator, checks every grant's signature and that each one names the next
signer, and refuses any step that asks for more than the step above it. Only
then does it look at the planner's own signature.

```python
from vouch_ros2 import sign_action_request, sign_operator_grant

grant = sign_operator_grant(
    operator,                                   # the operator's Signer
    planner_did=planner.get_did(),
    robot_did="did:web:robot-7.example.com",
    physical_scope={"maxSpeedMps": 1.0, "allowedZones": ["cell-3"]},
    allowed_tasks=["pick up the cup", "hand cup to operator"],
    valid_seconds=8 * 3600,
)
# hand the grant to the planner; it signs each request under it
request = sign_action_request(planner, robot_did="did:web:robot-7.example.com",
                              action={"task": "pick up the cup", "forceN": 20.0,
                                      "speedMps": 0.3, "nearHumans": True,
                                      "zone": "cell-3"},
                              parent_credential=grant)
```

On the robot, list the operator in `request.trusted_operators_json` (same
format as the planner list). The planner does not need to be listed.

The rules the gate adds on top of the chain check:

- **A grant can only narrow the robot.** `physicalScope` (same shape as the
  robot's scope) and `allowedTasks` in a grant may only tighten what is above
  them: first the robot's own scope, then each earlier grant in the chain. A
  grant that asks for more is refused. The action must then fit the robot's
  scope and every grant's scope.
- **Grants are short.** A grant valid for longer than
  `request.max_grant_valid_seconds` (one day by default) is refused. Raise it
  only if you mean it. The lifetime, the expiry and the robot a grant names
  are read from the grant the operator signed, never from the copy of its
  fields the planner sends alongside it.
- **Revoked grants are refused when the robot can see the list.** A grant that
  carries a `credentialStatus` is checked against its status list. A list
  carries both signatures, Ed25519 and ML-DSA, and the gate checks the ML-DSA
  one with the operator's key in `request.mldsa_keys_json`. The gate
  looks in `request.status_list_dir` first (synced copies, one file per list,
  named by the SHA-256 of its URL), then fetches over HTTPS when
  `request.fetch_status_lists` is true. Because synced files are read on each
  request, revoking a grant in `request.status_list_dir` denies the next
  message on an existing live publisher without restarting either node. By
  default, a robot that cannot reach the list goes on and relies on the
  grant's short lifetime; set `request.fail_closed_on_unreachable_status` to
  `true` to refuse with `grant_status_unreachable` instead. The black box
  records which outcome occurred.

Each grant failure has one fixed reason on the denial topic:

| Reason | What happened |
| --- | --- |
| `grant_operator_not_trusted` | The chain does not start at a listed operator. |
| `grant_chain_malformed` | The chain or one of its grants cannot be read. |
| `grant_lifetime_too_long` | A grant is valid for longer than `request.max_grant_valid_seconds`. |
| `grant_expired` | A grant in the chain has run out. |
| `grant_not_for_this_robot` | A grant names a different robot. |
| `grant_chain_invalid` | The chain check failed: a bad signature, a broken link, or a step wider than the one above it. |
| `grant_scope_malformed` | A grant's `physicalScope` or `allowedTasks` cannot be read. |
| `grant_widens_scope` | A grant asks for more than the robot or an earlier grant allows. |
| `grant_revoked` | The grant's status list says it is revoked or suspended. |
| `grant_status_invalid` | The status list was found but is not signed by the grant's issuer or cannot be read. |
| `grant_status_unreachable` | The grant's status list could not be reached while `request.fail_closed_on_unreachable_status` is true. |
| `outside_grant` | The action fits the robot but not a grant; the next reasons say which limit. |

## What comes out

An **allowed** action goes out on `allowed_action_topic`: the action as the
gate checked it, plus its black-box entry hash, the planner DID and the
request id (and the operator DID, for a request under a grant).

The top level holds only what the gate checked or set: `actionId`, `task`,
`forceN`, `speedMps`, `nearHumans`, `zone` and `timeHm` (from the robot's
clock), each once, in `camelCase`, with the value the gate checked, plus the
`vouch*` keys the gate adds. Every other key the planner sent goes, unchanged,
under one `extra` object. A key the planner sends that starts with `vouch`, in
any case, is dropped: only the gate sets those.

**Actuators must read limits only from the top-level `camelCase` fields.**
Anything under `extra` was not checked. A planner can put `SPEEDMPS`,
`speed`, `limits.speedMps` or a look-alike spelling there, and the gate does
not read any of it.

```json
{
  "task": "pick up the cup",
  "speedMps": 0.3,
  "nearHumans": true,
  "zone": "cell-3",
  "timeHm": "09:30",
  "extra": { "gripper": "soft" },
  "vouchEntryHash": "u3Qy...",
  "vouchPlanner": "did:key:z6Mk...",
  "vouchRequestId": "urn:uuid:..."
}
```

A **denied** action goes out on `denial_topic` and reaches no actuator:

```json
{
  "actionId": "a-19",
  "task": "sprint to the dock",
  "zone": "cell-3",
  "speedMps": 2.5,
  "nearHumans": true,
  "reasons": ["near_humans speed_exceeded: 2.5 m/s > 0.5 m/s"],
  "vouchEntryHash": "uJk2...",
  "requestId": "urn:uuid:..."
}
```

A request that fails the signature checks is denied the same way, with
reasons such as `request refused: the signature does not verify`,
`request refused: the credential expired`,
`request refused: this credential was already used`, or
`planner not trusted: did:key:...`.

The gate remembers each request it accepted in a small file, so a restart
does not let a captured request in again. The file is
`request.replay_store_path`, or `<blackbox.log_path>.replay`, or for a robot
with a fixed `identity.did`, `$ROS_HOME/vouch_ros2/replay-<hash>.jsonl`
(`~/.ros` when `ROS_HOME` is unset). A robot with a throwaway identity gets a
new DID each start, so old requests no longer name it; its gate also refuses
any request signed before it started (`request_predates_gate_start`).

The file never grows past what is live: expired entries are dropped as new
requests come in, the file is rewritten once most of its lines are dead, and
past one million live requests the gate refuses new ones rather than forget
one. Only one gate can use a store at a time (it holds a lock on
`<file>.lock`), and a store path that is a symbolic link is refused.

Only the user the gate runs as can change the store and its lock. On Linux
they are created with mode `0600`. On Windows they get an access list for that
user alone, and a store or lock file that other users or groups can change is
refused; the message gives the `icacls` command that makes it owner-only.

The gate also checks the store's folder, the way `ssh` checks `~/.ssh`. On
Linux the folder must belong to the gate's user or root, and group and others
must not be able to write to it, unless it has the sticky bit (like `/tmp`).
On Windows only the gate's user, SYSTEM and Administrators may add or delete
files in it. A refused start says how to fix the folder (`chmod 700 <dir>`, or
an `icacls` command). A folder the gate creates is for its user alone.

A gate on a busy or hostile graph keeps a steady cost per message. It keeps
running counts and only the newest `blackbox.memory_entries` entries in
memory, with the full log on disk at `blackbox.log_path`. Denials of messages
no trusted planner or operator signed are recorded one by one up to
`request.max_unauthenticated_denials_per_second`; past that each is still
denied and counted, and the black box records how many in one
`denials_suppressed` entry. Text a message carries (a task, a request id, an
issuer) reaches the log and the black box only as plain printable text of
bounded length; anything else is shown as `<unprintable sha256:...>`. The
claimed operator of a refused request, and the task, action id and zone of
any request no trusted signer vouched for, are recorded the same way. When the
gate stops, denials still counted but not yet written go in as one
`denials_suppressed` entry.

`blackbox.log_path` holds one chain across restarts: a new run continues from
the last entry on disk (taking the next sequence number and linking to its
hash) and starts with its own `provenance_recorded` entry. A last line cut off
by a crash is removed at start; any other unreadable last line stops the gate.
Check the whole file, of any size, in constant memory:

```python
from vouch_ros2.core import verify_blackbox_file

ok, problem, entries, head = verify_blackbox_file("/var/log/robot/blackbox.jsonl")
```

A message the gate cannot read is denied too: the gate never moves the robot
on a message it could not understand.

## Parameters

| Parameter | Default | Meaning |
| --- | --- | --- |
| `proposed_action_topic` | `planner/proposed_action` | Where the planner's signed requests arrive. |
| `allowed_action_topic` | `actuator/action` | Where allowed actions go. |
| `denial_topic` | `vouch/denials` | Where deny reasons go. |
| `provenance_topic` | `vouch/provenance` | Latched startup attestation. |
| `blackbox_head_topic` | `vouch/blackbox_head` | Latched chain head and allow/deny counts. |
| `queue_depth` | `10` | Pub/sub queue depth. |
| `scope.max_force_n` | `80.0` | Force cap, newtons. Negative means no cap. |
| `scope.max_speed_mps` | `1.5` | Speed cap, m/s. Negative means no cap. |
| `scope.max_speed_near_humans_mps` | `0.5` | Lower speed cap when `near_humans` is true. |
| `scope.allowed_zones` | `['cell-3']` | Zones the robot may act in. |
| `scope.shift_windows_json` | `""` | JSON `[{"start":"HH:MM","end":"HH:MM"}]`. |
| `request.require_signature` | `true` | Accept only signed requests from trusted planners. |
| `request.trusted_planners_json` | `""` | JSON `{"<planner DID>": "<public key>"}`. |
| `request.resource` | `ros2:actuator/action` | The resource a request must name. |
| `request.max_valid_seconds` | `60` | Longest validity window a request may have, at most 43200 (12 hours), so every accepted request is accepted once. |
| `request.clock_skew_seconds` | `30` | Clock difference allowed when checking windows. |
| `request.trusted_operators_json` | `""` | JSON `{"<operator DID>": "<public key>"}`: operators whose grants let planners in. |
| `request.mldsa_keys_json` | `""` | JSON `{"<DID>": "<ML-DSA public key>"}` for every planner, operator and planner under a grant. Requests and grants carry two signatures, Ed25519 and ML-DSA, and a did:key names only its Ed25519 key, so the gate checks the second one with the key given here. `vouch whoami --mldsa-key` prints it. Listing a key trusts nobody new. |
| `request.max_grant_valid_seconds` | `86400` | Longest validity window a grant may have. |
| `request.status_list_dir` | `""` | Synced copies of status lists, read before the network. |
| `request.fetch_status_lists` | `true` | Fetch a status list over HTTPS when no copy is on disk. |
| `request.fail_closed_on_unreachable_status` | `false` | Refuse a revocable grant with `grant_status_unreachable` when its status list cannot be reached. |
| `request.max_unauthenticated_denials_per_second` | `50.0` | Denials of requests no trusted signer signed, recorded one by one per second (bursts of twice that); past it they are counted in one `denials_suppressed` entry. |
| `request.replay_store_path` | `""` | File that remembers accepted requests across restarts (see above for the default). |
| `identity.did` | `""` | The robot's DID. |
| `identity.private_key_jwk` | `""` | The robot's Vouch Protocol key file, as text, with both of its keys (Ed25519 and ML-DSA): the robot signs its attestation with two signatures. `vouch keys convert --from-keystore <DID> --out robot.key` writes one. |
| `identity.private_key_file` | `""` | A file holding that key file instead (keep it `0600`). |
| `blackbox.key_hex` | `""` | 32-byte AES-256 key, as 64 hex characters. |
| `blackbox.key_file` | `""` | A file holding that hex key instead. |
| `blackbox.log_path` | `""` | Append each black-box entry here as JSONL. |
| `blackbox.memory_entries` | `1000` | Black-box entries and decisions kept in memory; the full log is at `blackbox.log_path`. |
| `model.name` | `unnamed-planner` | The planner model being gated. |
| `model.version` | `""` | Model version. |
| `model.weights_hash` | `""` | Multibase SHA-256 of the weights. |
| `model.weights_file` | `""` | Hash this file instead of giving the digest. |
| `model.safety_policy` | `""` | Active safety policy id or hash. |
| `model.config_json` | `{}` | Runtime config; its hash goes in the attestation. |
| `stamp_time_from_clock` | `true` | Stamp every action with the robot's wall clock (UTC, never the ROS clock, which `use_sim_time` hands to `/clock`); a signed request never picks its own time. The node refuses to start with shift windows and this off. |

The scope must limit at least one thing. A gate with an empty scope would
allow everything, so the node refuses to start instead.

Leaving `identity.*`, `blackbox.*` or `model.weights_*` empty is fine for a
bench run. The node makes throwaway keys and logs a warning for each, but
nothing signed with a throwaway key can be checked after the process exits.
Set them for anything real.

[`config/gate_params.yaml`](config/gate_params.yaml) shows every parameter
with comments.

## Running it

With a parameter file:

```bash
ros2 launch vouch_ros2 vouch_action_gate.launch.py params_file:=my_gate.yaml
```

Or with launch arguments on top of the file. Each argument is the parameter
name with the dots turned into underscores (`scope.max_speed_mps` becomes
`max_speed_mps`, `request.trusted_planners_json` becomes
`trusted_planners_json`). An argument you leave out keeps the value from the
file.

Keys are never launch arguments: launch writes its overrides to a parameter
file and arguments show up in process listings. Pass a path to a file you
keep `0600` instead (`robot_private_key_file:=`, `blackbox_key_file:=`), or
put the key in your own `params_file`. Launch refuses `robot_private_key_jwk`
and `blackbox_key_hex`, and deletes its overrides file when it shuts down.

```bash
ros2 launch vouch_ros2 vouch_action_gate.launch.py \
    trusted_planners_json:='{"did:key:z6Mk...": ""}' \
    allowed_zones:="['cell-3', 'cell-4']" \
    model_name:="Gemini Robotics ER 2" \
    blackbox_log_path:=/var/log/robot/blackbox.jsonl
```

Without launch:

```bash
ros2 run vouch_ros2 vouch_action_gate --ros-args --params-file my_gate.yaml
```

## From Gemini Robotics-ER 2 to a ROS 2 action

[`examples/gemini_er2_bridge.py`](examples/gemini_er2_bridge.py) is a small
bridge for a robot whose planner is Gemini Robotics-ER 2 (new in
5.0.0). Each function call the model asks for is checked by Vouch Protocol
first: the tool must be in the robot's signed grant, the point inside its
signed work area, and the force and speed inside its signed limits. A `grip`
also waits for a person's signed approval. Only an allowed call is sent on, as
a `nav2_msgs/action/NavigateToPose` or `control_msgs/action/GripperCommand`
goal. A refused call sends no goal, and its plain-words refusal goes back to
the model. See [the integration guide](../../docs/integrations/gemini-robotics.md).

When ER 2 hands a step to the robot's own controller in plain words
(`run_instruction`), the check happens on both sides. The bridge checks the
call and publishes the instruction with a signed order on `vouch/instruction`.
The controller then asks to move by publishing each motor command on
`vouch/motor_command_request`. The bridge checks it against the order with
`check_motor_command` (inside the work area, within the force and speed
limits) and passes it on to `vouch/motor_command` only when it fits. Send
`{"supersede": true}` on stdin when the app gives ER 2 new text or speech, or
reconnects: a call still waiting for approval is then dropped.

Because `grip` needs a person's approval, the signed order also limits a
hand-off step to what `navigate` may do: no force, and at most `navigate`'s
speed. So a grip asked for through `run_instruction` is refused. Each motor
command must carry `force_n` and `speed_mps`, and a command that leaves one out
is dropped. Issue the bridge's grant with `needs_approval=["grip"]`, so the
operator's signed grant itself says that a grip needs a person.

The bridge knows where the robot is from its live pose: `amcl_pose`
(`geometry_msgs/PoseWithCovarianceStamped`) in the `map` frame by default, set
by `poseTopic`, `poseType` and `poseFrame` in the config. A pose counts by its
own time stamp, so one that arrives late counts as old, and a pose in another
frame is dropped. Until a fresh pose arrives, and whenever the last one is
older than `maxPoseAgeSeconds` (0.5 by default), every call that moves the
robot is refused.

Emergency stops arrive on `vouch/emergency_stop` and signed status lists on
`vouch/status_list`. A stop from one of the `stopAuthorities` in the config
halts every call and every motor command, including the commands of an order
that was signed before the stop. A revoked grant halts them too, and so does a
revocable grant whose status list has not arrived yet.

A signed message from another robot comes in as a `{"peerMessage": ...}` line
on stdin. Its text is printed only when it is from a robot in `peers`, is
addressed to this robot, is fresh and was not read before. The messages already
read are kept in a file (`peerReplayStore` in the config, a `FileReplayStore`),
so a message sent again after the bridge restarts is still dropped.

Vouch Protocol is the permission and record layer. It is not collision
avoidance and not a safety-rated controller, so keep the robot's own
emergency stop and safety controller in place.

## Generic ROS 2 examples

Two smaller model-agnostic examples live alongside the bridge in `examples/`:

- [`examples/cmd_vel_twist_gate.py`](examples/cmd_vel_twist_gate.py): gates
  `geometry_msgs/msg/Twist` velocity commands on `/cmd_vel` against a signed
  grant's work area, `maxSpeedMps`, `maxSpeedNearHumansMps`, angular rate cap,
  emergency stops, and status list revocation, writing every decision to a
  hash-chained trail. It reads the robot's pose (`nav_msgs/Odometry` on `odom`
  by default, set by `poseTopic`, `poseType` and `poseFrame`) and refuses
  every command until a pose arrives, and while the last one is older than
  `maxPoseAgeSeconds` (0.5 by default) by its own time stamp.
- [`examples/signed_peer_topic.py`](examples/signed_peer_topic.py): signs and
  verifies ROS 2 topic messages (`std_msgs/msg/String`) by publisher
  cryptographic key rather than ROS node name, with persistent replay
  protection via `FileReplayStore` (by default a file under
  `$ROS_HOME/vouch_ros2/`, or `~/.ros/vouch_ros2/`).

## Checking a black box afterwards

`blackbox.log_path` is JSONL, one entry per line. The chain can be checked
without the encryption key:

```python
import json
from vouch.profiles.robotics import open_entry, verify_blackbox_chain

entries = [json.loads(line) for line in open("blackbox.jsonl")]
print(verify_blackbox_chain(entries))          # (True, None) unless edited

key = bytes.fromhex(open("blackbox.key").read().strip())
for entry in entries:
    print(entry["event"], open_entry(entry, key))
```

## Tests

There are three layers:

- **No ROS needed.** All the decisions live in `vouch_ros2/core.py` and
  `vouch_ros2/params.py`, plain Python. `vouch_ros2/node.py` only moves
  messages in and out. From the repository root:

  ```bash
  python -m pytest tests/test_ros2_action_gate.py -v
  ```

  These cover signed requests (valid, tampered, untrusted, expired, replayed,
  too long, wrong robot, wrong resource), operator grants (valid, narrowed,
  widened, sub-grant widened, too long, expired, forged, tampered, revoked,
  unreachable list, list signed by someone else, unlisted operator), the
  scope checks, the attestation, the black box, the parameters, the launch
  file and the package files.
- **`colcon test`** runs [`test/test_gate_graph.py`](test/test_gate_graph.py):
  the gate and the self-test planner as two nodes on a real graph. It also
  runs the replay store tests and the ament copyright, flake8 and pep257
  checks.
- **The CI job** also starts the gate with `ros2 launch` and drives it from a
  separate process, as described at the top.

## Using the core without ROS

Nothing in `vouch_ros2.core` needs ROS, so the same gate can sit in front of
any control stack:

```python
from vouch_ros2 import core_from_params, defaults

params = defaults()
params["request.trusted_planners_json"] = '{"did:key:z6Mk...": ""}'
gate, info = core_from_params(params)

decision = gate.evaluate(signed_request_json)
if decision.allowed:
    actuate(decision.actuator_payload())
else:
    print(decision.denial_payload()["reasons"])
```

## Versions and deprecation

The package uses semantic versioning (MAJOR.MINOR.PATCH). A patch release holds
fixes and documentation, a minor release adds something new, and a major
release holds breaking changes.

A change is breaking when you have to change your own code, configuration or
files to keep working: for example a renamed parameter, launch argument or
topic, a changed message field or denial reason, or a black box or replay store
the new version cannot read.

Something that is going away keeps working for at least one minor release, with
a warning in the log and a changelog line that says what to use instead. It is
removed only in a major release, unless a security fix cannot wait.

## Quality

This package claims **Quality Level 3** under REP-2004. See the
[quality declaration](QUALITY_DECLARATION.md).

## License

Apache-2.0, the same as the rest of the Vouch Protocol repository.
