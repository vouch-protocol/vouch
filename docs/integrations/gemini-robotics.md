# Gemini Robotics-ER 2 with Vouch Protocol

New in the next release.

Gemini Robotics-ER 2 is Google's model for robot planning. It looks at a scene, plans a task, and asks for your robot's tools through Gemini API function calling: plain calls, or the Live API's streaming tool calls.

Vouch Protocol sits between that function call and the robot's hardware. Before a tool runs, it checks the call against the robot's signed grant:

1. **Stop and heartbeat.** No emergency stop from a trusted authority is out for this robot or its fleet. When you give the robot's heartbeat, it must be fresh.
2. **The tool.** The tool must be one the grant names, and the grant must be signed by an operator the robot trusts, still be in force, and not be revoked.
3. **The place and the limits.** The point the call moves to (or the robot's own position, for a tool with no point) must be inside the signed work area. The force, speed, zone and time of day must fit the signed limits. When nobody says whether a person is near, or the reading fails, the slower near-people speed applies. These checks use places in meters, never image pixels.
4. **The call rate.** When the grant sets a rate, such as 30 calls a minute, the robot's calls are counted against it. The Vouch Protocol core does the counting, so every SDK gives the same answer.
5. **A person, for risky steps.** A tool marked `needs_approval` waits for a person's signed approval of this exact call. No approval in time means no move.

A call that had to wait (for a person, or for the same call still running) is checked again right before the robot moves. So an emergency stop, a revocation, an ended grant or a person who came near while it waited still refuses it.

A refused call never reaches the hardware. The model gets the reason as the function response, in plain words, so it can plan another step:

```
Vouch Protocol refused move_arm: the point is outside the robot's allowed work area. The robot did not move, so plan another step.
```

Every decision (allowed, approved, already done, refused) goes into a hash-chained audit trail, and the robot signs the whole record at the end.

## What Vouch Protocol is here, and what it is not

Vouch Protocol is the permission and record layer: who may make the robot do what, checked before every call, with a signed record of each decision.

It is not collision avoidance, and it is not a safety-rated controller. Google's model card says not to use the robotics models for safety-critical work, and Google's safety report says to use them alongside deterministic, low-level safety guardrails. Keep the robot's own emergency stop, speed and force limits, barriers and safety controller in place. Vouch Protocol adds a signed permission check in front of them.

## Model ids and settings

- `gemini-robotics-er-2-preview` for plain calls.
- `gemini-robotics-er-2-streaming-preview` for the Live API.

Set thinking with `thinking_level` (MINIMAL, LOW, MEDIUM or HIGH). MEDIUM is a good balance of speed and care. `thinking_budget` is the older setting and should not be used for new code.

## Python

```
pip install "vouch-protocol[gemini-robotics]"
```

The operator issues the robot's grant once. It holds two signed credentials for the robot's DID: the tools it may call (with the call rate, when given), and its work area with its limits.

```python
from vouch.integrations.gemini_robotics import guard_robot_tools, issue_robot_grant, robot_tool

grant = issue_robot_grant(
    operator,                      # the operator's identity
    robot=robot_did,
    tools=["move_arm", "grip", "release"],
    area={"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 0.6]},
    limits={"maxForceN": 20, "maxSpeedMps": 0.5},
    rate={"limit": 30, "window": "PT1M"},   # at most 30 calls a minute
    valid_seconds=8 * 3600,
)
```

On the robot, wrap its tools once. Their names, arguments and docstrings stay the same, so ER 2 sees the same function declarations.

```python
@robot_tool(force=0)                       # a move pushes on nothing
def move_arm(x: float, y: float, z: float, speed_mps: float) -> str:
    """Move the gripper to (x, y, z) in meters."""

@robot_tool(speed=0, needs_approval=True)  # a person approves each grip
def grip(force_n: float) -> str:
    """Close the gripper with force_n newtons."""

robot_tools = guard_robot_tools(
    [move_arm, grip],
    robot=robot_signer,                       # the robot's own identity
    grant=grant,
    trust={operator_did: operator_pin},      # operators whose grants it accepts
    where=read_gripper_position,             # for tools that name no point
    near_humans=people_sensor,               # True, False or None
    approve=ask_the_shift_lead,              # returns signed approvals
    approvers={lead_did: lead_pin},
    trail="robot-audit.jsonl",
)
```

Grants, approvals and orders carry two signatures, Ed25519 and ML-DSA, and the guard checks both. So each key in `trust`, `approvers`, `peers` and `stop_authorities` is a pin with both public keys, the same way a policy's `trust.keys` pins them:

```python
operator_pin = {
    "ed25519": operator.signer.get_public_key_multikey(),
    "mldsa": operator.signer.public_key_mldsa_multikey(),
}
```

A grant from an operator pinned by the Ed25519 key alone is refused, and so is a grant with its ML-DSA signature cut. The robot's own ML-DSA key comes from its Signer. A new `AgentIdentity()` holds both keys from the start.

To run a robot with Ed25519 alone, pass `post_quantum=False` to `guard_robot_tools`, `check_motor_command` and `issue_robot_grant` (`postQuantum: false` in TypeScript). The guard logs a warning when you do. The robot then signs with its Ed25519 key alone, and an operator pinned by the Ed25519 key alone is accepted. A pin that names an ML-DSA key still needs that signature, so a dropped signature is never missed.

The arguments a tool reads are found by name: `x`, `y`, `z` for the point, `force_n`, `speed_mps` and `zone`. Use `@robot_tool(...)` to name others, or to give a fixed value. A value the limits need and the tool does not give is refused, never treated as "no limit".

A tool that passes values straight to the robot, such as drive velocities, is checked on those values. For a velocity, name its parts and the size of the vector is checked against the speed limit:

```python
@robot_tool(force=0, speed=("vx", "vy"))
def drive(vx: float, vy: float) -> str:
    """Drive the base at (vx, vy) meters per second."""
```

Plain calls with automatic function calling:

```python
config = types.GenerateContentConfig(
    tools=robot_tools.tools,
    thinking_config=types.ThinkingConfig(thinking_level="MEDIUM"),
)
client.models.generate_content(model="gemini-robotics-er-2-preview", contents=task, config=config)
```

Or answer the calls yourself (`robot_tools.declarations()` gives the function declarations):

```python
for call in reply.function_calls:
    [response] = robot_tools.respond(call)
```

Live API:

```python
async for message in session.receive():
    if message.tool_call:
        responses = await robot_tools.respond_async(message.tool_call)
        await session.send_tool_response(function_responses=responses)
```

`respond` checks each call in the message in order and gives one `FunctionResponse` per call, with the same `id`.

In a Live session, the tool list you declare is the only allow-list: `tool_config` and `allowed_function_names` have no effect there. The guard refuses any tool name it was not given.

### New speech, reconnects and calls sent again

In a Live session, new text or speech replaces any tool call still waiting, and ER 2 sends no cancel message for it. A reconnect (the connection closes after about nine minutes) drops a waiting call too. So tell the guard:

```python
robot_tools.supersede()                      # whenever you send new text or speech, and after a reconnect
await session.send_realtime_input(text=what_the_person_said)
```

A call still waiting, for example for a person's approval, is then refused, and an approval that arrives later does not move the robot. Camera frames alone do not replace a call, so do not call `supersede()` for those. A `tool_call_cancellation` message, when one does come, is handled by `respond` for the calls it names. A call already running on the hardware is not stopped by `supersede()`: use the robot's own stop for that.

After a replaced call, the model may ask for the same thing again with a new id. With `repeat_window_seconds=`, the same tool with the same arguments (and, for image points, the same place in the room), sent again right after it ran, does not move the robot twice. The answer says so, so the model knows the robot did not act again: `{"output": {"repeat": "already done at <time> for call <id>; not run again", "firstResult": ...}}`. If the first run is still going, the second waits for it. The record shows it as `already_done`.

```python
robot_tools = guard_robot_tools(tools, ..., repeat_window_seconds=30)
```

### Image points need a resolver

ER 2 gives points as `[y, x]` on a 0 to 1000 grid over the image, not as places in the room. Boxes come in two shapes in Google's material: `{"label", "y", "x", "y2", "x2"}` and `box_2d: [ymin, xmin, ymax, xmax]`, both on the same 0 to 1000 grid, so a resolver should accept either. Turning a pixel into a place needs your camera and depth data, so you give a resolver. Mark the tool with `image_points=True`:

```python
@robot_tool(image_points=True, force=0, speed=0.1)
def pick_at(point: list, label: str) -> str:
    """Pick the object at the image point [y, x] (0 to 1000)."""

def pixel_to_room(tool, args):
    y, x = args["point"]
    return {"point": camera.to_robot_frame(x, y, depth_at(x, y))}   # meters

robot_tools = guard_robot_tools([pick_at, ...], ..., resolve=pixel_to_room)
```

The resolver returns `{"point": [x, y, z]}` in meters, plus `forceN` or `speedMps` when it knows them. The area, force and speed checks run on what the resolver returns, never on the pixels. A tool with image points and no resolver is refused. So is a resolver that raises, or returns anything other than three finite numbers (NaN included). The resolver gets a copy of the arguments, so it cannot change what the tool gets. Its answer is kept in the record.

### Hand-off tools: two layers

ER 2 often hands a step to the robot's own controller (a vision-language-action model) in plain words, for example `run_instruction(instruction: str)`. There is no point to check in that call, so the check happens twice:

1. **On the model side**, the guard checks the call like any other (the tool is granted, the grant holds, stops, approvals, the record) and signs it together with the robot's work area and limits. Inside the tool, `current_robot_order()` gives that signed order. Hand it to the controller with the instruction.
2. **On the robot side**, the controller checks every motor command it makes against the order before the motors move:

```python
from vouch.integrations.gemini_robotics import check_motor_command, current_robot_order

@robot_tool(instruction="instruction")
def run_instruction(instruction: str) -> str:
    """Hand one plain-language step to the robot's controller."""
    controller.start(instruction, current_robot_order())

# in the controller, for every motor command. robot_key is the robot's pin
# (both public keys) from the controller's own configuration.
check = check_motor_command(order, robot=robot_did, robot_key=robot_pin,
                            trust={operator_did: operator_pin},
                            point=[x, y, z], force_n=force, speed_mps=speed, near_humans=people_near,
                            stops=read_stops, stop_authorities={safety_did: safety_pin},
                            status_lists=fetch_status_list)
if check.ok:
    motors.send(command)
```

The order holds for five minutes. A changed order, one for another robot, one past its time, or one under an untrusted grant is refused, and so is a command outside the area or past the limits. The controller reads the same stops and status lists as the guard. A stop halts the motor commands of an order that was signed before it, and so does a revoked grant or work area. Stops that cannot be read count as a stop, and a revocable grant with no status list, or one that cannot be read, is refused. `integrations/ros2/examples/gemini_er2_bridge.py` puts this check in front of a ROS 2 motor command topic.

### Emergency stops, revocation and heartbeat

```python
robot_tools = guard_robot_tools(
    tools, ...,
    stops=read_stops,                        # returns the emergency stops seen so far
    stop_authorities={safety_did: safety_pin},
    fleet=["fleet:cell-1"],                  # names a stop may use for this robot
    status_lists=fetch_status_list,          # fetch_status_list(url) returns the signed list
    heartbeat=latest_heartbeat,              # the robot's latest signed heartbeat
)
```

- **Stops.** A stop (`build_killswitch_credential`) signed by a stop authority and naming this robot or its fleet refuses every call. A stop from anyone else is ignored. If the stops cannot be read, every call is refused.
- **Revocation.** Add a status entry to a grant with `attach_credential_status`. Then each call reads the operator's signed status list. A revoked grant is refused. A grant whose list cannot be fetched or checked is refused too.
- **Heartbeat.** When you give `heartbeat`, a missing, stale or wrongly signed heartbeat refuses every call.

### Messages from other robots

When one robot hands a task to another, sign the message instead of posting plain text:

```python
from vouch.integrations.gemini_robotics import robot_peer_message

message = robot_peer_message(sender_robot, to=receiver_did, text="the shelf is clear")
```

The receiver reads it with its guard, built with `peers={sender_did: sender_pin}`:

```python
text = robot_tools.read_peer_message(message)
if text is not None:
    await session.send_realtime_input(text=text)
```

It returns the text only when it comes from a known robot, is addressed to this robot, was signed in the last two minutes, was not seen before and was not changed. Messages already read are kept for four minutes after they were signed, in memory by default. To remember them across a restart, give the guard a store that keeps them on disk or in Redis:

```python
from vouch_ros2.replaystore import FileReplayStore   # or vouch.replay.RedisReplayStore

robot_tools = guard_robot_tools(tools, ..., peers=peers, peer_replay_store=FileReplayStore("peers.replay"))
```

In TypeScript, `peerReplayStore` takes any `ReplayStore`. The receiver signs its acceptance as a custody hand-off, and every message, read or dropped, goes into the record.

### People near the robot

Google asks that people near the robot are told, and agree, when their data is collected. If you keep camera frames, keep a bystander's signed consent with each one: `build_consent_token` (signed by the person, for this capture's hash and this robot) and `verify_consent_token` in `vouch.profiles.robotics.consent`.

### Approvals

For a tool marked `needs_approval`, the guard calls `approve(request)` with the tool, its arguments, the robot's DID, the call id, an `expires` time and an `action_id`. For a tool that takes image points, `request.world` also gives the place in meters the points were turned into, so the person sees where the robot will go. The action id is a digest of the robot, the tool, the arguments, that place, the grant, the call id, a fresh one-time value and the expiry, so an approval holds for this one call and nothing else. The request holds copies: changing them does not change what the robot gets. The person signs an approval for that action id:

```python
from vouch.profiles.robotics import build_action_approval

def ask_the_shift_lead(request):
    if shift_lead_says_yes(request.tool, request.arguments):
        return build_action_approval(lead.signer, action_id=request.action_id, robot_did=request.robot_did)
    return None
```

The approval must come from a listed approver (`approvers=`, with `threshold=` for more than one), be for this action id and this robot, and arrive within `approval_timeout_seconds` (60 by default). An approval for another call or other arguments, an earlier approval used again, or a "no" is refused. So is an approval that arrives after new speech replaced the call.

### The signed record

```python
record = robot_tools.signed_record()   # the whole trail, signed by the robot
```

Check it with `vouch.accountability.audit_trail.verify_export(record, robot_public_key)`.

## TypeScript

```
npm install @vouch-protocol-official/sdk @google/genai
```

`@google/genai` is an optional peer dependency: the module works on plain function calls and declarations of the same shape.

```ts
import { guardRobotTools, issueRobotGrant } from '@vouch-protocol-official/sdk';

const robotTools = guardRobotTools(
  [
    { declaration: moveArmDeclaration, run: moveArm, robotTool: { force: 0 } },
    { declaration: gripDeclaration, run: grip, robotTool: { speed: 0, needsApproval: true } },
  ],
  {
    robot: robotSigner,
    grant,
    trust: { [operatorDid]: { ed25519: operatorKey, mldsa: operatorMldsaKey } },
    where: readGripperPosition,
    approve: askTheShiftLead,
    approvers: { [leadDid]: { ed25519: leadKey, mldsa: leadMldsaKey } },
    trail: 'robot-audit.jsonl',
  },
);

// config.tools = [{ functionDeclarations: robotTools.declarations }]
session.sendToolResponse({ functionResponses: await robotTools.respond(message.toolCall) });
robotTools.supersede(); // whenever the app sends new text or speech, and after a reconnect
```

Every feature above is in TypeScript too, under the same names in camelCase: `resolve`, `repeatWindowSeconds`, `stops` and `stopAuthorities`, `statusLists`, `heartbeat`, `peers` with `readPeerMessage` and `robotPeerMessage`, and `currentRobotOrder` with `checkMotorCommand` (and its `robotKey`) for hand-off tools. A resolver returns `{point, forceN, speedMps}`, the same keys as in Python.

The refusal words and reason codes are the same in both languages. The shared vectors in `test-vectors/gemini-robotics/` hold them, and both SDKs play them.

## Reason codes

| Code | What happened |
|---|---|
| `unknown_tool` | The model asked for a tool the robot does not have. |
| `stopped` | An emergency stop from a trusted authority names this robot or its fleet, or the stops could not be read. |
| `stale_heartbeat` | The robot's heartbeat is missing, too old or not signed by the robot. |
| `bad_arguments` | An argument is missing, extra, or not the right kind (NaN and infinity included). A number sent as text, such as `"0.4"`, is read as a number. |
| `tool_not_granted` | The robot has the tool, but its grant does not name it. |
| `grant_not_verified` | The tool grant has ended, was changed, or is not from an operator the robot trusts. |
| `revoked` | The operator revoked the grant. |
| `status_unknown` | The grant can be revoked, but its status list could not be fetched or checked. |
| `area_not_verified` | The same, for the work area grant, or it is for another robot. |
| `no_resolver` | The tool takes image points and no resolver was given. |
| `bad_resolution` | The resolver failed, or did not give three finite numbers in meters. |
| `outside_area` | The point is outside the work area. |
| `over_limits` | The force, speed, zone or time is past the limits. The core's own reasons follow the code. |
| `rate_limited` | The grant's call rate is used up for now. Refused calls do not count. |
| `rate_not_counted` | TypeScript only: the grant sets a call rate, and the installed `@vouch-protocol-official/core-wasm` is too old to count it, so every call under that grant is refused. Install the core from the same release as the SDK. |
| `no_approval` | No person approved in time. |
| `approval_not_valid` | The approval is for another call or robot, was used before, is from someone not listed, or says no. |
| `superseded` | New text or speech, a reconnect or a cancel message replaced the call before it ran. |
| `not_recorded` | The decision could not be written to the trail, so the call did not run. |

On the robot side, `check_motor_command` gives `stopped`, `order_not_verified`, `robot_key_needed`, `revoked`, `status_unknown`, `area_not_verified`, `outside_area` or `over_limits`.

## Loading the record into BigQuery

```
vouch audit export robot-audit.jsonl --format bigquery --out robot-actions
bq load --source_format=NEWLINE_DELIMITED_JSON mydataset.robot_actions robot-actions.ndjson robot-actions.schema.json
```

The export checks the trail's hash chain first, and refuses a broken one. Each row keeps the trail's own fields: `seq`, `timestamp`, `action` (the tool), `actor` (the robot), `resource`, `decision`, `metadata` (JSON text with the call id, the arguments and the reason), `prev_hash` and `entry_hash`. No BigQuery library is needed.

## What it protects against, and what it assumes

It protects against a model, a prompt injection or a bug asking the robot for a tool, a place, a force or a speed its operator did not sign for, and against a risky step happening without a person's approval. A grant or work area that was changed, has ended, was revoked, or was made for another robot is refused, and so is an approval for another call, or one that arrives after the call was replaced. A message from another robot that is unsigned, changed, old or sent again is dropped.

It assumes the robot's own key and the guard process are not compromised, that a controller checking a robot that is not a did:key gets the robot's public key from its own configuration (never from the order or a message), that `where`, `near_humans`, `zone` and the resolver report the truth, that the work area and the robot's positions use the same frame in meters, and that the tool functions and the controller do what they say. The guard runs on the robot's side: the hardware is reached only through the guarded tools, and for hand-off tools only through a controller that runs `check_motor_command`. The call count and the "already done" memory live in the guard process, so they start again when it restarts. So do the messages already read from other robots, unless you give `peer_replay_store` a store on disk or in Redis. It does not avoid collisions and does not replace the robot's safety controller.

## Try it

`examples/robotics/gemini_er2_mujoco/` runs a MuJoCo arm doing pick-and-place, with a stand-in planner or the real model, and shows both layers of a hand-off tool. `integrations/ros2/examples/gemini_er2_bridge.py` sends allowed calls on as ROS 2 actions and checks each motor command from the robot's controller.
