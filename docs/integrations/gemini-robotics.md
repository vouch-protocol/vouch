# Gemini Robotics-ER 2 with Vouch Protocol

New in 5.0.0 (TypeScript SDK 6.0.0, Go sidecar 1.0.0).

Gemini Robotics-ER 2 is Google's model for robot planning. It looks at a scene, plans a task, and asks for your robot's tools through Gemini API function calling: plain calls, or the Live API's streaming tool calls.

The guard is in Python, TypeScript, Rust, Go, C++, .NET, Java and Swift.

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

Both are preview models, so they are served on Gemini's preview API (`v1beta`). Recent versions of the `google-genai` package use the stable API (`v1`) unless told otherwise, and the stable API answers "404 NOT_FOUND" for these models. So make the client like this:

```python
from google import genai
from google.genai import types

client = genai.Client(http_options=types.HttpOptions(api_version="v1beta"))  # reads GEMINI_API_KEY
```

Set thinking with `thinking_level` (MINIMAL, LOW, MEDIUM or HIGH). MEDIUM is a good balance of speed and care. `thinking_budget` is the older setting and should not be used for new code.

## Python

```
pip install "vouch-protocol[gemini-robotics]"
```

The operator issues the robot's grant once. It holds two signed credentials for the robot's DID: the tools it may call (with the call rate and the tools that need a person, when given), and its work area with its limits.

```python
from vouch.integrations.gemini_robotics import guard_robot_tools, issue_robot_grant, robot_tool

grant = issue_robot_grant(
    operator,                      # the operator's identity
    robot=robot_did,
    tools=["move_arm", "grip", "release"],
    area={"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 0.6]},
    limits={"maxForceN": 20, "maxSpeedMps": 0.5},
    rate={"limit": 30, "window": "PT1M"},   # at most 30 calls a minute
    needs_approval=["grip"],               # a person approves each grip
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

A hand-off step can only do what the tools that run without a person may do. When another tool needs a person's approval, the order also carries `handOffLimits`: the most force and speed those tools may use (a fixed amount, or the work area's limit for a tool that reads it from its arguments). `check_motor_command` holds each motor command to them as well as to the work area. So with `grip(force_n)` waiting for a person and `move_arm` and `release` using no force, a grip asked for through `run_instruction` is refused on the robot. When these limits cannot tell a tool that needs approval apart from what a hand-off step may do, setup stops and asks you to mark the hand-off tool `needs_approval=True`, so a person approves each step.

Each motor command must say the force and speed these limits name. A command that leaves out a value the limits name is refused, for example with `hand_off_limits: field_missing: force_n`, even when the work area itself sets no force limit.

The operator can also name the tools that need a person in the grant itself. We recommend listing your risky tools there:

```python
grant = issue_robot_grant(
    operator,
    robot=robot_did,
    tools=["move_arm", "grip", "release", "run_instruction"],
    area={"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 0.6]},
    limits={"maxForceN": 20, "maxSpeedMps": 0.5},
    needs_approval=["grip"],               # every guard asks a person before a grip
    valid_seconds=8 * 3600,
)
```

So the list of tools that need a person is signed by the operator, and every guard under the grant follows it:

- A guard asks a person before `grip` runs, even when its own `@robot_tool` does not say `needs_approval=True`.
- A guard narrows the orders of its hand-off tools. A guard with no `grip` tool of its own cannot tell what a grip does, so setup asks you to mark its hand-off tools `needs_approval=True` (adding `grip` to the guard also works).
- The controller refuses a hand-off order under this grant that carries no `handOffLimits`, as `order_not_verified`. If the hand-off tool is on the list itself, a person approves each of its steps instead, and its order is not narrowed. A hand-off tool that needs a person must be on the list: setup refuses it otherwise and says to add it.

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

- **Stops.** A stop (`build_killswitch_credential`) signed by a stop authority and naming this robot or its fleet refuses every call. A stop from anyone else is ignored. If the stops cannot be read, every call is refused. A stop counts with its Ed25519 proof alone, whether the proof comes on its own or as a list that holds that one proof.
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

The approval must come from a listed approver (`approvers=`, with `threshold=` for more than one), be for this action id and this robot, and arrive within `approval_timeout_seconds` (60 by default, and at most 300, because the robot signs the call before it waits and that signed call holds for 300 seconds). An approval for another call or other arguments, an earlier approval used again, or a "no" is refused. So is an approval that arrives after new speech replaced the call.

### The signed record

```python
record = robot_tools.signed_record()   # the whole trail, signed by the robot
```

It carries two signatures, Ed25519 and ML-DSA. Check both with `vouch.accountability.audit_trail.verify_export(record, robot_public_key, mldsa_public_key=robot_mldsa_key)`.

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

Every feature above is in TypeScript too, under the same names in camelCase: `resolve`, `repeatWindowSeconds`, `stops` and `stopAuthorities`, `statusLists`, `heartbeat`, `peers` with `readPeerMessage` and `robotPeerMessage`, and `currentRobotOrder` with `checkMotorCommand` (and its `robotKey`) for hand-off tools. The grant's approval list is `needsApproval` in `issueRobotGrant`, for example `needsApproval: ['grip']`. A resolver returns `{point, forceN, speedMps}`, the same keys as in Python.

In the other languages, the grant's approval list is `needs_approval` in Rust and C++, `NeedsApproval` in Go and .NET, and `needsApproval` in Java and Swift.

The refusal words and reason codes are the same in every language. The shared vectors in `test-vectors/gemini-robotics/` hold them, and the SDKs play them.

## Rust

```toml
vouch-core = { version = "5", features = ["sdk"] }
serde_json = "1"
```

The names are `RobotTools::new`, `RobotTool::new` and `issue_robot_grant` in `vouch_core::sdk`.

```rust
use std::sync::Arc;

use serde_json::json;
use vouch_core::sdk::{
    issue_robot_grant, AgentIdentity, BoxError, RobotGrantOptions, RobotTool, RobotTools,
    RobotToolsOptions,
};

fn main() -> Result<(), BoxError> {
    let operator = AgentIdentity::create()?;
    let robot = AgentIdentity::create()?;

    // The operator signs what this robot may do, once.
    let grant = issue_robot_grant(
        &operator,
        &RobotGrantOptions {
            robot: robot.did().into(),
            tools: vec!["move_arm".into()],
            area: json!({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}),
            limits: Some(json!({"maxForceN": 20, "maxSpeedMps": 0.5})),
            valid_seconds: 3600,
            ..Default::default()
        },
    )?;

    let move_arm = RobotTool::new(
        json!({"name": "move_arm",
               "parameters": {"x": "number", "y": "number", "z": "number", "speed_mps": "number"},
               "robotTool": {"force": 0}}),
        |_call| Ok(json!("moved")),
    );

    let mut options = RobotToolsOptions::default();
    options.near_humans = Some(Arc::new(|| Ok(Some(false))));
    // The record sink: each decision line, before the tool runs.
    options.on_record = Some(Arc::new(|line: &str| {
        println!("{line}");
        Ok(())
    }));

    // The operator's pin: both public keys. A did:key holds its Ed25519 key
    // after "did:key:".
    let ed25519 = operator.did().trim_start_matches("did:key:");
    let mldsa = operator.mldsa_public_key().ok_or("the operator has no ML-DSA key")?;
    let mldsa = vouch_core::multikey::encode_mldsa_public(&mldsa)?;
    let trust = json!({operator.did(): {"ed25519": ed25519, "mldsa": mldsa}});
    let tools = RobotTools::new(vec![move_arm], &robot, grant, trust, options)?;

    let response = tools.call("move_arm", &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}), None);
    println!("{response}"); // {"output":"moved"}
    Ok(())
}
```

- The record sink is `on_record`. It gets each decision line before the tool runs. If it fails, the call is refused.
- `declarations()` gives the Gemini function declarations to hand to the model.
- The guard's copy of the robot's seed is wiped when the guard is dropped.
- A work area with shift windows needs `utc_offset_minutes`, your local time's offset from UTC in minutes.
- Every grant, signed call, approval and hand-over carries two proofs, Ed25519 and ML-DSA-44, and both must hold. So each entry in the trust map, `approvers`, `peers` and `stop_authorities` is a pin: `{"ed25519": key, "mldsa": Multikey}`.
- An identity made with `AgentIdentity::create` or `load_saved` holds its ML-DSA key, and the guard signs with it. For one made with `AgentIdentity::load`, give the key pair in `mldsa_key`.
- `post_quantum: false` is the opt-out, and it is logged: the robot signs with Ed25519 alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof. `RobotGrantOptions` has the same `post_quantum`.
- An emergency stop counts with its Ed25519 proof alone.
- Give `check_motor_command` the robot's pin in `MotorCommand { robot_key, .. }`. Its ML-DSA key is not in its DID, so a did:key robot needs it too.

## Go

You need Go, Rust and a C compiler. Run these from an empty folder:

```bash
git clone https://github.com/vouch-protocol/vouch
bash vouch/go-sidecar/build-native.sh
mkdir myagent && cd myagent
go mod init myagent
go mod edit -require=github.com/vouch-protocol/vouch/go-sidecar@v0.0.0 -replace=github.com/vouch-protocol/vouch/go-sidecar=../vouch/go-sidecar
```

Save the program as `main.go`, then run `go mod tidy && go run .`.

The names are `GuardRobotTools`, `RobotTool` and `IssueRobotGrant` in the `robotics` package.

```go
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/robotics"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func main() {
	// Fresh keys, for trying it out.
	operatorPub, operatorKey, _ := ed25519.GenerateKey(nil)
	_, robotKey, _ := ed25519.GenerateKey(nil)
	operatorMLDSAPub, operatorMLDSA, _ := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	_, robotMLDSA, _ := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	operatorRaw, _ := operatorMLDSAPub.MarshalBinary()
	operatorMultikey, _ := signer.EncodeMLDSAPublic(operatorRaw)
	operatorDID, robotDID := "did:web:operator.example", "did:web:robot.example"

	// The operator signs what this robot may do, once.
	grant, err := robotics.IssueRobotGrant(operatorDID, operatorKey, robotics.RobotGrantOptions{
		Robot:    robotDID,
		Tools:    []string{"move_arm"},
		Area:     map[string]any{"type": "box", "minM": []any{0, 0, 0}, "maxM": []any{1, 1, 1}},
		Limits:   map[string]any{"maxForceN": 20, "maxSpeedMps": 0.5},
		Valid:    time.Hour,
		MLDSAKey: operatorMLDSA,
	})
	if err != nil {
		panic(err)
	}

	moveArm := robotics.RobotTool{
		Spec: map[string]any{
			"name":       "move_arm",
			"parameters": map[string]any{"x": "number", "y": "number", "z": "number", "speed_mps": "number"},
			"robotTool":  map[string]any{"force": 0},
		},
		Run: func(call robotics.RobotCall) (any, error) { return "moved", nil },
	}

	nobodyNear := false
	tools, err := robotics.GuardRobotTools([]robotics.RobotTool{moveArm}, robotDID, robotKey, grant,
		// The operator's pin: both public keys.
		map[string]any{operatorDID: map[string]any{
			"ed25519": base64.RawURLEncoding.EncodeToString(operatorPub),
			"mldsa":   operatorMultikey,
		}},
		robotics.RobotToolsOptions{
			MLDSAKey:   robotMLDSA,
			NearHumans: func() (*bool, error) { return &nobodyNear, nil },
			// The record sink: each decision line, before the tool runs.
			OnRecord: func(line string) error { fmt.Println(line); return nil },
		})
	if err != nil {
		panic(err)
	}
	defer tools.Close()

	fmt.Println(tools.Call("move_arm", map[string]any{"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}, ""))
	// map[output:moved]
}
```

- The record sink is `OnRecord`. It gets each decision line before the tool runs. If it fails, the call is refused.
- `Declarations()` gives the Gemini function declarations to hand to the model.
- Each trusted key (`trust`, `Approvers`, `StopAuthorities`, `Peers`) is a pin with both public keys: `{"ed25519": key, "mldsa": ML-DSA Multikey}`.
- `PostQuantum: signer.Bool(false)` is the opt-out, and it is logged. The robot then signs with Ed25519 alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- `RobotPeerMessage` takes the sender's ML-DSA key, and `IssueRobotGrant` takes the operator's in `RobotGrantOptions.MLDSAKey`.
- `Close()` wipes the guard's copy of the robot's seed and ML-DSA key. Calls after that fail.
- Give `CheckMotorCommand` the robot's pin in `MotorCommand.RobotKey`. A did:web robot needs it, and so does a did:key robot unless `PostQuantum` is false.

## C++

Build the library once. You need Rust for this step.

```bash
cd sdks/cpp
mkdir -p lib
./build-native.sh
```

Save the program as `start.cpp` in `sdks/cpp`, then:

```bash
g++ -std=c++17 -Iinclude start.cpp -o start -Llib -lvouch_core_uniffi -pthread
LD_LIBRARY_PATH=lib ./start
```

The names are `RobotTools`, `RobotTool` and `issue_robot_grant` in `vouch::robotics`, from `vouch_robot_tools.hpp`.

```cpp
#include <iostream>
#include "vouch_robot_tools.hpp"

using vouch::Json;
namespace rb = vouch::robotics;

// A fresh key pair, for trying it out: seed_b64 and public_b64.
static Json new_keys() {
  char* err = nullptr;
  char* made = vouch_generate_ed25519(&err);
  Json keys = Json::parse(made);
  vouch_string_free(made);
  return keys;
}

// What another side trusts for a signer: both of its public keys.
static Json pin(const Json& keys, const Json& mldsa) {
  Json out = Json::object();
  out.set("ed25519", keys.at("public_b64"));
  out.set("mldsa", mldsa.at("multikey"));
  return out;
}

int main() {
  const Json operator_keys = new_keys();
  const Json operator_mldsa = Json::parse(vouch::generate_mldsa());
  const Json robot_keys = new_keys();
  const Json robot_mldsa = Json::parse(vouch::generate_mldsa());
  const std::string operator_did = "did:web:operator.example";
  const std::string robot_did = "did:web:robot.example";

  // The operator signs what this robot may do, once.
  rb::RobotGrantOptions grant_options;
  grant_options.robot = robot_did;
  grant_options.tools = {"move_arm"};
  grant_options.area = Json::parse(R"({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]})");
  grant_options.limits = Json::parse(R"({"maxForceN": 20, "maxSpeedMps": 0.5})");
  grant_options.valid = std::chrono::hours(1);
  grant_options.mldsa_secret_b64 = operator_mldsa.at("secret_b64").as_text();
  grant_options.mldsa_public_b64 = operator_mldsa.at("public_b64").as_text();
  const Json grant = rb::issue_robot_grant(operator_did, operator_keys.at("seed_b64").as_text(), grant_options);

  const rb::RobotTool move_arm{
      Json::parse(R"({"name": "move_arm",
                      "parameters": {"x": "number", "y": "number", "z": "number", "speed_mps": "number"},
                      "robotTool": {"force": 0}})"),
      [](const rb::RobotCall&) { return Json::text("moved"); }};

  Json trust = Json::object();
  trust.set(operator_did, pin(operator_keys, operator_mldsa));

  rb::RobotToolsOptions options;
  options.mldsa_secret_b64 = robot_mldsa.at("secret_b64").as_text();
  options.mldsa_public_b64 = robot_mldsa.at("public_b64").as_text();
  options.near_humans = [] { return std::optional<bool>(false); };
  // The record sink: each decision line, before the tool runs.
  options.on_record = [](const std::string& line) { std::cout << line << "\n"; };

  rb::RobotTools tools({move_arm}, robot_did, robot_keys.at("seed_b64").as_text(), grant, trust, options);

  const Json arguments = Json::parse(R"({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2})");
  std::cout << tools.call("move_arm", arguments).dump() << "\n";  // {"output":"moved"}
}
```

- The record sink is `on_record`. It gets each decision line before the tool runs. If it throws, the call is refused.
- `declarations()` gives the Gemini function declarations to hand to the model.
- `trust`, `approvers`, `stop_authorities` and `peers` map each DID to a pin with both public keys: `{"ed25519": key, "mldsa": Multikey}`.
- `post_quantum = false` in `RobotToolsOptions`, `RobotGrantOptions` or `MotorCommand` is the opt-out: Ed25519 alone. The guard and the motor check log it. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- `robot_peer_message` takes the sender's ML-DSA key pair beside its seed.
- The guard's copy of the robot's seed and ML-DSA secret key is wiped when the guard is destroyed.
- Give `check_motor_command` the robot's pin in `MotorCommand::robot_key`. A did:key robot needs it too, because its ML-DSA key is not in its DID.

## .NET

The guard is new in 5.0.0. Install it with `dotnet add package VouchProtocol.Core`, or build from source:

```bash
cd sdks/dotnet
./build-native.sh
dotnet test
```

The names are `RobotTools`, `RobotTool` and `RobotTools.IssueRobotGrant` in `VouchProtocol.Core`.

```csharp
using System;
using System.Text.Json.Nodes;
using VouchProtocol.Core;

// Fresh key pairs, for trying it out: an Ed25519 one and an ML-DSA-44 one.
static (byte[] Seed, string Public, byte[] MldsaSecret, byte[] MldsaPublic, JsonObject Pin) NewKey()
{
    var k = JsonNode.Parse(Vouch.GenerateEd25519())!;
    var m = JsonNode.Parse(Vouch.GenerateMldsa())!;
    byte[] mldsaPublic = Convert.FromBase64String((string)m["public_b64"]!);
    // The pin others trust this key holder by: both public keys.
    var pin = new JsonObject { ["ed25519"] = (string)k["public_b64"]!, ["mldsa"] = Multikey.EncodeMldsaPublic(mldsaPublic) };
    return (Convert.FromBase64String((string)k["seed_b64"]!), (string)k["public_b64"]!,
        Convert.FromBase64String((string)m["secret_b64"]!), mldsaPublic, pin);
}

var operatorKey = NewKey();
var robotKey = NewKey();
const string operatorDid = "did:web:operator.example", robotDid = "did:web:robot.example";

// The operator signs what this robot may do, once.
var grant = RobotTools.IssueRobotGrant(operatorDid, operatorKey.Seed, new RobotGrantOptions
{
    Robot = robotDid,
    MldsaSecretKey = operatorKey.MldsaSecret,
    MldsaPublicKey = operatorKey.MldsaPublic,
    Tools = new[] { "move_arm" },
    Area = new JsonObject { ["type"] = "box", ["minM"] = new JsonArray(0, 0, 0), ["maxM"] = new JsonArray(1, 1, 1) },
    Limits = new JsonObject { ["maxForceN"] = 20, ["maxSpeedMps"] = 0.5 },
    Valid = TimeSpan.FromHours(1),
});

var moveArm = new RobotTool(
    new JsonObject
    {
        ["name"] = "move_arm",
        ["parameters"] = new JsonObject { ["x"] = "number", ["y"] = "number", ["z"] = "number", ["speed_mps"] = "number" },
        ["robotTool"] = new JsonObject { ["force"] = 0 },
    },
    _ => "moved");

using var tools = new RobotTools(new[] { moveArm }, robotDid, robotKey.Seed, grant,
    new JsonObject { [operatorDid] = operatorKey.Pin },
    new RobotToolsOptions
    {
        MldsaSecretKey = robotKey.MldsaSecret,
        MldsaPublicKey = robotKey.MldsaPublic,
        NearHumans = () => false,
        OnRecord = line => Console.WriteLine(line),   // the record sink
    });

var arguments = new JsonObject { ["x"] = 0.2, ["y"] = 0.3, ["z"] = 0.1, ["speed_mps"] = 0.2 };
Console.WriteLine(tools.Call("move_arm", arguments).ToJsonString());   // {"output":"moved"}
```

- Every grant, signed call, approval and hand-over carries two proofs, Ed25519 and ML-DSA-44, and both must hold. So each entry in the trust map, `Approvers`, `Peers` and `StopAuthorities` is a pin: `{"ed25519": key, "mldsa": Multikey}`.
- The robot, the operator (`RobotGrantOptions`) and a peer sending a message (`RobotPeerMessage`) each give their ML-DSA key pair.
- `PostQuantum = false` is the opt-out, and it is logged: the robot signs with Ed25519 alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- The record sink is `OnRecord`. It gets each decision line before the tool runs. If it throws, the call is refused.
- `Declarations()` gives the Gemini function declarations to hand to the model.
- `Dispose()` (here through `using`) clears the robot's seed and ML-DSA secret key. Calls after that throw.
- Give `CheckMotorCommand` the robot's pin in `MotorCommand.RobotKey`. Its ML-DSA key is not in its DID, so this is needed for a did:key robot too.

## Java

The guard is new in 5.0.0. Install it from Maven Central (Java 21 or later):

```kotlin
// build.gradle.kts
repositories { mavenCentral() }
dependencies { implementation("io.github.vouch-protocol:vouch-core:5.1.1") }
```

The names are `RobotTools`, `RobotTool` and `RobotTools.issueRobotGrant` in `com.vouchprotocol.core`.

```java
import com.vouchprotocol.core.*;
import java.time.Duration;
import java.util.*;

public class GuardARobot {
    // The keys come from your own key store: each party's 32-byte Ed25519 seed and
    // ML-DSA-44 key pair, and the operator's Ed25519 public key in base64.
    static void moveTheArm(String operatorDid, byte[] operatorSeed, String operatorPublicKey,
                           byte[] operatorMldsaSecret, byte[] operatorMldsaPublic,
                           String robotDid, byte[] robotSeed,
                           byte[] robotMldsaSecret, byte[] robotMldsaPublic) {
        // The operator signs what this robot may do, once.
        Map<String, Object> grant = RobotTools.issueRobotGrant(operatorDid, operatorSeed, new RobotGrantOptions()
            .robot(robotDid)
            .mldsaSecretKey(operatorMldsaSecret)
            .mldsaPublicKey(operatorMldsaPublic)
            .tools(List.of("move_arm"))
            .area(Map.of("type", "box", "minM", List.of(0, 0, 0), "maxM", List.of(1, 1, 1)))
            .limits(Map.of("maxForceN", 20, "maxSpeedMps", 0.5))
            .valid(Duration.ofHours(1)));

        RobotTool moveArm = new RobotTool(Map.of(
            "name", "move_arm",
            "parameters", Map.of("x", "number", "y", "number", "z", "number", "speed_mps", "number"),
            "robotTool", Map.of("force", 0)),
            call -> "moved");

        // The pin the robot trusts the operator by: both public keys.
        Map<String, Object> operatorPin = Map.of("ed25519", operatorPublicKey,
            "mldsa", Multikey.encodeMldsaPublic(operatorMldsaPublic));

        RobotToolsOptions options = new RobotToolsOptions()
            .mldsaSecretKey(robotMldsaSecret)
            .mldsaPublicKey(robotMldsaPublic)
            .nearHumans(() -> false)
            .onRecord(line -> System.out.println(line));   // the record sink

        try (RobotTools tools = new RobotTools(List.of(moveArm), robotDid, robotSeed, grant,
                Map.of(operatorDid, operatorPin), options)) {
            Map<String, Object> response =
                tools.call("move_arm", Map.of("x", 0.2, "y", 0.3, "z", 0.1, "speed_mps", 0.2));
            System.out.println(response);   // {output=moved}
        }
    }
}
```

- Every grant, signed call, approval and hand-over carries two proofs, Ed25519 and ML-DSA-44, and both must hold. So each entry in the trust map, `approvers`, `peers` and `stopAuthorities` is a pin: `{"ed25519": key, "mldsa": Multikey}`.
- The robot, the operator (`RobotGrantOptions`) and a peer sending a message (`robotPeerMessage`) each give their ML-DSA key pair.
- `postQuantum(false)` is the opt-out, and it is logged: the robot signs with Ed25519 alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- The record sink is `onRecord`. It gets each decision line before the tool runs. If it throws, the call is refused.
- `declarations()` gives the Gemini function declarations to hand to the model.
- `close()` (here through try-with-resources) wipes the guard's copy of the robot's seed and ML-DSA secret key. Calls after that throw.
- Give `checkMotorCommand` the robot's pin with `MotorCommand.robotKey(...)`. Its ML-DSA key is not in its DID, so this is needed for a did:key robot too.

## Swift

Build the native core once on macOS (needs Xcode and Rust):

```bash
cd sdks/swift
./build-xcframework.sh
```

Then add the package: `.package(path: "../vouch-protocol/sdks/swift")`.

The names are `RobotTools`, `RobotTool` and `VouchRobotics.issueRobotGrant` in `VouchCore`. Values go in and out as JSON text.

```swift
import Foundation
import VouchCore

// Fresh keys, for trying it out.
let operatorKeys = try Vouch.generateEd25519()
let robotKeys = try Vouch.generateEd25519()
let operatorMldsa = try Vouch.generateMldsa()
let robotMldsa = try Vouch.generateMldsa()
let operatorDid = "did:web:operator.example"
let robotDid = "did:web:robot.example"

// The operator signs what this robot may do, once.
var grantOptions = RobotGrantOptions(
    robot: robotDid, tools: ["move_arm"],
    area: #"{"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}"#, valid: 3600)
grantOptions.limits = #"{"maxForceN": 20, "maxSpeedMps": 0.5}"#
grantOptions.mldsaKeys = operatorMldsa
let grant = try VouchRobotics.issueRobotGrant(
    operatorDid: operatorDid, operatorSeed: operatorKeys.seed, options: grantOptions)

let spec = #"{"name": "move_arm", "parameters": {"x": "number", "y": "number", "z": "number", "#
    + #""speed_mps": "number"}, "robotTool": {"force": 0}}"#
let moveArm = RobotTool(spec: spec) { _ in "moved" }

// What the robot trusts for the operator: both of its public keys.
let operatorPin = KeyPin(
    ed25519: operatorKeys.publicKey.base64EncodedString(),
    mldsa: try Multikey.encodeMldsaPublic(operatorMldsa.publicKey))

var options = RobotToolsOptions()
options.mldsaKeys = robotMldsa
options.nearHumans = { false }
options.onRecord = { line in print(line) }   // the record sink

let tools = try RobotTools(
    tools: [moveArm], robotDid: robotDid, robotSeed: robotKeys.seed, grant: grant,
    trust: [operatorDid: operatorPin], options: options)

print(tools.call("move_arm", arguments: #"{"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}"#))
// {"output":"moved"}
```

- The record sink is `onRecord`. It gets each decision line before the tool runs. If it throws, the call is refused.
- `declarations()` gives the Gemini function declarations, as JSON, to hand to the model.
- `trust`, `approvers`, `stopAuthorities` and `peers` map each DID to a `KeyPin` with both public keys.
- `postQuantum = false` in `RobotToolsOptions`, `RobotGrantOptions` or `MotorCommand` is the opt-out: Ed25519 alone. The guard and the motor check log it. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- `robotPeerMessage` takes the sender's ML-DSA key pair in `senderMldsaKeys`.
- The guard's copy of the robot's seed and ML-DSA secret key is cleared when the guard is released.
- Give `checkMotorCommand` the robot's pin in `MotorCommand.robotKey`. A did:key robot needs it too, because its ML-DSA key is not in its DID.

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

On the robot side, `check_motor_command` gives `stopped`, `order_not_verified`, `robot_key_needed`, `revoked`, `status_unknown`, `area_not_verified`, `outside_area` or `over_limits`. When the order carries `handOffLimits`, the reasons after `over_limits` that come from them start with `hand_off_limits:`, for example `hand_off_limits: force_exceeded: 15N > 0N`. A hand-off order under a grant with a `needs_approval` list that carries no `handOffLimits` is `order_not_verified`.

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
