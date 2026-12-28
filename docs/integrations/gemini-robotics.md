# Gemini Robotics-ER 2 with Vouch Protocol

New in the next release.

Gemini Robotics-ER 2 is Google's model for robot planning. It looks at a scene, plans a task, and asks for your robot's tools through Gemini API function calling: plain calls, or the Live API's streaming tool calls.

Vouch Protocol sits between that function call and the robot's hardware. Before a tool runs, it checks the call against the robot's signed grant:

1. **The tool.** The tool must be one the grant names, and the grant must be signed by an operator the robot trusts and still be in force.
2. **The place and the limits.** The point the call moves to (or the robot's own position, for a tool with no point) must be inside the signed work area. The force, speed, zone and time of day must fit the signed limits. When nobody says whether a person is near, the slower near-people speed applies.
3. **A person, for risky steps.** A tool marked `needs_approval` waits for a person's signed approval of this exact call. No approval in time means no move.

A refused call never reaches the hardware. The model gets the reason as the function response, in plain words, so it can plan another step:

```
Vouch Protocol refused move_arm: the point is outside the robot's allowed work area. The robot did not move, so plan another step.
```

Every decision (allowed, approved, refused) goes into a hash-chained audit trail, and the robot signs the whole record at the end.

## Python

```
pip install "vouch-protocol[gemini-robotics]"
```

The operator issues the robot's grant once. It holds two signed credentials for the robot's DID: the tools it may call, and its work area with its limits.

```python
from vouch.integrations.gemini_robotics import guard_robot_tools, issue_robot_grant, robot_tool

grant = issue_robot_grant(
    operator,                      # the operator's identity
    robot=robot_did,
    tools=["move_arm", "grip", "release"],
    area={"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 0.6]},
    limits={"maxForceN": 20, "maxSpeedMps": 0.5},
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
    trust={operator_did: operator_key},      # operators whose grants it accepts
    where=read_gripper_position,             # for tools that name no point
    near_humans=people_sensor,               # True, False or None
    approve=ask_the_shift_lead,              # returns signed approvals
    approvers={lead_did: lead_key},
    trail="robot-audit.jsonl",
)
```

The arguments a tool reads are found by name: `x`, `y`, `z` for the point, `force_n`, `speed_mps` and `zone`. Use `@robot_tool(...)` to name others, or to give a fixed value. A value the limits need and the tool does not give is refused, never treated as "no limit".

Plain calls with automatic function calling:

```python
config = types.GenerateContentConfig(tools=robot_tools.tools)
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

### Approvals

For a tool marked `needs_approval`, the guard calls `approve(request)` with the tool, its arguments, the robot's DID and an `action_id` made for this one call. The person signs an approval for that action id:

```python
from vouch.profiles.robotics import build_action_approval

def ask_the_shift_lead(request):
    if shift_lead_says_yes(request.tool, request.arguments):
        return build_action_approval(lead.signer, action_id=request.action_id, robot_did=request.robot_did)
    return None
```

The approval must come from a listed approver (`approvers=`, with `threshold=` for more than one), be for this action id and this robot, and arrive within `approval_timeout` seconds (60 by default). An approval for another call, an earlier approval used again, or a "no" is refused.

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
    trust: { [operatorDid]: operatorKey },
    where: readGripperPosition,
    approve: askTheShiftLead,
    approvers: { [leadDid]: leadKey },
    trail: 'robot-audit.jsonl',
  },
);

// config.tools = [{ functionDeclarations: robotTools.declarations }]
session.sendToolResponse({ functionResponses: await robotTools.respond(message.toolCall) });
```

The refusal words and reason codes are the same in both languages. The shared vectors in `test-vectors/gemini-robotics/` hold them, and both SDKs play them.

## Reason codes

| Code | What happened |
|---|---|
| `unknown_tool` | The model asked for a tool the robot does not have. |
| `bad_arguments` | An argument is missing, extra, or not the right kind (NaN and infinity included). A number sent as text, such as `"0.4"`, is read as a number. |
| `tool_not_granted` | The robot has the tool, but its grant does not name it. |
| `grant_not_verified` | The tool grant has ended, was changed, or is not from an operator the robot trusts. |
| `area_not_verified` | The same, for the work area grant, or it is for another robot. |
| `outside_area` | The point is outside the work area. |
| `over_limits` | The force, speed, zone or time is past the limits. The core's own reasons follow the code. |
| `no_approval` | No person approved in time. |
| `approval_not_valid` | The approval is for another call or robot, was used before, is from someone not listed, or says no. |
| `not_recorded` | The decision could not be written to the trail, so the call did not run. |

## Loading the record into BigQuery

```
vouch audit export robot-audit.jsonl --format bigquery --out robot-actions
bq load --source_format=NEWLINE_DELIMITED_JSON mydataset.robot_actions robot-actions.ndjson robot-actions.schema.json
```

The export checks the trail's hash chain first, and refuses a broken one. Each row keeps the trail's own fields: `seq`, `timestamp`, `action` (the tool), `actor` (the robot), `resource`, `decision`, `metadata` (JSON text with the call id, the arguments and the reason), `prev_hash` and `entry_hash`. No BigQuery library is needed.

## What it protects against, and what it assumes

It protects against a model, a prompt injection or a bug asking the robot for a tool, a place, a force or a speed its operator did not sign for, and against a risky step happening without a person's approval. A grant or work area that was changed, has ended, or was made for another robot is refused, and so is an approval for another call.

It assumes the robot's own key and the guard process are not compromised, that `where`, `near_humans` and `zone` report the truth, that the work area and the robot's positions use the same frame in meters, and that the tool functions do what their arguments say. The guard runs on the robot's side: the hardware is reached only through the guarded tools.

## Try it

`examples/robotics/gemini_er2_mujoco/` runs a MuJoCo arm doing pick-and-place, with a stand-in planner or the real model. `integrations/ros2/examples/gemini_er2_bridge.py` sends allowed calls on as ROS 2 actions.
