# Gemini Robotics-ER 2 + MuJoCo: check every move before the arm makes it

This demo proves that a robot "brain" model can plan freely while the arm only
does what its signed grant allows, and a person signs off on the risky step.

A simulated arm picks up a red block and puts it in a blue bin. The planner
asks for tool calls (`move_arm`, `grip`, `release`, `run_instruction`).
Vouch Protocol checks each one before the arm moves:

- the tool must be in the robot's signed grant, from an operator it trusts;
- the point must be inside the signed work area (a box from (0, 0, 0) to (1, 1, 0.6) m);
- the speed and force must fit the signed limits (0.5 m/s, 20 N);
- `grip` waits for the shift lead's signed approval of that exact call.

A refused call never reaches the arm. The planner is told why in plain words,
and plans another step. Every decision goes into a hash-chained record that
the robot signs at the end.

Vouch Protocol is the permission and record layer. It is not collision
avoidance and not a safety-rated controller. Google's model card says not to
use the robotics models for safety-critical work, so keep the robot's own
emergency stop, speed and force limits and safety controller in place.

## Two layers for a hand-off

ER 2 often hands a step to the robot's own controller in plain words instead
of giving coordinates: `run_instruction("sweep the table, then lift clear")`.
There is no point to check in that call, so the check happens twice:

1. On the model side, Vouch Protocol checks the call (the tool is granted,
   the grant holds, approvals, the record) and signs it together with the
   robot's work area and limits. That signed call is the order.
2. On the robot side, the controller turns the step into motor commands and
   checks each one against the order with `check_motor_command` before the
   motors move.

In the demo the stand-in controller sweeps across the table and then, on
purpose, tries to lift to 0.9 m, above the work area. You see:

```
The planner asks: run_instruction(instruction=sweep the table, then lift clear)
    the controller checked and ran a move motor command at (0.70, 0.60, 0.30)
    the controller checked and ran a move motor command at (0.90, 0.60, 0.30)
    the controller REFUSED a move motor command at (0.70, 0.60, 0.90): ['outside_area']
```

A hand-off step can only do what the tools that run without a person may do.
Here `move_arm` and `release` use no force, so the order for
`run_instruction` allows no force, and a grip asked for through the hand-off
is refused on the robot, even after a person said no to the grip itself:

```
The planner asks: run_instruction(instruction=grip the red block with 15 N force)
    the controller REFUSED a grip motor command at (0.90, 0.60, 0.30): ['over_limits', 'hand_off_limits: force_exceeded: 15N > 0N']
```

The operator's grant also names `grip` as a tool that needs a person
(`issue_robot_grant(..., needs_approval=["grip"])`). So every guard under that
grant asks a person before a grip, and the controller refuses a hand-off order
under it that does not carry the hand-off limits (unless the hand-off tool is
on the list itself).

## Run it

```
pip install -r requirements.txt
python demo.py
```

With no key it uses a stand-in planner: a fixed list of calls that tries one
move outside the work area and one grip that needs approval. You see:

```
The planner asks: move_arm(x=1.4, y=0.6, z=0.3, speed_mps=0.4)
  REFUSED, the arm did not move. The model is told: Vouch Protocol refused move_arm:
  the point is outside the robot's allowed work area. The robot did not move, so plan another step.
```

Approve the grip yourself:

```
python demo.py --ask
```

Use the real Gemini Robotics-ER 2 model, with `thinking_level` set to MEDIUM
(the key stays in your environment and is never printed or saved):

```
export GEMINI_API_KEY=...
python demo.py --model gemini-robotics-er-2-preview
```

## The record

At the end the demo writes two files and prints where:

- `robot-audit.jsonl`: one line per decision (allowed, approved, refused);
- `signed-record.json`: the same, signed by the robot, and checked.

To look at the decisions in BigQuery:

```
vouch audit export robot-audit.jsonl --format bigquery --out robot-actions
bq load --source_format=NEWLINE_DELIMITED_JSON mydataset.robot_actions robot-actions.ndjson robot-actions.schema.json
```
