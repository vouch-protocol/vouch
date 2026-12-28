# Gemini Robotics-ER 2 + MuJoCo: check every move before the arm makes it

This demo proves that a robot "brain" model can plan freely while the arm only
does what its signed grant allows, and a person signs off on the risky step.

A simulated arm picks up a red block and puts it in a blue bin. The planner
asks for tool calls (`move_arm`, `grip`, `release`). Vouch Protocol checks
each one before the arm moves:

- the tool must be in the robot's signed grant, from an operator it trusts;
- the point must be inside the signed work area (a box from (0, 0, 0) to (1, 1, 0.6) m);
- the speed and force must fit the signed limits (0.5 m/s, 20 N);
- `grip` waits for the shift lead's signed approval of that exact call.

A refused call never reaches the arm. The planner is told why in plain words,
and plans another step. Every decision goes into a hash-chained record that
the robot signs at the end.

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

Use the real Gemini Robotics-ER 2 model (the key stays in your environment and
is never printed or saved):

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
