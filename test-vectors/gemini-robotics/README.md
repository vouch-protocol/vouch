# Gemini Robotics vectors

What the guard for Gemini Robotics-ER 2 tools answers for each function call.

Each case gives a robot's signed grant, one or more function calls the way
the model sends them, and what the guard must answer: the decision
(`allowed`, `approved` or `refused`), the reason codes, the exact function
response (refusal words included) and whether the robot's hardware ran.

```
PYTHONPATH=. python test-vectors/gemini-robotics/generate.py          # write it
PYTHONPATH=. python test-vectors/gemini-robotics/generate.py --check  # play it
```

Writing signs new grants (they hold for 20 years), so the file changes each
time it is written. `--check` plays the saved file.

`declarations.json` holds the Gemini function declarations Google's Gen AI
SDK makes for the vector's tools. Every guard gives these same declarations
for the same tools. Write it on its own with `--declarations` (it needs
google-genai); `--check` checks it too. The `label_item` tool is there only
for its declaration (no grant names it): it has a description, an object
argument, an argument of a kind the mapping does not know (it gets no type)
and a default of None (written as no default, so the argument is required).

The parties are fixed Ed25519 seeds, each with an ML-DSA-44 key pair
(`mldsaPublicKey` and `mldsaSecretKey`, base64) made when the file is
written. Every grant, approval, stop, heartbeat and status list carries both
proofs, and a player checks both: it gives the guard the operator and the
person as pins, `{did: {"ed25519": key, "mldsa": Multikey}}`. Each tool
answers `<name> ran` when it runs. A step's `approval` says what the approval function returns:

| approval | the approval function returns |
|---|---|
| `approve` | the person's approval of this call |
| `none` | nothing |
| `reject` | the person's signed "no" |
| `stranger` | an approval from someone who may not approve |
| `otherCall` | an approval for another action id |
| `otherRobot` | an approval of this call for another robot |
| `repeat` | the approval the step before used |

A step's `motor` lists motor commands the robot's controller checks against
the step's hand-off order (`check_motor_command`). Its `expect` then holds
the order's `handOffLimits` (null when it has none) and each command's `ok`
and `reasons`. When another tool needs a person's approval, a hand-off step
can only do what the tools that run without a person may do, so the grip a
person said no to is refused on the robot too.

`setups` are tool sets (named from `tools` and `setupTools`) the guard is
built with. A setup may name a grant in `grant`; with none it uses the main
grant. `refused` says whether setup refuses the set, and `mark` names the
hand-off tools the refusal says to mark as needing approval: setup refuses
when the limits cannot keep a hand-off step from doing what a tool that needs
approval does. `handOffLimits` is what a hand-off tool that needs no approval
signs into its orders (null when setup refuses the set, or when nothing is
narrowed).

`setupTools` holds the extra tools the setups use. Two of them check how a
fixed amount is read: `press` fixes a force of 30 N, above the work area's
20 N, so it counts as the work area's limit, and `nudge` fixes a force and a
speed below zero, so they count as zero.

Some grants name the tools that need a person (`needsApproval` in the tool
grant's intent):

| grant | what it is |
|---|---|
| `gatesGrip` | the main grant, with `grip` needing a person |
| `gatesHandOff` | the main grant, with `run_instruction` needing a person |
| `gatesDrive` | the main grant, with `drive` needing a person |
| `speedOnly` | a work area that limits speed only, with no approval list |
| `noLimits` | a work area with no limits, with no approval list |

`orders` are orders for `run_instruction` that the robot signed itself, each
under a grant (`main` when none is named) and with the `handOffLimits` it
carries, or none. The robot's controller checks each of its `commands`
against the order (`check_motor_command`), with the operator as the only
trusted issuer, and `expect` holds each command's `ok` and `reasons`. Limits
that cannot be read refuse every command. Under a grant that names tools
needing a person, an order with no `handOffLimits` is refused as
`order_not_verified`, unless the hand-off tool is itself on the list.

| Language | Test |
|---|---|
| Python | `tests/test_gemini_robotics_vectors.py` |
| TypeScript | `packages/sdk-ts/tests/gemini-robotics.test.ts` |
| Rust | `core/vouch-core/tests/sdk_robot_tools.rs` |
| Go | `go-sidecar/robotics/robot_tools_test.go` |
| C++ | `sdks/cpp/test/test_robot_tools.cpp` |
| .NET | `sdks/dotnet/VouchCore.Tests/RobotToolsTests.cs` |
| Java | `sdks/jvm/src/test/java/com/vouchprotocol/core/RobotToolsTest.java` |
| Swift | `sdks/swift/Tests/VouchCoreTests/RobotToolsTests.swift` |
