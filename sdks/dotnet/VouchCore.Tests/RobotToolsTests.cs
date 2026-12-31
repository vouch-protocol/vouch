using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// The .NET guard for Gemini Robotics-ER 2 tools plays the shared vectors
/// (test-vectors/gemini-robotics), and refuses tampered grants, wrong keys,
/// replayed approvals, approvals for another call and a stop that arrives
/// while a person decides.
/// </summary>
public class RobotToolsTests
{
    private static JsonObject Vector() =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "gemini-robotics-vector.json")))!.AsObject();

    private sealed record Party(string Did, byte[] Seed, string SeedB64, string Public, byte[] PublicKey, string MldsaSecretB64, string MldsaPublicB64)
    {
        public byte[] MldsaSecret => Convert.FromBase64String(MldsaSecretB64);

        public byte[] MldsaPublic => Convert.FromBase64String(MldsaPublicB64);

        // Both public keys, as a policy's trust.keys has them.
        public JsonObject Pin() => new() { ["ed25519"] = Public, ["mldsa"] = Multikey.EncodeMldsaPublic(MldsaPublic) };
    }

    private static string Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static Party VectorParty(JsonObject v, string name)
    {
        var p = v["parties"]![name]!;
        string seed = p["seed"]!.GetValue<string>();
        string did = p["did"]!.GetValue<string>();
        byte[] pub = DidKey.Ed25519PublicFromDidKey(did);
        return new Party(did, Convert.FromBase64String(seed), seed, Url(pub), pub,
            p["mldsaSecretKey"]!.GetValue<string>(), p["mldsaPublicKey"]!.GetValue<string>());
    }

    // A fresh did:web identity.
    private static Party WebParty(string domain)
    {
        var made = JsonNode.Parse(Vouch.GenerateEd25519())!;
        var mldsa = JsonNode.Parse(Vouch.GenerateMldsa())!;
        string seed = made["seed_b64"]!.GetValue<string>();
        byte[] pub = Convert.FromBase64String(made["public_b64"]!.GetValue<string>());
        return new Party("did:web:" + domain, Convert.FromBase64String(seed), seed, Url(pub), pub,
            mldsa["secret_b64"]!.GetValue<string>(), mldsa["public_b64"]!.GetValue<string>());
    }

    private static string Iso(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    // A person's signed answer to an approval request.
    private static JsonNode PersonApproval(Party who, string actionId, string robotDid, string decision)
    {
        var now = DateTimeOffset.UtcNow;
        var p = new JsonObject
        {
            ["approverDid"] = who.Did, ["actionId"] = actionId, ["robotDid"] = robotDid, ["decision"] = decision,
            ["validFrom"] = Iso(now), ["validUntil"] = Iso(now.AddSeconds(300)),
            ["mldsaSecretKey"] = who.MldsaSecretB64, ["mldsaPublicKey"] = who.MldsaPublicB64,
        };
        return JsonNode.Parse(VouchRobotics.BuildActionApproval(who.SeedB64, p.ToJsonString()))!;
    }

    private sealed class RanLog
    {
        private readonly List<string> _names = new();

        public void Add(string name)
        {
            lock (_names) _names.Add(name);
        }

        public int Count
        {
            get
            {
                lock (_names) return _names.Count;
            }
        }
    }

    private static List<RobotTool> VectorTools(JsonObject v, RanLog ran) => ToolsKeeping(v["tools"]!.AsArray(), ran, null);

    // The tools, each answering "<name> ran". Every call's signed order (a
    // hand-off tool has one, the others none) goes into orders.
    private static List<RobotTool> ToolsKeeping(IEnumerable<JsonNode?> specs, RanLog ran, List<JsonObject?>? orders)
    {
        var tools = new List<RobotTool>();
        foreach (var s in specs)
        {
            var spec = (JsonObject)s!.DeepClone();
            string name = spec["name"]!.GetValue<string>();
            tools.Add(new RobotTool(spec, call =>
            {
                ran.Add(name);
                if (orders != null) lock (orders) orders.Add(call.Order);
                return name + " ran";
            }));
        }
        return tools;
    }

    // Numbers compared as numbers: Python writes 0 and 0.0 differently.
    private static bool Same(JsonNode? a, JsonNode? b)
    {
        switch (a, b)
        {
            case (null, null):
                return true;
            case (JsonObject x, JsonObject y):
                return x.Count == y.Count && x.All(kv => y.ContainsKey(kv.Key) && Same(kv.Value, y[kv.Key]));
            case (JsonArray x, JsonArray y):
                return x.Count == y.Count && x.Zip(y).All(p => Same(p.First, p.Second));
            case (JsonValue x, JsonValue y):
                if (x.GetValueKind() == System.Text.Json.JsonValueKind.Number && y.GetValueKind() == System.Text.Json.JsonValueKind.Number)
                    return double.Parse(x.ToJsonString(), CultureInfo.InvariantCulture) == double.Parse(y.ToJsonString(), CultureInfo.InvariantCulture);
                return JsonNode.DeepEquals(x, y);
            default:
                return false;
        }
    }

    private static double[] Numbers(JsonNode n) => n.AsArray().Select(x => x!.GetValue<double>()).ToArray();

    private static string TimeFree(string note)
    {
        int start = "already done at ".Length;
        return note[..start] + "<time>" + note[(start + 20)..];
    }

    private static string? Text(JsonNode? n) => n is JsonValue v && v.TryGetValue(out string? s) ? s : null;

    // A motor command as the vector writes it: point, forceN, speedMps and
    // nearHumans (each but point may be left out).
    private static MotorCommand VectorMotorCommand(JsonNode m, JsonObject robotKey) => new()
    {
        Point = Numbers(m["point"]!),
        RobotKey = robotKey,
        ForceN = m["forceN"]?.GetValue<double>(),
        SpeedMps = m["speedMps"]?.GetValue<double>(),
        NearHumans = m["nearHumans"] is JsonValue nh && nh.TryGetValue(out bool nb) ? nb : null,
    };

    // What the controller answered, as the vector writes it.
    private static JsonObject Checked(MotorCheck got) =>
        new() { ["ok"] = got.Ok, ["reasons"] = new JsonArray(got.Reasons.Select(r => (JsonNode?)r).ToArray()) };

    // Every step's answer, from the .NET guard.
    private static JsonArray PlayCase(JsonObject v, JsonObject c)
    {
        var op = VectorParty(v, "operator");
        var robot = VectorParty(v, "robot");
        var person = VectorParty(v, "person");
        var stranger = VectorParty(v, "stranger");
        var ran = new RanLog();
        var orders = new List<JsonObject?>();
        var trust = new JsonObject { [op.Did] = op.Pin() };
        string mode = "";
        JsonNode? kept = null;
        RobotTools? guard = null;

        double[] where = c["where"] is JsonArray w ? Numbers(w) : new[] { 0.5, 0.5, 0.5 };
        bool? near = false;
        if (c.ContainsKey("nearHumans")) near = c["nearHumans"] is JsonValue nv && nv.TryGetValue(out bool b) ? b : null;

        Func<JsonNode?>? stops = null;
        JsonObject? stopAuthorities = null;
        List<string>? fleet = null;
        if (c["stops"] is JsonArray names)
        {
            var list = new JsonArray();
            foreach (var n in names) list.Add(v["stops"]![n!.GetValue<string>()]!.DeepClone());
            stops = () => list.DeepClone();
            stopAuthorities = trust;
            if (c["fleet"] is JsonArray f) fleet = f.Select(x => x!.GetValue<string>()).ToList();
        }
        Func<JsonObject?>? heartbeat = null;
        if (Text(c["heartbeat"]) is string beatName)
        {
            var beat = v["heartbeats"]![beatName] as JsonObject;
            heartbeat = () => beat;
        }
        Func<string, JsonObject?>? statusLists = null;
        if (Text(c["statusList"]) is string listName)
        {
            var list = v["statusLists"]![listName]!.AsObject();
            statusLists = _ => list;
        }
        Func<string, JsonObject, JsonObject?>? resolve = null;
        if (c.ContainsKey("resolve"))
        {
            var said = c["resolve"];
            resolve = (_, _) => Text(said) == "nan"
                // A point whose first number is not a number: it goes out as null.
                ? new JsonObject { ["point"] = new JsonArray(double.NaN, 0.5, 0.5) }
                : (JsonObject)said!.DeepClone();
        }
        TimeSpan repeatWindow = c["repeatWindow"] is JsonNode rw ? TimeSpan.FromSeconds(rw.GetValue<double>()) : TimeSpan.Zero;

        var opts = new RobotToolsOptions
        {
            Where = () => where,
            NearHumans = () => near,
            Stops = stops,
            StopAuthorities = stopAuthorities,
            Fleet = fleet,
            Heartbeat = heartbeat,
            StatusLists = statusLists,
            Resolve = resolve,
            RepeatWindow = repeatWindow,
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            ApprovalTimeout = TimeSpan.FromSeconds(10),
            Approve = r =>
            {
                switch (mode)
                {
                    case "none":
                        return null;
                    case "supersede":
                        // New text or speech came while the person was deciding.
                        guard!.Supersede();
                        break;
                    case "repeat":
                        return kept;
                }
                var who = mode == "stranger" ? stranger : person;
                string action = mode == "otherCall" ? r.ActionId + "-other" : r.ActionId;
                string robotDid = mode == "otherRobot" ? "did:web:other-robot.example" : r.RobotDid;
                string decision = mode == "reject" ? "reject" : "approve";
                var made = new JsonArray(PersonApproval(who, action, robotDid, decision));
                kept = made;
                return made;
            },
        };
        string grantName = Text(c["grant"]) ?? "main";
        var grant = v["grants"]![grantName]!.AsObject();
        guard = new RobotTools(ToolsKeeping(v["tools"]!.AsArray(), ran, orders), robot.Did, robot.Seed, grant, trust, opts);

        var output = new JsonArray();
        foreach (var s in c["steps"]!.AsArray())
        {
            mode = Text(s!["approval"]) ?? "";
            int before = ran.Count;
            var call = s["call"]!;
            JsonObject response = guard.Call(call["name"]!.GetValue<string>(), call["args"], Text(call["id"]) ?? "");
            var entries = guard.Entries();
            var entry = entries[^1];
            if (Text(entry["decision"]) == "already_done")
            {
                var o = response["output"]!.AsObject();
                o["repeat"] = TimeFree(o["repeat"]!.GetValue<string>());
            }
            bool called = ran.Count > before;
            var answer = new JsonObject
            {
                ["decision"] = entry["decision"]?.DeepClone(),
                ["reasons"] = entry["metadata"]?["reasons"]?.DeepClone(),
                ["response"] = response,
                ["hardwareCalled"] = called,
            };
            if (s["motor"] is JsonArray commands)
            {
                // The robot's controller checks each motor command against the order.
                JsonObject? order = null;
                lock (orders)
                {
                    if (called && orders.Count > 0) order = orders[^1];
                }
                var checkedCommands = new JsonArray();
                foreach (var m in commands)
                {
                    checkedCommands.Add(Checked(RobotTools.CheckMotorCommand(order!, robot.Did, trust, VectorMotorCommand(m!, robot.Pin()))));
                }
                answer["handOffLimits"] = order?["credentialSubject"]?["intent"]?["handOffLimits"]?.DeepClone();
                answer["motor"] = checkedCommands;
            }
            output.Add(answer);
        }
        return output;
    }

    [Fact]
    public void PlaysEverySharedCase()
    {
        var v = Vector();
        var cases = v["cases"]!.AsArray();
        Assert.Equal(55, cases.Count);
        var differ = new List<string>();
        foreach (var cv in cases)
        {
            var c = cv!.AsObject();
            var got = PlayCase(v, c);
            var want = new JsonArray(c["steps"]!.AsArray().Select(s => s!["expect"]!.DeepClone()).ToArray());
            if (!Same(got, want))
            {
                differ.Add($"{Text(c["name"])}\n  want {want.ToJsonString()}\n  got  {got.ToJsonString()}");
            }
        }
        Assert.True(differ.Count == 0, $"{differ.Count} cases differ:\n{string.Join("\n", differ)}");
    }

    // The vector's tool (or setup tool) with this name.
    private static JsonNode VectorTool(JsonObject v, string name) =>
        v["tools"]!.AsArray().Concat(v["setupTools"]!.AsArray()).First(t => Text(t!["name"]) == name)!;

    // A guard on grant with the tools in specs, a place, an approver and an
    // approve function that answers nothing.
    private static RobotTools SetupGuard(JsonObject v, JsonObject grant, IEnumerable<JsonNode> specs, List<JsonObject?> orders)
    {
        var robot = VectorParty(v, "robot");
        var person = VectorParty(v, "person");
        return new RobotTools(ToolsKeeping(specs, new RanLog(), orders), robot.Did, robot.Seed, grant, OperatorTrust(), new RobotToolsOptions
        {
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Where = () => Middle,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            Approve = _ => null,
        });
    }

    // The tool names a refusal asks to mark as needing approval.
    private static JsonArray MarkNamed(string words)
    {
        int start = words.IndexOf("so mark ", StringComparison.Ordinal);
        int end = words.IndexOf(" needsApproval: true", StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, words);
        start += "so mark ".Length;
        return new JsonArray(words[start..end].Split(", ").Select(n => (JsonNode?)n).ToArray());
    }

    // The limits the guard's hand-off tools that need no approval sign into
    // their orders: what the order of the first hand-off call that runs
    // carries (null when none runs or it carries none). A hand-off that needs
    // approval is refused here, since nobody approves.
    private static JsonNode? HandOffLimits(RobotTools guard, IEnumerable<JsonNode> specs, List<JsonObject?> orders)
    {
        foreach (var spec in specs.Where(s => Text(s["robotTool"]?["instruction"]) != null))
        {
            guard.Call(Text(spec["name"])!, new JsonObject { ["instruction"] = "wave" });
            if (orders.Count > 0 && orders[^1] is JsonObject order)
                return order["credentialSubject"]?["intent"]?["handOffLimits"]?.DeepClone();
        }
        return null;
    }

    [Fact]
    public void GuardBuildsOrRefusesEverySharedSetup()
    {
        var v = Vector();
        var setups = v["setups"]!.AsArray();
        Assert.Equal(17, setups.Count);
        foreach (var sv in setups)
        {
            var setup = sv!.AsObject();
            var specs = setup["tools"]!.AsArray().Select(n => VectorTool(v, n!.GetValue<string>())).ToList();
            var grant = v["grants"]![Text(setup["grant"]) ?? "main"]!.AsObject();
            var orders = new List<JsonObject?>();
            JsonObject got;
            try
            {
                using var guard = SetupGuard(v, grant, specs, orders);
                got = new JsonObject { ["refused"] = false, ["mark"] = new JsonArray(), ["handOffLimits"] = HandOffLimits(guard, specs, orders) };
            }
            catch (VouchException e)
            {
                got = new JsonObject { ["refused"] = true, ["mark"] = MarkNamed(e.Message), ["handOffLimits"] = null };
            }
            Assert.True(Same(got, setup["expect"]), $"{Text(setup["name"])}: want {setup["expect"]!.ToJsonString()}, got {got.ToJsonString()}");
        }
    }

    [Fact]
    public void ControllerChecksEverySharedOrder()
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var orders = v["orders"]!.AsArray();
        Assert.Equal(9, orders.Count);
        foreach (var ov in orders)
        {
            var played = ov!.AsObject();
            var order = played["order"]!.AsObject();
            var got = new JsonArray(played["commands"]!.AsArray()
                .Select(c => (JsonNode?)Checked(RobotTools.CheckMotorCommand(order, robot.Did, OperatorTrust(), VectorMotorCommand(c!, robot.Pin()))))
                .ToArray());
            Assert.True(Same(got, played["expect"]), $"{Text(played["name"])}: want {played["expect"]!.ToJsonString()}, got {got.ToJsonString()}");
        }
    }

    [Fact]
    public void GrantNamingAGripGatesItAndNarrowsTheHandOff()
    {
        var v = Vector();
        var op = VectorParty(v, "operator");
        var robot = VectorParty(v, "robot");
        var person = VectorParty(v, "person");
        RobotGrantOptions Gating(params string[] gated) => new()
        {
            Robot = robot.Did,
            Tools = new[] { "move_arm", "grip", "open_gripper", "run_instruction" },
            Area = new JsonObject { ["type"] = "box", ["minM"] = new JsonArray(0, 0, 0), ["maxM"] = new JsonArray(1, 1, 1) },
            Limits = new JsonObject { ["maxForceN"] = 20, ["maxSpeedMps"] = 0.5 },
            NeedsApproval = gated,
            Valid = TimeSpan.FromHours(1),
            MldsaSecretKey = op.MldsaSecret,
            MldsaPublicKey = op.MldsaPublic,
        };
        var grant = RobotTools.IssueRobotGrant(op.Did, op.Seed, Gating("grip"));
        // A guard without the grip cannot tell what the grant's grip does.
        var bare = new[] { "move_arm", "open_gripper", "run_instruction" }.Select(n => VectorTool(v, n));
        var refused = Assert.ThrowsAny<VouchException>(() => new RobotTools(ToolsKeeping(bare, new RanLog(), null), robot.Did, robot.Seed, grant, OperatorTrust(), new RobotToolsOptions
        {
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Where = () => Middle,
        }));
        Assert.Contains("so mark run_instruction needsApproval: true", refused.Message);
        // A grip whose own definition asks no person: the grant gates it.
        var freeGrip = VectorTool(v, "grip").DeepClone();
        freeGrip["robotTool"]!.AsObject().Remove("needsApproval");
        var specs = new[] { VectorTool(v, "move_arm"), freeGrip, VectorTool(v, "open_gripper"), VectorTool(v, "run_instruction") };
        var ran = new RanLog();
        var orders = new List<JsonObject?>();
        using var guard = new RobotTools(ToolsKeeping(specs, ran, orders), robot.Did, robot.Seed, grant, OperatorTrust(), new RobotToolsOptions
        {
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Where = () => Middle,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            Approve = _ => null,
        });
        var gripped = guard.Call("grip", new JsonObject { ["force_n"] = 15 });
        Assert.NotNull(Text(gripped["error"]));
        Assert.Equal(0, ran.Count);
        Assert.Equal("run_instruction ran", Text(guard.Call("run_instruction", new JsonObject { ["instruction"] = "wave" })["output"]));
        var order = orders.Single()!;
        var limits = order["credentialSubject"]!["intent"]!["handOffLimits"];
        Assert.True(Same(new JsonObject { ["maxForceN"] = 0, ["maxSpeedMps"] = 0.5 }, limits), limits?.ToJsonString());
        var grip = RobotTools.CheckMotorCommand(order, robot.Did, OperatorTrust(), Command(Middle, speed: 0, force: 15, robotKey: robot.Pin()));
        Assert.False(grip.Ok);
        Assert.Equal(new[] { "over_limits", "hand_off_limits: force_exceeded: 15N > 0N" }, grip.Reasons);
        Assert.Throws<VouchException>(() => RobotTools.IssueRobotGrant(op.Did, op.Seed, Gating("open_door")));
    }

    // A guard on the given grant, with a grip that needs a person.
    private static RobotTools GuardWith(Func<RobotApprovalRequest, JsonNode?> approve, JsonObject grant, JsonObject trust, Func<JsonNode?>? stops, RanLog ran)
    {
        var v = Vector();
        var person = VectorParty(v, "person");
        var op = VectorParty(v, "operator");
        var robot = VectorParty(v, "robot");
        var opts = new RobotToolsOptions
        {
            Where = () => new[] { 0.5, 0.5, 0.5 },
            NearHumans = () => false,
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            ApprovalTimeout = TimeSpan.FromSeconds(5),
            Approve = approve,
            Stops = stops,
            StopAuthorities = stops != null ? new JsonObject { [op.Did] = op.Pin() } : null,
        };
        return new RobotTools(VectorTools(v, ran), robot.Did, robot.Seed, grant, trust, opts);
    }

    private static JsonObject OperatorTrust()
    {
        var op = VectorParty(Vector(), "operator");
        return new JsonObject { [op.Did] = op.Pin() };
    }

    private static Func<RobotApprovalRequest, JsonNode?> ApproveBy(Party who) =>
        r => new JsonArray(PersonApproval(who, r.ActionId, r.RobotDid, "approve"));

    private static JsonObject MainGrant() => Vector()["grants"]!["main"]!.AsObject();

    private static JsonObject MoveArm() => new() { ["x"] = 0.2, ["y"] = 0.3, ["z"] = 0.1, ["speed_mps"] = 0.2 };

    private static string ErrorText(JsonObject r)
    {
        string? words = Text(r["error"]);
        Assert.True(words != null, "want a refusal, got " + r.ToJsonString());
        return words!;
    }

    [Fact]
    public void TamperedGrantNeverMovesTheRobot()
    {
        var person = VectorParty(Vector(), "person");
        var ran = new RanLog();
        var grant = MainGrant();
        grant["toolGrant"]!["credentialSubject"]!["intent"]!["resource"] = "robot/everything";
        var guard = GuardWith(ApproveBy(person), grant, OperatorTrust(), null, ran);
        Assert.Contains("signed grant does not hold", ErrorText(guard.Call("move_arm", MoveArm())));
        grant = MainGrant();
        grant["areaGrant"]!["credentialSubject"]!["physicalScope"]!["maxForceN"] = 500;
        guard = GuardWith(ApproveBy(person), grant, OperatorTrust(), null, ran);
        Assert.Contains("signed work area does not hold", ErrorText(guard.Call("grip", new JsonObject { ["force_n"] = 100 })));
        Assert.Equal(0, ran.Count);
    }

    [Fact]
    public void GrantCheckedWithTheWrongKeyIsRefused()
    {
        var v = Vector();
        var op = VectorParty(v, "operator");
        var stranger = VectorParty(v, "stranger");
        var ran = new RanLog();
        var trust = new JsonObject { [op.Did] = stranger.Pin() };
        var guard = GuardWith(ApproveBy(VectorParty(v, "person")), MainGrant(), trust, null, ran);
        Assert.Contains("signed grant does not hold", ErrorText(guard.Call("move_arm", MoveArm())));
        Assert.Equal(0, ran.Count);
    }

    [Fact]
    public void ApprovalWorksOnceAndForItsOwnCallOnly()
    {
        var person = VectorParty(Vector(), "person");
        var ran = new RanLog();
        JsonNode? first = null;
        var guard = GuardWith(r =>
        {
            // The approval of the call before, sent again.
            if (first != null) return first;
            first = new JsonArray(PersonApproval(person, r.ActionId, r.RobotDid, "approve"));
            return first;
        }, MainGrant(), OperatorTrust(), null, ran);
        var r = guard.Call("grip", new JsonObject { ["force_n"] = 10 }, "call-1");
        Assert.Equal("grip ran", Text(r["output"]));
        // The same arguments, the same approval: refused.
        Assert.Contains("does not hold for this exact call", ErrorText(guard.Call("grip", new JsonObject { ["force_n"] = 10 }, "call-1")));
        // Another call with that approval: refused.
        Assert.Contains("does not hold for this exact call", ErrorText(guard.Call("grip", new JsonObject { ["force_n"] = 12 }, "call-2")));
        Assert.Equal(1, ran.Count);
    }

    [Fact]
    public void StopArrivingWhileAPersonDecidesRefusesTheCall()
    {
        var v = Vector();
        var person = VectorParty(v, "person");
        var ran = new RanLog();
        var stops = new JsonArray();
        var stop = v["stops"]!["forRobot"]!;
        var guard = GuardWith(r =>
        {
            // The operator hits the emergency stop while the person approves.
            lock (stops) stops.Add(stop.DeepClone());
            return new JsonArray(PersonApproval(person, r.ActionId, r.RobotDid, "approve"));
        }, MainGrant(), OperatorTrust(), () =>
        {
            lock (stops) return stops.DeepClone();
        }, ran);
        Assert.Contains("emergency stop", ErrorText(guard.Call("grip", new JsonObject { ["force_n"] = 10 })));
        Assert.Equal(0, ran.Count);
    }

    [Fact]
    public void StopsThatCannotBeReadCountAsAStop()
    {
        var v = Vector();
        var ran = new RanLog();
        var feeds = new Func<JsonNode?>[]
        {
            () => new JsonArray(new JsonObject { ["not"] = "a stop" }),
            () => throw new InvalidOperationException("the stop feed is down"),
            () => throw new NullReferenceException("the stop feed crashed"),
        };
        foreach (var stops in feeds)
        {
            var guard = GuardWith(ApproveBy(VectorParty(v, "person")), MainGrant(), OperatorTrust(), stops, ran);
            Assert.Contains("emergency stop", ErrorText(guard.Call("move_arm", MoveArm())));
        }
        Assert.Equal(0, ran.Count);
    }

    // grip needs a person and the tools that run without one use no force, so
    // a command handed to the controller uses none either.
    private static MotorCommand Command(double[] point, double speed = 0.2, JsonNode? stops = null, JsonObject? stopAuthorities = null, JsonObject? robotKey = null, double? force = 0) => new()
    {
        Point = point, ForceN = force, SpeedMps = speed, NearHumans = false,
        Stops = stops, StopAuthorities = stopAuthorities, RobotKey = robotKey,
    };

    private static readonly double[] Middle = { 0.5, 0.5, 0.5 };

    [Fact]
    public void HandOffOrderIsCheckedByTheRobotController()
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var person = VectorParty(v, "person");
        var ran = new RanLog();
        var tools = VectorTools(v, ran);
        Assert.Equal("run_instruction", tools[5].Spec["name"]!.GetValue<string>());
        JsonObject? order = null;
        tools[5] = new RobotTool(tools[5].Spec, call =>
        {
            order = call.Order;
            return "handed over";
        });
        var guard = new RobotTools(tools, robot.Did, robot.Seed, MainGrant(), OperatorTrust(), new RobotToolsOptions
        {
            Where = () => Middle,
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            Approve = _ => null,
        });
        var r = guard.Call("run_instruction", new JsonObject { ["instruction"] = "pick up the cup" });
        Assert.Equal("handed over", Text(r["output"]));
        Assert.NotNull(order);

        var ok = RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), Command(Middle, robotKey: robot.Pin()));
        Assert.True(ok.Ok, string.Join(",", ok.Reasons));
        Assert.Equal("pick up the cup", ok.Instruction);
        // grip needs a person, and the tools that run without one use no force,
        // so a step handed to the controller may use no force either.
        var limits = order!["credentialSubject"]!["intent"]!["handOffLimits"]!;
        Assert.Equal(0, limits["maxForceN"]!.GetValue<double>());
        Assert.Equal(0.5, limits["maxSpeedMps"]!.GetValue<double>());
        var grip = Command(Middle, speed: 0, force: 15, robotKey: robot.Pin());
        Assert.Equal(new[] { "over_limits", "hand_off_limits: force_exceeded: 15N > 0N" },
            RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), grip).Reasons);
        // A command that does not say its force, or whose force is not a number: refused.
        Assert.False(RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), Command(Middle, force: null, robotKey: robot.Pin())).Ok);
        Assert.False(RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), Command(Middle, force: double.NaN, robotKey: robot.Pin())).Ok);
        // The limits taken out of the order, or raised: the order no longer holds.
        foreach (var changed in new JsonNode?[] { null, new JsonObject { ["maxForceN"] = 20 } })
        {
            var widened = (JsonObject)order!.DeepClone();
            var intent = widened["credentialSubject"]!["intent"]!.AsObject();
            if (changed is null) intent.Remove("handOffLimits");
            else intent["handOffLimits"] = changed;
            Assert.Equal(new[] { "order_not_verified" }, RobotTools.CheckMotorCommand(widened, robot.Did, OperatorTrust(), grip).Reasons);
        }
        // A did:key robot with another key given: refused.
        Assert.Equal(new[] { "order_not_verified" },
            RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), Command(Middle, robotKey: VectorParty(v, "stranger").Pin())).Reasons);
        Assert.Equal(new[] { "outside_area" }, RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), Command(new[] { 2, 0.5, 0.5 }, robotKey: robot.Pin())).Reasons);
        Assert.False(RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), Command(new[] { double.NaN, 0.5, 0.5 }, robotKey: robot.Pin())).Ok);
        // A did:key robot's ML-DSA key is not in its DID, so it needs its pin.
        Assert.Equal(new[] { "order_not_verified" }, RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), Command(Middle)).Reasons);
        var fast = RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), Command(Middle, speed: 3, robotKey: robot.Pin()));
        Assert.NotEmpty(fast.Reasons);
        Assert.Equal("over_limits", fast.Reasons[0]);
        var tampered = (JsonObject)order!.DeepClone();
        tampered["credentialSubject"]!["intent"]!["instruction"] = "throw the cup";
        Assert.Equal(new[] { "order_not_verified" }, RobotTools.CheckMotorCommand(tampered, robot.Did, OperatorTrust(), Command(Middle, robotKey: robot.Pin())).Reasons);
        var stopped = Command(Middle, stops: new JsonArray(v["stops"]!["forRobot"]!.DeepClone()), stopAuthorities: OperatorTrust(), robotKey: robot.Pin());
        Assert.Equal(new[] { "stopped" }, RobotTools.CheckMotorCommand(order!, robot.Did, OperatorTrust(), stopped).Reasons);
    }

    [Fact]
    public void PeerMessageIsReadOnceAndOnlyUnchanged()
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var other = VectorParty(v, "person");
        var stranger = VectorParty(v, "stranger");
        var ran = new RanLog();
        var guard = new RobotTools(VectorTools(v, ran), robot.Did, robot.Seed, MainGrant(), OperatorTrust(), new RobotToolsOptions
        {
            Where = () => Middle,
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Approvers = new JsonObject { [other.Did] = other.Pin() },
            Approve = _ => null,
            Peers = new JsonObject { [other.Did] = other.Pin() },
        });
        var message = RobotTools.RobotPeerMessage(other.Did, other.Seed, other.MldsaSecret, other.MldsaPublic, robot.Did, "the shelf is clear");
        Assert.Equal("the shelf is clear", guard.ReadPeerMessage(message));
        // The same message again: dropped.
        Assert.Null(guard.ReadPeerMessage(message));
        var changed = RobotTools.RobotPeerMessage(other.Did, other.Seed, other.MldsaSecret, other.MldsaPublic, robot.Did, "go");
        changed["text"] = "drive into the wall";
        Assert.Null(guard.ReadPeerMessage(changed));
        // From a robot this one does not know: dropped.
        var unknown = RobotTools.RobotPeerMessage(stranger.Did, stranger.Seed, stranger.MldsaSecret, stranger.MldsaPublic, robot.Did, "hello");
        Assert.Null(guard.ReadPeerMessage(unknown));
        Assert.Equal(new[] { "accepted", "refused", "refused", "refused" }, guard.Entries().Select(e => Text(e["decision"])).ToArray());
        var record = guard.SignedRecord();
        Assert.NotNull(record);
        Assert.Equal(4, record!["count"]!.GetValue<long>());
    }

    [Fact]
    public void FreshHeartbeatRunsAndForgedOneDoesNot()
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var stranger = VectorParty(v, "stranger");
        var person = VectorParty(v, "person");
        var digest = v["heartbeats"]!["stale"]!["credentialSubject"]!["motionDigest"]!;
        // A heartbeat in the robot's name, signed with who's key.
        JsonObject Beat(Party who)
        {
            var p = new JsonObject
            {
                ["robotDid"] = robot.Did, ["sessionId"] = "urn:uuid:session-2", ["intervalIndex"] = 0,
                ["intervalSeconds"] = 10, ["motionDigest"] = digest.DeepClone(), ["validFrom"] = Iso(DateTimeOffset.UtcNow),
                ["mldsaSecretKey"] = who.MldsaSecretB64, ["mldsaPublicKey"] = who.MldsaPublicB64,
            };
            return JsonNode.Parse(VouchRobotics.BuildRobotHeartbeat(who.SeedB64, p.ToJsonString()))!.AsObject();
        }
        foreach (var (beat, runs) in new[] { (Beat(robot), true), (Beat(stranger), false) })
        {
            var ran = new RanLog();
            var guard = new RobotTools(VectorTools(v, ran), robot.Did, robot.Seed, MainGrant(), OperatorTrust(), new RobotToolsOptions
            {
                Where = () => Middle,
                NearHumans = () => false,
                MldsaSecretKey = robot.MldsaSecret,
                MldsaPublicKey = robot.MldsaPublic,
                Approvers = new JsonObject { [person.Did] = person.Pin() },
                Approve = _ => null,
                Heartbeat = () => beat,
            });
            var r = guard.Call("move_arm", MoveArm());
            Assert.True(r.ContainsKey("output") == runs, r.ToJsonString());
            Assert.Equal(runs ? 1 : 0, ran.Count);
        }
    }

    [Fact]
    public void CancellationReplacesAWaitingCall()
    {
        var person = VectorParty(Vector(), "person");
        var ran = new RanLog();
        RobotTools? guard = null;
        guard = GuardWith(r =>
        {
            // The Live session cancels this call while the person decides.
            guard!.Respond(new JsonObject { ["ids"] = new JsonArray(r.CallId) });
            return new JsonArray(PersonApproval(person, r.ActionId, r.RobotDid, "approve"));
        }, MainGrant(), OperatorTrust(), null, ran);
        var answers = guard.Respond(new JsonObject
        {
            ["functionCalls"] = new JsonArray(new JsonObject
            {
                ["id"] = "fc-1", ["name"] = "grip", ["args"] = new JsonObject { ["force_n"] = 10 },
            }),
        });
        Assert.Single(answers);
        Assert.Equal("fc-1", Text(answers[0]["id"]));
        Assert.Contains("Vouch Protocol refused grip", ErrorText(answers[0]["response"]!.AsObject()));
        Assert.Equal(0, ran.Count);
    }

    private static JsonObject WebGrant(Party issuer, Party robot) => RobotTools.IssueRobotGrant(issuer.Did, issuer.Seed, new RobotGrantOptions
    {
        Robot = robot.Did,
        MldsaSecretKey = issuer.MldsaSecret,
        MldsaPublicKey = issuer.MldsaPublic,
        Tools = new[] { "move_arm", "grip", "run_instruction" },
        Area = new JsonObject { ["type"] = "box", ["minM"] = new JsonArray(0, 0, 0), ["maxM"] = new JsonArray(1, 1, 1) },
        Limits = new JsonObject { ["maxForceN"] = 20, ["maxSpeedMps"] = 0.5 },
        Valid = TimeSpan.FromHours(1),
    });

    private static RobotTools WebGuard(Party robot, JsonObject grant, JsonObject trust, List<RobotTool> tools)
    {
        var person = VectorParty(Vector(), "person");
        return new RobotTools(tools, robot.Did, robot.Seed, grant, trust, new RobotToolsOptions
        {
            Where = () => Middle,
            NearHumans = () => false,
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            Approve = _ => null,
        });
    }

    [Fact]
    public void DidWebRobotMovesUnderADidWebOperatorGrant()
    {
        var op = WebParty("operator.example");
        var robot = WebParty("robot.example");
        var ran = new RanLog();
        var trust = new JsonObject { [op.Did] = op.Pin() };
        var guard = WebGuard(robot, WebGrant(op, robot), trust, VectorTools(Vector(), ran));
        var r = guard.Call("move_arm", MoveArm());
        Assert.Equal("move_arm ran", Text(r["output"]));
        Assert.Equal(1, ran.Count);
    }

    [Fact]
    public void DidWebGrantFromAnOperatorTheRobotDoesNotTrustIsRefused()
    {
        var op = WebParty("operator.example");
        var stranger = WebParty("stranger.example");
        var robot = WebParty("robot.example");
        var ran = new RanLog();
        var trust = new JsonObject { [op.Did] = op.Pin() };
        var guard = WebGuard(robot, WebGrant(stranger, robot), trust, VectorTools(Vector(), ran));
        Assert.Contains("signed grant does not hold", ErrorText(guard.Call("move_arm", MoveArm())));
        Assert.Equal(0, ran.Count);
    }

    [Fact]
    public void DidWebRobotHandsOffAndItsControllerChecksWithItsKey()
    {
        var op = WebParty("operator.example");
        var robot = WebParty("robot.example");
        var ran = new RanLog();
        var trust = new JsonObject { [op.Did] = op.Pin() };
        var tools = VectorTools(Vector(), ran);
        JsonObject? order = null;
        tools[5] = new RobotTool(tools[5].Spec, call =>
        {
            order = call.Order;
            return "handed over";
        });
        var guard = WebGuard(robot, WebGrant(op, robot), trust, tools);
        Assert.Equal("handed over", Text(guard.Call("run_instruction", new JsonObject { ["instruction"] = "pick up the cup" })["output"]));
        Assert.NotNull(order);

        var got = RobotTools.CheckMotorCommand(order!, robot.Did, trust, Command(Middle, robotKey: robot.Pin()));
        Assert.True(got.Ok, string.Join(",", got.Reasons));
        // Without the robot's key a did:web order cannot be checked.
        Assert.Equal(new[] { "robot_key_needed" }, RobotTools.CheckMotorCommand(order!, robot.Did, trust, Command(Middle)).Reasons);
        // Another key (a stranger's, the operator's): refused.
        foreach (var key in new[] { WebParty("robot.example").Pin(), op.Pin() })
        {
            Assert.Equal(new[] { "order_not_verified" },
                RobotTools.CheckMotorCommand(order!, robot.Did, trust, Command(Middle, robotKey: key)).Reasons);
        }
        // The robot's key never lets the robot start a grant.
        var self = new JsonObject { [robot.Did] = robot.Pin() };
        Assert.Equal(new[] { "order_not_verified" },
            RobotTools.CheckMotorCommand(order!, robot.Did, self, Command(Middle, robotKey: robot.Pin())).Reasons);
    }

    private static RobotTools SinkGuard(Action<string> sink, RanLog ran)
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var person = VectorParty(v, "person");
        return new RobotTools(VectorTools(v, ran), robot.Did, robot.Seed, MainGrant(), OperatorTrust(), new RobotToolsOptions
        {
            Where = () => Middle,
            NearHumans = () => false,
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            Approve = _ => null,
            Peers = new JsonObject { [person.Did] = person.Pin() },
            OnRecord = sink,
        });
    }

    [Fact]
    public void RecordSinkThatFailsRefusesTheCall()
    {
        var ran = new RanLog();
        var guard = SinkGuard(_ => throw new IOException("the disk is full"), ran);
        Assert.Contains("its record could not be written", ErrorText(guard.Call("move_arm", MoveArm())));
        Assert.Equal(0, ran.Count);
        Assert.Empty(guard.Entries());
        Assert.Equal("", guard.TrailText());
        // A refusal stands when its record is not taken.
        Assert.Contains("Vouch Protocol refused", ErrorText(guard.Call("grip", new JsonObject { ["force_n"] = 100 })));
        // A peer message whose record is not taken is refused.
        var v = Vector();
        var other = VectorParty(v, "person");
        var message = RobotTools.RobotPeerMessage(other.Did, other.Seed, other.MldsaSecret, other.MldsaPublic, VectorParty(v, "robot").Did, "go");
        Assert.Null(guard.ReadPeerMessage(message));
        Assert.Empty(guard.Entries());
        Assert.Equal(0, ran.Count);
    }

    [Fact]
    public void RecordSinkGetsExactlyTheTrailLines()
    {
        var ran = new RanLog();
        var lines = new List<string>();
        var guard = SinkGuard(lines.Add, ran);
        Assert.Equal("move_arm ran", Text(guard.Call("move_arm", MoveArm())["output"]));
        ErrorText(guard.Call("grip", new JsonObject { ["force_n"] = 100 }));
        Assert.Equal(2, lines.Count);
        Assert.Equal(string.Join("\n", lines) + "\n", guard.TrailText());
    }

    [Fact]
    public void ApprovalThatComesAfterItsWaitIsRefused()
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var person = VectorParty(v, "person");
        var ran = new RanLog();
        var start = DateTimeOffset.Now;
        var now = start;
        var guard = new RobotTools(VectorTools(v, ran), robot.Did, robot.Seed, MainGrant(), OperatorTrust(), new RobotToolsOptions
        {
            Where = () => Middle,
            NearHumans = () => false,
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            ApprovalTimeout = TimeSpan.FromSeconds(5),
            Clock = () => now,
            Approve = r =>
            {
                var made = new JsonArray(PersonApproval(person, r.ActionId, r.RobotDid, "approve"));
                // The robot's clock says the wait is over when the answer comes.
                now = start.AddSeconds(20);
                return made;
            },
        });
        Assert.Contains("no person approved it in time", ErrorText(guard.Call("grip", new JsonObject { ["force_n"] = 10 })));
        Assert.Equal(0, ran.Count);
    }

    [Fact]
    public void CheckedAgainMustBeTheCallThatWasSigned()
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var person = VectorParty(v, "person");
        var approvers = new JsonObject { [person.Did] = person.Pin() };
        var started = VouchRules.RobotToolRules(new JsonObject
        {
            ["fn"] = "start",
            ["robot"] = new JsonObject { ["did"] = robot.Did, ["mldsaPublicKey"] = robot.MldsaPublicB64 },
            ["grant"] = MainGrant().DeepClone(),
            ["trust"] = OperatorTrust(),
            ["tools"] = v["tools"]!.DeepClone(),
            ["where"] = true,
            ["approve"] = true,
            ["approvers"] = approvers,
        });
        var tool = started["tools"]!.AsArray().First(t => Text(t!["name"]) == "move_arm")!;
        JsonObject Check(JsonObject args, string callId, JsonNode? signed)
        {
            var req = new JsonObject
            {
                ["fn"] = "check",
                ["robot"] = new JsonObject
                {
                    ["did"] = robot.Did, ["seed"] = robot.SeedB64,
                    ["mldsaSecretKey"] = robot.MldsaSecretB64, ["mldsaPublicKey"] = robot.MldsaPublicB64,
                },
                ["grant"] = MainGrant().DeepClone(),
                ["trust"] = OperatorTrust(),
                ["name"] = "move_arm",
                ["tool"] = tool.DeepClone(),
                ["arguments"] = args,
                ["callId"] = callId,
                ["nowMs"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                ["nearHumans"] = false,
                ["where"] = new JsonArray(0.5, 0.5, 0.5),
            };
            if (signed != null) req["signed"] = signed.DeepClone();
            return VouchRules.RobotToolRules(req);
        }
        var first = Check(MoveArm(), "call-1", null);
        Assert.True(first["ok"]!.GetValue<bool>(), first.ToJsonString());
        var signed = first["signed"]!;
        Assert.True(Check(MoveArm(), "call-1", signed)["ok"]!.GetValue<bool>());
        var moved = MoveArm();
        moved["x"] = 0.9;
        foreach (var again in new[] { Check(moved, "call-1", signed), Check(MoveArm(), "call-2", signed) })
        {
            Assert.False(again["ok"]!.GetValue<bool>(), again.ToJsonString());
            Assert.True(JsonNode.DeepEquals(new JsonArray("grant_not_verified"), again["decision"]!["reasons"]), again.ToJsonString());
        }
    }

    [Fact]
    public void ArgumentsChangedWhileAPersonDecidesDoNotReachTheRobot()
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var person = VectorParty(v, "person");
        var ran = new RanLog();
        var tools = VectorTools(v, ran);
        int grip = tools.FindIndex(t => Text(t.Spec["name"]) == "grip");
        JsonObject? got = null;
        tools[grip] = new RobotTool(tools[grip].Spec, call =>
        {
            got = call.Arguments;
            return "gripped";
        });
        var args = new Dictionary<string, object?> { ["force_n"] = 10 };
        var guard = new RobotTools(tools, robot.Did, robot.Seed, MainGrant(), OperatorTrust(), new RobotToolsOptions
        {
            Where = () => Middle,
            NearHumans = () => false,
            MldsaSecretKey = robot.MldsaSecret,
            MldsaPublicKey = robot.MldsaPublic,
            Approvers = new JsonObject { [person.Did] = person.Pin() },
            Approve = r =>
            {
                args["force_n"] = 500;
                r.Arguments["force_n"] = 500;
                return new JsonArray(PersonApproval(person, r.ActionId, r.RobotDid, "approve"));
            },
        });
        Assert.Equal("gripped", Text(guard.Call("grip", args)["output"]));
        Assert.Equal(10, got!["force_n"]!.GetValue<double>());
    }

    [Fact]
    public void DeclarationsAreTheOnesPythonGives()
    {
        var guard = GuardWith(_ => null, MainGrant(), OperatorTrust(), null, new RanLog());
        var want = JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "gemini-robotics-declarations.json")));
        var got = guard.Declarations();
        Assert.True(JsonNode.DeepEquals(want, got), got.ToJsonString());
        // The caller's copy is its own.
        got.Clear();
        Assert.NotEmpty(guard.Declarations());
    }

    [Fact]
    public void DisposedGuardClearsTheSeedAndRefuses()
    {
        var ran = new RanLog();
        var person = VectorParty(Vector(), "person");
        var guard = GuardWith(ApproveBy(person), MainGrant(), OperatorTrust(), null, ran);
        var seed = (byte[])typeof(RobotTools)
            .GetField("_seed", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(guard)!;
        var secret = (byte[])typeof(RobotTools)
            .GetField("_mldsaSecret", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(guard)!;
        Assert.Contains(seed, b => b != 0);
        Assert.Contains(secret, b => b != 0);
        guard.Dispose();
        guard.Dispose();
        Assert.All(seed, b => Assert.Equal(0, b));
        Assert.All(secret, b => Assert.Equal(0, b));
        Assert.Throws<ObjectDisposedException>(() => guard.Call("move_arm", MoveArm()));
        Assert.Throws<ObjectDisposedException>(() => guard.Respond(new JsonObject { ["name"] = "move_arm", ["args"] = MoveArm() }));
        Assert.Throws<ObjectDisposedException>(() => guard.SignedRecord());
        Assert.Throws<ObjectDisposedException>(() => guard.ReadPeerMessage(new JsonObject()));
        Assert.Equal(0, ran.Count);
    }

    [Fact]
    public void DisposeWhileAPersonDecidesRefusesTheCall()
    {
        var person = VectorParty(Vector(), "person");
        var ran = new RanLog();
        RobotTools? guard = null;
        guard = GuardWith(r =>
        {
            guard!.Dispose();
            return new JsonArray(PersonApproval(person, r.ActionId, r.RobotDid, "approve"));
        }, MainGrant(), OperatorTrust(), null, ran);
        ErrorText(guard.Call("grip", new JsonObject { ["force_n"] = 10 }));
        Assert.Equal(0, ran.Count);
    }

    // The credential with its Ed25519 proof alone.
    private static void DropMldsaProof(JsonNode credential)
    {
        var proofs = credential["proof"]!.AsArray();
        var kept = proofs.Where(p => !Text(p!["cryptosuite"])!.StartsWith("mldsa", StringComparison.Ordinal))
            .Select(p => p!.DeepClone()).ToArray();
        Assert.True(kept.Length == proofs.Count - 1, "the credential had no ML-DSA proof");
        // One proof is written as an object, as an Ed25519-only signer writes it.
        credential["proof"] = kept[0];
    }

    [Fact]
    public void GrantWithoutItsMldsaProofNeverMovesTheRobot()
    {
        var person = VectorParty(Vector(), "person");
        foreach (var part in new[] { "toolGrant", "areaGrant" })
        {
            var ran = new RanLog();
            var grant = MainGrant();
            DropMldsaProof(grant[part]!);
            var guard = GuardWith(ApproveBy(person), grant, OperatorTrust(), null, ran);
            ErrorText(guard.Call("move_arm", MoveArm()));
            Assert.Equal(0, ran.Count);
        }
    }

    [Fact]
    public void StopWithItsEd25519ProofAloneStillStops()
    {
        var v = Vector();
        var stop = v["stops"]!["forRobot"]!.DeepClone();
        DropMldsaProof(stop);
        var ran = new RanLog();
        var guard = GuardWith(ApproveBy(VectorParty(v, "person")), MainGrant(), OperatorTrust(), () => new JsonArray(stop.DeepClone()), ran);
        Assert.Contains("emergency stop", ErrorText(guard.Call("move_arm", MoveArm())));
        Assert.Equal(0, ran.Count);
    }

    [Fact]
    public void RobotWithNoMldsaKeyDoesNotStartByDefault()
    {
        var v = Vector();
        var robot = VectorParty(v, "robot");
        var e = Assert.Throws<VouchException>(() =>
            new RobotTools(VectorTools(v, new RanLog()), robot.Did, robot.Seed, MainGrant(), OperatorTrust()));
        Assert.Contains("this signer holds no post-quantum key", e.Message);
        Assert.Throws<ArgumentException>(() => new RobotTools(VectorTools(v, new RanLog()), robot.Did, robot.Seed, MainGrant(),
            OperatorTrust(), new RobotToolsOptions { MldsaPublicKey = robot.MldsaPublic }));
    }

    [Fact]
    public void Ed25519OnlyGrantNeedsTheLoggedOptOut()
    {
        var op = WebParty("operator.example");
        var robot = WebParty("robot.example");
        var grant = RobotTools.IssueRobotGrant(op.Did, op.Seed, new RobotGrantOptions
        {
            Robot = robot.Did,
            Tools = new[] { "move_arm", "run_instruction" },
            Area = new JsonObject { ["type"] = "box", ["minM"] = new JsonArray(0, 0, 0), ["maxM"] = new JsonArray(1, 1, 1) },
            Limits = new JsonObject { ["maxForceN"] = 20, ["maxSpeedMps"] = 0.5 },
            Valid = TimeSpan.FromHours(1),
            PostQuantum = false,
        });
        var trust = new JsonObject { [op.Did] = op.Public };

        // The default guard refuses the Ed25519-only grant.
        var ran = new RanLog();
        var strict = WebGuard(robot, grant, trust, VectorTools(Vector(), ran));
        ErrorText(strict.Call("move_arm", MoveArm()));
        Assert.Equal(0, ran.Count);

        var tools = VectorTools(Vector(), ran);
        JsonObject? order = null;
        tools[5] = new RobotTool(tools[5].Spec, call =>
        {
            order = call.Order;
            return "handed over";
        });
        var log = new StringWriter();
        var before = Console.Error;
        MotorCheck got;
        try
        {
            Console.SetError(TextWriter.Synchronized(log));
            using var guard = new RobotTools(tools, robot.Did, robot.Seed, grant, trust, new RobotToolsOptions
            {
                Where = () => Middle,
                NearHumans = () => false,
                Approvers = new JsonObject { [op.Did] = op.Public },
                Approve = _ => null,
                PostQuantum = false,
            });
            Assert.Equal("move_arm ran", Text(guard.Call("move_arm", MoveArm())["output"]));
            Assert.Equal("handed over", Text(guard.Call("run_instruction", new JsonObject { ["instruction"] = "wave" })["output"]));
            var command = new MotorCommand
            {
                Point = Middle, ForceN = 0, SpeedMps = 0.2, NearHumans = false, PostQuantum = false,
                RobotKey = new JsonObject { ["ed25519"] = robot.Public },
            };
            got = RobotTools.CheckMotorCommand(order!, robot.Did, trust, command);
        }
        finally
        {
            Console.SetError(before);
        }
        Assert.True(got.Ok, string.Join(",", got.Reasons));
        Assert.Contains("The robot tools guard runs with postQuantum: false", log.ToString());
        Assert.Contains("The motor check runs with postQuantum: false", log.ToString());
    }
}
