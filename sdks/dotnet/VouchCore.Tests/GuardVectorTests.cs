using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;
using Xunit.Abstractions;

namespace VouchProtocol.Core.Tests;

/// <summary>The shared guard vectors, the same in every language: what a guard says to a call.</summary>
public partial class GuardVectorTests
{
    private readonly ITestOutputHelper _output;

    public GuardVectorTests(ITestOutputHelper output) => _output = output;

    internal static JsonObject Vector(string path)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string file = Path.Combine(dir.FullName, "test-vectors", path);
            if (File.Exists(file)) return JsonNode.Parse(File.ReadAllText(file))!.AsObject();
        }
        throw new FileNotFoundException("test-vectors/" + path);
    }

    /// <summary>What a case says the outside world answers, and what it was asked.</summary>
    private sealed class Host : IReplayStore
    {
        private readonly JsonObject _case;

        internal Host(JsonObject one)
        {
            _case = one;
            foreach ((string did, JsonNode? log) in one["answers"]?["logs"]?.AsObject() ?? new JsonObject())
                if (log?["seen"]?.GetValue<string>() is string version) Seen.Keep(did, version);
        }

        internal Dictionary<string, List<string>> Asked { get; } = new();

        internal JsonObject? Marked { get; private set; }

        internal List<string> Log { get; } = new();

        /// <summary>The versions of DID logs this host saw before the case.</summary>
        internal SeenVersions Seen { get; } = new();

        internal GuardOptions Options()
        {
            HashSet<string> can = (_case["can"]?.AsArray() ?? new JsonArray()).Select(k => k!.GetValue<string>()).ToHashSet();
            Func<string, string?>? Text(string kind) => can.Contains(kind) ? name => Answer(kind, name) switch { JsonObject o => o.ToJsonString(), var text => text?.GetValue<string>() } : null;
            return new GuardOptions
            {
                ReplayStore = this,
                Clock = () => DateTimeOffset.Parse(_case["now"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture),
                Log = Log.Add,
                EscrowKey = _case["escrowKey"]?.GetValue<string>(),
                FetchDocument = Text("documents"),
                FetchDidLog = can.Contains("logs") ? did => Known("logs", did)["text"]!.GetValue<string>() : null,
                FetchStatusList = Text("statusLists"),
                AuthoritySource = Text("authority") is { } authority ? (did, _) => authority(did) : null,
                LastPulse = can.Contains("lastPulse") ? did => Known("lastPulse", did)["at"] is JsonNode at ? DateTimeOffset.Parse(at.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture) : null : null,
                Epochs = can.Contains("epochs") ? did => Said(Known("epochs", did)) : null,
                RevocationRegistry = can.Contains("registry") ? did => Known("registry", did).GetValue<bool>() : null,
                Spiffe = _case["workspace"] is JsonObject w
                    ? new SpiffeBindings(w["bindings"]!.AsArray().Select(b => b!.ToJsonString()).ToArray())
                    {
                        TrustDomains = w["trustDomains"]?.AsArray().Select(d => d!.GetValue<string>()).ToArray(),
                        AcceptPresented = w["acceptPresented"]!.GetValue<bool>(),
                        ClockSkewSeconds = w["clockSkewSeconds"]!.GetValue<ulong>(),
                    }
                    : null,
            };
        }

        private static Dictionary<string, long> Said(JsonNode epochs)
        {
            if (epochs["by"] is JsonObject by) return by.ToDictionary(a => a.Key, a => a.Value!.GetValue<long>());
            // A case that names no authority.
            return epochs["epoch"] is JsonNode epoch ? new Dictionary<string, long> { ["did:web:authority.example"] = epoch.GetValue<long>() } : new Dictionary<string, long>();
        }

        internal double? Amount() => Answer("amount", "call") is JsonValue v && v.TryGetValue(out double spent) ? spent : null;

        private JsonNode Known(string kind, string name) => Answer(kind, name) ?? throw new TimeoutException();

        private JsonNode? Answer(string kind, string name)
        {
            if (!Asked.TryGetValue(kind, out List<string>? names)) Asked[kind] = names = new List<string>();
            names.Add(name);
            return _case["answers"]?[kind]?[name];
        }

        public bool CheckAndMark(string key, DateTimeOffset expiresAt, DateTimeOffset now)
        {
            Marked = new JsonObject { ["key"] = key, ["expiresAt"] = (expiresAt - DateTimeOffset.UnixEpoch).TotalSeconds };
            return (_case["store"]?.GetValue<string>() ?? "first") switch { "first" => true, "used" => false, _ => throw new TimeoutException() };
        }
    }

    /// <summary>Whether two values are one in canonical JSON, where 1.0 and 1 are the same number.</summary>
    private static bool Same(JsonNode? a, JsonNode? b)
    {
        static string Written(JsonNode? value) => Vouch.Canonicalize(new JsonArray(value?.DeepClone()).ToJsonString());
        return Written(a) == Written(b);
    }

    private static JsonNode? Value(string? text) => text is null ? null : JsonValue.Create(text);

    /// <summary>A decision with every member it has, as the vectors write it.</summary>
    private static JsonObject Written(Decision d) => new()
    {
        ["allowed"] = d.Allowed,
        ["reason"] = Value(d.Reason),
        ["detail"] = Value(d.Detail),
        ["help"] = Value(d.Help),
        ["issuer"] = Value(d.Issuer),
        ["ruleId"] = Value(d.RuleId),
        ["tier"] = Value(d.Tier),
        ["note"] = Value(d.Note),
        ["log"] = Value(d.LogLine),
        ["code"] = Value(d.Code),
        ["passport"] = d.Passport.ValueKind == JsonValueKind.Undefined ? null : JsonNode.Parse(d.Passport.GetRawText()),
    };

    /// <summary>What differs from the decision of the case, or null.</summary>
    private static string? Difference(JsonObject one, Decision got, Host host, bool coreHelp = true)
    {
        JsonObject written = Written(got), expected = one["expect"]!.DeepClone().AsObject();
        // The help is not in the vector: it comes from the shared table.
        string? table = got.Allowed || got.Reason is null ? null : Vouch.HelpFor(got.Reason, got.Detail);
        if (coreHelp && got.Help != table) return $"help: {got.Help ?? "null"}, the shared table says {table ?? "null"}";
        written.Remove("help");
        if (one["freeNote"]?.GetValue<bool>() == true)
            foreach (string free in new[] { "note", "log" }) { written.Remove(free); expected.Remove(free); }
        foreach (string member in expected.Select(m => m.Key).Union(written.Select(m => m.Key)))
            if (!Same(written[member], expected[member]))
                return $"{member}: {written[member]?.ToJsonString() ?? "null"}, not {expected[member]?.ToJsonString() ?? "null"}";
        foreach ((string did, JsonNode? version) in one["seen"]?.AsObject() ?? new JsonObject())
            if (host.Seen.Get(did) != version!.GetValue<string>()) return $"seen: {host.Seen.Get(did)}, not {version}";
        if (host.Log.Count != 1 || host.Log[0] != got.LogLine) return "the log: " + string.Join(" | ", host.Log);
        return null;
    }

    private static Guard Made(string policy, Host host, string? file, CoreRules core)
        => new(Policy.Read("<vector>", file, w => w.WriteBase64String("textB64", GuardNative.Utf8.GetBytes(policy)), environment: false), host.Options(), core, host.Seen);

    /// <summary>Why a case is not for this guard, or null.</summary>
    private static string? NotForUs(JsonObject one)
    {
        if (one["languages"] is JsonArray languages && !languages.Any(l => l!.GetValue<string>() == "dotnet")) return one["why"]!.GetValue<string>();
        if (one["notYet"] is JsonArray later && later.Any(l => l!.GetValue<string>() == "dotnet")) return "not yet for .NET";
        bool kept = one["answers"]?["statusLists"]?.AsObject().Any(l => l.Value is JsonObject list && list.ContainsKey("kept")) == true;
        return kept ? "This guard keeps no status list, so it never says that one was kept." : null;
    }

    private static readonly HashSet<string> Public = new() { "action", "resource", "target", "tier", "amount", "consume", "sessionVoucher", "peerSpiffeId", "spiffeBinding", "peerRead" };

    private static Decision Ask(Guard gate, JsonObject one, Host? host = null)
    {
        if (one["card"] is JsonNode card) return gate.CheckAgentCard(card.GetValue<string>(), one["singleUse"]!.GetValue<bool>());
        string? credential = one["credential"]?.GetValue<string>();
        JsonObject call = one["call"]!.AsObject();
        // What only a tools/call has goes in as the core writes it for one.
        if (!call.All(m => Public.Contains(m.Key))) return gate.Answer(call["action"]!.GetValue<string>(), () => gate.DecideRaw(credential, call.ToJsonString(), default));
        var asked = new Call(call["action"]!.GetValue<string>(), call["resource"]!.GetValue<string>())
        {
            PeerSpiffeId = call["peerSpiffeId"]?.GetValue<string>(),
            SpiffeBinding = call["spiffeBinding"]?.ToJsonString(),
            PeerRead = call["peerRead"]?.GetValue<bool>() ?? false,
            Target = call["target"]?.GetValue<string>(),
            Tier = call["tier"]?.GetValue<string>(),
            Amount = call["amount"] is JsonNode amount ? double.Parse(amount.ToJsonString(), System.Globalization.CultureInfo.InvariantCulture) : null,
            Consume = call["consume"]?.GetValue<bool>() ?? true,
            SessionVoucher = call["sessionVoucher"]?.ToJsonString(),
        };
        bool byTool = host is not null && one["can"]?.AsArray().Any(k => k!.GetValue<string>() == "amount") == true;
        return byTool ? gate.CheckWithAmount(credential, asked, host!.Amount) : gate.Check(credential, asked);
    }

    [Fact]
    public void EveryCaseGetsTheWholeDecision() => EveryCase("guard-decision/vector.json", 280);

    [Theory]
    [InlineData("guard-late/vector.json", 85)]
    [InlineData("agent-card/vector.json", 120)]
    public void EveryLateAndCardCaseGetsTheWholeDecision(string vector, int atLeast) => EveryCase(vector, atLeast);

    private void EveryCase(string vector, int atLeast)
    {
        var wrong = new List<string>();
        int ran = 0;
        foreach (JsonObject one in Vector(vector)["cases"]!.AsArray().Select(c => c!.AsObject()))
        {
            string name = one["name"]!.GetValue<string>();
            if (NotForUs(one) is string why)
            {
                _output.WriteLine($"not for .NET: {name}: {why}");
                continue;
            }
            ran++;
            using var folder = new Folder();
            string? listed = one["revokedList"]?.GetValue<string>();
            var host = new Host(one);
            Decision got;
            try
            {
                // The list comes when the guard is there already: one that cannot be used would stop the start.
                Guard gate = Made(one["policy"]!.GetValue<string>(), host, listed is null ? null : folder.Put("vouch-policy.json", "{}"), GuardNative.GuardRules);
                if (listed is not null) folder.Put("vouch-revoked.json", listed);
                got = Ask(gate, one, host);
            }
            catch (Exception e)
            {
                wrong.Add($"{name}: {e.GetType().Name}: {e.Message}");
                continue;
            }
            string? difference = Difference(one, got, host);
            if (difference is null && !Same(host.Marked, one["replay"])) difference = $"marked {host.Marked?.ToJsonString() ?? "nothing"}, not {one["replay"]?.ToJsonString() ?? "nothing"}";
            // The registry is asked about all DIDs at once, so what the vector names comes first.
            if (one["asked"]?["registry"] is JsonArray named)
            {
                List<string> heard = host.Asked.GetValueOrDefault("registry") ?? new List<string>();
                if (heard.Count >= named.Count && heard.Take(named.Count).SequenceEqual(named.Select(n => n!.GetValue<string>())))
                    host.Asked["registry"] = heard.Take(named.Count).ToList();
            }
            string asked = JsonSerializer.Serialize(host.Asked.OrderBy(k => k.Key, StringComparer.Ordinal).ToDictionary(k => k.Key, k => k.Value));
            string expected = JsonSerializer.Serialize(one["asked"]!.AsObject().OrderBy(k => k.Key, StringComparer.Ordinal).ToDictionary(k => k.Key, k => k.Value));
            if (difference is null && asked != expected) difference = $"asked for {asked}, not {expected}";
            if (difference is not null) wrong.Add($"{name}: {difference}");
        }
        _output.WriteLine($"{ran} cases");
        Assert.True(ran > atLeast, $"only {ran} cases ran");
        Assert.True(wrong.Count == 0, $"{wrong.Count} of {ran}:\n" + string.Join("\n", wrong.Take(40)));
    }

    [Fact]
    public void AGuardIsMadeOrNotAsTheVectorSays()
    {
        var wrong = new List<string>();
        foreach (JsonObject one in Vector("guard-decision/vector.json")["start"]!.AsArray().Select(c => c!.AsObject()))
        {
            string? error = null;
            try
            {
                Made(one["policy"]!.GetValue<string>(), new Host(one), null, GuardNative.GuardRules);
            }
            catch (PolicyException e)
            {
                error = e.Message;
            }
            if (error != one["error"]?.GetValue<string>()) wrong.Add($"{one["name"]}: {error ?? "made"}");
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    [Fact]
    public void APolicyIsReadWithEveryDefault()
    {
        JsonArray cases = Vector("policy-rules/effective.json")["cases"]!.AsArray();
        Assert.NotEmpty(cases);
        foreach (JsonObject one in cases.Select(c => c!.AsObject()))
        {
            string name = one["name"]!.GetValue<string>();
            string? store = one["replayStoreEnv"]?.GetValue<string>();
            byte[] text = GuardNative.Utf8.GetBytes(one["policy"]!.GetValue<string>());
            JsonElement answer = GuardNative.Parse(GuardNative.PolicyRules(GuardNative.Request("load", w =>
            {
                w.WriteBase64String("textB64", text);
                w.WriteText("source", "<vector>");
                w.WriteText("replayStoreEnv", store);
            })));
            JsonObject effective = one["effective"]!.AsObject();
            Assert.True(Same(effective, JsonNode.Parse(answer.GetProperty("policy").GetRawText())), name);
            if (store is not null) continue;
            Policy policy = Policy.Read("<vector>", null, w => w.WriteBase64String("textB64", text), environment: false);
            Assert.Equal(effective["target"]?.GetValue<string>(), policy.Target);
            Assert.Equal(effective["network"]!["replayStore"]!.GetValue<string>() != "memory", policy.SharesReplayStore);
            Assert.Equal(effective["checks"]!["revokedList"]?.GetValue<string>(), policy.RevokedListName);
        }
    }

    /// <summary>A schema with the defaults of a case, that lists each argument the case names.</summary>
    private static string? Schema(JsonObject one)
    {
        JsonObject defaults = one["schemaDefaults"]!.AsObject();
        if (defaults.Count == 0) return null;
        var listed = new JsonObject();
        foreach ((string name, JsonNode? value) in defaults) listed[name] = new JsonObject { ["default"] = value?.DeepClone() };
        IEnumerable<string> named = JsonNode.Parse(one["params"]!.GetValue<string>())!["arguments"]?.AsObject().Select(a => a.Key) ?? Enumerable.Empty<string>();
        foreach (string name in named.Where(n => n != "credential")) listed.TryAdd(name, new JsonObject());
        return new JsonObject { ["type"] = "object", ["properties"] = listed }.ToJsonString();
    }

    [Fact]
    public void AToolCallBecomesTheCallThatIsChecked()
    {
        JsonObject first = Vector("guard-decision/vector.json")["cases"]!.AsArray()[0]!.AsObject();
        int ran = 0;
        foreach (JsonObject one in Vector("resource-template/tool-call.json")["cases"]!.AsArray().Select(c => c!.AsObject()))
        {
            string name = one["name"]!.GetValue<string>();
            if (one["languages"] is JsonArray languages && !languages.Any(l => l!.GetValue<string>() == "dotnet"))
            {
                _output.WriteLine($"not for .NET: {name}: {one["why"]}");
                continue;
            }
            // The real core, with its answer and what goes back to it kept.
            JsonNode? read = null, step = null;
            var gate = new Guard(Policy.Read("<vector>", null, w => w.WriteBase64String("textB64", GuardNative.Utf8.GetBytes(first["policy"]!.GetValue<string>())), environment: false),
                new Host(first).Options(), request =>
                {
                    JsonNode asked = JsonNode.Parse(request.AsSpan(0, request.Length - 1))!;
                    if (asked["fn"]!.GetValue<string>() == "step") step ??= asked;
                    string answer = GuardNative.GuardRules(request);
                    if (asked["fn"]!.GetValue<string>() == "toolCall") read = JsonNode.Parse(answer);
                    return answer;
                });
            Decision got = gate.CheckToolCall(one["params"]!.GetValue<string>(), one["resource"]?.GetValue<string>(), one["amount"]?.GetValue<string>(), Schema(one));
            ran++;
            Assert.False(got.Allowed, name);
            JsonObject expect = one["expect"]!.AsObject();
            if (expect["refused"]?.GetValue<bool>() == true)
            {
                Assert.True(step is null, name);
                continue;
            }
            Assert.True(read is not null && step is not null, $"{name}: {got.Reason} ({got.Detail})");
            Assert.True(expect["arguments"]!.ToJsonString() == read["arguments"]!.ToJsonString() || Same(expect["arguments"], read["arguments"]), $"{name}: {read["arguments"]!.ToJsonString()}");
            Assert.Equal(expect["credential"]?.GetValue<string>(), step["credential"]?.GetValue<string>());
            // What the core read goes back to it as it came.
            Assert.Equal(read["call"]!.ToJsonString(), step["call"]!.ToJsonString());
            JsonObject call = step["call"]!.DeepClone().AsObject(), wanted = expect["call"]!.DeepClone().AsObject();
            // Any text stands for an amount that is no number.
            if (wanted["amount"]?.GetValueKind() == JsonValueKind.String && call["amount"]?.GetValueKind() == JsonValueKind.String) call["amount"] = wanted["amount"]!.DeepClone();
            Assert.True(Same(wanted, call), $"{name}: {call.ToJsonString()}");
        }
        Assert.True(ran > 50, $"only {ran} cases ran");
    }

    [Fact]
    public void EveryReasonHasItsName()
    {
        string[] shared = Vector("guard-decision/vector.json")["reasons"]!.AsArray().Select(r => r!.GetValue<string>()).ToArray();
        Assert.Equal(shared.Order(StringComparer.Ordinal), GuardReason.All.Order(StringComparer.Ordinal));
        JsonElement core = GuardNative.Parse(GuardNative.GuardRules(GuardNative.Request("reasons", _ => { })));
        Assert.Equal(core.GetProperty("reasons").EnumerateArray().Select(r => r.GetString()!).Order(StringComparer.Ordinal), GuardReason.All.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task OneCredentialGivesOneYesFromTheRealCore()
    {
        JsonObject one = Vector("guard-decision/vector.json")["cases"]!.AsArray().Select(c => c!.AsObject()).First(c => c["name"]!.GetValue<string>() == "a good credential");
        DateTimeOffset now = DateTimeOffset.Parse(one["now"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture);
        var gate = new Guard(Policy.FromJson(one["policy"]!.GetValue<string>()), new GuardOptions { ReplayStore = new MemoryReplayStore(), Clock = () => now, Log = _ => { } });
        Decision[] decisions = await Task.WhenAll(Enumerable.Range(0, 100).Select(_ => Task.Run(() => Ask(gate, one))));
        Assert.Single(decisions, d => d.Allowed);
        Assert.Equal(99, decisions.Count(d => d.Reason == GuardReason.AlreadyUsed));
    }

    // The rounds alone: a core that says what steps.json writes, and checks what it is asked.

    [Fact]
    public void EveryRoundAsksWithTheAnswersSoFar()
    {
        Dictionary<string, JsonObject> cases = Vector("guard-decision/vector.json")["cases"]!.AsArray().ToDictionary(c => c!["name"]!.GetValue<string>(), c => c!.AsObject());
        foreach (JsonObject step in Vector("guard-decision/steps.json")["cases"]!.AsArray().Select(c => c!.AsObject()))
        {
            string name = step["case"]!.GetValue<string>();
            JsonObject one = cases[name];
            if (NotForUs(one) is not null) continue;
            JsonObject[] rounds = step["rounds"]!.AsArray().Select(r => r!.AsObject()).ToArray();
            int round = 0;
            string? odd = null; // the guard takes what is thrown here for a refusal, so it is kept
            var core = new FakeCore(asked =>
            {
                if (!Same(Filled(rounds[round]["answers"]!), Filled(asked["answers"]!))) odd ??= $"round {round + 1}: {asked["answers"]!.ToJsonString()}";
                return rounds[round++]["reply"]!.ToJsonString();
            });
            var host = new Host(one);
            Decision got = Ask(new Guard(FakeCore.PolicyOf(), host.Options(), core.Answer, host.Seen), one);
            // The core's replies in steps.json leave out the help, which the
            // core adds from the shared table: the whole cases check it.
            string? difference = Difference(one, got, host, coreHelp: false);
            Assert.True(odd is null && difference is null, $"{name}: {odd} {difference}");
            Assert.Equal(rounds.Length, round);
            Assert.True(Same(host.Marked, one["replay"]), name);
        }
    }

    /// <summary>Answers without the empty kinds, and with what came as text read.</summary>
    private static JsonObject Filled(JsonNode answers)
    {
        var filled = new JsonObject();
        foreach ((string kind, JsonNode? found) in answers.AsObject())
        {
            if (found is not JsonObject { Count: > 0 } names) continue;
            var read = new JsonObject();
            foreach ((string name, JsonNode? answer) in names)
                read[name] = kind switch
                {
                    "documents" or "statusLists" when answer is JsonValue text => JsonNode.Parse(text.GetValue<string>()),
                    "epochs" when answer is not null => answer["by"] is JsonObject by ? by.DeepClone() : new JsonObject(),
                    _ => answer?.DeepClone(),
                };
            filled[kind] = read;
        }
        return filled;
    }

    [Fact]
    public void AReplyThatCannotBeUsedIsNeverAYes()
    {
        JsonObject steps = Vector("guard-decision/steps.json"), notUsable = steps["notUsable"]!.AsObject();
        JsonObject one = Vector("guard-decision/vector.json")["cases"]!.AsArray().Select(c => c!.AsObject()).First(c => c["name"]!.GetValue<string>() == "a good credential");
        JsonArray replies = steps["badReplies"]!.AsArray();
        Assert.NotEmpty(replies);
        foreach (JsonNode? bad in replies)
        {
            var host = new Host(one);
            Decision got = Ask(new Guard(FakeCore.PolicyOf(), host.Options(), new FakeCore(_ => bad!["reply"]!.GetValue<string>()).Answer), one);
            JsonObject written = Written(got);
            foreach ((string member, JsonNode? value) in notUsable)
                Assert.True(Same(value, written[member]), $"{bad!["name"]}: {member} is {written[member]?.ToJsonString()}");
            Assert.True(host.Marked is null, bad!["name"]!.GetValue<string>());
        }
    }
}
