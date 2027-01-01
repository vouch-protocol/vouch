using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

public class LimitGovernorTests
{
    private readonly JsonElement _v = LimitShared.Vector("governor");
    private DateTimeOffset _now;

    private AgentIdentity Person(string name)
    {
        JsonElement p = _v.GetProperty("people").GetProperty(name);
        string did = p.GetProperty("did").GetString()!;
        return AgentIdentity.Load(did, Convert.ToBase64String(Convert.FromHexString(p.GetProperty("seed").GetString()!)),
                Convert.ToBase64String(Multikey.Decode(did["did:key:".Length..]).PublicKey))
            .WithMldsaKeys(p.GetProperty("mldsaSecretKey").GetString()!, p.GetProperty("mldsaPublicKey").GetString()!);
    }

    // The vector's pins: each person's Ed25519 and ML-DSA keys, as trust.keys.
    private string Pins => _v.GetProperty("pins").GetRawText();

    private Guard NewGuard(Policy policy) => new(policy, new GuardOptions
    {
        Clock = () => _now,
        Audit = Audit.Off,
        Log = _ => { },
        ReplayStore = new MemoryReplayStore(),
    });

    private Guard ToolGuard() => NewGuard(Governor.ToolPolicy(Person("owner").Did, "bank-tool",
        new Dictionary<string, string> { ["send_email"] = "routine", ["transfer"] = "routine" }, Pins));

    // A trusted authority's pin with both keys; its did:key names the Ed25519 one.
    private static string Trusted(AgentIdentity who)
        => $"{{\"{who.Did}\":{{\"ed25519\":null,\"mldsa\":\"{LimitShared.MldsaKey(who)}\"}}}}";

    private static string? Text(JsonElement e, string name)
        => e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DateTimeOffset Time(JsonElement e) => e.GetDateTimeOffset();

    [Fact]
    public void TheTaskCasesOfTheSharedVector()
    {
        int cases = 0;
        foreach (JsonElement one in _v.GetProperty("task").EnumerateArray())
        {
            JsonElement? epochs = one.TryGetProperty("epochs", out JsonElement e) && e.ValueKind == JsonValueKind.Object ? e : null;
            var check = new TaskGrantGuard(ToolGuard(), Person("governor").Did)
            {
                MaxTaskSeconds = one.TryGetProperty("maxTaskSeconds", out JsonElement max) && max.ValueKind == JsonValueKind.Number ? max.GetInt64() : null,
                Amounts = one.TryGetProperty("amounts", out JsonElement a) && a.ValueKind == JsonValueKind.Object
                    ? a.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!)
                    : new Dictionary<string, string>(),
                Epochs = epochs is not JsonElement known ? null : did =>
                {
                    if (!known.TryGetProperty(did, out JsonElement epoch) || epoch.ValueKind == JsonValueKind.Null) return null;
                    if (epoch.ValueKind == JsonValueKind.False) throw new IOException("cannot answer");
                    return epoch.GetInt64();
                },
            };
            foreach (JsonElement step in one.GetProperty("steps").EnumerateArray())
            {
                _now = Time(step.GetProperty("now"));
                Decision got = check.Check(step.GetProperty("credential").GetString(), step.GetProperty("tool").GetString()!,
                    step.GetProperty("arguments").GetString()!);
                JsonElement want = step.GetProperty("expect");
                string where = $"{one.GetProperty("name")}: {got.Reason} {got.Detail} {got.Note}";
                Assert.True(want.GetProperty("allowed").GetBoolean() == got.Allowed, where);
                if (got.Allowed) continue;
                Assert.Equal(Text(want, "reason"), got.Reason);
                if (Text(want, "detail") is string detail) Assert.Equal(detail, got.Detail);
            }
            cases++;
        }
        Assert.True(cases >= 18);
    }

    [Fact]
    public void TheLevelsAndRecordsOfTheSharedVector()
    {
        foreach (JsonElement one in _v.GetProperty("levels").EnumerateArray())
        {
            JsonObject answer = LimitRules.Ask(new JsonObject
            {
                ["fn"] = "governor.levels",
                ["request"] = JsonNode.Parse(one.GetProperty("request").GetRawText()),
                ["owner"] = Person("owner").Did,
                ["worker"] = Person("worker").Did,
                ["results"] = JsonNode.Parse(one.GetProperty("results").GetRawText()),
            });
            Assert.Equal("done", LimitRules.Text(answer["next"]));
        }
        foreach (JsonElement one in _v.GetProperty("record").GetProperty("verify").EnumerateArray())
        {
            JsonElement record = one.GetProperty("record");
            DecisionCheck got = Governor.VerifyDecisionRecord(
                record.ValueKind == JsonValueKind.String ? record.GetString()! : record.GetRawText(), Person("governor").Did,
                requirePostQuantum: false);
            Assert.Equal(one.GetProperty("ok").GetBoolean(), got.Ok);
            Assert.Equal(Text(one, "reason"), got.Reason);
        }
    }

    [Fact]
    public void ATaskFromRequestToRecord()
    {
        JsonElement c = _v.GetProperty("compile").GetProperty("request");
        AgentIdentity owner = Person("owner"), governor = Person("governor"), worker = Person("worker");
        _now = Time(c.GetProperty("now"));

        var levels = new InputLevels(NewGuard(Governor.InputPolicy(owner.Did, governor.Did, keysJson: Pins)), owner.Did) { WorkerDid = worker.Did };
        const string words = "Pay 1200 to LANDLORD-7, then email ana@example.com that the rent is paid.";
        string signed = Governor.SignOwnerRequest(owner, words, governor.Did, 300, _now);
        string assignment = levels.Assign("{\"owner_policy\":" + JsonSerializer.Serialize(words) + ",\"owner_signature\":{\"credential\":" + signed + "}}");
        Assert.Equal(0, JsonDocument.Parse(assignment).RootElement.GetProperty("denied").GetArrayLength());
        string unsigned = levels.Assign("""{"owner_policy":"Send it all."}""");
        Assert.NotEqual(0, JsonDocument.Parse(unsigned).RootElement.GetProperty("denied").GetArrayLength());

        string tools = c.GetProperty("tools").GetRawText();
        TaskPlan plan = Governor.CompileTask(governor, new TaskRequest(tools, assignment,
            c.GetProperty("standing").GetString()!, worker.Did, "bank-tool") { ValidSeconds = 600, Now = _now });
        Assert.Equal(_v.GetProperty("compile").GetProperty("policyHash").GetString(), plan.PolicyHash);

        string anchors = _v.GetProperty("signing").GetProperty("call").GetProperty("anchors").GetRawText();
        const string arguments = """{"to_account":"LANDLORD-7","amount":1200}""";
        string Sign(string args) => Governor.SignGovernedCall(worker, plan.Grants["transfer"], "transfer", args,
            "bank-tool", anchors, new GovernedCallOptions { Now = _now }).Credential;
        Assert.Throws<VouchException>(() => Sign("""{"to_account":"LANDLORD-7","amount":1201}"""));
        var check = new TaskGrantGuard(ToolGuard(), governor.Did);
        string call = Sign(arguments);
        Assert.Equal(2, JsonDocument.Parse(call).RootElement.GetProperty("proof").GetArrayLength());
        Assert.False(check.Check(call, "transfer", """{"to_account":"EVE","amount":1200}""").Allowed);
        Decision first = check.Check(call, "transfer", arguments);
        Assert.True(first.Allowed, $"{first.Reason} {first.Detail}");
        Assert.Equal("LANDLORD-7", first.Arguments.GetProperty("to_account").GetString());
        Assert.False(check.Check(call, "transfer", arguments).Allowed);
        Decision last = first;
        for (int used = 1; last.Allowed && used < 20; used++) last = check.Check(Sign(arguments), "transfer", arguments);
        Assert.False(last.Allowed);
        Assert.Equal("the task grant's calls are used up", last.Detail);

        string record = Governor.BuildDecisionRecord(new NewDecisionRecord(assignment, "req-1", governor.Did, "allow")
        {
            Grants = plan.Grants,
            ArgumentSources = plan.Sources,
            Tools = tools,
            Timestamp = _now,
        });
        string proven = Governor.SignDecisionRecord(record, governor);
        string mldsa = LimitShared.MldsaKey(governor);
        Assert.True(Governor.VerifyDecisionRecord(proven, governor.Did, mldsaPublicKey: mldsa).Ok);
        Assert.False(Governor.VerifyDecisionRecord(proven.Replace("req-1", "req-2"), governor.Did, mldsaPublicKey: mldsa).Ok);
    }

    // The vector's transfer grant of two calls, checked by a tool whose guard
    // keeps its marks in store, and a way to sign a fresh call.
    private (TaskGrantGuard Check, Func<string> Sign, string Arguments) TransferTool(IReplayStore store)
    {
        JsonElement c = _v.GetProperty("compile").GetProperty("request");
        AgentIdentity owner = Person("owner"), governor = Person("governor"), worker = Person("worker");
        _now = Time(c.GetProperty("now"));
        string tools = c.GetProperty("tools").GetRawText();
        TaskPlan plan = Governor.CompileTask(governor, new TaskRequest(tools, c.GetProperty("assignment").GetRawText(),
            c.GetProperty("standing").GetString()!, worker.Did, "bank-tool") { ValidSeconds = 600, Now = _now });
        string anchors = _v.GetProperty("signing").GetProperty("call").GetProperty("anchors").GetRawText();
        const string arguments = """{"to_account":"LANDLORD-7","amount":1200}""";
        string Sign() => Governor.SignGovernedCall(worker, plan.Grants["transfer"], "transfer", arguments,
            "bank-tool", anchors, new GovernedCallOptions { Now = _now }).Credential;
        var guard = new Guard(Governor.ToolPolicy(owner.Did, "bank-tool",
            new Dictionary<string, string> { ["send_email"] = "routine", ["transfer"] = "routine" }, Pins), new GuardOptions
        {
            Clock = () => _now,
            Audit = Audit.Off,
            Log = _ => { },
            ReplayStore = store,
        });
        return (new TaskGrantGuard(guard, governor.Did), Sign, arguments);
    }

    // The replay key the guard marks for a credential.
    private static string ReplayKeyOf(string credential)
    {
        JsonNode read = JsonNode.Parse(credential)!;
        string issuer = read["issuer"] is JsonObject named ? named["id"]!.GetValue<string>() : read["issuer"]!.GetValue<string>();
        JsonNode proof = read["proof"] is JsonArray proofs
            ? proofs.Single(p => p!["cryptosuite"]!.GetValue<string>() == "eddsa-jcs-2022")!
            : read["proof"]!;
        return Vouch.ReplayKey(issuer, proof["proofValue"]!.GetValue<string>());
    }

    [Fact]
    public void ACallRefusedAfterTheGrantRuleTakesNoCall()
    {
        var store = new MemoryReplayStore();
        var (check, sign, arguments) = TransferTool(store);
        // This credential was used already, elsewhere on the same store: the
        // guard's mark refuses it, after the grant's rule said yes.
        string used = sign();
        Assert.True(store.CheckAndMark(ReplayKeyOf(used), _now.AddHours(1), _now));
        Decision refused = check.Check(used, "transfer", arguments);
        Assert.False(refused.Allowed);
        Assert.Equal(GuardReason.AlreadyUsed, refused.Reason);
        // A credential that does not verify is refused too.
        JsonNode wrong = JsonNode.Parse(sign())!;
        wrong["credentialSubject"]!["intent"]!["target"] = "other-tool";
        Assert.False(check.Check(wrong.ToJsonString(), "transfer", arguments).Allowed);
        // The grant still has both of its calls.
        int left = 0;
        while (left < 100 && check.Check(sign(), "transfer", arguments).Allowed) left++;
        Assert.Equal(2, left);
    }

    [Fact]
    public void ManyCallsAtOnceNeverRunPastTheGrant()
    {
        var (check, sign, arguments) = TransferTool(new MemoryReplayStore());
        string[] credentials = Enumerable.Range(0, 24).Select(_ => sign()).ToArray();
        int allowed = 0;
        using var start = new System.Threading.Barrier(credentials.Length);
        var threads = credentials.Select(credential => new System.Threading.Thread(() =>
        {
            start.SignalAndWait();
            if (check.Check(credential, "transfer", arguments).Allowed) System.Threading.Interlocked.Increment(ref allowed);
        })).ToList();
        foreach (var thread in threads) thread.Start();
        foreach (var thread in threads) thread.Join();
        Assert.Equal(2, allowed);
    }

    [Fact]
    public void ACancelledEpochIsRefusedAtTheTool()
    {
        JsonElement c = _v.GetProperty("compile").GetProperty("request");
        AgentIdentity owner = Person("owner"), governor = Person("governor"), worker = Person("worker");
        _now = DateTimeOffset.UtcNow;
        var tool = new AuthorityEpochs(Trusted(governor));
        var epochs = new IssuingEpochs(governor, Governor.PublishTo(tool), new MemoryLimitStore());
        long epoch = epochs.Start(worker.Did);

        const string words = "Pay 1200 to LANDLORD-7, then email ana@example.com that the rent is paid.";
        var levels = new InputLevels(NewGuard(Governor.InputPolicy(owner.Did, governor.Did, keysJson: Pins)), owner.Did) { WorkerDid = worker.Did };
        string signed = Governor.SignOwnerRequest(owner, words, governor.Did, 300, _now);
        string assignment = levels.Assign("{\"owner_policy\":" + JsonSerializer.Serialize(words) + ",\"owner_signature\":{\"credential\":" + signed + "}}");
        // The standing grant of the vector has its own dates, so the check runs at those.
        _now = Time(c.GetProperty("now"));
        TaskPlan plan = Governor.CompileTask(governor, new TaskRequest(c.GetProperty("tools").GetRawText(), assignment,
            c.GetProperty("standing").GetString()!, worker.Did, "bank-tool") { ValidSeconds = 600, WorkerEpoch = epoch, Now = _now });
        string anchors = _v.GetProperty("signing").GetProperty("call").GetProperty("anchors").GetRawText();
        const string arguments = """{"to_account":"LANDLORD-7","amount":1200}""";
        string Sign() => Governor.SignGovernedCall(worker, plan.Grants["transfer"], "transfer", arguments,
            "bank-tool", anchors, new GovernedCallOptions { Now = _now }).Credential;
        var check = new TaskGrantGuard(ToolGuard(), governor.Did) { Epochs = did => tool.Epoch(did) };

        Decision before = check.Check(Sign(), "transfer", arguments);
        Assert.True(before.Allowed, $"{before.Reason} {before.Detail}");
        epochs.Cancel(worker.Did);
        Assert.False(check.Check(Sign(), "transfer", arguments).Allowed);
    }

    [Fact]
    public void ACancelSurvivesARestartAndNeedsTheTools()
    {
        AgentIdentity governor = Person("governor");
        string worker = Person("worker").Did;
        var tool = new AuthorityEpochs(Trusted(governor));
        string file = Path.Combine(LimitShared.Folder(), "epochs.json");
        var epochs = new IssuingEpochs(governor, Governor.PublishTo(tool), new FileLimitStore(file));
        long first = epochs.Start(worker);
        Assert.Throws<InvalidOperationException>(() => epochs.Start(worker));
        long cancelled = epochs.Cancel(worker);
        Assert.True(cancelled > first);

        var restarted = new IssuingEpochs(governor, Governor.PublishTo(tool), new FileLimitStore(file));
        Assert.Equal(cancelled, restarted.Read(worker));
        Assert.True(restarted.Cancel(worker) > cancelled);

        var deaf = new IssuingEpochs(governor, _ => Array.Empty<long>(), new MemoryLimitStore());
        deaf.Start(worker); // a first start needs no answer; a cancel does
        Assert.Throws<EpochNotConfirmedException>(() => deaf.Cancel(worker));

        // Tools that trust another key do not take the state.
        var other = new AuthorityEpochs(Trusted(Person("mallory")));
        var wrong = new IssuingEpochs(governor, Governor.PublishTo(other), new MemoryLimitStore());
        Assert.Throws<EpochNotConfirmedException>(() => wrong.Start(worker));
    }
}
