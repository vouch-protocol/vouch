using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

public class LimitReputationTests
{
    // Every member expected is there; numbers agree within 1e-12.
    private static void Holds(JsonElement want, JsonElement got, string where)
    {
        if (want.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty p in want.EnumerateObject())
            {
                Assert.True(got.TryGetProperty(p.Name, out JsonElement value), $"{where} lacks {p.Name}: {got}");
                Holds(p.Value, value, where + "." + p.Name);
            }
        }
        else if (want.ValueKind == JsonValueKind.Array)
        {
            Assert.Equal(want.GetArrayLength(), got.GetArrayLength());
            for (int i = 0; i < want.GetArrayLength(); i++) Holds(want[i], got[i], $"{where}[{i}]");
        }
        else if (want.ValueKind == JsonValueKind.Number)
        {
            Assert.True(Math.Abs(want.GetDouble() - got.GetDouble()) <= 1e-12, $"{where}: {want} {got}");
        }
        else
        {
            Assert.Equal(want.ValueKind, got.ValueKind);
            if (want.ValueKind == JsonValueKind.String) Assert.Equal(want.GetString(), got.GetString());
        }
    }

    [Fact]
    public void TheSharedVectors()
    {
        var stores = new Dictionary<string, ILimitStore>();
        int cases = 0;
        foreach (JsonElement one in LimitShared.Vector("reputation").GetProperty("cases").EnumerateArray())
        {
            var request = (JsonObject)JsonNode.Parse(one.GetProperty("request").GetRawText())!;
            // The vectors hold records with one signature.
            string fn = (string)request["fn"]!;
            if (fn is "reputation.verify" or "reputation.admit" or "reputation.score"
                || (fn == "reputation.evaluate" && request.ContainsKey("snapshot")))
                request.TryAdd("requirePostQuantum", false);
            string name = one.GetProperty("name").GetString()!;
            JsonElement want = one.GetProperty("expect");
            JsonObject got;
            try
            {
                if (one.TryGetProperty("store", out JsonElement s) && s.ValueKind == JsonValueKind.String)
                {
                    if (!stores.TryGetValue(s.GetString()!, out ILimitStore? store)) stores[s.GetString()!] = store = new MemoryLimitStore();
                    got = LimitRules.Run(store, request);
                }
                else
                {
                    got = LimitRules.Ask(request);
                }
            }
            catch (VouchException e)
            {
                got = new JsonObject { ["error"] = e.Message };
            }
            if (want.TryGetProperty("error", out _)) Assert.True(got.ContainsKey("error"), name);
            else Holds(want, LimitRules.Element(got)!.Value, name);
            cases++;
        }
        Assert.True(cases > 0);
    }

    [Fact]
    public void AKeptScoreSurvivesARestartAndADeadStoreIsNoScore()
    {
        string file = Path.Combine(LimitShared.Folder(), "scores.json");
        Assert.Equal(48.0, new ReputationEngine(new FileLimitStore(file)).RecordFailure("did:web:a.example").Score);
        var again = new ReputationEngine(new FileLimitStore(file));
        Assert.Equal(48.0, again.GetScore("did:web:a.example").Score);
        Assert.Throws<ArgumentException>(() => again.Slash("did:web:a.example", double.NaN));
        Assert.Throws<LimitRefusedException>(() => new ReputationEngine(new LimitShared.Down()).GetScore("did:web:a.example"));
    }

    [Fact]
    public void AReceiptCountsOnceAndAnUpheldDisputeLeavesItOut()
    {
        AgentIdentity bank = AgentIdentity.Create();
        AgentIdentity arbiter = AgentIdentity.Create();
        const string agent = "did:web:agent.example";
        string banks = LimitShared.MldsaKey(bank), arbiters = LimitShared.MldsaKey(arbiter);
        var ledger = new ReputationLedger(did => did == bank.Did ? LimitShared.Key(bank) : null,
            did => did == bank.Did ? banks : null);
        string receipt = Reputation.BuildStateReceipt(bank, agent, "i-1", "pay", "success", true);
        Assert.True(Reputation.VerifyStateReceipt(receipt, LimitShared.Key(bank), banks).Allowed);
        Assert.False(Reputation.VerifyStateReceipt(receipt, LimitShared.Key(arbiter), banks).Allowed);
        Assert.True(ledger.Append(receipt));
        Assert.False(ledger.Append(receipt));
        Assert.Throws<LimitRefusedException>(() => ledger.Append(receipt.Replace("i-1", "i-2")));
        Assert.Equal(1, ledger.Count(agent));
        Assert.NotNull(ledger.Root(agent));

        string snapshot = ledger.Snapshot(bank, agent, 600);
        RecordCheck check = Reputation.VerifyReputationCredential(snapshot, LimitShared.Key(bank), agent, mldsaPublicKey: banks);
        Assert.True(check.Allowed, string.Join(",", check.Reasons));
        Assert.True(Reputation.EvaluateReputation(snapshot, LimitShared.Key(bank), new ReputationPolicy(1), agent, mldsaPublicKey: banks).Allowed);
        Assert.False(Reputation.EvaluateReputation(snapshot, LimitShared.Key(bank),
            new ReputationPolicy(1, new Dictionary<string, double> { ["safety"] = 90 }), agent, mldsaPublicKey: banks).Allowed);

        string dispute = Reputation.BuildDispute(arbiter, receipt, "not me");
        Assert.True(Reputation.VerifyDispute(dispute, LimitShared.Key(arbiter), arbiters).Allowed);
        string resolution = Reputation.BuildDisputeResolution(arbiter, dispute, true);
        Assert.Throws<LimitRefusedException>(() => ledger.ApplyResolution(resolution, LimitShared.Key(bank), banks));
        Assert.True(ledger.ApplyResolution(resolution, LimitShared.Key(arbiter), arbiters));
        Assert.Equal(0, ledger.Count(agent));
        Assert.Contains(Reputation.ReceiptDigest(receipt), resolution);

        string proof = Reputation.BuildReputationProof(bank, agent, """{"composite":80,"dimensions":{}}""",
            """[{"path":"composite","op":">=","value":70}]""", validSeconds: 600);
        RecordCheck shown = Reputation.VerifyReputationProof(proof, LimitShared.Key(bank), agent, mldsaPublicKey: banks);
        Assert.True(shown.Allowed, string.Join(",", shown.Reasons));
    }

    [Fact]
    public void ADisputedReceiptSignedAgainIsLeftOutWhereTheOriginalNeverArrived()
    {
        AgentIdentity bank = AgentIdentity.Create();
        AgentIdentity shop = AgentIdentity.Create();
        AgentIdentity arbiter = AgentIdentity.Create();
        const string agent = "did:web:agent.example";
        var keys = new Dictionary<string, string> { [bank.Did] = LimitShared.Key(bank), [shop.Did] = LimitShared.Key(shop) };
        var mldsaKeys = new Dictionary<string, string>
        {
            [bank.Did] = LimitShared.MldsaKey(bank),
            [shop.Did] = LimitShared.MldsaKey(shop),
        };
        var ledger = new ReputationLedger(did => keys.TryGetValue(did, out string? key) ? key : null,
            did => mldsaKeys.TryGetValue(did, out string? key) ? key : null);
        string original = Reputation.BuildStateReceipt(bank, agent, "i-1", "pay", "failure");
        string resolution = Reputation.BuildDisputeResolution(arbiter,
            Reputation.BuildDispute(arbiter, original, "not so"), true);
        string again = Reputation.BuildStateReceipt(bank, agent, "i-1", "pay", "failure");
        Assert.NotEqual(original, again);
        foreach (string one in new[] { again, Reputation.BuildStateReceipt(bank, agent, "i-2", "pay", "failure"),
                     Reputation.BuildStateReceipt(shop, agent, "i-1", "pay", "failure") })
            Assert.True(ledger.Append(one));
        Assert.False(ledger.ApplyResolution(resolution, LimitShared.Key(arbiter), LimitShared.MldsaKey(arbiter)));
        // Another receipt from the same issuer, and the other issuer's about the same interaction, still count.
        Assert.Equal(2, ledger.Count(agent));
        Assert.Equal("""[{"index":0,"reason":"reputation_receipt_excluded"}]""",
            JsonNode.Parse(ledger.Score(agent))!["leftOut"]!.ToJsonString());
    }
}
