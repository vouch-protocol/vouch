using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Signed records carry two signatures, Ed25519 and ML-DSA, and a check asks for both.</summary>
public class RecordProofsTests
{
    private const string AgentDid = "did:web:agent.example";

    private static string Key(AgentIdentity who) => LimitShared.Key(who);

    private static string Mldsa(AgentIdentity who)
        => Multikey.EncodeMldsaPublic(Convert.FromBase64String(who.MldsaPublicKeyB64!));

    // An identity with its Ed25519 key alone, and one whose key is held elsewhere.
    private static IEnumerable<AgentIdentity> WithoutSecondKey()
    {
        AgentIdentity full = AgentIdentity.Create();
        yield return AgentIdentity.Load(full.Did, full.SeedB64, full.PublicKeyB64);
        yield return AgentIdentity.FromBackend("did:web:held.example", Key(full), _ => throw new InvalidOperationException("signed"));
    }

    private static void RefusesToSign(Func<AgentIdentity, object> sign)
    {
        foreach (AgentIdentity one in WithoutSecondKey())
        {
            var refused = Assert.Throws<VouchException>(() => sign(one));
            Assert.Contains("postQuantum: false", refused.Message);
            Assert.Contains(one.Did.StartsWith("did:key:") ? "vouch init --add-post-quantum-key" : "held elsewhere", refused.Message);
        }
    }

    private static int Proofs(string record)
        => JsonNode.Parse(record)!["proof"] is JsonArray both ? both.Count : 1;

    // The record with one proof removed, and with the second proof's value changed.
    private static (string One, string Changed) Broken(string record)
    {
        var one = JsonNode.Parse(record)!.AsObject();
        one["proof"] = one["proof"]![0]!.DeepClone();
        var changed = JsonNode.Parse(record)!.AsObject();
        JsonNode second = changed["proof"]![1]!;
        string value = (string)second["proofValue"]!;
        second["proofValue"] = value[..10] + (value[10] == 'A' ? 'B' : 'A') + value[11..];
        return (one.ToJsonString(), changed.ToJsonString());
    }

    // check(record, mldsaKey, requirePostQuantum) is true for a yes.
    private static void NeedsBoth(string record, string mldsa, Func<string, string?, bool, bool> check)
    {
        Assert.Equal(2, Proofs(record));
        Assert.True(check(record, mldsa, true));
        var (one, changed) = Broken(record);
        Assert.False(check(one, mldsa, true));
        Assert.False(check(changed, mldsa, true));
        Assert.False(check(record, null, true));
        Assert.False(check(record, Mldsa(AgentIdentity.Create()), true));
    }

    [Fact]
    public void BudgetsCarryAndNeedBothSignatures()
    {
        AgentIdentity boss = AgentIdentity.Create();
        var budget = new NewBudget(AgentDid, "USD") { Daily = 100 };
        string signed = Budgets.BuildBudgetCredential(boss, budget);
        NeedsBoth(signed, Mldsa(boss), (record, mldsa, both) => new BudgetVerifier(record, Key(boss), AgentDid,
            new MemoryLimitStore(), mldsaPublicKey: mldsa, requirePostQuantum: both)
            .CheckPayment(new Payment("5") { Currency = "USD" }).Allowed);
        NeedsBoth(signed, Mldsa(boss), (record, mldsa, both) => Budgets.VerifyMandateWithinBudget(record,
            """{"amount":"5","currency":"USD"}""", Key(boss), AgentDid, budgetMldsaPublicKey: mldsa,
            requirePostQuantum: both).Allowed);

        var store = new MemoryLimitStore();
        var verifier = new BudgetVerifier(signed, Key(boss), AgentDid, store, mldsaPublicKey: Mldsa(boss));
        Assert.True(verifier.CheckAndRecord(new Payment("5") { Currency = "USD" }).Allowed);
        verifier.RecordPayment(new Payment("5"));
        verifier.ResetTotals();

        RefusesToSign(who => Budgets.BuildBudgetCredential(who, budget));
        AgentIdentity plain = AgentIdentity.Create();
        string one = Budgets.BuildBudgetCredential(plain, new NewBudget(AgentDid, "USD") { Daily = 100, PostQuantum = false });
        Assert.Equal(1, Proofs(one));
        Assert.True(new BudgetVerifier(one, Key(plain), AgentDid, new MemoryLimitStore(), requirePostQuantum: false)
            .CheckPayment(new Payment("5") { Currency = "USD" }).Allowed);
    }

    [Fact]
    public void ReputationRecordsCarryAndNeedBothSignatures()
    {
        AgentIdentity bank = AgentIdentity.Create();
        string key = Key(bank), second = Mldsa(bank);
        string receipt = Reputation.BuildStateReceipt(bank, AgentDid, "i-1", "pay", "success");
        NeedsBoth(receipt, second, (r, m, b) => Reputation.VerifyStateReceipt(r, key, m, b).Allowed);
        NeedsBoth(Reputation.BuildPenaltyReceipt(bank, AgentDid, "i-2", "sla_breach"), second,
            (r, m, b) => Reputation.VerifyPenaltyReceipt(r, key, m, b).Allowed);
        string dispute = Reputation.BuildDispute(bank, receipt, "not so");
        NeedsBoth(dispute, second, (r, m, b) => Reputation.VerifyDispute(r, key, m, b).Allowed);
        string resolution = Reputation.BuildDisputeResolution(bank, dispute, true);
        NeedsBoth(resolution, second, (r, m, b) => Reputation.VerifyDisputeResolution(r, key, m, b).Allowed);
        string snapshot = Reputation.BuildReputationCredential(bank, AgentDid,
            """{"version":"1","composite":72,"dimensions":{}}""");
        NeedsBoth(snapshot, second, (r, m, b) => Reputation.VerifyReputationCredential(r, key, mldsaPublicKey: m,
            requirePostQuantum: b).Allowed);
        NeedsBoth(snapshot, second, (r, m, b) => Reputation.EvaluateReputation(r, key, new ReputationPolicy(1), AgentDid,
            mldsaPublicKey: m, requirePostQuantum: b).Allowed);
        NeedsBoth(Reputation.BuildReputationProof(bank, AgentDid, """{"composite":80,"dimensions":{}}""",
                """[{"path":"composite","op":">=","value":70}]"""), second,
            (r, m, b) => Reputation.VerifyReputationProof(r, key, mldsaPublicKey: m, requirePostQuantum: b).Allowed);

        var keys = new Dictionary<string, string> { [bank.Did] = key };
        var mldsaKeys = new Dictionary<string, string> { [bank.Did] = second };
        Assert.Contains("\"leftOut\":[]", Reputation.AggregateReceipts(AgentDid, new[] { receipt }, keys,
            mldsaPublicKeys: mldsaKeys));
        Assert.DoesNotContain("\"leftOut\":[]", Reputation.AggregateReceipts(AgentDid, new[] { receipt }, keys));

        Assert.Throws<LimitRefusedException>(() => new ReputationLedger(_ => key).Append(receipt));
        Assert.Throws<LimitRefusedException>(() => new ReputationLedger(_ => key, _ => second).Append(Broken(receipt).One));
        var ledger = new ReputationLedger(_ => key, _ => second);
        Assert.True(ledger.Append(receipt));
        Assert.Equal(1, ledger.Count(AgentDid));
        string kept = ledger.Snapshot(bank, AgentDid);
        Assert.Equal(2, Proofs(kept));
        Assert.Throws<LimitRefusedException>(() => ledger.ApplyResolution(resolution, key));
        Assert.True(ledger.ApplyResolution(resolution, key, second));
        Assert.Equal(1, Proofs(ledger.Snapshot(bank, AgentDid, postQuantum: false)));

        RefusesToSign(who => Reputation.BuildStateReceipt(who, AgentDid, "i-1", "pay", "success"));
        RefusesToSign(who => Reputation.BuildPenaltyReceipt(who, AgentDid, "i-1", "sla_breach"));
        RefusesToSign(who => Reputation.BuildDispute(who, receipt, "not so"));
        RefusesToSign(who => Reputation.BuildDisputeResolution(who, dispute, true));
        RefusesToSign(who => Reputation.BuildReputationCredential(who, AgentDid, """{"version":"1","composite":1,"dimensions":{}}"""));
        RefusesToSign(who => Reputation.BuildReputationProof(who, AgentDid, """{"composite":80,"dimensions":{}}""",
            """[{"path":"composite","op":">=","value":70}]"""));
        RefusesToSign(who => ledger.Snapshot(who, AgentDid));
    }

    [Fact]
    public void GovernorSigningRefusesWithoutASecondKey()
    {
        RefusesToSign(who => Governor.SignOwnerRequest(who, "pay the bill", AgentDid, 60));
        RefusesToSign(who => Governor.PeerGrant(who, AgentDid, new[] { "data" }, AgentDid, 60));
        string anchors = "[" + Vouch.ReasoningRules("""{"fn":"evidenceAnchor","claim":"asked","reference":"urn:msg:1","evidence":{"text":"hi"},"anchorType":"record"}""") + "]";
        RefusesToSign(who => Governor.SignPeerMessage(who, "hello", "data", AgentDid, anchors, null, 60));

        AgentIdentity governor = AgentIdentity.Create();
        Assert.Equal(2, Proofs(Governor.SignOwnerRequest(governor, "pay the bill", AgentDid, 60)));
        Assert.Equal(1, Proofs(Governor.SignOwnerRequest(governor, "pay the bill", AgentDid, 60, postQuantum: false)));
    }

    [Fact]
    public void DecisionRecordsCarryAndNeedBothSignatures()
    {
        AgentIdentity governor = AgentIdentity.Create();
        string Record(string did) => Governor.BuildDecisionRecord(new NewDecisionRecord(
            """{"spans":[],"denied":[]}""", "request-1", did, "deny") { Reasons = new[] { "not_asked_for" } });
        NeedsBoth(Governor.SignDecisionRecord(Record(governor.Did), governor), Mldsa(governor),
            (r, m, b) => Governor.VerifyDecisionRecord(r, governor.Did, mldsaPublicKey: m, requirePostQuantum: b).Ok);
        RefusesToSign(who => Governor.SignDecisionRecord(Record(who.Did), who));
        string one = Governor.SignDecisionRecord(Record(governor.Did), governor, postQuantum: false);
        Assert.Equal(1, Proofs(one));
        Assert.True(Governor.VerifyDecisionRecord(one, governor.Did, requirePostQuantum: false).Ok);
    }

    [Fact]
    public void WorkerEpochStatesCarryAndNeedBothSignatures()
    {
        AgentIdentity governor = AgentIdentity.Create();
        string Pins(string? mldsa) => new JsonObject
        {
            [governor.Did] = new JsonObject { ["ed25519"] = governor.PublicKeyB64, ["mldsa"] = mldsa },
        }.ToJsonString();
        string? state = null;
        new IssuingEpochs(governor, s => { state = s; return new long[] { 0 }; }, new MemoryLimitStore()).Start("did:web:w");
        Assert.Equal(2, Proofs(state!));
        var (one, changed) = Broken(state!);
        var tool = new AuthorityEpochs(Pins(Mldsa(governor)));
        Assert.Equal(0, tool.Publish(state!));
        Assert.Throws<VouchException>(() => tool.Publish(one));
        Assert.Throws<VouchException>(() => tool.Publish(changed));
        Assert.Throws<VouchException>(() => new AuthorityEpochs(Pins(null)).Publish(state!));

        AgentIdentity held = AgentIdentity.Create();
        var bare = AgentIdentity.Load(held.Did, held.SeedB64, held.PublicKeyB64);
        var refused = Assert.Throws<VouchException>(() => new IssuingEpochs(bare, _ => throw new InvalidOperationException("published"),
            new MemoryLimitStore()).Start("did:web:w"));
        Assert.Contains("vouch init --add-post-quantum-key", refused.Message);

        string? single = null;
        new IssuingEpochs(bare, s => { single = s; return new long[] { 0 }; }, new MemoryLimitStore(), postQuantum: false).Start("did:web:w");
        Assert.Equal(1, Proofs(single!));
        Assert.Equal(0, new AuthorityEpochs("[\"" + bare.Did + "\"]", requirePostQuantum: false).Publish(single!));
        Assert.Throws<VouchException>(() => new AuthorityEpochs("[\"" + bare.Did + "\"]").Publish(single!));
    }

    // The request of one case, with its "$name" values filled in.
    private static JsonNode? Filled(JsonNode? value, JsonObject given) => value switch
    {
        JsonObject o => FilledObject(o, given),
        JsonArray a => FilledArray(a, given),
        JsonValue v when v.TryGetValue(out string? text) && given.ContainsKey(text) => given[text]?.DeepClone(),
        _ => value?.DeepClone(),
    };

    private static JsonObject FilledObject(JsonObject o, JsonObject given)
    {
        var made = new JsonObject();
        foreach (var one in o) made[one.Key] = Filled(one.Value, given);
        return made;
    }

    private static JsonArray FilledArray(JsonArray a, JsonObject given)
    {
        var made = new JsonArray();
        foreach (JsonNode? one in a) made.Add(Filled(one, given));
        return made;
    }

    private static string? Text(JsonObject request, string name) => (string?)request[name];

    private static bool Both(JsonObject request) => request["requirePostQuantum"] is JsonNode both ? (bool)both : true;

    private static DateTimeOffset? At(JsonObject request, string name)
        => Text(request, name) is string at ? DateTimeOffset.Parse(at) : null;

    private static JsonObject Json(string answer) => JsonNode.Parse(answer)!.AsObject();

    private static JsonObject Checked(RecordCheck check) => new()
    {
        ["allowed"] = check.Allowed,
        ["reasons"] = string.Join(",", check.Reasons),
    };

    // One request through the public call for it. Null: this SDK has no call for that record.
    private static JsonObject? Answer(string kind, JsonObject request)
    {
        string fn = (string)request["fn"]!;
        // The accountability and reasoning calls name the rule themselves.
        var bare = request.DeepClone().AsObject();
        bare.Remove("fn");
        string text = bare.ToJsonString();
        string? mldsa = Text(request, "mldsaPublicKey");
        string key = Text(request, "publicKey") ?? "";
        switch (fn)
        {
            case "verifyExport": return Json(Accountability.VerifyExport(text));
            case "verifyOversight": return Json(Accountability.VerifyOversight(text));
            case "verifyCommitment": return Json(Accountability.VerifyCommitment(text));
            case "verifyAttestation": return Json(Accountability.VerifyAttestation(text));
            case "verifyTreeHead": return Json(Accountability.VerifyTreeHead(text));
            case "verifyIntent": return Json(Reasoning.VerifyIntent(text));
            case "trailRead":
                string path = Path.Combine(LimitShared.Folder(), "trail.jsonl");
                File.WriteAllText(path, Text(request, "text"));
                return Json(AuditTrail.Read(path, Text(request, "signedHead"), key, mldsa, Both(request)));
            case "verifyCapability":
                var keys = request["answers"]!["keys"]!.AsObject();
                request.Remove("answers");
                request.Remove("fn");
                return Json(Reasoning.VerifyCapability(request.ToJsonString(), did => keys[did]?.ToJsonString(), _ => false));
            case "budget.check":
                JsonNode payment = request["payment"]!;
                BudgetVerdict verdict = new BudgetVerifier(Text(request, "credential")!, key, Text(request, "agentDid")!,
                        new MemoryLimitStore(), mldsaPublicKey: mldsa, requirePostQuantum: Both(request))
                    .CheckPayment(new Payment((string)payment["amount"]!)
                    {
                        Currency = (string)payment["currency"]!,
                        Now = At(request, "now"),
                    });
                return new JsonObject
                {
                    ["next"] = verdict.Allowed ? "read" : "done",
                    ["reasons"] = string.Join(",", verdict.Reasons),
                };
            case "reputation.verify":
                string record = Text(request, "record")!;
                bool both = Both(request);
                return Checked(Text(request, "type") switch
                {
                    "state" => Reputation.VerifyStateReceipt(record, key, mldsa, both),
                    "penalty" => Reputation.VerifyPenaltyReceipt(record, key, mldsa, both),
                    "dispute" => Reputation.VerifyDispute(record, key, mldsa, both),
                    "resolution" => Reputation.VerifyDisputeResolution(record, key, mldsa, both),
                    "snapshot" => Reputation.VerifyReputationCredential(record, key, at: At(request, "at"),
                        mldsaPublicKey: mldsa, requirePostQuantum: both),
                    _ => Reputation.VerifyReputationProof(record, key, audience: Text(request, "audience"),
                        at: At(request, "at"), mldsaPublicKey: mldsa, requirePostQuantum: both),
                });
            case "governor.verifyRecord":
                DecisionCheck decision = Governor.VerifyDecisionRecord(Text(request, "record")!, Text(request, "governor")!,
                    key, mldsa, Both(request));
                return new JsonObject { ["ok"] = decision.Ok, ["reason"] = decision.Reason };
            case "provenanceVerify": return VouchMedia.VerifyInferenceProvenance(request);
            case "attributionVerify": return VouchMedia.VerifyAttributionManifest(request);
            case "toolCheck": return VouchTools.CheckTool(request);
            case "verify" when kind == "authorityState": return Json(Vouch.AuthorityStateRules(request.ToJsonString()));
            case "integrationVerify": return null;
            default: throw new InvalidOperationException("no call for " + request["fn"]);
        }
    }

    [Fact]
    public void TheSharedVector()
    {
        var vector = (JsonObject)JsonNode.Parse(LimitShared.Vector("record-proofs").GetRawText(),
            documentOptions: new JsonDocumentOptions { MaxDepth = 256 })!;
        JsonNode signer = vector["keys"]!["signer"]!, stranger = vector["keys"]!["stranger"]!;
        var wrong = new List<string>();
        int checkedCases = 0, kinds = 0;
        foreach (var (kind, record) in vector["records"]!.AsObject())
        {
            var check = record!["check"]!;
            if (check["door"] is null || kind == "integrationResponse") continue;
            kinds++;
            foreach (JsonNode? one in vector["cases"]!.AsArray())
            {
                JsonNode proofs = record["proofs"]!;
                var document = record["document"]!.DeepClone().AsObject();
                if (one!["proof"] is JsonArray names)
                {
                    var set = new JsonArray();
                    foreach (JsonNode? name in names) set.Add(proofs[(string)name!]!.DeepClone());
                    document["proof"] = set;
                }
                else
                {
                    document["proof"] = proofs[(string)one["proof"]!]!.DeepClone();
                }
                JsonNode? mldsa = (string)one["keys"]! switch
                {
                    "both" => signer["mldsa"],
                    "wrongMldsa" => stranger["mldsa"],
                    _ => null,
                };
                var given = new JsonObject
                {
                    ["$document"] = document.ToJsonString(),
                    ["$key"] = signer["ed25519"]!.DeepClone(),
                    ["$keyBase64"] = signer["ed25519Base64"]!.DeepClone(),
                    ["$mldsa"] = mldsa?.DeepClone(),
                    ["$both"] = one["requirePostQuantum"]?.DeepClone(),
                };
                var request = (JsonObject)Filled(check["request"], given)!;
                JsonObject answer;
                try
                {
                    answer = Answer(kind, request)!;
                }
                catch (VouchException e)
                {
                    answer = new JsonObject { ["error"] = e.Message };
                }
                bool yes = true;
                foreach (var want in check["yes"]!.AsObject())
                    yes &= JsonNode.DeepEquals(answer[want.Key], want.Value);
                bool named = one["reason"] is not JsonNode reason || !(bool)check["reasons"]!
                    || answer.ToJsonString().Contains((string)reason!);
                if (yes != (bool)one["ok"]! || !named) wrong.Add($"{kind}: {one["name"]}: {answer.ToJsonString()}");
                checkedCases++;
            }
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
        Assert.True(kinds == 20 && checkedCases > 500, $"{kinds} kinds, {checkedCases} cases");
    }

    [Fact]
    public void RecordsOf500AreReadWithTheOptOutAlone()
    {
        JsonElement vector = LimitShared.Vector("records-5.0.0");
        JsonElement records = vector.GetProperty("records");
        JsonElement issuer = vector.GetProperty("keys").GetProperty("issuer");
        string did = issuer.GetProperty("did").GetString()!;
        string key = issuer.GetProperty("ed25519").GetString()!;
        string mldsa = issuer.GetProperty("mldsa").GetString()!;
        string Record(string name) => records.GetProperty(name).GetRawText();
        void OptOutAlone(Func<bool, bool> check, [System.Runtime.CompilerServices.CallerLineNumber] int line = 0)
        {
            Assert.True(check(false), "refused with the opt-out, line " + line);
            Assert.False(check(true), "read by default, line " + line);
        }

        OptOutAlone(both => Reputation.VerifyStateReceipt(Record("stateReceipt"), key, mldsa, both).Allowed);
        OptOutAlone(both => Reputation.VerifyPenaltyReceipt(Record("penaltyReceipt"), key, mldsa, both).Allowed);
        OptOutAlone(both => Reputation.VerifyReputationCredential(Record("reputationSnapshot"), key,
            at: DateTimeOffset.Parse("2026-12-01T09:05:00Z"), mldsaPublicKey: mldsa, requirePostQuantum: both).Allowed);
        OptOutAlone(both => Governor.VerifyDecisionRecord(Record("governorDecision"), did, key, mldsa, both).Ok);
        OptOutAlone(both => new BudgetVerifier(Record("budget"), key, "did:web:agent.example.com", new MemoryLimitStore(),
            mldsaPublicKey: mldsa, requirePostQuantum: both).CheckPayment(new Payment("5") { Currency = "USD" }).Allowed);

        string ed25519 = Convert.ToBase64String(Multikey.Decode(key).PublicKey);
        string pins = new JsonObject { [did] = new JsonObject { ["ed25519"] = ed25519, ["mldsa"] = mldsa } }.ToJsonString();
        OptOutAlone(both =>
        {
            try
            {
                new AuthorityEpochs(pins, both).Publish(Record("workerEpoch"));
                return true;
            }
            catch (VouchException)
            {
                return false;
            }
        });

        JsonElement head = records.GetProperty("auditHead");
        string path = Path.Combine(LimitShared.Folder(), "trail.jsonl");
        var lines = new System.Text.StringBuilder();
        foreach (JsonElement entry in head.GetProperty("entries").EnumerateArray())
            // Each line as a trail writer writes it.
            lines.Append('{').AppendJoin(", ", entry.EnumerateObject().Select(m => $"\"{m.Name}\": {m.Value.GetRawText()}")).Append("}\n");
        File.WriteAllText(path, lines.ToString());
        string signedHead = head.GetProperty("head").GetRawText();
        foreach (bool both in new[] { false, true })
        {
            JsonObject read = Json(AuditTrail.Read(path, signedHead, key, mldsa, both));
            Assert.True((bool)read["ok"]! == !both, read.ToJsonString());
        }
        Assert.Equal(3, new AuditTrail(path, signedHead, key, mldsa, requirePostQuantum: false).ProvenCount);
        Assert.Throws<VouchException>(() => new AuditTrail(path, signedHead, key, mldsa));
    }
}
