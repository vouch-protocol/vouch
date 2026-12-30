using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// The guard counts calls under a job card through the core's guard loop: the core
/// says each step (mark, take, done), and a refused call takes no slot. Every folder
/// store here is under a temp VOUCH_DIR, so nothing else runs beside these.
/// </summary>
[Collection("environment")]
public sealed class JobGuardTests : IDisposable
{
    private const string Body = """
        {"title":"Look up 2 customers","endsIn":3600,"lines":[
        {"action":"crm_lookup","different":"customer_id","max":2},
        {"action":"run_tests"},
        {"action":"deploy","ask":true},
        {"action":"send_email","max":1,"where":{"to":{"value":"asha@acme.com"}}}]}
        """;

    /// <summary>Every action Body has a line for.</summary>
    private const string EveryTool = """
        [{"name":"crm_lookup","arguments":["customer_id"]},{"name":"run_tests"},{"name":"deploy"},{"name":"send_email","arguments":["to"]}]
        """;

    private readonly JobTesting.VouchDir _dir = new();

    public void Dispose() => _dir.Dispose();

    /// <summary>An owner, an agent, a card counted at a store, and a guard with or without a job store.</summary>
    private sealed class Family
    {
        internal readonly AgentIdentity Owner = AgentIdentity.Create();
        internal readonly AgentIdentity Agent = AgentIdentity.Create();
        internal readonly string Card;
        internal readonly string CardId;
        internal readonly Guard Guard;

        internal Family(string storeId, IJobStore? store, Audit? audit = null, Func<AgentIdentity, string, string>? signCard = null)
        {
            Card = signCard?.Invoke(Owner, Agent.Did) ?? IssueCard(Owner, Agent.Did, Body, storeId);
            CardId = JobTesting.Text(JobTesting.Obj(Card)["credentialSubject"]!["intent"]!["resource"])["job:".Length..];
            // A did:key names only its Ed25519 key, so the ML-DSA keys are pinned.
            Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + Owner.Did + "\"],\"keys\":" + PinnedKeys.Text(Owner, Agent) + "},"
                + "\"checks\":{\"revocation\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
            Guard = new Guard(policy, new GuardOptions { ReplayStore = new MemoryReplayStore(), Audit = audit ?? Audit.Off, Log = _ => { }, JobStore = store });
        }

        internal string Sign(string action, string arguments)
            => Agent.Sign(action, "acme-dev", Job.CallResource(CardId, arguments), new SignOptions { ParentCredential = Card });

        /// <summary>An MCP tools/call with the credential in its arguments.</summary>
        internal Decision Tool(string action, string arguments, string credential)
        {
            JsonObject given = JobTesting.Obj(arguments);
            given["credential"] = credential;
            return Guard.CheckToolCall(new JsonObject { ["name"] = action, ["arguments"] = given }.ToJsonString());
        }

        internal string Code(string action, string arguments) => Code(Tool(action, arguments, Sign(action, arguments)));

        internal static string Code(Decision d) => d.Allowed ? "allowed" : d.Code ?? d.Reason!;
    }

    /// <summary>The card for a body, signed by the owner as a root grant, as JobCard signs it.</summary>
    internal static string IssueCard(AgentIdentity owner, string agentDid, string body, string storeId)
    {
        string now = AgentIdentity.Iso(DateTimeOffset.UtcNow);
        var members = new List<(string Name, JsonNode? Value)>
        {
            ("body", JobTesting.Obj(body)), ("cardId", JobTesting.Obj(Job.Rule("job.newIds"))["cardId"]),
            ("storeId", storeId), ("nowIso", now), ("ownerDid", owner.Did), ("agentDid", agentDid), ("target", "acme-dev"),
        };
        if (owner.MldsaPublicKeyB64 is string shown)
            members.Add(("mldsaPublicKey", Multikey.EncodeMldsaPublic(Convert.FromBase64String(shown))));
        JsonObject issued = JobTesting.Rule("job.issue", members.ToArray());
        var request = new JsonObject
        {
            ["issuer"] = owner.Did,
            ["intent"] = issued["intent"]!.DeepClone(),
            ["now"] = now,
            ["validFrom"] = issued["validFrom"]!.DeepClone(),
            ["validSeconds"] = issued["validSeconds"]!.DeepClone(),
            ["ed25519Seed"] = owner.SeedB64,
        };
        if (owner.MldsaPublicKeyB64 is string held)
        {
            request["postQuantum"] = true;
            request["mldsaSecretKey"] = owner.MldsaSecretKeyB64;
            request["mldsaPublicKey"] = held;
        }
        return Vouch.IssueCredential(request.ToJsonString());
    }

    private static string NewStoreId() => JobTesting.Text(JobTesting.Obj(Job.Rule("job.newIds"))["storeId"]);

    private static JsonObject Read(IJobStore store) => JobTesting.Obj(store.Read());

    private static List<string> Column(IJobStore store, string part, string name)
        => Read(store)[part]!.AsArray().Select(one => one![name]!.ToJsonString()).ToList();

    [Fact]
    public void TwoCustomersAndTheSameOneAgainThenTheThirdIsFull()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        foreach (string id in new[] { "C1", "C2", "C1" }) Assert.Equal("allowed", f.Code("crm_lookup", $$"""{"customer_id":"{{id}}"}"""));
        Assert.Equal("job_full", f.Code("crm_lookup", """{"customer_id":"C3"}"""));
        Assert.Equal(new[] { "2" }, Column(store, "lines", "values"));
        Assert.Equal(new[] { "\"full\"" }, Column(store, "requests", "kind"));
    }

    [Fact]
    public void AnAllowedCallGivesItsArgumentsToTheTool()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const string args = """{"customer_id":"C1"}""";
        Decision d = f.Tool("crm_lookup", args, f.Sign("crm_lookup", args));
        Assert.True(d.Allowed, d.Reason);
        Assert.Equal("C1", d.Arguments.GetProperty("customer_id").GetString());
        Assert.False(d.Arguments.TryGetProperty("credential", out _));
    }

    [Fact]
    public void ACallThatIsNotOnTheCardIsOutside()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        Assert.Equal("job_outside", f.Code("send_email", """{"to":"eve@evil.example"}"""));
        // The agent's own signer will not sign an action that is not on the card.
        Assert.Throws<VouchException>(() => f.Sign("delete_everything", "{}"));
        Assert.Empty(Read(store)["lines"]!.AsArray());
    }

    [Fact]
    public void AnOverLimitCallIsFullAndTheCountStaysAtTheLimit()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const string asha = """{"to":"asha@acme.com"}""";
        Assert.Equal("allowed", f.Code("send_email", asha));
        Assert.Equal("job_full", f.Code("send_email", asha));
        Assert.Equal("job_full", f.Code("send_email", asha));
        Assert.Equal(new[] { "1" }, Column(store, "lines", "n"));
    }

    [Fact]
    public void AYesLetsOneCallThroughAndCannotBeUsedAgain()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const string prod = """{"env":"prod"}""";
        Assert.Equal("job_ask", f.Code("deploy", prod));
        Assert.Equal(new[] { "1" }, Column(store, "requests", "n"));
        JsonObject request = JobTesting.StripState(Read(store)["requests"]![0]);
        JsonNode? approval = JobTesting.Rule("approval.build", ("card", JobTesting.Obj(f.Card)), ("request", request),
            ("now", AgentIdentity.Iso(DateTimeOffset.UtcNow)), ("seconds", 300), ("seed", JobTesting.HexSeed(f.Owner)),
            ("mldsaSecretKey", f.Owner.MldsaSecretKeyB64))["approval"];
        store.Approve(1, JobTesting.Json(approval), f.Card);
        string once = f.Sign("deploy", prod);
        Assert.Equal("allowed", Family.Code(f.Tool("deploy", prod, once)));
        Assert.Equal(new[] { "true" }, Column(store, "requests", "used"));
        // A fresh credential for the same call is asked about again.
        Assert.Equal("job_ask", f.Code("deploy", prod));
        // The credential that went through cannot go through again.
        Decision again = f.Tool("deploy", prod, once);
        Assert.False(again.Allowed);
        Assert.Equal("credential already used", again.Reason);
    }

    [Fact]
    public void ATamperedCardIsRefusedAndNothingIsCounted()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const string args = """{"customer_id":"C1"}""";
        JsonObject signed = JobTesting.Obj(f.Sign("crm_lookup", args));
        // One number of the card's policy changed after the owner signed it.
        JsonNode card = signed["credentialSubject"]!["delegationChain"]![0]!["parentCredential"]!;
        bool changed = false;
        foreach (JsonNode? line in card["credentialSubject"]!["intent"]!["policy"]!["job"]!["lines"]!.AsArray())
        {
            if (line!["max"] is JsonNode max && max.GetValue<long>() == 2)
            {
                line["max"] = 20;
                changed = true;
            }
        }
        Assert.True(changed);
        Decision d = f.Tool("crm_lookup", args, signed.ToJsonString());
        Assert.False(d.Allowed);
        Assert.Empty(Read(store)["lines"]!.AsArray());
        Assert.False(f.Owner.Verify(card.ToJsonString()));
    }

    [Fact]
    public void AReplayTakesNoSlot()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const string args = """{"customer_id":"C1"}""";
        string credential = f.Sign("crm_lookup", args);
        Assert.Equal("allowed", Family.Code(f.Tool("crm_lookup", args, credential)));
        Assert.Equal("credential already used", f.Tool("crm_lookup", args, credential).Reason);
        Assert.Equal(new[] { "1" }, Column(store, "lines", "n"));
    }

    [Fact]
    public void ArgumentsTheCredentialDidNotSignAreRefused()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        Decision d = f.Tool("crm_lookup", """{"customer_id":"C2"}""", f.Sign("crm_lookup", """{"customer_id":"C1"}"""));
        Assert.False(d.Allowed);
        Assert.Equal("credential does not match request", d.Reason);
        Assert.Empty(Read(store)["lines"]!.AsArray());
    }

    [Fact]
    public void TheCheckApiCountsACallWithItsArguments()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        foreach (string id in new[] { "C1", "C2", "C3" })
        {
            string args = $$"""{"customer_id":"{{id}}"}""";
            var call = new Call("crm_lookup", Job.CallResource(f.CardId, args)) { Arguments = args };
            Assert.Equal(id == "C3" ? "job_full" : "allowed", Family.Code(f.Guard.Check(f.Sign("crm_lookup", args), call)));
        }
        Assert.Equal(new[] { "2" }, Column(store, "lines", "values"));
    }

    [Fact]
    public void TheOpenAICallIsCountedToo()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        string ToolCall(string id) => new JsonObject
        {
            ["id"] = "call_1",
            ["type"] = "function",
            ["function"] = new JsonObject { ["name"] = "crm_lookup", ["arguments"] = $$"""{"customer_id":"{{id}}"}""" },
        }.ToJsonString();
        foreach (string id in new[] { "C1", "C2", "C3" })
        {
            string credential = f.Sign("crm_lookup", $$"""{"customer_id":"{{id}}"}""");
            Assert.Equal(id == "C3" ? "job_full" : "allowed", Family.Code(f.Guard.CheckOpenAIToolCall(ToolCall(id), credential)));
        }
        Assert.Equal(new[] { "2" }, Column(store, "lines", "values"));
    }

    /// <summary>A call through the guard with a rule beside it, as the governor's tool check runs one.</summary>
    private static Decision Hooked(Family f, string action, string args, Func<Decision, Decision?> last, string? credential = null)
    {
        using var read = System.Text.Json.JsonDocument.Parse(args);
        var call = new Call(action, Job.CallResource(f.CardId, args));
        return f.Guard.CheckHooked(credential ?? f.Sign(action, args), call, read.RootElement.Clone(), last);
    }

    [Fact]
    public void ACallTheRuleBesideTheGuardRefusesUsesNoSlot()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const string args = """{"customer_id":"C1"}""";
        string credential = f.Sign("crm_lookup", args);
        Decision? seen = null;
        Decision refused = Hooked(f, "crm_lookup", args, yes =>
        {
            seen = yes;
            return Decision.Refused(GuardReason.DidNotVerify, "not today", null, "crm_lookup", yes);
        }, credential);
        Assert.False(refused.Allowed);
        Assert.Equal("not today", refused.Detail);
        // The rule saw the would-be yes, with who the caller is and the arguments.
        Assert.True(seen!.Allowed);
        Assert.Equal(f.Agent.Did, seen.Issuer);
        Assert.Equal("C1", seen.Arguments.GetProperty("customer_id").GetString());
        Assert.Empty(Read(store)["lines"]!.AsArray());
        Assert.Empty(Read(store)["requests"]!.AsArray());
        // The refusal used nothing up: the same credential then goes through and gets the slot,
        // and the rule runs once.
        int asked = 0;
        Assert.True(Hooked(f, "crm_lookup", args, _ => { asked++; return null; }, credential).Allowed);
        Assert.Equal(1, asked);
        Assert.Equal(new[] { "1" }, Column(store, "lines", "n"));
        // A fresh credential for another customer is counted as well.
        Assert.True(Hooked(f, "crm_lookup", """{"customer_id":"C2"}""", _ => null).Allowed);
        Assert.Equal(new[] { "2" }, Column(store, "lines", "n"));
    }

    [Fact]
    public void AnAskCallTheRuleRefusesFilesNoRequest()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const string prod = """{"env":"prod"}""";
        string credential = f.Sign("deploy", prod);
        Decision refused = Hooked(f, "deploy", prod,
            yes => Decision.Refused(GuardReason.DidNotVerify, "not today", null, "deploy", yes), credential);
        Assert.False(refused.Allowed);
        Assert.Empty(Read(store)["requests"]!.AsArray());
        // Without the rule's no, the same credential waits for the owner.
        Assert.Equal("job_ask", Family.Code(Hooked(f, "deploy", prod, _ => null, credential)));
        Assert.Single(Read(store)["requests"]!.AsArray());
    }

    [Fact]
    public void TheOwnerSignsAYesAndAStopWithTheirOwnIdentity()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const string prod = """{"env":"prod"}""";
        Assert.Equal("job_ask", f.Code("deploy", prod));
        string request = Read(store)["requests"]![0]!.ToJsonString();
        // Adversarial: the agent cannot sign the owner's yes or stop.
        Assert.Throws<VouchException>(() => store.Approve(1, f.Agent.SignJobApproval(f.Card, request), f.Card));
        store.Approve(1, f.Owner.SignJobApproval(f.Card, request), f.Card);
        Assert.Equal("allowed", f.Code("deploy", prod));
        Assert.Throws<VouchException>(() => store.Stop(f.Agent.SignJobStop(f.Card), f.Card));
        store.Stop(f.Owner.SignJobStop(f.Card), f.Card);
        Assert.Equal("job_stopped", f.Code("run_tests", "{}"));
    }

    [Fact]
    public void AnOwnerWithAnMldsaKeySignsTheCardTheYesAndTheStopWithTwoProofs()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store, signCard: (owner, agentDid) => owner.JobCard("Look up 2 customers", new JobCardOptions
        {
            To = agentDid,
            Tools = EveryTool,
            Target = "acme-dev",
            Store = store,
            Suggest = _ => Body,
            Approve = (_, _) => true,
        }));
        JsonObject card = JobTesting.Obj(f.Card);
        JsonArray proofs = card["proof"]!.AsArray();
        Assert.Equal(new[] { "eddsa-jcs-2022", "mldsa44-jcs-2024" }, proofs.Select(p => JobTesting.Text(p!["cryptosuite"])));
        string key = JobTesting.Text(card["credentialSubject"]!["intent"]!["policy"]!["job"]!["mldsaPublicKey"]);
        Assert.Equal("ML-DSA-44", Multikey.AlgorithmOf(key));

        Assert.Equal("allowed", f.Code("crm_lookup", """{"customer_id":"C1"}"""));
        Assert.Equal(new[] { "1" }, Column(store, "lines", "n"));

        const string prod = """{"env":"prod"}""";
        Assert.Equal("job_ask", f.Code("deploy", prod));
        string yes = f.Owner.SignJobApproval(f.Card, Read(store)["requests"]![0]!.ToJsonString());
        Assert.Equal(2, JobTesting.Obj(yes)["proof"]!.AsArray().Count);
        store.Approve(1, yes, f.Card);
        Assert.Equal("allowed", f.Code("deploy", prod));
        Assert.Equal("job_ask", f.Code("deploy", prod));

        // The same card with the Ed25519 proof alone is refused. An honest signer will not
        // sign under it, so the call is put together and signed by hand.
        var stripped = (JsonObject)card.DeepClone();
        stripped["proof"] = proofs[0]!.DeepClone();
        const string second = """{"customer_id":"C2"}""";
        Assert.Throws<VouchException>(() => f.Agent.Sign("crm_lookup", "acme-dev", Job.CallResource(f.CardId, second),
            new SignOptions { ParentCredential = stripped.ToJsonString() }));
        JsonObject forged = JobTesting.Obj(f.Sign("crm_lookup", second));
        JsonArray own = forged["proof"]!.AsArray();
        forged.Remove("proof");
        forged["credentialSubject"]!["delegationChain"]![0]!["parentCredential"] = stripped;
        // Signed again with the agent's own two keys, so only the card is wrong.
        Decision no = f.Tool("crm_lookup", second, Vouch.SignDual(forged.ToJsonString(), f.Agent.SeedB64,
            f.Agent.MldsaSecretKeyB64!, f.Agent.MldsaPublicKeyB64!, JobTesting.Text(own[0]!["verificationMethod"]),
            JobTesting.Text(own[1]!["verificationMethod"]), JobTesting.Text(own[0]!["created"])));
        Assert.False(no.Allowed);
        Assert.Equal(new[] { "1" }, Column(store, "lines", "n").Take(1));

        string stop = f.Owner.SignJobStop(f.Card);
        Assert.Equal(2, JobTesting.Obj(stop)["proof"]!.AsArray().Count);
        store.Stop(stop, f.Card);
        Assert.Equal("job_stopped", f.Code("run_tests", "{}"));
    }

    [Fact]
    public void ACallWhoseRequiredAuditEntryCannotBeWrittenTakesNoSlot()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root") return;
        string folder = Directory.CreateTempSubdirectory("vouch-job-audit-").FullName;
        string trail = Path.Combine(folder, "audit.jsonl");
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store, Audit.File(trail, required: true));
        const string args = """{"to":"asha@acme.com"}""";
        string credential = f.Sign("send_email", args);
        File.Delete(trail);
        File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        Decision first;
        try
        {
            first = f.Tool("send_email", args, credential);
        }
        finally
        {
            File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        Assert.Equal(GuardReason.AuditNotWritten, first.Reason);
        Assert.Empty(Read(store)["lines"]!.AsArray());
        // The same credential goes through once the trail can be written.
        Assert.Equal("allowed", Family.Code(f.Tool("send_email", args, credential)));
        Assert.Single(Read(store)["lines"]!.AsArray());
        Directory.Delete(folder, recursive: true);
    }

    [Fact]
    public void WithNoStoreAndNoFolderEveryCallIsRefused()
    {
        var f = new Family(NewStoreId(), null);
        Assert.Equal("job_store_unavailable", f.Code("crm_lookup", """{"customer_id":"C1"}"""));
        Assert.Equal("job_store_unavailable", f.Code("run_tests", "{}"));
    }

    [Fact]
    public void AStoppedStoreStopsEveryCall()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        Assert.Equal("allowed", f.Code("run_tests", "{}"));
        store.Stop();
        Assert.Equal("job_stopped", f.Code("run_tests", "{}"));
        Assert.Equal("job_stopped", f.Code("crm_lookup", """{"customer_id":"C1"}"""));
    }

    [Fact]
    public void WithNoJobStoreTheGuardCountsInTheFolderTheCardNames()
    {
        string storeId = NewStoreId();
        var folder = new FileJobStore(storeId, null, create: true);
        Assert.StartsWith(_dir.Root, folder.Folder);
        var f = new Family(storeId, null);
        Assert.Equal("allowed", f.Code("crm_lookup", """{"customer_id":"C1"}"""));
        Assert.Equal("allowed", f.Code("crm_lookup", """{"customer_id":"C2"}"""));
        Assert.Equal("job_full", f.Code("crm_lookup", """{"customer_id":"C3"}"""));
        Assert.Equal(new[] { "2" }, Column(folder, "lines", "values"));
        Assert.Equal("allowed", f.Code("run_tests", "{}"));
    }

    [Fact]
    public void CallsAtTheSameTimeNeverTakeMoreThanTheLimit()
    {
        var store = new MemoryJobStore();
        var f = new Family(store.StoreId, store);
        const int calls = 12;
        string[] args = Enumerable.Range(0, calls).Select(i => $$"""{"customer_id":"C{{i}}"}""").ToArray();
        string[] credentials = args.Select(a => f.Sign("crm_lookup", a)).ToArray();
        using var go = new ManualResetEventSlim(false);
        Task<bool>[] done = Enumerable.Range(0, calls).Select(i => Task.Factory.StartNew(() =>
        {
            go.Wait();
            return f.Tool("crm_lookup", args[i], credentials[i]).Allowed;
        }, TaskCreationOptions.LongRunning)).ToArray();
        go.Set();
        Task.WaitAll(done);
        Assert.Equal(2, done.Count(t => t.Result));
        Assert.Equal(new[] { "2" }, Column(store, "lines", "values"));
    }

    [Fact]
    public void APlainCredentialStillPassesWithAJobStore()
    {
        AgentIdentity agent = AgentIdentity.Create();
        var guard = new Guard(new Rules(target: "crm", issuers: agent.Did).TrustKey(agent).Allow("read", resource: "customers/**"),
            new GuardOptions { JobStore = new MemoryJobStore(), ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { } });
        Decision d = guard.Check(agent.Sign("read", "crm", "customers/7"), new Call("read", "customers/7"));
        Assert.True(d.Allowed, d.Reason);
    }
}
