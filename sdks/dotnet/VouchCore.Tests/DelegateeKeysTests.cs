using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Grants that name the post-quantum keys of the agent they are for, through the identity, the
/// guard and a replica. The shared vector is test-vectors/delegatee-keys.
/// </summary>
[Collection("environment")]
public sealed class DelegateeKeysTests : IDisposable
{
    private readonly JobTesting.VouchDir _dir = new();

    public void Dispose() => _dir.Dispose();

    // A guard that shares nothing with the other tests here.
    private static Guard GuardOf(string policy, IJobStore? store = null, Func<DateTimeOffset>? clock = null,
        Func<string, string?>? documents = null, Func<string, string?>? logs = null)
        => new(Policy.FromJson(policy), new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(),
            Audit = Audit.Off,
            Log = _ => { },
            JobStore = store,
            Clock = clock,
            FetchDocument = documents,
            FetchDidLog = logs,
        });

    private static string? NamedBy(Decision decision)
        => decision.Passport.TryGetProperty("keyNamedBy", out JsonElement by) && by.ValueKind == JsonValueKind.String
            ? by.GetString() : null;

    // Most of these are under a job card, where the core answers without the names: a guard that
    // forgets to send them allows a call it must refuse.
    [Fact]
    public void TheSharedGuardsGetTheSameAnswers()
    {
        JsonObject vector = JobTesting.Obj(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "delegatee-keys.json")));
        JsonArray guards = vector["guards"]!.AsArray();
        Assert.NotEmpty(guards);
        foreach (JsonNode? given in guards)
        {
            string name = given!["name"]!.GetValue<string>();
            DateTimeOffset now = ProtocolTime.ParseProtocolTime(given["now"]!.GetValue<string>());
            JsonNode? documents = given["documents"], bodies = given["bodies"], logs = given["logs"];
            Guard guard = GuardOf(given["policy"]!.ToJsonString(),
                new MemoryJobStore(given["storeId"]!.GetValue<string>()), () => now,
                bodies is not null ? did => bodies[did]!.GetValue<string>() : documents is null ? null : did => documents[did]!.ToJsonString(),
                logs is null ? null : did => logs[did]?.GetValue<string>());
            string request = new JsonObject
            {
                ["action"] = given["action"]!.DeepClone(),
                ["arguments"] = given["arguments"]!.DeepClone(),
                ["credential"] = given["credential"]!.DeepClone(),
            }.ToJsonString();
            Decision decision = guard.CheckCall(request, new CheckCallOptions
            {
                CallersByName = given["callersByName"]!.AsArray().Select(did => did!.GetValue<string>()).ToArray(),
            });
            JsonNode expect = given["expect"]!;
            Assert.True(expect["allowed"]!.GetValue<bool>() == decision.Allowed, $"{name}: {decision.Reason} {decision.Detail}");
            if (decision.Allowed) Assert.Equal(expect["keyNamedBy"]?.GetValue<string>(), NamedBy(decision));
            else Assert.Equal(expect["reason"]!.GetValue<string>(), decision.Reason);
        }
    }

    // The keys of the vitals service a card is counted at.
    [Fact]
    public void TheSharedVitalsKeysGetTheSameAnswers()
    {
        JsonObject vector = JobTesting.Obj(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "delegatee-keys.json")));
        JsonArray entries = vector["vitalsKeys"]!.AsArray();
        Assert.NotEmpty(entries);
        foreach (JsonNode? given in entries)
        {
            string name = given!["name"]!.GetValue<string>();
            JsonNode request = given["request"]!, expect = given["expect"]!;
            string Ask() => Job.VitalsKeys(request["card"]!.ToJsonString(),
                request["ownerMldsaPublicKey"]?.GetValue<string>(), request["given"]?.ToJsonString());
            if (expect["error"] is not null) Assert.ThrowsAny<Exception>(Ask);
            else Assert.True(JsonNode.DeepEquals(expect, JsonNode.Parse(Ask())), name);
        }
    }

    // A DID with a role is one the server names itself: the webhook tells the core.
    [Fact]
    public void TheSharedWebhooksGetTheSameAnswers()
    {
        JsonObject vector = JobTesting.Obj(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "delegatee-keys.json")));
        JsonArray webhooks = vector["webhooks"]!.AsArray();
        Assert.NotEmpty(webhooks);
        foreach (JsonNode? given in webhooks)
        {
            string name = given!["name"]!.GetValue<string>();
            DateTimeOffset now = ProtocolTime.ParseProtocolTime(given["now"]!.GetValue<string>());
            var webhook = new HasuraWebhook(GuardOf(given["policy"]!.ToJsonString(), null, () => now),
                given["resource"]!.GetValue<string>(), given["roles"]!.ToJsonString());
            HasuraResponse got = webhook.Authenticate(
                given["headers"]!.AsArray().Select(line => (line![0]!.GetValue<string>(), line[1]!.GetValue<string>())));
            JsonNode expect = given["expect"]!;
            Assert.True(expect["allowed"]!.GetValue<bool>() == got.Allowed, $"{name}: {got.Body}");
            Assert.Equal(expect["role"]?.GetValue<string>(), JobTesting.Obj(got.Body)["X-Hasura-Role"]?.GetValue<string>());
        }
    }

    // A policy that trusts the owner with both keys; `ruled` has rules of its own.
    private static Guard GuardFor(AgentIdentity owner, IEnumerable<AgentIdentity>? pinned = null, string? ruled = null)
    {
        const string allow = ",\"allow\":[{\"action\":\"read\",\"resource\":\"**\"}]}";
        string rules = "{\"did\":\"*\"" + allow + (ruled is null ? "" : ",{\"did\":\"" + ruled + "\"" + allow);
        AgentIdentity[] all = new[] { owner }.Concat(pinned ?? Array.Empty<AgentIdentity>()).ToArray();
        return GuardOf("{\"version\":1,\"target\":\"acme\",\"trust\":{\"roots\":[\"" + owner.Did + "\"],\"keys\":"
            + PinnedKeys.Text(all) + "},\"rules\":[" + rules + "]}");
    }

    private static string Read(AgentIdentity agent, string grant, bool postQuantum = true)
        => agent.Sign("read", "acme", "docs/q3", new SignOptions { ParentCredential = grant, PostQuantum = postQuantum });

    private static readonly Call Docs = new("read", "docs/q3");

    [Fact]
    public void AGrantThatNamesTheKeyNeedsOnlyTheOwnersPin()
    {
        AgentIdentity owner = AgentIdentity.Create(), helper = AgentIdentity.Create();
        string line = helper.AgentLine();
        string grant = owner.Delegate(line, "read", "acme", "docs");
        JsonNode intent = JobTesting.Obj(grant)["credentialSubject"]!["intent"]!;
        Assert.Equal(helper.Did, intent["delegatee"]!.GetValue<string>());
        Assert.Equal(line, helper.Did + "=" + intent["delegateeKeys"]!["mldsa"]!.GetValue<string>());
        Guard guard = GuardFor(owner);
        Decision decision = guard.Check(Read(helper, grant), Docs);
        Assert.True(decision.Allowed, decision.Reason + " " + decision.Detail);
        Assert.Equal(owner.Did, NamedBy(decision));
        // One signature alone, and a grant that names no key, are both refused.
        Assert.False(guard.Check(Read(helper, grant, false), Docs).Allowed);
        Assert.False(guard.Check(Read(helper, owner.Delegate(helper.Did, "read", "acme", "docs")), Docs).Allowed);
    }

    // Below the owner's grant, an agent the server names itself needs a pinned key.
    [Fact]
    public void AnAgentTheServerNamesNeedsItsOwnPin()
    {
        AgentIdentity owner = AgentIdentity.Create(), lead = AgentIdentity.Create(), helper = AgentIdentity.Create();
        string first = owner.Delegate(lead.AgentLine(), "read", "acme", "docs");
        string second = lead.Delegate(helper.AgentLine(), "read", "acme", "docs", new DelegateOptions { ParentCredential = first });
        string chain = second[0] == '[' ? second : "[" + first + "," + second + "]";
        Assert.True(GuardFor(owner).Check(Read(helper, chain), Docs).Allowed);
        var byCode = new Call("read", "docs/q3") { CallersByName = new[] { helper.Did } };
        Assert.False(GuardFor(owner).Check(Read(helper, chain), byCode).Allowed);
        Assert.False(GuardFor(owner, null, helper.Did).Check(Read(helper, chain), Docs).Allowed);
        Assert.True(GuardFor(owner, new[] { helper }, helper.Did).Check(Read(helper, chain), byCode).Allowed);

        // An identity that checks the same call itself has no policy to name anybody.
        AgentIdentity server = AgentIdentity.Create();
        server.Trust(owner.Did, owner.PublicKeyB64, owner.MldsaPublicKeyB64);
        VerifyOutcome outcome = server.VerifyWithOptions(Read(helper, chain), new AgentVerifyOptions { TrustedRoot = new[] { owner.Did } });
        Assert.True(outcome.Valid, outcome.Reason);
    }

    [Fact]
    public void AReplicasGrantNamesItsKey()
    {
        AgentIdentity agent = AgentIdentity.Create();
        var (copy, grant) = agent.IssueReplica("read", "acme", "docs");
        Assert.Contains("\"delegateeKeys\"", grant);
        Decision decision = GuardFor(agent).Check(Read(copy, grant), Docs);
        Assert.True(decision.Allowed, decision.Reason + " " + decision.Detail);
        Assert.DoesNotContain("\"delegateeKeys\"",
            agent.IssueReplica("read", "acme", "docs", new ReplicaOptions { PostQuantum = false }).Grant);
    }
}
