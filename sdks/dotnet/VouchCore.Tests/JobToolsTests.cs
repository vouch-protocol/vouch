using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Wrapped tools and MCP calls under a job card: <see cref="VouchTools.SignTools"/>,
/// <see cref="AgentIdentity.CallAsync"/>, and what a guard with its default settings says to them.
/// Mirrors tests/test_job_card_wrappers.py.
/// </summary>
[Collection("environment")]
public sealed class JobToolsTests : IDisposable
{
    private const string Body = """
        {"title":"Look up 2 customers","endsIn":3600,"lines":[
        {"action":"crm_lookup","different":"customer_id","max":2},
        {"action":"send_email","max":1,"where":{"to":{"value":"asha@acme.com"}}}]}
        """;

    private readonly JobTesting.VouchDir _dir = new();
    private readonly string? _grant = Environment.GetEnvironmentVariable("VOUCH_GRANT");
    private readonly AgentIdentity _owner = AgentIdentity.Create();
    private readonly AgentIdentity _lead = AgentIdentity.Create();
    private readonly string _card;
    private readonly Guard _guard;
    private readonly Policy _policy;
    private readonly MemoryJobStore _store;

    public JobToolsTests()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", null);
        var store = new MemoryJobStore();
        _card = JobGuardTests.IssueCard(_owner, _lead.AgentLine(), Body, store.StoreId);
        // The default settings, with the owner alone pinned.
        _policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + _owner.Did
            + "\"],\"keys\":" + PinnedKeys.Text(_owner) + "},\"checks\":{\"revocation\":false},"
            + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        _store = store;
        _guard = DefaultGuard(store);
    }

    // One more guard for the same card, counting in a store.
    private Guard DefaultGuard(MemoryJobStore store, MemoryReplayStore? used = null)
        => new(_policy, new GuardOptions { ReplayStore = used ?? new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, JobStore = store });

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", _grant);
        _dir.Dispose();
    }

    private AgentIdentity Helper(params string[] actions) => _lead.Helper(actions, new HelperOptions { ParentCredential = _card });

    private static string Customer(string id) => "{\"customer_id\":\"" + id + "\"}";

    private static int Proofs(JsonNode credential) => credential["proof"] is JsonArray set ? set.Count : 1;

    private static JsonNode Intent(JsonNode credential) => credential["credentialSubject"]!["intent"]!;

    // Run one wrapped tool: the credential it was given.
    private static async Task<JsonNode> Run(AgentIdentity agent, string name, string arguments, SignToolsOptions? options = null)
    {
        var tools = VouchTools.SignTools(agent, new Dictionary<string, Func<string, string, Task<string>>>
        {
            [name] = (_, credential) => Task.FromResult(credential),
        }, options);
        return JsonNode.Parse(await tools[name](arguments))!;
    }

    private static async Task<string> Refused(AgentIdentity agent, string name, string arguments, SignToolsOptions? options = null)
        => (await Assert.ThrowsAsync<SigningRefusedException>(() => Run(agent, name, arguments, options))).Message;

    private Decision Check(string name, string arguments, JsonNode credential)
        => _guard.CheckCall("{\"action\":\"" + name + "\",\"arguments\":" + arguments + ",\"credential\":" + credential.ToJsonString() + "}");

    private static string Code(Decision decision) => decision.Allowed ? "allowed" : decision.Code ?? decision.Detail ?? decision.Reason!;

    [Fact]
    public async Task ALeadAndItsHelpersShareOneLimit()
    {
        JsonNode lead = await Run(_lead, "crm_lookup", Customer("C1"), new SignToolsOptions { ParentCredential = _card });
        string cardId = Intent(JsonNode.Parse(_card)!)["resource"]!.GetValue<string>().Substring("job:".Length);
        Assert.Equal("acme-dev", Intent(lead)["target"]!.GetValue<string>());
        Assert.Equal(Job.CallResource(cardId, Customer("C1")), Intent(lead)["resource"]!.GetValue<string>());
        Assert.Equal(2, Proofs(lead));
        Assert.Equal("allowed", Code(Check("crm_lookup", Customer("C1"), lead)));
        // A template says nothing under a card: the call signs its own arguments.
        JsonNode helper = await Run(Helper("crm_lookup"), "crm_lookup", Customer("C2"), new SignToolsOptions { Resource = "customers/{customer_id}" });
        Assert.Equal("allowed", Code(Check("crm_lookup", Customer("C2"), helper)));
        JsonNode over = await Run(Helper("crm_lookup"), "crm_lookup", Customer("C3"));
        Assert.Equal("job_full", Code(Check("crm_lookup", Customer("C3"), over)));
    }

    [Fact]
    public async Task ACallOutsideTheCardOrTheGrantDoesNotRun()
    {
        var under = new SignToolsOptions { ParentCredential = _card };
        const string mail = "{\"to\":\"asha@acme.com\"}";
        AgentIdentity helper = Helper("crm_lookup");
        Assert.Contains("outside the job card", await Refused(_lead, "deploy", "{}", under));
        Assert.Contains("outside the job card", await Refused(_lead, "send_email", "{\"to\":\"eve@evil.com\"}", under));
        Assert.Contains("it cannot be signed under the grant", await Refused(helper, "send_email", mail));
        // Adversarial: the lead's own, wider grant is for the lead alone.
        Assert.Contains("it cannot be signed under the grant", await Refused(helper, "send_email", mail, under));
        Assert.Contains("it cannot be signed under the grant",
            await Refused(helper, "crm_lookup", Customer("C1"), new SignToolsOptions { Target = "prod" }));
    }

    [Fact]
    public async Task AChangedArgumentIsRefused()
    {
        JsonNode call = await Run(Helper("crm_lookup"), "crm_lookup", Customer("C1"));
        Decision decision = Check("crm_lookup", Customer("C9"), call);
        Assert.False(decision.Allowed);
        Assert.Equal("intent.resource does not match these arguments", decision.Detail);
    }

    [Fact]
    public async Task BothSignaturesUnlessToldOneAndWithNoCard()
    {
        Assert.Equal(2, Proofs(await Run(Helper("crm_lookup"), "crm_lookup", Customer("C1"))));
        Assert.Equal(1, Proofs(await Run(Helper("crm_lookup"), "crm_lookup", Customer("C1"), new SignToolsOptions { PostQuantum = false })));
        JsonNode ordinary = await Run(_owner, "crm_lookup", "{\"id\":\"r/1\"}");
        Assert.Equal(2, Proofs(ordinary));
        Assert.Equal("agent:tool-call", Intent(ordinary)["target"]!.GetValue<string>());
        Assert.Equal("r/1", Intent(ordinary)["resource"]!.GetValue<string>());
    }

    [Fact]
    public async Task TheGrantHeldComesBeforeTheOneVouchGrantNames()
    {
        AgentIdentity helper = Helper("crm_lookup");
        string other = _owner.Delegate(helper.Did, "crm_lookup", "elsewhere", "db");
        string file = Path.Combine(Environment.GetEnvironmentVariable("VOUCH_DIR")!, "grant.json");
        File.WriteAllText(file, other);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Environment.SetEnvironmentVariable("VOUCH_GRANT", file);
        JsonNode held = await Run(helper, "crm_lookup", Customer("C1"));
        Assert.Equal("allowed", Code(Check("crm_lookup", Customer("C1"), held)));
        JsonNode given = await Run(helper, "crm_lookup", Customer("C1"), new SignToolsOptions { ParentCredential = other, Resource = "db/{customer_id}" });
        Assert.Equal("db/C1", Intent(given)["resource"]!.GetValue<string>());
        Assert.Equal(2, Proofs(given));
    }

    // A card is signed under the grant given or none: never under the chain an
    // identity holds, nor the one VOUCH_GRANT names, which are for calls.
    [Fact]
    public void AnAgentCardIsSignedUnderNoGrantItHolds()
    {
        AgentIdentity helper = Helper("crm_lookup");
        string file = Path.Combine(Environment.GetEnvironmentVariable("VOUCH_DIR")!, "card-grant.json");
        File.WriteAllText(file, _owner.Delegate(helper.Did, "operate", "elsewhere", "a2a:agent-card"));
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Environment.SetEnvironmentVariable("VOUCH_GRANT", file);
        string signed = helper.SignAgentCard("""{"name":"Billing","url":"https://agents.acme.example/a2a"}""");
        string credential = JsonNode.Parse(signed)!["vouchCredential"]!.ToJsonString();
        Assert.DoesNotContain("parentGrantDigest", credential);
        Assert.DoesNotContain("delegationChain", credential);
    }

    [Fact]
    public async Task TheGuardGivenCountsEachCallHere()
    {
        var here = new SignToolsOptions { Guard = _guard };
        AgentIdentity first = Helper("crm_lookup");
        await Run(first, "crm_lookup", Customer("C1"), here);
        await Run(Helper("crm_lookup"), "crm_lookup", Customer("C2"), here);
        Assert.Contains("the guard refused it: job limit reached", await Refused(first, "crm_lookup", Customer("C3"), here));
        Assert.Contains("this call is under none", await Refused(_owner, "crm_lookup", Customer("C4"), here));
    }

    [Fact]
    public async Task AHelpersMcpCallIsSignedUnderItsCard()
    {
        const string schema = "{\"type\":\"object\",\"properties\":{\"customer_id\":{\"type\":\"string\"},\"fields\":{\"type\":\"string\",\"default\":\"all\"}}}";
        var codes = new List<string>();
        JsonNode? last = null;
        McpSession Session(string name) => new(
            _ => Task.FromResult("{\"tools\":[{\"name\":\"" + name + "\",\"inputSchema\":" + schema
                + ",\"_meta\":{\"com.vouch-protocol/intent\":{\"resource\":\"customers/{customer_id}\"}}}]}"),
            request =>
            {
                last = JsonNode.Parse(request.Meta)!["com.vouch-protocol/credential"];
                string call = "{\"name\":\"" + request.Name + "\",\"arguments\":" + request.Arguments + ",\"_meta\":" + request.Meta + "}";
                codes.Add(Code(_guard.CheckToolCall(call, "customers/{customer_id}", inputSchema: schema)));
                return Task.FromResult("{}");
            });
        AgentIdentity helper = Helper("crm_lookup");
        // The target comes from the card, so nobody has to say it.
        foreach (string id in new[] { "C1", "C2", "C3" }) await helper.CallAsync(Session("crm_lookup"), "crm_lookup", Customer(id));
        Assert.Equal(new[] { "allowed", "allowed", "job_full" }, codes);
        Assert.Equal(2, Proofs(last!));
        await helper.CallAsync(Session("crm_lookup"), "crm_lookup", Customer("C1"), new CallOptions { PostQuantum = false });
        Assert.Equal(1, Proofs(last!));
        codes.Clear();
        await Assert.ThrowsAsync<CallNotSentException>(() => helper.CallAsync(Session("send_email"), "send_email", Customer("C1")));
        Assert.Empty(codes);
    }

    [Fact]
    public async Task AnOpenAICallUnderACardIsCounted()
    {
        AgentIdentity helper = Helper("crm_lookup");
        var codes = new List<string>();
        foreach (string id in new[] { "C1", "C2", "C3" })
        {
            var asked = new JsonObject { ["function"] = new JsonObject { ["name"] = "crm_lookup", ["arguments"] = Customer(id) } };
            codes.Add(Code(_guard.CheckOpenAIToolCall(asked.ToJsonString(), (await Run(helper, "crm_lookup", Customer(id))).ToJsonString())));
        }
        Assert.Equal(new[] { "allowed", "allowed", "job_full" }, codes);
    }

    [Fact]
    public async Task AToolWrappedTwiceKeepsEachSignerAndGrant()
    {
        var tools = new Dictionary<string, Func<string, string, Task<string>>> { ["crm_lookup"] = (_, credential) => Task.FromResult(credential) };
        Func<string, string, Task<string>> own = tools["crm_lookup"];
        var first = VouchTools.SignTools(_lead, tools, new SignToolsOptions { ParentCredential = _card });
        var second = VouchTools.SignTools(_owner, tools);
        JsonNode other = JsonNode.Parse(await second["crm_lookup"](Customer("C1")))!;
        JsonNode call = JsonNode.Parse(await first["crm_lookup"](Customer("C1")))!;
        Assert.Equal(_owner.Did, other["issuer"]!.GetValue<string>());
        Assert.Equal(_lead.Did, call["issuer"]!.GetValue<string>());
        Assert.Equal("allowed", Code(Check("crm_lookup", Customer("C1"), call)));
        Assert.Same(own, tools["crm_lookup"]);
    }

    [Fact]
    public async Task TheToolRunsWithEveryArgumentThatWasSigned()
    {
        const string given = "{\"_private\":\"p\",\"customer_id\":\"C1\",\"self\":\"s\",\"target\":\"t\"}";
        AgentIdentity helper = Helper("crm_lookup");
        string got = "", credential = "";
        var tools = VouchTools.SignTools(helper, new Dictionary<string, Func<string, string, Task<string>>>
        {
            ["crm_lookup"] = (arguments, signed) => { (got, credential) = (arguments, signed); return Task.FromResult(""); },
        });
        await tools["crm_lookup"](given);
        string cardId = Intent(JsonNode.Parse(_card)!)["resource"]!.GetValue<string>().Substring("job:".Length);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(given), JsonNode.Parse(got)), got);
        Assert.Equal(Job.CallResource(cardId, got), Intent(JsonNode.Parse(credential)!)["resource"]!.GetValue<string>());
        // An argument that cannot be signed: the call does not run.
        foreach (string bad in new[] { "\"credential\":\"x\"", "\"n\":1e300", "\"Customer_ID\":\"C2\"" })
            await Refused(helper, "crm_lookup", "{\"customer_id\":\"C1\"," + bad + "}");
    }

    [Fact]
    public async Task ALeadSignsUnderTheCardItKeeps()
    {
        Helper("crm_lookup");
        // What is not on the card does not run, and is not signed.
        Assert.Contains("outside the job card", await Refused(_lead, "deploy", "{\"id\":\"r/1\"}"));
        Assert.Throws<VouchException>(() => _lead.Sign("read", "db", "r/1"));
        Assert.Throws<VouchException>(() => _lead.Delegate(_owner.Did, "read", "db", "r"));
        JsonNode call = await Run(_lead, "crm_lookup", Customer("C1"));
        Assert.Equal(2, Proofs(call));
        Assert.Equal("allowed", Code(Check("crm_lookup", Customer("C1"), call)));
        // Its next helper and signed call need no card.
        _lead.Helper(new[] { "crm_lookup" });
        Assert.Equal("allowed", Code(_guard.CheckCall(_lead.SignCall("crm_lookup", Customer("C1")))));
        // The same agent, loaded again, holds no card: it signs an ordinary call.
        string? passphrase = Environment.GetEnvironmentVariable("VOUCH_KEY_PASSPHRASE");
        Environment.SetEnvironmentVariable("VOUCH_KEY_PASSPHRASE", "pass");
        try
        {
            _lead.Save("pass");
            JsonNode own = await Run(AgentIdentity.Load(_lead.Did), "deploy", "{\"id\":\"r/1\"}");
            Assert.Equal(_lead.Did, own["issuer"]!.GetValue<string>());
            Assert.Equal("r/1", Intent(own)["resource"]!.GetValue<string>());
            Assert.Equal(2, Proofs(own));
        }
        finally { Environment.SetEnvironmentVariable("VOUCH_KEY_PASSPHRASE", passphrase); }
    }

    [Fact]
    public async Task AReplicasToolsSignUnderItsGrant()
    {
        AgentIdentity replica = _owner.IssueReplica("read", "crm", "customers").Replica;
        JsonNode call = await Run(replica, "read", "{\"id\":\"customers/7\"}");
        Assert.Equal("crm", Intent(call)["target"]!.GetValue<string>());
        Assert.Equal("customers/7", Intent(call)["resource"]!.GetValue<string>());
        Assert.NotNull(call["credentialSubject"]!["delegationChain"]);
        Assert.Equal(2, Proofs(call));
        await Refused(replica, "read", "{\"id\":\"orders/1\"}");
        await Refused(replica, "delete", "{\"id\":\"customers/7\"}");
    }

    private static string SchemaOf(params string[] names)
    {
        var properties = new JsonObject();
        foreach (string name in names) properties[name] = new JsonObject { ["type"] = "string" };
        return new JsonObject { ["type"] = "object", ["properties"] = properties }.ToJsonString();
    }

    [Fact]
    public async Task ACallUnderACardFitsTheToolTheServerLists()
    {
        const string extra = "{\"customer_id\":\"C1\",\"note\":\"n\"}";
        const string notTaken = "the call has an argument this tool does not take";
        const string notListed = "this tool takes any argument, and the call has one that the tool does not list";
        AgentIdentity helper = Helper("crm_lookup");
        Task Send(string arguments, params string[] names) => helper.CallAsync(new McpSession(
            _ => Task.FromResult("{\"tools\":[{\"name\":\"crm_lookup\",\"inputSchema\":" + SchemaOf(names)
                + ",\"_meta\":{\"com.vouch-protocol/intent\":{\"arguments\":\"all\"}}}]}"),
            _ => Task.FromResult("{}")), "crm_lookup", arguments);
        Assert.Contains(notTaken, (await Assert.ThrowsAsync<CallNotSentException>(() => Send(extra, "customer_id"))).Message);
        Assert.Contains("the call has no 'customer_id', which the job card rules on", (await Assert.ThrowsAsync<CallNotSentException>(() => Send("{\"client\":\"C1\"}", "client", "note"))).Message);
        await Send(extra, "customer_id", "note");

        // The guard holds a call signed elsewhere to the same.
        Decision Checked(string? schema)
        {
            JsonNode request = JsonNode.Parse(helper.SignCall("crm_lookup", extra))!;
            return _guard.CheckToolCall("{\"name\":\"crm_lookup\",\"arguments\":" + extra
                + ",\"_meta\":{\"com.vouch-protocol/credential\":" + request["credential"]!.ToJsonString() + "}}", inputSchema: schema);
        }
        // A tool that takes any argument gets only what it lists.
        string Open(string others) => "{\"additionalProperties\":" + others + "," + SchemaOf("customer_id")[1..];
        foreach (var (schema, detail) in new[]
        {
            (SchemaOf("customer_id"), notTaken), (SchemaOf("client", "note"), notTaken), (SchemaOf(), notTaken),
            ("{\"type\":\"object\"}", notTaken),
            (Open("true"), notListed), (Open("{}"), notListed), (null, notListed),
        })
        {
            Decision decision = Checked(schema);
            Assert.Equal("job_outside", Code(decision));
            Assert.Contains(detail, decision.Detail);
        }
        Assert.Equal("allowed", Code(Checked(SchemaOf("customer_id", "note"))));
        // A function given a guard here does not say what it takes either.
        Assert.Contains(notListed, await Refused(helper, "crm_lookup", extra, new SignToolsOptions { Guard = _guard }));
    }

    // A helper, and the lead that keeps its card, hand on a part of it: the whole chain comes
    // back, and the worker signs with it.
    [Fact]
    public void APartOfACardIsHandedOnAsAChain()
    {
        AgentIdentity helper = Helper("crm_lookup");
        string onCard = Intent(JsonNode.Parse(_card)!)["resource"]!.GetValue<string>();
        foreach (AgentIdentity who in new[] { helper, _lead })
        {
            AgentIdentity worker = AgentIdentity.Create();
            string chain = who.Delegate(worker.AgentLine(), "crm_lookup", "acme-dev", onCard);
            Assert.Equal(2, Proofs(JsonNode.Parse(chain)!.AsArray()[^1]!));
            string call = worker.SignCall("crm_lookup", Customer("C1"), new SignCallOptions { ParentCredential = chain });
            Assert.Equal("allowed", Code(_guard.CheckCall(call)));
        }
        Assert.Throws<VouchException>(() => helper.Delegate(_owner.Did, "send_email", "acme-dev", onCard));
    }

    [Fact]
    public async Task ACountedCallThatFailsSaysThatItStillCounts()
    {
        AgentIdentity helper = Helper("crm_lookup");
        async Task<Exception> Fails(SignToolsOptions? options)
        {
            var tools = VouchTools.SignTools(helper, new Dictionary<string, Func<string, string, Task<string>>>
            {
                ["crm_lookup"] = (_, _) => throw new TimeoutException("the tool broke"),
            }, options);
            return await Assert.ThrowsAsync<TimeoutException>(() => tools["crm_lookup"](Customer("C1")));
        }
        Assert.Equal("crm_lookup was let through under its job card before it failed, so the call still counts.", (await Fails(new SignToolsOptions { Guard = _guard })).Data["vouchNote"]);
        Assert.Null((await Fails(null)).Data["vouchNote"]);
    }

    // A wrapper with no guard around a tool that has one: the tool's guard still checks and
    // counts each call.
    [Fact]
    public async Task AWrapperAroundAGuardedToolLeavesItsGuardInPlace()
    {
        AgentIdentity helper = Helper("crm_lookup");
        int runs = 0;
        var inner = VouchTools.SignTools(helper, new Dictionary<string, Func<string, string, Task<string>>>
        {
            ["crm_lookup"] = (_, _) => { runs++; return Task.FromResult(""); },
        }, new SignToolsOptions { Guard = _guard });
        var outer = VouchTools.SignTools(helper, new Dictionary<string, Func<string, string, Task<string>>>
        {
            ["crm_lookup"] = (given, _) => inner["crm_lookup"](given),
        });
        await outer["crm_lookup"](Customer("C1"));
        await outer["crm_lookup"](Customer("C2"));
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => outer["crm_lookup"](Customer("C3")));
        Assert.Contains("job limit reached", refused.Message);
        Assert.Equal(2, runs);
    }

    // A tool signed with one guard, inside one signed with another. It calls the inner one a number
    // of times. Gives the outer tool, and how often the tool ran.
    private static (Func<string, Task<string>> Tool, Func<int> Runs) Nested(AgentIdentity agent, string name, Guard outer, Guard inner, int times)
    {
        int runs = 0;
        var tool = VouchTools.SignTools(agent, new Dictionary<string, Func<string, string, Task<string>>>
        {
            [name] = (_, _) => { runs++; return Task.FromResult(""); },
        }, new SignToolsOptions { Guard = inner });
        var around = VouchTools.SignTools(agent, new Dictionary<string, Func<string, string, Task<string>>>
        {
            [name] = async (given, _) =>
            {
                for (int i = 0; i < times; i++) await tool[name](given);
                return "";
            },
        }, new SignToolsOptions { Guard = outer });
        return (around[name], () => runs);
    }

    [Fact]
    public async Task TheSameGuardTwiceChecksAndCountsOnce()
    {
        const string mail = "{\"to\":\"asha@acme.com\"}";
        AgentIdentity helper = Helper("send_email");
        // Adversarial: a second call inside the first one counts.
        var (twice, twiceRuns) = Nested(helper, "send_email", _guard, _guard, 2);
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => twice(mail));
        Assert.Contains("job limit reached", refused.Message);
        Assert.Equal(1, twiceRuns());
    }

    [Fact]
    public async Task TheSameGuardTwiceLeavesTheNextCallToBeChecked()
    {
        const string mail = "{\"to\":\"asha@acme.com\"}";
        var (send, runs) = Nested(Helper("send_email"), "send_email", _guard, _guard, 1);
        await send(mail);
        Assert.Equal(1, runs());
        await Assert.ThrowsAsync<SigningRefusedException>(() => send(mail));
        Assert.Equal(1, runs());
    }

    private const string StillCounts = ". Another guard let it through first, so the call still counts";
    private const string Mail = "{\"to\":\"asha@acme.com\"}";

    [Fact]
    public async Task TwoGuardsBothCheck()
    {
        AgentIdentity helper = Helper("crm_lookup");
        Guard refuses = DefaultGuard(new MemoryJobStore());
        foreach (var (outer, inner) in new[] { (refuses, _guard), (_guard, refuses) })
        {
            var (look, runs) = Nested(helper, "crm_lookup", outer, inner, 1);
            var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => look(Customer("C1")));
            Assert.Contains("the guard refused it", refused.Message);
            Assert.Equal(inner == refuses, refused.Message.Contains(StillCounts));
            Assert.Equal(0, runs());
        }
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 1)]
    // Adversarial: a second call inside the first one counts.
    [InlineData(true, 2)]
    [InlineData(false, 2)]
    public async Task TwoGuardsWithOneStoreCountTheCallOnce(bool sameReplay, int times)
    {
        var used = new MemoryReplayStore();
        var (send, runs) = Nested(Helper("send_email"), "send_email", DefaultGuard(_store, used), DefaultGuard(_store, sameReplay ? used : null), times);
        if (times == 1) await send(Mail);
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => send(Mail));
        Assert.Contains("job limit reached", refused.Message);
        Assert.Equal(1, runs());
    }

    [Fact]
    public async Task TwoGuardsWithAStoreEachCountInEach()
    {
        AgentIdentity helper = Helper("send_email");
        Guard other = DefaultGuard(new MemoryJobStore(_store.StoreId));
        var (send, runs) = Nested(helper, "send_email", _guard, other, 1);
        await send(Mail);
        Assert.Equal(1, runs());
        foreach (Guard guard in new[] { _guard, other })
            Assert.Equal("job limit reached", guard.CheckCall(helper.SignCall("send_email", Mail)).Reason);
    }

    // One tool, signed with a guard.
    private static Func<string, Task<string>> Guarded(AgentIdentity agent, string name, Guard guard, Func<string, string, Task<string>> run)
        => VouchTools.SignTools(agent, new Dictionary<string, Func<string, string, Task<string>>> { [name] = run }, new SignToolsOptions { Guard = guard })[name];

    // Adversarial: the credential was shown to a guard before the tool's second guard sees it, so a
    // store that only the second one has knows it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASecondGuardRefusesACredentialUsedOrCountedElsewhere(bool sameReplay)
    {
        AgentIdentity helper = Helper("send_email");
        var used = new MemoryReplayStore();
        var alike = new MemoryJobStore(_store.StoreId);
        Guard shown = DefaultGuard(alike);
        int runs = 0;
        var inner = Guarded(helper, "send_email", sameReplay ? DefaultGuard(alike, used) : shown, (_, _) => { runs++; return Task.FromResult(""); });
        var outer = Guarded(helper, "send_email", DefaultGuard(_store, used), (given, credential) =>
        {
            Assert.True(shown.CheckCall("{\"action\":\"send_email\",\"arguments\":" + given + ",\"credential\":" + credential + "}").Allowed);
            return inner(given);
        });
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => outer(Mail));
        Assert.Contains("the guard refused it", refused.Message);
        Assert.Equal(0, runs);
    }

    [Fact]
    public async Task AToolThatHidesARefusalGivesNoAnswer()
    {
        AgentIdentity helper = Helper("crm_lookup");
        var inner = Guarded(helper, "crm_lookup", DefaultGuard(new MemoryJobStore()), (_, _) => throw new InvalidOperationException("the tool ran"));
        var outer = Guarded(helper, "crm_lookup", _guard, async (given, _) =>
        {
            await Assert.ThrowsAsync<SigningRefusedException>(() => inner(given));
            return "an answer";
        });
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => outer(Customer("C1")));
        Assert.Contains(StillCounts, refused.Message);
    }

    [Fact]
    public async Task AToolThatCallsItselfCountsEachTime()
    {
        int runs = 0;
        Func<string, Task<string>>? send = null;
        send = Guarded(Helper("send_email"), "send_email", _guard, (given, _) =>
        {
            Assert.True(++runs < 4);
            return send!(given);
        });
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => send(Mail));
        Assert.Contains("job limit reached", refused.Message);
        Assert.Equal(1, runs);
    }

    [Fact]
    public async Task ANewCallMadeInsideAToolIsSignedAndCounted()
    {
        var signed = new HashSet<string>();
        Func<string, Task<string>>? look = null;
        look = Guarded(Helper("crm_lookup"), "crm_lookup", _guard, (_, credential) =>
        {
            Assert.True(signed.Add(credential) && signed.Count < 4);
            return look!(Customer("C" + (signed.Count + 1)));
        });
        // Adversarial: the card allows two customers, and the third is refused.
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => look(Customer("C1")));
        Assert.Contains("job limit reached", refused.Message);
        Assert.Equal(2, signed.Count);
    }

    // At a guard that pins the card's owner and checks the caller's workload, the binding is held
    // to the rule the call was checked under: both proofs, with the lead's ML-DSA key named by the
    // card, pinned, or published in its DID document. A lead whose ML-DSA key nothing names is refused.
    [Theory]
    [InlineData("no", true, true, "lead", "signature, issuer binding, or validity window failed")]
    [InlineData("named", true, true, "lead", null)]
    [InlineData("named", false, true, "lead", "the SPIFFE binding did not verify")]
    [InlineData("named", true, false, "lead", "signature, issuer binding, or validity window failed")]
    [InlineData("named", true, true, "other", "the mTLS peer SPIFFE ID does not match the binding")]
    [InlineData("pinned", true, true, "lead", null)]
    [InlineData("pinned", false, true, "lead", "the SPIFFE binding did not verify")]
    [InlineData("pinned", true, false, "lead", "signature, issuer binding, or validity window failed")]
    [InlineData("published", true, true, "lead", null)]
    [InlineData("published", false, true, "lead", "the SPIFFE binding did not verify")]
    [InlineData("published", true, false, "lead", "signature, issuer binding, or validity window failed")]
    public async Task ACallUnderAPinnedCardIsCheckedAgainstItsWorkload(string known, bool bothOnBinding, bool bothOnCall, string workload, string? detail)
    {
        AgentIdentity lead = known == "published" ? AgentIdentity.Create("lead.example.com") : _lead;
        string card = JobGuardTests.IssueCard(_owner, known == "named" ? lead.AgentLine() : lead.Did, Body, _store.StoreId);
        JsonNode call = await Run(lead, "crm_lookup", Customer("C1"), new SignToolsOptions { ParentCredential = card });
        Assert.Equal(2, Proofs(call));
        string[] methods = call["proof"]!.AsArray().Select(p => p!["verificationMethod"]!.GetValue<string>()).ToArray();
        if (!bothOnCall) call["proof"] = call["proof"]![0]!.DeepClone();

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var bare = new JsonObject
        {
            ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"),
            ["type"] = new JsonArray("VerifiableCredential", "VouchSpiffeBinding"),
            ["id"] = "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42",
            ["issuer"] = lead.Did,
            ["validFrom"] = AgentIdentity.Iso(now),
            ["validUntil"] = AgentIdentity.Iso(now.AddHours(1)),
            ["credentialSubject"] = new JsonObject
            {
                ["id"] = lead.Did, ["spiffeId"] = "spiffe://example.org/lead", ["trustDomain"] = "example.org",
            },
        };
        JsonObject binding = JobTesting.Obj(Vouch.SignDual(bare.ToJsonString(), lead.SeedB64, lead.MldsaSecretKeyB64!,
            lead.MldsaPublicKeyB64!, methods[0], methods[1], AgentIdentity.Iso(now)));
        if (!bothOnBinding) binding["proof"] = binding["proof"]![0]!.DeepClone();

        string[] keys =
        {
            Multikey.EncodeEd25519Public(Convert.FromBase64String(lead.PublicKeyB64)),
            Multikey.EncodeMldsaPublic(Convert.FromBase64String(lead.MldsaPublicKeyB64!)),
        };
        string document = new JsonObject
        {
            ["id"] = lead.Did,
            ["verificationMethod"] = new JsonArray(methods.Select((id, i) => (JsonNode)new JsonObject
            {
                ["id"] = id, ["type"] = "Multikey", ["controller"] = lead.Did, ["publicKeyMultibase"] = keys[i],
            }).ToArray()),
            ["assertionMethod"] = new JsonArray(methods.Select(id => (JsonNode)JsonValue.Create(id)!).ToArray()),
        }.ToJsonString();
        string pins = known == "pinned" ? PinnedKeys.Text(_owner, lead) : PinnedKeys.Text(_owner);
        var guard = new Guard(
            Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + _owner.Did + "\"],\"keys\":" + pins
                + "},\"checks\":{\"revocation\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}"),
            new GuardOptions
            {
                ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, JobStore = _store,
                Spiffe = new SpiffeBindings(binding.ToJsonString()),
                FetchDocument = known == "published" ? _ => document : null,
            });

        Decision decision = guard.CheckCall(
            "{\"action\":\"crm_lookup\",\"arguments\":" + Customer("C1") + ",\"credential\":" + call.ToJsonString() + "}",
            new CheckCallOptions { PeerSpiffeId = "spiffe://example.org/" + workload });
        Assert.Equal(detail, decision.Detail);
        Assert.Equal(detail is null, decision.Allowed);
    }
}
