using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Agent cards, OpenAI tool calls, Hasura, the revocation registry and authority epochs.</summary>
public partial class GuardVectorTests
{
    private static Guard FromPolicy(JsonObject one, Host host)
        => Made(one["policy"]!.GetValue<string>(), host, null, GuardNative.GuardRules);

    private static IEnumerable<JsonObject> Cases(JsonObject vector, string member)
        => vector[member]!.AsArray().Select(c => c!.AsObject());

    private static string Name(JsonObject one) => one["name"]!.GetValue<string>();

    [Fact]
    public void TheA2AExtensionHasTheSharedName()
        => Assert.Equal(Vector("agent-card/vector.json")["extension"]!.GetValue<string>(), Guard.A2AExtensionUri);

    [Fact]
    public void AnUnreadableCardIsRefused()
    {
        foreach (JsonObject one in Cases(Vector("agent-card/vector.json"), "unreadable"))
        {
            var host = new Host(one);
            Decision got = FromPolicy(one, host).CheckAgentCard(one["card"]!.GetValue<string>());
            Assert.False(got.Allowed, Name(one));
            Assert.Null(host.Marked);
        }
    }

    [Fact]
    public void ACardIsSignedAsTheVectorSays()
    {
        foreach (JsonObject one in Cases(Vector("agent-card/vector.json"), "signing"))
        {
            var agent = AgentIdentity.Load(one["issuer"]!.GetValue<string>(), one["seed"]!.GetValue<string>(), one["publicKey"]!.GetValue<string>());
            var options = new AgentCardOptions { ParentCredential = one["parentCredential"]?.ToJsonString(), PostQuantum = false };
            string card = one["card"]!.GetValue<string>();
            if (one["error"] is JsonNode error)
            {
                Assert.Equal(error.GetValue<string>(), Assert.Throws<VouchException>(() => agent.SignAgentCard(card, options)).Message);
                continue;
            }
            JsonNode signed = JsonNode.Parse(agent.SignAgentCard(card, options))!;
            JsonNode place = signed["vouchCredential"] is null
                ? signed["capabilities"]!["extensions"]!.AsArray().First(e => e!["uri"]!.GetValue<string>() == Guard.A2AExtensionUri)!["params"]!
                : signed;
            Assert.True(Same(place["vouchCredential"]!["credentialSubject"]!["intent"], one["intent"]), Name(one));
            place["vouchCredential"] = new JsonObject { ["id"] = "urn:example:credential" };
            Assert.True(Same(signed, JsonNode.Parse(one["signed"]!.GetValue<string>())), Name(one));
        }
    }

    [Fact]
    public void TheGuardTakesASignedCardAndRefusesAChangedOne()
    {
        var agent = AgentIdentity.Create();
        var company = AgentIdentity.Create();
        Guard Trusting(JsonObject trust) => new(Policy.FromJson(new JsonObject
        {
            ["version"] = 1,
            ["target"] = "files",
            ["trust"] = trust,
            ["rules"] = JsonNode.Parse("""[{"did":"*","allow":[{"action":"operate","target":"*","resource":"a2a:agent-card"}]}]"""),
        }.ToJsonString()), new GuardOptions { Log = _ => { } });
        Guard peer = Trusting(new JsonObject { ["keys"] = PinnedKeys.Node(agent) });
        Guard rooted = Trusting(new JsonObject { ["keys"] = PinnedKeys.Node(company), ["roots"] = new JsonArray(company.Did) });
        const string url = "https://agents.acme.example/a2a";
        // The grant names the agent's second key, so the guard knows the company alone.
        var under = new AgentCardOptions { ParentCredential = company.Delegate(agent.AgentLine(), "operate", url, "a2a:agent-card") };
        string anotherKey = agent.Did + company.AgentLine().Substring(company.Did.Length);
        var another = new AgentCardOptions { ParentCredential = company.Delegate(anotherKey, "operate", url, "a2a:agent-card") };
        Assert.Contains("key", Assert.Throws<VouchException>(() => agent.SignAgentCard("{\"url\":\"" + url + "\"}", another)).Message);
        var declares = new JsonObject
        {
            ["url"] = url,
            ["capabilities"] = new JsonObject { ["extensions"] = new JsonArray(new JsonObject { ["uri"] = Guard.A2AExtensionUri }) },
        };
        foreach (string card in new[] { new JsonObject { ["url"] = url }.ToJsonString(), declares.ToJsonString() })
            foreach ((Guard gate, string signed) in new[] { (peer, agent.SignAgentCard(card)), (rooted, agent.SignAgentCard(card, under)) })
            {
                Assert.True(gate.CheckAgentCard(signed).Allowed);
                JsonNode changed = JsonNode.Parse(signed)!;
                changed["name"] = "Other";
                Assert.False(gate.CheckAgentCard(changed.ToJsonString()).Allowed);
            }
    }

    [Fact]
    public void OpenAIToolCallsAsTheVectorSays()
    {
        JsonObject vector = Vector("other-calls/vector.json");
        var wrong = new List<string>();
        foreach (JsonObject one in Cases(vector, "openai").Where(c => NotForUs(c) is null))
        {
            var host = new Host(one);
            Decision got = FromPolicy(one, host).CheckOpenAIToolCall(one["toolCall"]!.ToJsonString(), one["credential"]?.GetValue<string>(),
                one["resource"]?.GetValue<string>(), one["amount"]?.GetValue<string>());
            string? difference = Difference(one, got, host);
            if (difference is null && !Same(host.Marked, one["replay"])) difference = "marked";
            if (difference is null && got.Allowed && !Same(JsonNode.Parse(got.Arguments.GetRawText()), one["arguments"])) difference = "arguments " + got.Arguments.GetRawText();
            if (difference is null && !got.Allowed && got.Arguments.ValueKind != JsonValueKind.Undefined) difference = "arguments after a no";
            if (difference is not null) wrong.Add($"{Name(one)}: {difference}");
        }
        foreach (JsonObject one in Cases(vector, "noFunction"))
        {
            var host = new Host(one);
            Decision got = FromPolicy(one, host).CheckOpenAIToolCall(one["toolCall"]!.ToJsonString(), one["credential"]!.GetValue<string>());
            if (got.Allowed || host.Marked is not null) wrong.Add($"{Name(one)}: allowed or marked");
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    [Fact]
    public void HasuraAsTheVectorSays()
    {
        var wrong = new List<string>();
        foreach (JsonObject one in Cases(Vector("other-calls/vector.json"), "hasura").Where(c => NotForUs(c) is null))
        {
            var host = new Host(one);
            var webhook = new HasuraWebhook(FromPolicy(one, host), one["resource"]!.GetValue<string>(), one["roles"]?.ToJsonString())
            {
                Header = one["header"]!.GetValue<string>(),
            };
            HasuraResponse got = webhook.Authenticate(one["headers"]!.AsArray().Select(h => (h![0]!.GetValue<string>(), h[1]!.GetValue<string>())));
            bool same = got.Allowed == one["expect"]!["allowed"]!.GetValue<bool>() && got.Status == one["status"]!.GetValue<int>()
                && Same(JsonNode.Parse(got.Body), one["body"]) && Same(host.Marked, one["replay"])
                && host.Log.SequenceEqual(new[] { one["expect"]!["log"]!.GetValue<string>() });
            if (!same) wrong.Add($"{Name(one)}: {got.Status} {got.Body} {string.Join(" | ", host.Log)}");
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    private static string Said(RevocationRegistry registry, string did)
    {
        try
        {
            return registry.IsRevoked(did) ? "true" : "false";
        }
        catch (Exception)
        {
            return "null";
        }
    }

    [Fact]
    public void TheRegistryReadsListsAsTheVectorSays()
    {
        JsonObject vector = Vector("did-registry/vector.json");
        var wrong = new List<string>();
        foreach (JsonObject one in Cases(vector, "lists").Where(c => NotForUs(c) is null))
        {
            DateTimeOffset now = DateTimeOffset.Parse(one["now"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture);
            var registry = new RevocationRegistry(_ =>
            {
                switch (one["fetched"]!.GetValue<string>())
                {
                    case "failed": throw new TimeoutException();
                    case "notFound": return (404, Array.Empty<byte>());
                }
                JsonNode list = one["list"]!;
                if (list["b64"] is JsonNode b64) return (200, Convert.FromBase64String(b64.GetValue<string>()));
                string text = list["text"]!.GetValue<string>();
                if (list["padTo"] is JsonNode pad) text = text.PadRight(pad.GetValue<int>());
                return (200, System.Text.Encoding.UTF8.GetBytes(text));
            }, () => now);
            string got = Said(registry, one["did"]!.GetValue<string>());
            if (got != (one["revoked"]?.ToJsonString() ?? "null")) wrong.Add($"{Name(one)}: {got}");
        }
        foreach (JsonObject one in Cases(vector, "together"))
        {
            const string did = "did:web:agent.example";
            var asked = new List<string>();
            var registry = new RevocationRegistry(_ =>
            {
                asked.Add("domain");
                if (one["domain"]?.GetValueKind() == JsonValueKind.False) return (404, Array.Empty<byte>());
                if (one["domain"]?.GetValueKind() != JsonValueKind.True) throw new TimeoutException();
                return (200, System.Text.Encoding.UTF8.GetBytes(
                    $"{{\"revocations\":[{{\"did\":\"{did}\",\"revoked_at\":1796119200,\"reason\":\"lost\"}}],\"updated_at\":1796119200}}"));
            }, store: new SaidStore(one["own"], asked));
            string got = Said(registry, did);
            if (got != (one["revoked"]?.ToJsonString() ?? "null") || !asked.SequenceEqual(one["asked"]!.AsArray().Select(a => a!.GetValue<string>())))
                wrong.Add($"{Name(one)}: {got}, asked {string.Join(",", asked)}");
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    /// <summary>Your own store, answering as the case says.</summary>
    private sealed class SaidStore(JsonNode? says, List<string> asked) : IRevocationStore
    {
        public bool IsRevoked(string did)
        {
            asked.Add("own");
            return says?.GetValueKind() is JsonValueKind.True or JsonValueKind.False ? says.GetValue<bool>() : throw new TimeoutException();
        }

        public void Revoke(string did, DateTimeOffset? effectiveFrom) { }

        public void Reinstate(string did) { }
    }

    [Fact]
    public void SpansOfSigningAndCheckingAsTheVectorSays()
    {
        var spans = new System.Collections.Concurrent.ConcurrentQueue<string>();
        Telemetry.Enable(spans.Enqueue);
        try
        {
            var wrong = new List<string>();
            int ran = 0;
            foreach (JsonObject one in Cases(Vector("telemetry-span/vector.json"), "spans"))
            {
                string kind = one["kind"]!.GetValue<string>();
                spans.Clear();
                if (kind is "sign" or "delegate")
                {
                    JsonNode intent = one["intent"]!;
                    Telemetry.Signed(one["did"]!.GetValue<string>(), intent["action"]?.GetValue<string>(),
                        intent["delegatee"]?.GetValue<string>(), one["credential"]?.ToJsonString());
                }
                else if (kind == "verify")
                {
                    var request = new JsonObject { ["credential"] = one["credential"]!.DeepClone(), ["now"] = one["now"]!.DeepClone() };
                    if (one["trustedRoot"] is JsonNode roots) request["trustedRoot"] = roots.DeepClone();
                    if (one["requirePostQuantum"] is JsonNode required) request["requirePostQuantum"] = required.DeepClone();
                    string answer = Vouch.VerifyDecision(request.ToJsonString());
                    JsonNode said = JsonNode.Parse(answer)!;
                    bool valid = said["valid"]!.GetValue<bool>();
                    Telemetry.Verified(valid ? answer : null, said["reason"]?.GetValue<string>(), one["credential"]!.GetValue<string>());
                }
                else if (kind == "live_pass.verify")
                {
                    // The vector's passes carry the Ed25519 signature alone.
                    LivePass.Verify(one["livePass"]!.ToJsonString(), one["vitalsKey"]!.GetValue<string>(),
                        DateTimeOffset.Parse(one["now"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture),
                        requirePostQuantum: false);
                }
                else continue; // guard spans are checked through the guard
                ran++;
                // Tests that run at the same time may add spans of their own.
                if (!spans.ToArray().Any(s => Same(JsonNode.Parse(s), one["span"]))) wrong.Add($"{Name(one)}: {string.Join(" | ", spans)}");
            }
            Assert.True(ran > 10, ran.ToString());
            Assert.True(wrong.Count == 0, string.Join("\n", wrong));

            // A real grant and a real check give one span each. Tests that run at the same time
            // may add spans of their own, so count only those of this agent.
            var agent = AgentIdentity.Create();
            var helper = AgentIdentity.Create();
            spans.Clear();
            agent.Delegate(helper.Did, "read", "files", "reports");
            Assert.Single(spans.ToArray(), s => Named(s, "vouch.delegate", agent.Did));
            JsonObject session = Cases(Vector("telemetry-span/vector.json"), "spans")
                .Cast<JsonObject>().First(c => c["name"]!.GetValue<string>() == "a session");
            spans.Clear();
            Assert.True(LivePass.Verify(session["livePass"]!.ToJsonString(), session["vitalsKey"]!.GetValue<string>(),
                DateTimeOffset.Parse(session["now"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture),
                requirePostQuantum: false).Ok);
            Assert.Contains(spans.ToArray(), s => Same(JsonNode.Parse(s), session["span"]));
        }
        finally
        {
            Telemetry.Disable();
        }
    }

    private static bool Named(string span, string name, string did)
    {
        JsonNode read = JsonNode.Parse(span)!;
        return read["name"]!.GetValue<string>() == name && read["attributes"]!["vouch.did"]?.GetValue<string>() == did;
    }

    // What the extras must refuse.

    private static readonly Call Read = new("read_customer", "customers/7");

    private static Rules RulesFor(AgentIdentity agent)
        => new Rules("crm", issuers: agent.Did, sections: PinnedKeys.Sections(agent)).Allow("read_customer", "customers/**");

    private static string Signed(AgentIdentity agent) => agent.Sign("read_customer", "crm", "customers/7");

    [Fact]
    public void ARevokedSignerIsRefusedAndASpanNeverChangesADecision()
    {
        var agent = AgentIdentity.Create();
        var registry = new RevocationRegistry();
        var spans = new List<string>();
        var gate = new Guard(RulesFor(agent), new GuardOptions { RevocationRegistry = registry.IsRevoked, OnSpan = spans.Add, Log = _ => { } });
        Assert.True(gate.Check(Signed(agent), Read).Allowed);
        registry.Revoke(agent.Did, DateTimeOffset.UtcNow.AddDays(1));
        Assert.True(gate.Check(Signed(agent), Read).Allowed);
        registry.Revoke(agent.Did);
        Assert.Equal(GuardReason.Revoked, gate.Check(Signed(agent), Read).Reason);
        registry.Reinstate(agent.Did);
        Assert.True(gate.Check(Signed(agent), Read).Allowed);
        Assert.Equal(4, spans.Count);
        Assert.NotNull(JsonNode.Parse(spans[0])!["attributes"]);

        var loud = new Guard(RulesFor(agent), new GuardOptions { OnSpan = _ => throw new InvalidOperationException(), Log = _ => { } });
        Assert.True(loud.Check(Signed(agent), Read).Allowed);
        var down = new Guard(RulesFor(agent), new GuardOptions { RevocationRegistry = _ => throw new TimeoutException(), Log = _ => { } });
        Assert.Equal(GuardReason.StatusUnavailable, down.Check(Signed(agent), Read).Reason);
    }

    [Fact]
    public void TheAmountIsAskedLastAndMustBeANumber()
    {
        var agent = AgentIdentity.Create();
        var gate = new Guard(RulesFor(agent), new GuardOptions { Log = _ => { } });
        int asked = 0;
        Assert.False(gate.CheckWithAmount(null, Read, () => { asked++; return 1; }).Allowed);
        Assert.Equal(0, asked);
        Assert.Equal(GuardReason.Mismatch, gate.CheckWithAmount(Signed(agent), Read, () => null).Reason);
        Assert.False(gate.CheckWithAmount(Signed(agent), Read, () => double.NaN).Allowed);
        Assert.False(gate.CheckWithAmount(Signed(agent), Read, () => throw new TimeoutException()).Allowed);
    }

    [Fact]
    public void OtherShapesOfACallRefuseReplayTamperAndAnotherKey()
    {
        var agent = AgentIdentity.Create();
        var stranger = AgentIdentity.Create();
        var gate = new Guard(RulesFor(agent), new GuardOptions { Log = _ => { } });
        const string tool = """{"function":{"name":"read_customer","arguments":"{\"id\":7}"}}""";
        string one = Signed(agent);
        Assert.True(gate.CheckOpenAIToolCall(tool, one, "customers/{id}").Allowed);
        Assert.Equal(GuardReason.AlreadyUsed, gate.CheckOpenAIToolCall(tool, one, "customers/{id}").Reason);
        Assert.False(gate.CheckOpenAIToolCall("[", Signed(agent)).Allowed);
        Assert.False(gate.CheckOpenAIToolCall(tool, Signed(stranger), "customers/{id}").Allowed);
        foreach (string card in new[] { "", "{}", "not json" }) Assert.False(gate.CheckAgentCard(card).Allowed);

        var graph = new Guard(new Rules("crm", issuers: agent.Did, sections: PinnedKeys.Sections(agent)).Allow("hasura.request", "graphql/orders"), new GuardOptions { Log = _ => { } });
        var webhook = new HasuraWebhook(graph, "graphql/orders");
        string good = agent.Sign("hasura.request", "crm", "graphql/orders");
        Assert.Equal(401, webhook.Authenticate(new[] { ("Vouch-Credential", good.Replace("graphql/orders", "graphql/others")) }).Status);
        Assert.False(webhook.Authenticate(new[] { ("Vouch-Credential", good), ("vouch-credential", good) }).Allowed);
        Assert.False(webhook.Authenticate(new[] { ("Vouch-Credential", "\ud800") }).Allowed);
        Assert.Equal(200, webhook.Authenticate(new[] { ("Vouch-Credential", good) }).Status);
        Assert.Equal(401, webhook.Authenticate(new[] { ("Vouch-Credential", good) }).Status);
        Assert.Throws<PolicyException>(() => new HasuraWebhook(graph, ""));
        Assert.ThrowsAny<Exception>(() => new HasuraWebhook(graph, "r", "{\"admins\":1}"));
    }

    [Fact]
    public void AnEpochComesFromATrustedAuthorityAndNeverGoesDown()
    {
        JsonNode authority = JsonNode.Parse(Vouch.GenerateEd25519())!, other = JsonNode.Parse(Vouch.GenerateEd25519())!;
        const string subject = "did:web:agent.example";
        var epochs = new AuthorityEpochs($"[\"{authority["did_key"]}\"]", requirePostQuantum: false);
        string State(JsonNode by, int epoch)
        {
            string did = by["did_key"]!.GetValue<string>();
            string Time(DateTime t) => t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
            return Vouch.SignAuthorityState(new JsonObject
            {
                ["issuerDid"] = did,
                // The test is about epochs: the state has one signature.
                ["postQuantum"] = false,
                ["seed"] = by["seed_b64"]!.GetValue<string>(),
                ["verificationMethod"] = AgentIdentity.SignerMethod(did),
                ["created"] = Time(DateTime.UtcNow),
                ["credentialId"] = "urn:uuid:state-" + epoch,
                ["authorityEpoch"] = epoch,
                ["status"] = "active",
                ["subjectDid"] = subject,
                ["validFrom"] = Time(DateTime.UtcNow),
                ["validUntil"] = Time(DateTime.UtcNow.AddHours(1)),
            }.ToJsonString());
        }
        Assert.Null(epochs.Epoch(subject));
        string three = State(authority, 3);
        Assert.Equal(3, epochs.Publish(three));
        Assert.Equal(3, epochs.Publish(State(authority, 2)));
        Assert.Throws<VouchException>(() => epochs.Publish(State(other, 9)));
        string forged = three.Replace("\"authorityEpoch\":3", "\"authorityEpoch\":9");
        Assert.NotEqual(three, forged);
        Assert.Throws<VouchException>(() => epochs.Publish(forged));
        Assert.ThrowsAny<Exception>(() => epochs.Publish("{"));
        Assert.Equal(3, epochs.Epoch(subject));
        foreach (string none in new[] { "[]", "{}", "7", "x" }) Assert.Throws<VouchException>(() => new AuthorityEpochs(none));
    }

    [Fact]
    public void AWorkloadWithNoBindingIsRefused()
    {
        var agent = AgentIdentity.Create();
        Call peer = Read with { PeerSpiffeId = "spiffe://example.org/agent" };
        var bound = new Guard(RulesFor(agent), new GuardOptions { Spiffe = SpiffeBindings.FromFile("/nonexistent/bindings.json"), Log = _ => { } });
        Assert.Equal(GuardReason.UntrustedIssuer, bound.Check(Signed(agent), peer).Reason);
        var plain = new Guard(RulesFor(agent), new GuardOptions { Log = _ => { } });
        Assert.False(plain.Check(Signed(agent), peer).Allowed);
    }
}
