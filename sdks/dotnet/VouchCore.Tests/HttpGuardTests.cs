using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>The shared cases in test-vectors/http-call, played through HttpGuard.</summary>
public class HttpGuardTests
{
    private static JsonNode Vector()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            string file = Path.Combine(dir.FullName, "test-vectors", "http-call", "vector.json");
            if (File.Exists(file)) return JsonNode.Parse(File.ReadAllText(file))!;
        }
        throw new FileNotFoundException("test-vectors/http-call/vector.json");
    }

    private static byte[] Der(string pem)
        => Convert.FromBase64String(string.Concat(pem.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal))));

    // A guard that checks the caller's workload: the signer binds itself to peer.spiffeId, and the guard reads
    // certificates with peer.bundles.
    private static GuardOptions CheckingTheWorkload(string did, string seed, JsonNode peer)
    {
        string At(int seconds) => DateTimeOffset.UtcNow.AddSeconds(seconds).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
        var binding = new JsonObject
        {
            ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"),
            ["type"] = new JsonArray("VerifiableCredential", "VouchSpiffeBinding"),
            ["id"] = "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42",
            ["issuer"] = did,
            ["validFrom"] = At(-60),
            ["validUntil"] = At(3600),
            ["credentialSubject"] = new JsonObject
            {
                ["id"] = did,
                ["spiffeId"] = peer["spiffeId"]!.GetValue<string>(),
                ["trustDomain"] = "example.org",
            },
        };
        string signed = Vouch.AttachProof(binding.ToJsonString(), seed, did + "#" + did["did:key:".Length..], At(0));
        var bundles = peer["bundles"]!.AsObject().ToDictionary(
            b => b.Key, b => string.Concat(b.Value!.AsArray().Select(p => p!.GetValue<string>())));
        return new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(),
            Log = _ => { },
            Spiffe = new SpiffeBindings(signed),
            PeerCertificate = new PeerCertificate(bundles),
        };
    }

    // A guard for one agent. It pins both of the agent's keys and asks for both proofs. With options that check
    // the caller's workload, the binding carries the Ed25519 proof alone, so the guard takes that alone, as in
    // GuardCallsTests.
    private static HttpGuard Gate(AgentIdentity agent, IEnumerable<string> allow, string target, int maxBytes, GuardOptions? options = null)
    {
        string did = agent.Did;
        var allowed = new JsonArray(allow.Select(r => (JsonNode)new JsonObject { ["action"] = "*", ["resource"] = r }).ToArray());
        var trust = new JsonObject { ["issuers"] = new JsonArray(did) };
        var credential = new JsonObject { ["maxBytes"] = maxBytes };
        if (options is null) trust["keys"] = PinnedKeys.Node(agent);
        else credential["requirePostQuantum"] = false;
        var policy = new JsonObject
        {
            ["version"] = 1,
            ["target"] = target,
            ["trust"] = trust,
            ["rules"] = new JsonArray(new JsonObject { ["did"] = did, ["allow"] = allowed }),
            ["checks"] = new JsonObject { ["revocation"] = false },
            ["credential"] = credential,
        };
        return new HttpGuard(new Guard(Policy.FromJson(policy.ToJsonString()),
            options ?? new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { } }));
    }

    [Fact]
    public void TheSharedCasesGiveTheSameAnswers()
    {
        JsonNode vector = Vector();
        string action = vector["action"]!.GetValue<string>(), target = vector["target"]!.GetValue<string>();
        int maxBytes = vector["maxBytes"]!.GetValue<int>();
        // A form field comes before the path in ASP.NET Core, and a query field does not.
        List<JsonNode?> cases = vector["cases"]!.AsArray()
            .Concat(vector["overPath"]!.AsArray().Where(c => c!["reads"]!.GetValue<string>() == "form")).ToList();
        Assert.True(cases.Count >= 320);
        int workloadCases = 0;
        foreach (JsonNode? c in cases)
        {
            string name = c!["name"]!.GetValue<string>();
            JsonNode? peer = c["peer"];
            AgentIdentity agent;
            GuardOptions? options = null;
            string credential;
            if (peer is null)
            {
                // Both keys, both pinned, both proofs.
                agent = AgentIdentity.Create();
                credential = agent.Sign(action, target, c["sign"]!.GetValue<string>(),
                    new SignOptions { Amount = c["amount"]?.GetValue<double>() });
            }
            else
            {
                // The workload binding is signed with the Ed25519 seed alone.
                JsonObject keys = JsonNode.Parse(Vouch.GenerateEd25519())!.AsObject();
                string seed = keys["seed_b64"]!.GetValue<string>(), did = keys["did_key"]!.GetValue<string>();
                agent = AgentIdentity.Load(did, seed, keys["public_b64"]!.GetValue<string>());
                options = CheckingTheWorkload(did, seed, vector["peer"]!);
                credential = agent.Sign(action, target, c["sign"]!.GetValue<string>(), new SignOptions { PostQuantum = false });
                workloadCases++;
            }
            byte[][]? chain = peer?["chain"]?.AsArray().Select(p => Der(p!.GetValue<string>())).ToArray();
            JsonNode request = c["request"]!, route = c["route"]!, want = c["expect"]!;
            var headers = request["headers"]!.AsArray()
                .Select(h => new KeyValuePair<string, string>(h![0]!.GetValue<string>(), h[1]!.GetValue<string>())).ToList();
            int copies = c["credential"]!.GetValue<string>() switch { "header" => 1, "twice" => 2, _ => 0 };
            for (int i = 0; i < copies; i++) headers.Add(new("Vouch-Credential", credential));
            if (c["credential"]!.GetValue<string>() == "long") headers.Add(new("Vouch-Credential", new string('x', maxBytes + 1)));
            bool fails = request["bodyFails"]?.GetValue<bool>() ?? false;
            byte[] body = request["bodyB64"] is JsonNode bytes
                ? Convert.FromBase64String(bytes.GetValue<string>())
                : Encoding.UTF8.GetBytes((request["body"]?.GetValue<string>() ?? "").Replace("@credential@", credential));
            HttpGuard http = Gate(agent, c["allow"]!.AsArray().Select(a => a!.GetValue<string>()), target, maxBytes, options);
            var call = new HttpCall
            {
                Method = request["method"]!.GetValue<string>(),
                Scheme = request["scheme"]!.GetValue<string>(),
                Target = request["target"]!.GetValue<string>(),
                RoutePath = request["routePath"]?.GetValue<string>(),
                Headers = headers,
                Server = (request["server"]!["host"]!.GetValue<string>(), request["server"]!["port"]!.GetValue<int>()),
                ReadBody = max => fails ? throw new IOException("the client went away") : body.Take(max + 1).ToArray(),
                PeerCertificate = chain,
            };
            HttpRoute Asks(bool pathOnly) => new(action)
            {
                PathOnly = pathOnly,
                Resource = route["resource"]?.GetValue<string>(),
                Parameters = route["params"]!.AsObject().ToDictionary(p => p.Key, p => p.Value!.GetValue<string>()),
                BindBody = route["bindBody"]!.GetValue<bool>(),
                Amount = route["amount"]?.GetValue<string>(),
                BodyHasNoAmount = route["bodyHasNoAmount"]?.GetValue<bool>() ?? false,
                BodyCredential = route["bodyCredential"]?.GetValue<bool>() ?? false,
            };
            HttpRoute asks = Asks(false);
            for (int i = 1; i < (c["sent"]?.GetValue<int>() ?? 1); i++) Assert.True(http.Check(call, asks).Allowed, name);
            HttpDecision d = http.Check(call, asks);
            if (c["reads"] is not null && !d.Allowed)
            {
                Assert.True(http.Check(call, Asks(true)).Allowed, name);
            }
            Assert.True(d.Allowed == want["allowed"]!.GetValue<bool>(), $"{name}: {d.Decision.Reason} {d.Decision.Detail} {d.Decision.Note}");
            if (d.Allowed && want["lookedInBody"] is JsonNode looked) Assert.True(looked.GetValue<bool>() == d.LookedInBody, name);
            if (d.Allowed || want["reason"] is null) continue;
            Assert.True(want["reason"]!.GetValue<string>() == d.Decision.Reason, $"{name}: {d.Decision.Reason}");
            Assert.True(want["detail"]?.GetValue<string>() == d.Decision.Detail, $"{name}: {d.Decision.Detail}");
            Assert.True(want["status"]!.GetValue<int>() == d.Status, $"{name}: {d.Status}");
            Assert.StartsWith("{\"error\":\"refused\",\"reason\":", d.Body);
        }
        Assert.True(workloadCases >= 6, "the cases with a client certificate");
    }

    [Fact]
    public void AnAmountIsReadFromTheBody()
    {
        AgentIdentity agent = AgentIdentity.Create();
        HttpGuard http = Gate(agent, new[] { "**" }, "api", 4096);
        byte[] body = Encoding.UTF8.GetBytes("{\"total\":5}");
        var call = new HttpCall
        {
            Method = "POST",
            Scheme = "https",
            Target = "/charge",
            Headers = new List<KeyValuePair<string, string>> { new("Host", "api.example") },
            ReadBody = _ => body,
        };
        HttpDecision d = http.Check(call, new HttpRoute("charge") { Amount = "body:total" });
        Assert.Equal(GuardReason.NoCredential, d.Decision.Reason);
        Assert.Equal(401, d.Status);
        Assert.Equal(body, d.RequestBody);
    }

    [Fact]
    public void APostWithNoBodyReaderIsRefused()
    {
        AgentIdentity agent = AgentIdentity.Create();
        HttpGuard http = Gate(agent, new[] { "**" }, "api", 4096);
        var call = new HttpCall
        {
            Method = "POST",
            Scheme = "https",
            Target = "/items",
            Headers = new List<KeyValuePair<string, string>> { new("Host", "api.example") },
        };
        HttpDecision d = http.Check(call, new HttpRoute("call"));
        Assert.False(d.Allowed);
        Assert.Equal("the request's body did not reach the guard", d.Decision.Detail);
    }

    [Fact]
    public void ABodyThatCannotBeReadIsRefused()
    {
        AgentIdentity agent = AgentIdentity.Create();
        HttpGuard http = Gate(agent, new[] { "**" }, "api", 4096);
        foreach (Func<int, byte[]?> read in new Func<int, byte[]?>[] { _ => null, _ => throw new IOException("the client went away") })
        {
            var call = new HttpCall
            {
                Method = "GET",
                Scheme = "https",
                Target = "/items",
                Headers = new List<KeyValuePair<string, string>>
                {
                    new("Host", "api.example"),
                    new("Vouch-Credential", agent.Sign("call", "api", "GET https://api.example/items")),
                },
                ReadBody = read,
            };
            Assert.False(http.Check(call, new HttpRoute("call")).Allowed);
        }
    }

    [Fact]
    public void ARouteTakesAResourceThatCanWork()
    {
        foreach (JsonNode? c in Vector()["templates"]!.AsArray())
        {
            string resource = c!["resource"]!.GetValue<string>();
            HttpRoute Make() => new("call") { Resource = resource };
            if (c["works"]!.GetValue<bool>()) Assert.Equal(resource, Make().Resource);
            else Assert.Throws<ArgumentException>(Make);
        }
        Assert.Throws<ArgumentException>(() => new HttpRoute("call") { Amount = "query:" });
        Assert.Throws<ArgumentException>(() => new HttpRoute("call") { Amount = "body:" });
        Assert.Throws<ArgumentException>(() => new HttpRoute("call") { Amount = "path:" });
    }

    [Fact]
    public void ATargetWrittenFromTheDecodedPathIsRefused()
    {
        AgentIdentity agent = AgentIdentity.Create();
        HttpGuard http = Gate(agent, new[] { "**" }, "api", 16384);
        // The router reads the decoded path: "/pay now" for /pay%20now, and "/pay?total=5" for the one part
        // /pay%3Ftotal=5. Used as the target, the second would have a query that the client did not send.
        foreach ((string target, string routed, bool allowed) in new[]
            { ("/pay%20now?total=5", "/pay now", true), ("/pay?total=5", "/pay?total=5", false) })
        {
            var call = new HttpCall
            {
                Method = "GET",
                Scheme = "https",
                Target = target,
                RoutePath = routed,
                Headers = new List<KeyValuePair<string, string>>
                {
                    new("Host", "api.example"),
                    new("Vouch-Credential", agent.Sign("call", "api", "GET https://api.example" + target)),
                },
                ReadBody = _ => Array.Empty<byte>(),
            };
            HttpDecision d = http.Check(call, new HttpRoute("call"));
            Assert.True(allowed == d.Allowed, $"{target}: {d.Decision.Reason} {d.Decision.Detail}");
        }
    }
}
