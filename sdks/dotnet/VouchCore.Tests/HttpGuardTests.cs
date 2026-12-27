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

    private static HttpGuard Gate(string did, IEnumerable<string> allow, string target, int maxBytes)
    {
        var allowed = new JsonArray(allow.Select(r => (JsonNode)new JsonObject { ["action"] = "*", ["resource"] = r }).ToArray());
        var policy = new JsonObject
        {
            ["version"] = 1,
            ["target"] = target,
            ["trust"] = new JsonObject { ["issuers"] = new JsonArray(did) },
            ["rules"] = new JsonArray(new JsonObject { ["did"] = did, ["allow"] = allowed }),
            ["checks"] = new JsonObject { ["revocation"] = false },
            ["credential"] = new JsonObject { ["maxBytes"] = maxBytes },
        };
        return new HttpGuard(new Guard(Policy.FromJson(policy.ToJsonString()),
            new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { } }));
    }

    [Fact]
    public void TheSharedCasesGiveTheSameAnswers()
    {
        JsonNode vector = Vector();
        string action = vector["action"]!.GetValue<string>(), target = vector["target"]!.GetValue<string>();
        int maxBytes = vector["maxBytes"]!.GetValue<int>();
        JsonArray cases = vector["cases"]!.AsArray();
        Assert.True(cases.Count >= 60);
        foreach (JsonNode? c in cases)
        {
            string name = c!["name"]!.GetValue<string>();
            AgentIdentity agent = AgentIdentity.Create();
            string credential = agent.Sign(action, target, c["sign"]!.GetValue<string>());
            JsonNode request = c["request"]!, route = c["route"]!, want = c["expect"]!;
            var headers = request["headers"]!.AsArray()
                .Select(h => new KeyValuePair<string, string>(h![0]!.GetValue<string>(), h[1]!.GetValue<string>())).ToList();
            int copies = c["credential"]!.GetValue<string>() switch { "header" => 1, "twice" => 2, _ => 0 };
            for (int i = 0; i < copies; i++) headers.Add(new("Vouch-Credential", credential));
            byte[] body = Encoding.UTF8.GetBytes(request["body"]?.GetValue<string>() ?? "");
            HttpDecision d = Gate(agent.Did, c["allow"]!.AsArray().Select(a => a!.GetValue<string>()), target, maxBytes).Check(
                new HttpCall
                {
                    Method = request["method"]!.GetValue<string>(),
                    Scheme = request["scheme"]!.GetValue<string>(),
                    Target = request["target"]!.GetValue<string>(),
                    Headers = headers,
                    Server = (request["server"]!["host"]!.GetValue<string>(), request["server"]!["port"]!.GetValue<int>()),
                    ReadBody = max => body.Take(max + 1).ToArray(),
                },
                action,
                resource: route["resource"]?.GetValue<string>(),
                parameters: route["params"]!.AsObject().ToDictionary(p => p.Key, p => p.Value!.GetValue<string>()),
                bindBody: route["bindBody"]!.GetValue<bool>());
            Assert.True(d.Allowed == want["allowed"]!.GetValue<bool>(), $"{name}: {d.Decision.Reason} {d.Decision.Detail} {d.Decision.Note}");
            if (d.Allowed) continue;
            Assert.True(want["reason"]!.GetValue<string>() == d.Decision.Reason, $"{name}: {d.Decision.Reason}");
            Assert.True(want["detail"]?.GetValue<string>() == d.Decision.Detail, $"{name}: {d.Decision.Detail}");
            Assert.True(want["status"]!.GetValue<int>() == d.Status, $"{name}: {d.Status}");
            Assert.StartsWith("{\"error\":\"refused\",\"reason\":", d.Body);
        }
    }

    [Fact]
    public void AnAmountIsReadFromTheBody()
    {
        AgentIdentity agent = AgentIdentity.Create();
        HttpGuard http = Gate(agent.Did, new[] { "**" }, "api", 4096);
        byte[] body = Encoding.UTF8.GetBytes("{\"total\":5}");
        var call = new HttpCall
        {
            Method = "POST",
            Scheme = "https",
            Target = "/charge",
            Headers = new List<KeyValuePair<string, string>> { new("Host", "api.example") },
            ReadBody = _ => body,
        };
        HttpDecision d = http.Check(call, "charge", amount: "total");
        Assert.Equal(GuardReason.NoCredential, d.Decision.Reason);
        Assert.Equal(401, d.Status);
        Assert.Equal(body, d.RequestBody);
    }

    [Fact]
    public void APostWithNoBodyReaderIsRefused()
    {
        AgentIdentity agent = AgentIdentity.Create();
        HttpGuard http = Gate(agent.Did, new[] { "**" }, "api", 4096);
        var call = new HttpCall
        {
            Method = "POST",
            Scheme = "https",
            Target = "/items",
            Headers = new List<KeyValuePair<string, string>> { new("Host", "api.example") },
        };
        HttpDecision d = http.Check(call, "call");
        Assert.False(d.Allowed);
        Assert.Equal("the request's body did not reach the guard", d.Decision.Detail);
    }
}
