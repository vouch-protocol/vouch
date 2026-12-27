using System;
using System.IO;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>Delegate with a * in the resource, against test-vectors/grant-star.</summary>
public class GrantStarTests
{
    private static string Vector()
    {
        var at = new DirectoryInfo(AppContext.BaseDirectory);
        while (at is not null && !Directory.Exists(Path.Combine(at.FullName, "test-vectors"))) at = at.Parent;
        return File.ReadAllText(Path.Combine(at!.FullName, "test-vectors", "grant-star", "vector.json"));
    }

    [Fact]
    public void DelegateMatchesTheSharedVector()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", null);
        AgentIdentity agent = AgentIdentity.Create();
        string to = AgentIdentity.Create().Did;
        int refused = 0, granted = 0;
        foreach (JsonNode? one in (JsonArray)JsonNode.Parse(Vector())!["cases"]!)
        {
            string resource = one!["resource"]!.GetValue<string>();
            JsonNode expect = one["expect"]!;
            if (expect["error"] is JsonNode error)
            {
                var thrown = Assert.Throws<VouchException>(() => agent.Delegate(to, "read", "files", resource));
                // The C ABI puts the core's error kind, "json error: ", in front.
                Assert.EndsWith(error.GetValue<string>(), thrown.Message, StringComparison.Ordinal);
                refused++;
            }
            else
            {
                Assert.True(expect["granted"]!.GetValue<bool>());
                JsonNode grant = JsonNode.Parse(agent.Delegate(to, "read", "files", resource))!;
                Assert.Equal(resource, grant["credentialSubject"]!["intent"]!["resource"]!.GetValue<string>());
                granted++;
            }
        }
        Assert.True(refused > 0 && granted > 0);
    }
}
