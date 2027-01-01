// Caller text that goes into a core request must be exactly one JSON value:
// extra text after it is refused, never read as more members of the request.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

public class RequestPartsTests
{
    // A signer with both keys, as audit heads are signed with two signatures.
    private static readonly string Signer = MakeSigner();

    private static string MakeSigner()
    {
        AgentIdentity agent = AgentIdentity.Create("agent.example");
        return new System.Text.Json.Nodes.JsonObject
        {
            ["did"] = agent.Did,
            ["verificationMethod"] = agent.Did + "#key-1",
            ["created"] = "2026-01-01T00:00:00Z",
            ["seed"] = agent.SeedB64,
            ["mldsaSecretKey"] = agent.MldsaSecretKeyB64,
            ["mldsaPublicKey"] = agent.MldsaPublicKeyB64,
        }.ToJsonString();
    }

    private static bool Valid(string answer)
    {
        using var doc = JsonDocument.Parse(answer);
        return doc.RootElement.GetProperty("valid").GetBoolean();
    }

    [Fact]
    public void VerifyWithKeysRefusesTextAfterTheCredential()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity agent = AgentIdentity.Create("agent.example");
        string grant = root.Delegate(agent.Did, "read", "did:web:files", "https://files/x");
        string credential = agent.Sign("read", "did:web:files", "https://files/x", new SignOptions { ParentCredential = grant });
        var options = new VerifyOptions
        {
            PublicKeyB64 = agent.PublicKeyB64,
            MldsaPublicKeyB64 = agent.MldsaPublicKeyB64,
            TrustedRoot = root.Did,
            MldsaKeys = new Dictionary<string, string> { ["did:web:other.example"] = agent.MldsaPublicKeyB64! },
        };
        // With no key for the root, the chain does not verify.
        Assert.False(Valid(Vouch.VerifyWithKeys(credential, options)));

        string extra = credential + ",\"grantKeys\":{" + JsonSerializer.Serialize(root.Did) + ":" + JsonSerializer.Serialize(root.PublicKeyB64) + "}";
        string? answer = null;
        try { answer = Vouch.VerifyWithKeys(extra, options); }
        catch (VouchException) { }
        Assert.True(answer is null || !Valid(answer));

        foreach (string bad in new[] { credential + " x", "[" + credential + "]", "\"text\"", "{\"id\":1,\"id\":2," + credential.Substring(1) })
        {
            string? got = null;
            try { got = Vouch.VerifyWithKeys(bad, options); }
            catch (VouchException) { }
            Assert.True(got is null || !Valid(got));
        }
    }

    [Fact]
    public void AuditTrailSignerMustBeOneObject()
    {
        string path = Path.Combine(Path.GetTempPath(), "vouch-parts-" + Guid.NewGuid().ToString("N") + ".jsonl");
        try
        {
            var trail = new AuditTrail(path);
            trail.Append("read_file", "did:web:agent.example", "/tmp/a");
            Assert.NotEmpty(trail.SignedHead(Signer));
            foreach (string bad in new[]
            {
                Signer + ",\"state\":{\"count\":0,\"head\":\"\"}",
                Signer + ",\"extra\":1",
                Signer + " x",
                "[" + Signer + "]",
                Signer.Replace("{\"did\"", "{\"seed\":\"AA==\",\"did\""),
            })
            {
                var e = Assert.Throws<VouchException>(() => trail.SignedHead(bad));
                Assert.Contains("signer_json must be a JSON object", e.Message);
                Assert.Throws<VouchException>(() => trail.SignedExport(bad));
            }
        }
        finally
        {
            File.Delete(path);
        }
    }
}
