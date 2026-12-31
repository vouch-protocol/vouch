using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Robot credentials carry two proofs by default: the Ed25519 proof and an
/// ML-DSA-44 proof beside it. Every check asks for both unless the caller opts
/// out. These tests run the real defaults, with no test switch.
/// </summary>
public class VouchRoboticsBothProofsTests
{
    private const string Seed = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    private const string Pub = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
    private const string SeedB = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
    private const string PubB = "ypOsFwUYcHHWe4PH/w7+gQjo7EUwV113JoeTM9vavnw=";
    private const string Issuer = "did:web:assessor.example.com";
    private const string Now = "2026-06-01T00:00:00Z";
    private const string Action = "{\"forceN\":10.0,\"speedMps\":0.2,\"zone\":\"cell-3\"}";

    private static readonly JsonObject Keys = JsonNode.Parse(Vouch.GenerateMldsa())!.AsObject();
    private static readonly JsonObject OtherKeys = JsonNode.Parse(Vouch.GenerateMldsa())!.AsObject();

    private static JsonObject ScopeParams() => JsonNode.Parse(
        "{\"issuerDid\":\"" + Issuer + "\",\"subjectDid\":\"did:web:r\",\"maxForceN\":80.0,\"maxSpeedMps\":1.5,"
        + "\"allowedZones\":[\"cell-3\"],\"validFrom\":\"2026-01-01T00:00:00Z\"}")!.AsObject();

    private static JsonObject WithSigner(JsonObject p, JsonObject keys)
    {
        p["mldsaSecretKey"] = keys["secret_b64"]!.GetValue<string>();
        p["mldsaPublicKey"] = keys["public_b64"]!.GetValue<string>();
        return p;
    }

    private static string Pin(string did, JsonObject keys, bool? requirePostQuantum = null)
    {
        var rule = new JsonObject { ["mldsaKeys"] = new JsonObject { [did] = keys["multikey"]!.GetValue<string>() } };
        if (requirePostQuantum is bool r) rule["requirePostQuantum"] = r;
        return rule.ToJsonString();
    }

    private static string Both() => VouchRobotics.BuildPhysicalScopeCredential(Seed, WithSigner(ScopeParams(), Keys).ToJsonString());

    private static bool Allowed(string credential, string? rule)
        => JsonNode.Parse(VouchRobotics.CheckSignedPhysicalAction(credential, Action, Pub, Issuer, postQuantumJson: rule))!["ok"]!.GetValue<bool>();

    [Fact]
    public void ABuilderSignsWithBothProofs()
    {
        var proofs = JsonNode.Parse(Both())!["proof"]!.AsArray();
        Assert.Equal(2, proofs.Count);
        Assert.Equal("eddsa-jcs-2022", proofs[0]!["cryptosuite"]!.GetValue<string>());
        Assert.Equal("mldsa44-jcs-2024", proofs[1]!["cryptosuite"]!.GetValue<string>());
        Assert.Equal(Issuer + "#key-2", proofs[1]!["verificationMethod"]!.GetValue<string>());
    }

    [Fact]
    public void ABuilderWithoutAnMldsaKeyIsRefused()
    {
        var e = Assert.Throws<VouchException>(() => VouchRobotics.BuildPhysicalScopeCredential(Seed, ScopeParams().ToJsonString()));
        Assert.Contains("postQuantum false", e.Message);
        var half = ScopeParams();
        half["mldsaPublicKey"] = Keys["public_b64"]!.GetValue<string>();
        Assert.Throws<VouchException>(() => VouchRobotics.BuildPhysicalScopeCredential(Seed, half.ToJsonString()));
        var mixed = ScopeParams();
        mixed["mldsaSecretKey"] = Keys["secret_b64"]!.GetValue<string>();
        mixed["mldsaPublicKey"] = OtherKeys["public_b64"]!.GetValue<string>();
        Assert.Throws<VouchException>(() => VouchRobotics.BuildPhysicalScopeCredential(Seed, mixed.ToJsonString()));
    }

    [Fact]
    public void TheCheckAsksForBothProofs()
    {
        string both = Both();
        Assert.True(Allowed(both, Pin(Issuer, Keys)));
        Assert.False(Allowed(both, null));
        Assert.False(Allowed(both, Pin(Issuer, OtherKeys)));
        Assert.True(Allowed(both, Classical.Rule));
    }

    [Fact]
    public void TheEd25519ProofAloneNeedsTheOptOut()
    {
        var p = ScopeParams();
        p["postQuantum"] = false;
        string alone = VouchRobotics.BuildPhysicalScopeCredential(Seed, p.ToJsonString());
        Assert.Equal(JsonValueKind.Object, JsonDocument.Parse(alone).RootElement.GetProperty("proof").ValueKind);
        Assert.False(Allowed(alone, null));
        Assert.True(Allowed(alone, Classical.Rule));
        // A known ML-DSA key refuses the Ed25519 proof alone: a downgrade.
        Assert.False(Allowed(alone, Pin(Issuer, Keys, requirePostQuantum: false)));
    }

    [Fact]
    public void ACutOrChangedMldsaProofIsRefused()
    {
        var doc = JsonNode.Parse(Both())!.AsObject();
        var proofs = doc["proof"]!.AsArray();
        // The control: the set written back out as it is still passes.
        Assert.True(Allowed(doc.ToJsonString(), Pin(Issuer, Keys)));
        var cut = doc.DeepClone().AsObject();
        cut["proof"] = new JsonArray(proofs[0]!.DeepClone());
        Assert.False(Allowed(cut.ToJsonString(), Pin(Issuer, Keys)));

        var changed = doc.DeepClone().AsObject();
        var ml = changed["proof"]!.AsArray()[1]!.AsObject();
        char[] value = ml["proofValue"]!.GetValue<string>().ToCharArray();
        int mid = value.Length / 2;
        value[mid] = value[mid] == 'A' ? 'B' : 'A';
        ml["proofValue"] = new string(value);
        Assert.False(Allowed(changed.ToJsonString(), Pin(Issuer, Keys)));
    }

    [Fact]
    public void TheHandshakeCarriesBothProofsAtEachStep()
    {
        const string a = "did:web:a.example.com", b = "did:web:b.example.com";
        var keysB = JsonNode.Parse(Vouch.GenerateMldsa())!.AsObject();
        const string policy = "{\"trustedDomains\":[],\"acceptUnknown\":true}";
        string hello = VouchRobotics.BuildHello(Seed, WithSigner(new JsonObject
        {
            ["fromDid"] = a, ["proposedScope"] = new JsonArray("carry"), ["nonce"] = "n1", ["issuedAt"] = Now,
        }, Keys).ToJsonString());
        string acceptParams = WithSigner(new JsonObject
        {
            ["fromDid"] = b, ["offeredScope"] = new JsonArray("carry"), ["sessionId"] = "s1",
            ["validUntil"] = "2026-06-01T01:00:00Z", ["created"] = Now, ["helloFromDid"] = a,
        }, keysB).ToJsonString();
        // B refuses to answer a HELLO it cannot check with A's ML-DSA key.
        Assert.Throws<VouchException>(() => VouchRobotics.BuildAccept(SeedB, hello, Pub, policy, acceptParams));
        string accept = VouchRobotics.BuildAccept(SeedB, hello, Pub, policy, acceptParams, Pin(a, Keys));
        Assert.Equal(2, JsonNode.Parse(accept)!["proof"]!.AsArray().Count);

        Assert.Equal("null", VouchRobotics.VerifyAccept(accept, PubB, hello, "n1", policy, b, Now));
        string session = VouchRobotics.VerifyAccept(accept, PubB, hello, "n1", policy, b, Now, Pin(b, keysB));
        Assert.NotEqual("null", session);

        Assert.Throws<VouchException>(() => VouchRobotics.BuildConfirm(Seed, a, session, Now, "{}"));
        string confirm = VouchRobotics.BuildConfirm(Seed, a, session, Now, WithSigner(new JsonObject(), Keys).ToJsonString());
        Assert.Equal(2, JsonNode.Parse(confirm)!["proof"]!.AsArray().Count);
        Assert.Equal("true", VouchRobotics.VerifyConfirm(confirm, Pub, accept, a, Now, Pin(a, Keys)));
        Assert.Equal("false", VouchRobotics.VerifyConfirm(confirm, Pub, accept, a, Now));

        string alone = VouchRobotics.BuildConfirm(Seed, a, session, Now, "{\"postQuantum\":false}");
        Assert.Equal("false", VouchRobotics.VerifyConfirm(alone, Pub, accept, a, Now));
        Assert.Equal("true", VouchRobotics.VerifyConfirm(alone, Pub, accept, a, Now, Classical.Rule));
    }

    [Fact]
    public void ProofReferencesMatchTheVector()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText("robotics-proof-reference-vector.json"));
        var cases = doc.RootElement.GetProperty("cases").EnumerateArray().ToList();
        Assert.True(cases.Count >= 13);
        foreach (var c in cases)
        {
            var expect = c.GetProperty("expect");
            string? want = expect.ValueKind == JsonValueKind.Null ? null : expect.GetString();
            Assert.True(want == VouchRobotics.ProofReference(c.GetProperty("record").GetRawText()), c.GetProperty("name").GetString());
        }
    }
}
