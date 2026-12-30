using System.Linq;
using System.Collections.Generic;
using System.Reflection;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>AgentIdentity: loading, verifying each other, refusals and fleets.</summary>
public class AgentIdentityTests
{
    // Signs with the Ed25519 key alone.
    private static readonly SignOptions Classical = new() { PostQuantum = false };

    // An Ed25519-only credential checks only with the post-quantum opt-out.
    private static bool VerifiesClassical(string credential, string publicB64)
    {
        using var answer = System.Text.Json.JsonDocument.Parse(Vouch.VerifyWithKeys(credential,
            new VerifyOptions { PublicKeyB64 = publicB64, RequirePostQuantum = false }));
        return answer.RootElement.GetProperty("valid").GetBoolean();
    }

    [Fact]
    public void FactoriesGiveTheIdentityAskedFor()
    {
        AgentIdentity web = AgentIdentity.Create("agent.example");
        Assert.IsType<AgentIdentity>(web);
        Assert.Equal("did:web:agent.example", web.Did);
        AgentIdentity key = AgentIdentity.Create();
        Assert.IsType<AgentIdentity>(key);
        Assert.StartsWith("did:key:", key.Did);
        AgentIdentity shortLived = AgentIdentity.Create(null, 60);
        Assert.IsType<AgentIdentity>(shortLived);
        var (did, seed, pub) = NewKeys();
        AgentIdentity loaded = AgentIdentity.Load(did, seed, pub);
        Assert.IsType<AgentIdentity>(loaded);
        Assert.Equal(did, loaded.Did);
        Assert.Equal(pub, loaded.PublicKeyB64);
    }

    [Fact]
    public void LoadingGivesTheSameIdentity()
    {
        var (did, seed, pub) = NewKeys();
        AgentIdentity first = AgentIdentity.Load(did, seed, pub);
        AgentIdentity made = AgentIdentity.Load(did, seed, pub);
        Assert.Equal(first.Did, made.Did);
        Assert.Equal(first.PublicKeyB64, made.PublicKeyB64);
        // Loaded from the Ed25519 key alone, it holds no ML-DSA key: it signs
        // with the Ed25519 key once told to, and a verifier opts out to take it.
        Assert.Null(first.MldsaPublicKeyB64);
        var e = Assert.Throws<VouchException>(() => first.Sign("read", "reports-api", "reports/q3"));
        Assert.Contains("PostQuantum = false", e.Message);
        string signedOne = first.Sign("read", "reports-api", "reports/q3", Classical);
        string signedTwo = made.Sign("read", "reports-api", "reports/q3", Classical);
        Assert.False(AgentIdentity.VerifyWith(signedOne, made.PublicKeyB64));
        Assert.True(VerifiesClassical(signedOne, made.PublicKeyB64));
        Assert.True(VerifiesClassical(signedTwo, first.PublicKeyB64));
        Assert.False(made.Verify(signedOne));
        Assert.True(made.Verify(signedOne, StatusCheck.NoLists, requirePostQuantum: false).Valid);
        Assert.True(first.Verify(signedTwo, StatusCheck.NoLists, requirePostQuantum: false).Valid);
    }

    [Fact]
    public void TwoIdentitiesVerifyEachOther()
    {
        AgentIdentity oneName = AgentIdentity.Create("one.example");
        AgentIdentity otherName = AgentIdentity.Create("other.example");
        string fromOne = oneName.Sign("read", "t", "https://x/new");
        string fromOther = otherName.Sign("read", "t", "https://x/old");
        // Not trusted yet: refused.
        Assert.False(otherName.Verify(fromOne));
        Assert.False(oneName.Verify(fromOther));
        otherName.Trust(oneName.Did, oneName.PublicKeyB64, oneName.MldsaPublicKeyB64);
        oneName.Trust(otherName.Did, otherName.PublicKeyB64, otherName.MldsaPublicKeyB64);
        Assert.True(otherName.Verify(fromOne));
        Assert.True(oneName.Verify(fromOther));
        // A short-lived credential is accepted once.
        Assert.False(otherName.Verify(fromOne));
        Assert.False(oneName.Verify(fromOther));
    }

    [Fact]
    public void RefusalsHold()
    {
        AgentIdentity checker = AgentIdentity.Create();
        AgentIdentity issuer = AgentIdentity.Create("b.example");
        AgentIdentity impostor = AgentIdentity.Create("b.example");
        checker.Trust(issuer.Did, issuer.PublicKeyB64, issuer.MldsaPublicKeyB64);
        Assert.False(checker.Verify(impostor.Sign("read", "t", "https://x/y")));
        string good = issuer.Sign("read", "t", "https://x/y");
        Assert.False(checker.Verify(good.Replace("https://x/y", "https://x/z")));
        Assert.Throws<VouchException>(() => issuer.Sign("read", "t", "https://x/old", -120));
        Assert.False(checker.Verify("not json"));
        Assert.False(checker.Verify("{}"));
        Assert.False(AgentIdentity.VerifyWith(good, checker.PublicKeyB64, issuer.MldsaPublicKeyB64));
        Assert.False(AgentIdentity.VerifyWith(good, issuer.PublicKeyB64, checker.MldsaPublicKeyB64));
        // A seed and a public key that do not belong together are refused at load.
        var (_, otherSeed, _) = NewKeys();
        Assert.Throws<VouchException>(() => AgentIdentity.Load(issuer.Did, otherSeed, issuer.PublicKeyB64));
    }

    [Fact]
    public void AgentIdentityWorksWithVouchFleet()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        // Every grant is made before the action, so the action's dates sit
        // inside each grant's dates even when the clock ticks over a second.
        AgentIdentity otherRoot = AgentIdentity.Create("other-root.example");
        string otherGrant = VouchFleet.EnrollDevice(otherRoot, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        AgentIdentity otherDevice = AgentIdentity.Create();
        string secondGrant = VouchFleet.EnrollDevice(root, otherDevice.Did, "charge", "api.bank", "https://api.bank/invoices");
        // Both proofs on every credential; the verifier pins each ML-DSA key.
        string action = device.Sign("charge", "api.bank", "https://api.bank/invoices/42");
        var pins = new[] { root, otherRoot, device, otherDevice }.ToDictionary(a => a.Did, a => a.MldsaPublicKeyB64!);
        VerifyDelegatedChainOptions Under(AgentIdentity who) => new() { TrustedRoot = Roots(who), MldsaKeys = pins };
        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, Under(root));
        Assert.True(result.Ok, result.Reason);
        Assert.Equal(root.Did, result.RootDid);
        Assert.Equal(device.Did, result.Leaf!.Issuer);

        // A second root enrolls the device, and the root enrolls a second device.
        Assert.True(VouchFleet.VerifyDelegatedChain(new[] { otherGrant, action }, Under(otherRoot)).Ok);
        string otherAction = otherDevice.Sign("charge", "api.bank", "https://api.bank/invoices/7");
        Assert.True(VouchFleet.VerifyDelegatedChain(new[] { secondGrant, otherAction }, Under(root)).Ok);

        // The chain is still refused when the root is not trusted, when another
        // device signs, or when the action is changed.
        Assert.False(VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { TrustedRoot = new Dictionary<string, string>(), MldsaKeys = pins }).Ok);
        Assert.False(VouchFleet.VerifyDelegatedChain(new[] { grant, otherAction }, Under(root)).Ok);
        string changed = action.Replace("https://api.bank/invoices/42", "https://api.bank/invoices/43");
        Assert.False(VouchFleet.VerifyDelegatedChain(new[] { grant, changed }, Under(root)).Ok);
        // Without the ML-DSA keys the post-quantum proofs cannot be checked.
        Assert.False(VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { TrustedRoot = Roots(root) }).Ok);
    }

    private static Dictionary<string, string> Roots(AgentIdentity root)
        => new() { [root.Did] = root.PublicKeyB64 };

    // Fresh key material: the did:key, the seed and the public key (base64).
    private static (string Did, string Seed, string Pub) NewKeys()
    {
        using JsonDocument kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        JsonElement r = kp.RootElement;
        return (
            r.GetProperty("did_key").GetString()!,
            r.GetProperty("seed_b64").GetString()!,
            r.GetProperty("public_b64").GetString()!);
    }
}
