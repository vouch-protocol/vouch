using System.Collections.Generic;
using System.Reflection;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>AgentIdentity is the clearer name for VouchAgent, and works wherever it does.</summary>
public class AgentIdentityTests
{
    [Fact]
    public void FactoriesReturnTheNewType()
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
        // The old factories still give a plain VouchAgent.
        Assert.IsType<VouchAgent>(VouchAgent.Create());
        Assert.IsType<VouchAgent>(VouchAgent.Load(did, seed, pub));
        // An AgentIdentity is a VouchAgent.
        VouchAgent asOld = web;
        Assert.Equal(web.Did, asOld.Did);
    }

    [Fact]
    public void AgentIdentityAddsNothing()
    {
        // It declares only its factories and holds no state of its own, and no
        // VouchAgent member can be overridden, so it signs and verifies exactly
        // as VouchAgent does.
        const BindingFlags declared =
            BindingFlags.DeclaredOnly | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        Assert.True(typeof(AgentIdentity).IsSealed);
        Assert.Equal(typeof(VouchAgent), typeof(AgentIdentity).BaseType);
        Assert.Empty(typeof(AgentIdentity).GetFields(declared));
        Assert.Empty(typeof(AgentIdentity).GetProperties(declared));
        Assert.Empty(typeof(AgentIdentity).GetMethods(declared));
        foreach (MethodInfo m in typeof(AgentIdentity).GetMethods(BindingFlags.DeclaredOnly | BindingFlags.Static | BindingFlags.Public))
            Assert.Equal(typeof(AgentIdentity), m.ReturnType);
        foreach (MethodInfo m in typeof(VouchAgent).GetMethods(declared))
            Assert.False(m.IsVirtual && !m.IsFinal, m.Name + " can not be overridden");
    }

    [Fact]
    public void TheTwoNamesLoadTheSameIdentity()
    {
        var (did, seed, pub) = NewKeys();
        VouchAgent old = VouchAgent.Load(did, seed, pub);
        AgentIdentity made = AgentIdentity.Load(did, seed, pub);
        Assert.Equal(old.Did, made.Did);
        Assert.Equal(old.PublicKeyB64, made.PublicKeyB64);
        string signedOld = old.Sign("read", "reports-api", "reports/q3");
        string signedNew = made.Sign("read", "reports-api", "reports/q3");
        Assert.True(AgentIdentity.VerifyWith(signedOld, made.PublicKeyB64));
        Assert.True(VouchAgent.VerifyWith(signedNew, old.PublicKeyB64));
        Assert.True(made.Verify(signedOld));
        Assert.True(old.Verify(signedNew));
    }

    [Fact]
    public void EachNameVerifiesWhatTheOtherSigned()
    {
        AgentIdentity newName = AgentIdentity.Create("new.example");
        VouchAgent oldName = VouchAgent.Create("old.example");
        string fromNew = newName.Sign("read", "t", "https://x/new");
        string fromOld = oldName.Sign("read", "t", "https://x/old");
        // Not trusted yet: refused.
        Assert.False(oldName.Verify(fromNew));
        Assert.False(newName.Verify(fromOld));
        oldName.Trust(newName.Did, newName.PublicKeyB64);
        newName.Trust(oldName.Did, oldName.PublicKeyB64);
        Assert.True(oldName.Verify(fromNew));
        Assert.True(newName.Verify(fromOld));
        // A short-lived credential is accepted once.
        Assert.False(oldName.Verify(fromNew));
        Assert.False(newName.Verify(fromOld));
    }

    [Fact]
    public void RefusalsHoldUnderTheNewName()
    {
        AgentIdentity checker = AgentIdentity.Create();
        AgentIdentity issuer = AgentIdentity.Create("b.example");
        AgentIdentity impostor = AgentIdentity.Create("b.example");
        checker.Trust(issuer.Did, issuer.PublicKeyB64);
        Assert.False(checker.Verify(impostor.Sign("read", "t", "https://x/y")));
        string good = issuer.Sign("read", "t", "https://x/y");
        Assert.False(checker.Verify(good.Replace("https://x/y", "https://x/z")));
        Assert.False(checker.Verify(issuer.Sign("read", "t", "https://x/old", -120)));
        Assert.False(checker.Verify("not json"));
        Assert.False(checker.Verify("{}"));
        Assert.False(AgentIdentity.VerifyWith(good, checker.PublicKeyB64));
        // A seed and a public key that do not belong together vouch for nothing.
        var (_, otherSeed, _) = NewKeys();
        AgentIdentity mismatched = AgentIdentity.Load(issuer.Did, otherSeed, issuer.PublicKeyB64);
        Assert.False(mismatched.Verify(mismatched.Sign("read", "t", "https://x/y")));
        Assert.False(checker.Verify(mismatched.Sign("read", "t", "https://x/y")));
    }

    [Fact]
    public void AgentIdentityWorksWithVouchFleet()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        // Every grant is made before the action, so the action's dates sit
        // inside each grant's dates even when the clock ticks over a second.
        VouchAgent oldRoot = VouchAgent.Create("old-root.example");
        string oldGrant = VouchFleet.EnrollDevice(oldRoot, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        string action = device.Sign("charge", "api.bank", "https://api.bank/invoices/42");
        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, Roots(root));
        Assert.True(result.Ok, result.Reason);
        Assert.Equal(root.Did, result.RootDid);
        Assert.Equal(device.Did, result.Leaf!.Issuer);

        // An old-name root enrolls a new-name device, and the other way round.
        Assert.True(VouchFleet.VerifyDelegatedChain(new[] { oldGrant, action }, Roots(oldRoot)).Ok);
        VouchAgent oldDevice = VouchAgent.Create();
        string newGrant = VouchFleet.EnrollDevice(root, oldDevice.Did, "charge", "api.bank", "https://api.bank/invoices");
        string oldAction = oldDevice.Sign("charge", "api.bank", "https://api.bank/invoices/7");
        Assert.True(VouchFleet.VerifyDelegatedChain(new[] { newGrant, oldAction }, Roots(root)).Ok);

        // The chain is still refused when the root is not trusted, when another
        // device signs, or when the action is changed.
        Assert.False(VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new Dictionary<string, string>()).Ok);
        Assert.False(VouchFleet.VerifyDelegatedChain(new[] { grant, oldAction }, Roots(root)).Ok);
        string changed = action.Replace("https://api.bank/invoices/42", "https://api.bank/invoices/43");
        Assert.False(VouchFleet.VerifyDelegatedChain(new[] { grant, changed }, Roots(root)).Ok);
    }

    private static Dictionary<string, string> Roots(VouchAgent root)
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
