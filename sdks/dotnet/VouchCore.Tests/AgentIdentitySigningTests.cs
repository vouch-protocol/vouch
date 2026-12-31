using System;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>Tests for the ergonomic DX layer (AgentIdentity, VouchCredentials).</summary>
public class AgentIdentitySigningTests
{
    [Fact]
    public void DidWebMintSignVerify()
    {
        AgentIdentity agent = AgentIdentity.Create("agent.example");
        Assert.Equal("did:web:agent.example", agent.Did);
        string signed = agent.Sign("read", "did:web:files", "https://files/x");
        Assert.True(agent.Verify(signed));

        var c = new VouchCredentials.Credential(signed);
        Assert.Equal("read", c.Action);
        Assert.Equal("did:web:files", c.Target);
        Assert.Equal("https://files/x", c.Resource);
        Assert.Equal("did:web:agent.example", c.Issuer);
    }

    [Fact]
    public void DidKeyWhenNoDomain()
    {
        AgentIdentity agent = AgentIdentity.Create();
        Assert.StartsWith("did:key:", agent.Did);
        string signed = agent.Sign("write", "t", "r");
        Assert.True(agent.Verify(signed));
    }

    [Fact]
    public void DidKeyResolutionAcrossIssuers()
    {
        AgentIdentity a = AgentIdentity.Create();
        AgentIdentity b = AgentIdentity.Create();
        string signedByB = b.Sign("read", "t", "https://x/y");
        // A did:key carries its key, but carrying a key is not being trusted.
        Assert.False(a.Verify(signedByB));
        // The DID names only the Ed25519 key: the ML-DSA key is pinned too.
        a.Trust(b.Did, b.PublicKeyB64);
        Assert.False(a.Verify(signedByB));
        a.Trust(b.Did, b.PublicKeyB64, b.MldsaPublicKeyB64);
        Assert.True(a.Verify(signedByB));
        // A short-lived credential is accepted once.
        Assert.False(a.Verify(signedByB));
    }

    [Fact]
    public void ACredentialThatEndsWhileItIsCheckedIsRefusedAndNotKept()
    {
        AgentIdentity agent = AgentIdentity.Create();
        string signed = agent.Sign("read", "t", "https://x/y");
        // The mark reads a clock past the end: 300 s of life and 30 s of skew.
        var clock = typeof(AgentIdentity).GetField(
            "_markClock",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
        object real = clock.GetValue(agent)!;
        clock.SetValue(agent, (Func<double>)(() => DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 400));
        Assert.False(agent.Verify(signed));
        clock.SetValue(agent, real);
        // It was not kept as used: in time, it is accepted once.
        Assert.True(agent.Verify(signed));
        Assert.False(agent.Verify(signed));
        // The mark clock reads the part of a second, as the other languages do.
        var read = (Func<double>)real;
        bool part = false;
        for (int i = 0; i < 5 && !part; i++)
        {
            double t = read();
            part = t != Math.Floor(t);
            if (!part) System.Threading.Thread.Sleep(3);
        }
        Assert.True(part);
    }

    [Fact]
    public void VerifyRefusesForgedTamperedAndExpired()
    {
        AgentIdentity a = AgentIdentity.Create();
        AgentIdentity b = AgentIdentity.Create("b.example");
        AgentIdentity mallory = AgentIdentity.Create("b.example");
        a.Trust(b.Did, b.PublicKeyB64, b.MldsaPublicKeyB64);
        Assert.False(a.Verify(mallory.Sign("read", "t", "https://x/y")));
        string good = b.Sign("read", "t", "https://x/y");
        Assert.False(a.Verify(good.Replace("https://x/y", "https://x/z")));
        // A lifetime that has already ended is refused when signing.
        Assert.Throws<VouchException>(() => b.Sign("read", "t", "https://x/old", -120));
        Assert.False(a.Verify("not json"));
        Assert.False(a.Verify("{}"));
        Assert.True(a.Verify(b.Sign("read", "t", "{\"valid\":true}")));
        Assert.Throws<System.ArgumentException>(() => a.Trust("", b.PublicKeyB64));
    }

    [Fact]
    public void WrongKeyFails()
    {
        AgentIdentity a = AgentIdentity.Create("a.example");
        AgentIdentity b = AgentIdentity.Create("b.example");
        string signed = a.Sign("read", "t", "https://x/y");
        Assert.False(AgentIdentity.VerifyWith(signed, b.PublicKeyB64));
    }

    [Fact]
    public void VerifyWithOwnKey()
    {
        AgentIdentity agent = AgentIdentity.Create("agent.example");
        string signed = agent.Sign("read", "t", "https://x/y");
        // The proof set needs both keys.
        Assert.False(AgentIdentity.VerifyWith(signed, agent.PublicKeyB64));
        Assert.True(AgentIdentity.VerifyWith(signed, agent.PublicKeyB64, agent.MldsaPublicKeyB64));
    }

    [Fact]
    public void MissingIntentFieldThrows()
    {
        Assert.Throws<VouchException>(() => VouchCredentials.Build(
            "did:web:a", "", "t", "https://x/y",
            "2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z", "urn:uuid:1"));
    }

    [Fact]
    public void PublicKeyForIssuerNullForNonDidKey()
    {
        Assert.Null(AgentIdentity.PublicKeyForIssuer("did:web:agent.example"));
    }
}
