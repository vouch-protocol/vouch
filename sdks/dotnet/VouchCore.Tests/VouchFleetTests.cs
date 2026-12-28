using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>Tests for VouchFleet (cross-device identity and delegation).</summary>
public class VouchFleetTests
{
    private static Dictionary<string, string> TrustedRoot(AgentIdentity root)
        => new() { [root.Did] = root.PublicKeyB64 };

    private static string SignDeviceAction(AgentIdentity device, string grant, string resource)
    {
        var grantView = new VouchCredentials.Credential(grant);
        // These cases check the chain itself, with the Ed25519 proof alone; the
        // post-quantum ones are in VouchFleetPostQuantumTests.
        return device.Sign(grantView.Action!, grantView.Target!, resource, new SignOptions { PostQuantum = false });
    }

    [Fact]
    public void EnrollAndVerifyChain()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create(); // did:key

        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices", postQuantum: false);
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = TrustedRoot(root) });
        Assert.True(result.Ok, result.Reason);
        Assert.Equal(root.Did, result.RootDid);
        Assert.Equal(device.Did, result.Leaf!.Issuer);
        Assert.Equal("https://api.bank/invoices/42", result.Leaf!.Resource);
    }

    [Fact]
    public void UntrustedRootRejected()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices", postQuantum: false);
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = new Dictionary<string, string>() });
        Assert.False(result.Ok);
    }

    [Fact]
    public void WrongDeviceIssuerRejected()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        AgentIdentity impostor = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices", postQuantum: false);
        string action = SignDeviceAction(impostor, grant, "https://api.bank/invoices/42");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = TrustedRoot(root) });
        Assert.False(result.Ok);
    }

    [Fact]
    public void TamperedActionRejected()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices", postQuantum: false);
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42")
            .Replace("invoices/42", "invoices/evil");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = TrustedRoot(root) });
        Assert.False(result.Ok);
    }

    [Fact]
    public void LeafIntentPolicy()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices", postQuantum: false);
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");
        var roots = TrustedRoot(root);

        var ok = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots, RequireAction = "charge" });
        Assert.True(ok.Ok, ok.Reason);

        var bad = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots, RequireAction = "refund" });
        Assert.False(bad.Ok);
    }

    [Fact]
    public void RevokedDeviceRejected()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices", postQuantum: false);
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");
        var roots = TrustedRoot(root);

        var before = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots });
        Assert.True(before.Ok, before.Reason);

        var after = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots, Revoked = id => id == device.Did });
        Assert.False(after.Ok);
    }

    [Fact]
    public void DeviceRegistryTracksRevocation()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices", postQuantum: false);
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");
        var roots = TrustedRoot(root);

        var registry = new VouchFleet.DeviceRegistry();
        registry.Enroll(device.Did, grant);
        Assert.Single(registry.ActiveDevices());

        var before = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots, Revoked = registry.IsRevoked });
        Assert.True(before.Ok, before.Reason);

        registry.Revoke(device.Did);
        Assert.Empty(registry.ActiveDevices());
        var after = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots, Revoked = registry.IsRevoked });
        Assert.False(after.Ok);
    }

    [Fact]
    public void DidKeyLinkResolvesWithoutTrustMap()
    {
        AgentIdentity root = AgentIdentity.Create("root.example");
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "read", "t", "https://x/y", postQuantum: false);
        string action = SignDeviceAction(device, grant, "https://x/y/z");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = TrustedRoot(root) });
        Assert.True(result.Ok, result.Reason);
    }

    [Fact]
    public void SubGrantsMustNameTheCredentialBeforeThem()
    {
        // The shared fleet cases: credential 0 is a root grant, a later one with
        // a parentGrantDigest carries the digest of the one before, and a later
        // one with a delegationChain ends it at the one before. Binding fields
        // of the wrong shape are malformed.
        var vec = JsonDocument.Parse(File.ReadAllText("flat-delegation-vector.json")).RootElement;
        Assert.True(vec.GetProperty("fleet").GetArrayLength() >= 11);
        foreach (var c in vec.GetProperty("fleet").EnumerateArray())
        {
            var creds = c.GetProperty("credentials").EnumerateArray().Select(x => x.GetRawText()).ToList();
            var roots = new Dictionary<string, string>();
            foreach (var r in c.GetProperty("trustedRoots").EnumerateObject())
            {
                roots[r.Name] = AgentIdentity.PublicKeyForIssuer(r.Name)!;
            }
            string name = c.GetProperty("name").GetString()!;
            // The shared chains carry the Ed25519 proof alone: the case says so.
            bool requirePq = c.GetProperty("requirePostQuantum").GetBoolean();
            var result = VouchFleet.VerifyDelegatedChain(creds, new VerifyDelegatedChainOptions { TrustedRoot = roots, RequirePostQuantum = requirePq });
            var expected = c.GetProperty("expected");
            // A text that is not a JSON object is refused first, wherever it sits.
            for (int i = 0; i < creds.Count; i++)
            {
                foreach (string odd in new[] { "null", "[]", "not json" })
                {
                    var bent = new List<string>(creds) { [i] = odd };
                    Assert.Equal($"credential {i} is not a JSON object",
                        VouchFleet.VerifyDelegatedChain(bent, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = new Dictionary<string, string>() }).Reason);
                }
            }
            if (expected.ValueKind == JsonValueKind.String)
            {
                int index = c.GetProperty("index").GetInt32();
                Assert.False(result.Ok, name);
                Assert.Equal($"credential {index}: {expected.GetString()}", result.Reason);
                using var problem = JsonDocument.Parse(Vouch.PresentedChainProblem(creds));
                Assert.Equal(index, problem.RootElement.GetProperty("index").GetInt32());
                Assert.Equal(expected.GetString(), problem.RootElement.GetProperty("code").GetString());
                // Refused from the fields alone: no root key is needed.
                Assert.Equal(result.Reason, VouchFleet.VerifyDelegatedChain(creds, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = new Dictionary<string, string>() }).Reason);
            }
            else
            {
                // Bound chains, flat or with an older nested sub-grant, verify
                // end to end: each presented credential is checked with the
                // fleet's roots as the trusted starting points of its own chain.
                Assert.Equal("null", Vouch.PresentedChainProblem(creds));
                Assert.True(result.Ok, $"{name}: {result.Reason}");
                Assert.True(roots.ContainsKey(result.RootDid!), name);
                var leaf = c.GetProperty("credentials").EnumerateArray().Last();
                Assert.Equal(leaf.GetProperty("issuer").GetString(), result.Leaf!.Issuer);
                // Without the roots the root is not trusted.
                Assert.False(VouchFleet.VerifyDelegatedChain(creds, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = new Dictionary<string, string>() }).Ok, name);
            }
        }
    }

    private sealed record Key(string Did, string Seed, string Pub);

    private static Key NewKey()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        var r = kp.RootElement;
        return new Key(r.GetProperty("did_key").GetString()!, r.GetProperty("seed_b64").GetString()!, r.GetProperty("public_b64").GetString()!);
    }

    private static string Iso(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    /// <summary>A credential signed by who, with extra intent members (a JSON object) merged in.</summary>
    private static string SignWith(Key who, string action, string target, string resource, string? delegatee, int seconds, string? extraIntent = null)
    {
        var now = DateTimeOffset.UtcNow;
        string unsigned = VouchCredentials.Build(who.Did, action, target, resource, delegatee, Iso(now), Iso(now.AddSeconds(seconds)), "urn:uuid:" + Guid.NewGuid());
        if (extraIntent is not null)
        {
            var node = JsonNode.Parse(unsigned)!;
            foreach (var kv in JsonNode.Parse(extraIntent)!.AsObject().ToList())
            {
                node["credentialSubject"]!["intent"]![kv.Key] = kv.Value?.DeepClone();
            }
            unsigned = node.ToJsonString();
        }
        return Vouch.AttachProof(unsigned, who.Seed, who.Did + "#key-1", Iso(now));
    }

    [Fact]
    public void WiderStepsAreRefusedWithTheReferenceText()
    {
        Key root = NewKey(), device = NewKey(), impostor = NewKey();
        string grant = SignWith(root, "read", "calendar", "https://x/a", device.Did, 3600, "{\"rate\":{\"limit\":10,\"window\":\"PT1H\"}}");
        var roots = new Dictionary<string, string> { [root.Did] = root.Pub };
        var cases = new (string Leaf, string Reason)[]
        {
            (SignWith(device, "write", "calendar", "https://x/a", null, 60), "link 0: action 'write' is not within the granted 'read'"),
            (SignWith(device, "read", "mail", "https://x/a", null, 60), "link 0: target 'mail' is not within the granted 'calendar'"),
            (SignWith(device, "read", "calendar", "https://x/b", null, 60), "link 0: resource 'https://x/b' is not within the granted 'https://x/a'"),
            (SignWith(device, "read", "calendar", "https://x/a", null, 60, "{\"rate\":{\"limit\":100,\"window\":\"PT1H\"}}"),
                "link 0: rate {'limit': 100, 'window': 'PT1H'} is not within the granted {'limit': 10, 'window': 'PT1H'}"),
            (SignWith(impostor, "read", "calendar", "https://x/a", null, 60),
                $"link 0: child issuer '{impostor.Did}' is not the delegatee '{device.Did}' the parent authorized"),
            (SignWith(device, "read", "calendar", "https://x/a", null, 7200), "link 0: child validity is outside the grant window"),
        };
        foreach (var (leaf, reason) in cases)
        {
            var r = VouchFleet.VerifyDelegatedChain(new[] { grant, leaf }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots });
            Assert.False(r.Ok, reason);
            Assert.Equal(reason, r.Reason);
        }
        string good = SignWith(device, "read", "calendar", "https://x/a/1", null, 60);
        Assert.True(VouchFleet.VerifyDelegatedChain(new[] { grant, good }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots }).Ok);
        // A revoked device, asked through the callback.
        var revoked = VouchFleet.VerifyDelegatedChain(new[] { grant, good }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots, Revoked = id => id == device.Did });
        Assert.Equal($"credential 1 issuer '{device.Did}' is revoked", revoked.Reason);
        // Leaf policy: the leaf comes back with the refusal.
        var policy = VouchFleet.VerifyDelegatedChain(new[] { grant, good }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = roots, RequireAction = "write" });
        Assert.Equal("leaf intent.action != 'write'", policy.Reason);
        Assert.Equal("https://x/a/1", policy.Leaf!.Resource);
        Assert.Equal($"root issuer '{root.Did}' is not in trusted_roots",
            VouchFleet.VerifyDelegatedChain(new[] { grant, good }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = new Dictionary<string, string>() }).Reason);
    }
}
