using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>Tests for VouchFleet (cross-device identity and delegation).</summary>
public class VouchFleetTests
{
    private static Dictionary<string, string> TrustedRoot(VouchAgent root)
        => new() { [root.Did] = root.PublicKeyB64 };

    private static string SignDeviceAction(VouchAgent device, string grant, string resource)
    {
        var grantView = new VouchCredentials.Credential(grant);
        return device.Sign(grantView.Action!, grantView.Target!, resource);
    }

    [Fact]
    public void EnrollAndVerifyChain()
    {
        VouchAgent root = VouchAgent.Create("root.example");
        VouchAgent device = VouchAgent.Create(); // did:key

        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, TrustedRoot(root));
        Assert.True(result.Ok, result.Reason);
        Assert.Equal(root.Did, result.RootDid);
        Assert.Equal(device.Did, result.Leaf!.Issuer);
        Assert.Equal("https://api.bank/invoices/42", result.Leaf!.Resource);
    }

    [Fact]
    public void UntrustedRootRejected()
    {
        VouchAgent root = VouchAgent.Create("root.example");
        VouchAgent device = VouchAgent.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, new Dictionary<string, string>());
        Assert.False(result.Ok);
    }

    [Fact]
    public void WrongDeviceIssuerRejected()
    {
        VouchAgent root = VouchAgent.Create("root.example");
        VouchAgent device = VouchAgent.Create();
        VouchAgent impostor = VouchAgent.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        string action = SignDeviceAction(impostor, grant, "https://api.bank/invoices/42");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, TrustedRoot(root));
        Assert.False(result.Ok);
    }

    [Fact]
    public void TamperedActionRejected()
    {
        VouchAgent root = VouchAgent.Create("root.example");
        VouchAgent device = VouchAgent.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42")
            .Replace("invoices/42", "invoices/evil");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, TrustedRoot(root));
        Assert.False(result.Ok);
    }

    [Fact]
    public void LeafIntentPolicy()
    {
        VouchAgent root = VouchAgent.Create("root.example");
        VouchAgent device = VouchAgent.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");
        var roots = TrustedRoot(root);

        var ok = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, roots, requireAction: "charge");
        Assert.True(ok.Ok, ok.Reason);

        var bad = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, roots, requireAction: "refund");
        Assert.False(bad.Ok);
    }

    [Fact]
    public void RevokedDeviceRejected()
    {
        VouchAgent root = VouchAgent.Create("root.example");
        VouchAgent device = VouchAgent.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");
        var roots = TrustedRoot(root);

        var before = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, roots);
        Assert.True(before.Ok, before.Reason);

        var after = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, roots, revoked: id => id == device.Did);
        Assert.False(after.Ok);
    }

    [Fact]
    public void DeviceRegistryTracksRevocation()
    {
        VouchAgent root = VouchAgent.Create("root.example");
        VouchAgent device = VouchAgent.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "charge", "api.bank", "https://api.bank/invoices");
        string action = SignDeviceAction(device, grant, "https://api.bank/invoices/42");
        var roots = TrustedRoot(root);

        var registry = new VouchFleet.DeviceRegistry();
        registry.Enroll(device.Did, grant);
        Assert.Single(registry.ActiveDevices());

        var before = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, roots, revoked: registry.IsRevoked);
        Assert.True(before.Ok, before.Reason);

        registry.Revoke(device.Did);
        Assert.Empty(registry.ActiveDevices());
        var after = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, roots, revoked: registry.IsRevoked);
        Assert.False(after.Ok);
    }

    [Fact]
    public void DidKeyLinkResolvesWithoutTrustMap()
    {
        VouchAgent root = VouchAgent.Create("root.example");
        VouchAgent device = VouchAgent.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "read", "t", "https://x/y");
        string action = SignDeviceAction(device, grant, "https://x/y/z");

        var result = VouchFleet.VerifyDelegatedChain(new[] { grant, action }, TrustedRoot(root));
        Assert.True(result.Ok, result.Reason);
    }

    [Fact]
    public void SubGrantsMustNameTheCredentialBeforeThem()
    {
        // The shared fleet cases: credential 0 may not carry a parentGrantDigest,
        // and a later one that carries one must carry the digest of the one before.
        var vec = JsonDocument.Parse(File.ReadAllText("flat-delegation-vector.json")).RootElement;
        foreach (var c in vec.GetProperty("fleet").EnumerateArray())
        {
            var creds = c.GetProperty("credentials").EnumerateArray().Select(x => x.GetRawText()).ToList();
            var roots = new Dictionary<string, string>();
            foreach (var r in c.GetProperty("trustedRoots").EnumerateObject())
            {
                roots[r.Name] = VouchAgent.PublicKeyForIssuer(r.Name)!;
            }
            string name = c.GetProperty("name").GetString()!;
            var result = VouchFleet.VerifyDelegatedChain(creds, roots);
            var expected = c.GetProperty("expected");
            if (expected.ValueKind == JsonValueKind.String)
            {
                Assert.False(result.Ok, name);
                Assert.Equal($"credential {c.GetProperty("index").GetInt32()}: {expected.GetString()}", result.Reason);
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
                Assert.False(VouchFleet.VerifyDelegatedChain(creds, new Dictionary<string, string>()).Ok, name);
            }
        }
    }
}
