using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>AgentIdentity: the saved identity, a key held elsewhere, spending, delegating
/// and checking from a trusted root.</summary>
public class AgentIdentityParityTests
{
    [DllImport("vouch_core_uniffi")] private static extern IntPtr vouch_ed25519_sign(string seedB64, string messageB64, out IntPtr err);

    // A stand-in for the key service: the signature of the seed, made by the core.
    private static byte[] SignWith(string seed, byte[] input)
        => Convert.FromBase64String(Marshal.PtrToStringAnsi(vouch_ed25519_sign(seed, Convert.ToBase64String(input), out _))!);

    private static string Swapped(string text, string from, string to) => text.Replace(from, to, StringComparison.Ordinal);

    // The identity signs post-quantum, and the proofs verify against its own keys.
    private static void SignsPostQuantum(AgentIdentity agent)
    {
        string credential = agent.Sign("read", "files", "a", new SignOptions { PostQuantum = true });
        VerifyOutcome checkedIt = agent.VerifyWithOptions(credential, new AgentVerifyOptions { RequirePostQuantum = true });
        Assert.True(checkedIt.Valid, checkedIt.Reason);
    }

    // A file the Python reference saved opens here and signs post-quantum.
    private static void APythonFileOpens(string folder)
    {
        string root = AppContext.BaseDirectory;
        while (!Directory.Exists(Path.Combine(root, "test-vectors"))) root = Path.GetDirectoryName(root.TrimEnd('/', '\\'))!;
        var vector = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "test-vectors", "saved-identity", "vector.json")))!;
        JsonNode? scenario = null;
        foreach (JsonNode? one in (JsonArray)vector["scenarios"]!)
            if (one!["name"]!.GetValue<string>() == "one saved identity, with its post-quantum key") scenario = one;
        JsonNode file = scenario!["files"]![0]!;
        string path = Path.Combine(folder, file["path"]!.GetValue<string>().Substring(".vouch/".Length));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, file["text"]!.GetValue<string>());
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Environment.SetEnvironmentVariable("VOUCH_DIR", folder);
        AgentIdentity theirs = AgentIdentity.Load();
        Assert.Equal(scenario["expect"]!["did"]!.GetValue<string>(), theirs.Did);
        SignsPostQuantum(theirs);
    }

    [Fact]
    public void TheSavedIdentityOpensAgain()
    {
        string folder = Directory.CreateTempSubdirectory("vouch-dotnet-").FullName;
        var names = new[] { "VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE" };
        var before = new Dictionary<string, string?>();
        foreach (string name in names)
        {
            before[name] = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, null);
        }
        try
        {
            Environment.SetEnvironmentVariable("VOUCH_DIR", folder);
            Assert.Throws<VouchException>(() => AgentIdentity.Load());
            AgentIdentity me = AgentIdentity.Create();
            me.Save("pass");
            Assert.Throws<VouchException>(() => AgentIdentity.Load());
            Environment.SetEnvironmentVariable("VOUCH_KEY_PASSPHRASE", "wrong");
            Assert.Throws<VouchException>(() => AgentIdentity.Load());
            Environment.SetEnvironmentVariable("VOUCH_KEY_PASSPHRASE", "pass");
            AgentIdentity again = AgentIdentity.Load();
            Assert.Equal(me.Did, again.Did);
            Assert.Equal(me.PublicKeyB64, again.PublicKeyB64);
            Assert.True(me.VerifyWithOptions(again.Sign("read", "files", "a"), new AgentVerifyOptions()).Valid);
            Assert.Equal(me.Did, AgentIdentity.Load().Did);
            SignsPostQuantum(me);
            SignsPostQuantum(again);
            Assert.Throws<VouchException>(() => AgentIdentity.Load("did:web:other.example"));
            AgentIdentity.Create().Save("pass");
            Assert.Throws<VouchException>(() => AgentIdentity.Load());
            Assert.Equal(me.Did, AgentIdentity.Load(me.Did).Did);
            Environment.SetEnvironmentVariable("VOUCH_KEY_PASSPHRASE", null);
            APythonFileOpens(Path.Combine(folder, "python"));
        }
        finally
        {
            foreach (var entry in before) Environment.SetEnvironmentVariable(entry.Key, entry.Value);
            Directory.Delete(folder, recursive: true);
        }
    }

    // With no passphrase the lock goes to the OS vault, here the stand-in
    // secret-tool of test-vectors/fake-vault, and the identity opens again with
    // nothing to type. With no vault and no passphrase nothing is saved.
    [Fact]
    public void WithNoPassphraseTheLockGoesToTheVault()
    {
        if (OperatingSystem.IsWindows()) return; // the stand-in is a shell script; DPAPI is tested in the core
        string folder = Directory.CreateTempSubdirectory("vouch-dotnet-vault-").FullName;
        string tools = Path.Combine(folder, "tools");
        Directory.CreateDirectory(tools);
        string root = AppContext.BaseDirectory;
        while (!Directory.Exists(Path.Combine(root, "test-vectors"))) root = Path.GetDirectoryName(root.TrimEnd('/', '\\'))!;
        foreach (string tool in new[] { "secret-tool", "systemd-creds" })
        {
            string to = Path.Combine(tools, tool);
            File.Copy(Path.Combine(root, "test-vectors", "fake-vault", tool), to);
            File.SetUnixFileMode(to, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        var names = new[] { "VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE", "VOUCH_VAULT", "PATH", "DBUS_SESSION_BUS_ADDRESS" };
        var before = new Dictionary<string, string?>();
        foreach (string name in names) before[name] = Environment.GetEnvironmentVariable(name);
        try
        {
            foreach (string name in names[..5]) Environment.SetEnvironmentVariable(name, null);
            Environment.SetEnvironmentVariable("VOUCH_DIR", Path.Combine(folder, "vouch"));
            Environment.SetEnvironmentVariable("PATH", tools + Path.PathSeparator + before["PATH"]);
            Environment.SetEnvironmentVariable("VOUCH_VAULT", "secret-service");
            Environment.SetEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent-test-bus");
            AgentIdentity me = AgentIdentity.Create();
            Assert.Contains("locked by the Secret Service", me.Save());
            Assert.Single(Directory.GetFiles(Path.Combine(tools, "store")));
            Assert.Equal(me.Did, AgentIdentity.Load().Did);
            Environment.SetEnvironmentVariable("VOUCH_VAULT", "none");
            var refused = Assert.Throws<VouchException>(() => AgentIdentity.Create().Save(null, Path.Combine(folder, "other")));
            Assert.Contains("--no-passphrase", refused.Message);
        }
        finally
        {
            foreach (var entry in before) Environment.SetEnvironmentVariable(entry.Key, entry.Value);
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void AKeyHeldElsewhereSignsAndAWrongOneIsRefused()
    {
        var pair = JsonNode.Parse(Vouch.GenerateEd25519())!;
        string seed = pair["seed_b64"]!.GetValue<string>();
        string did = pair["did_key"]!.GetValue<string>();
        string multikey = did.Substring(8);
        Func<byte[], byte[]> sign = input => SignWith(seed, input);

        AgentIdentity held = AgentIdentity.FromBackend(did, multikey, sign);
        // Post-quantum by default: a key held elsewhere signs with PostQuantum = false.
        var refused = Assert.Throws<VouchException>(() => held.Sign("read", "files", "a"));
        Assert.Contains("PostQuantum = false", refused.Message);
        var classical = new SignOptions { PostQuantum = false };
        string credential = held.Sign("read", "files", "a", classical);
        Assert.False(held.Verify(credential));
        Assert.True(held.Verify(credential, StatusCheck.NoLists, requirePostQuantum: false).Valid);
        Assert.Throws<VouchException>(() => held.Save());
        Assert.Throws<VouchException>(() => held.Sign("read", "files", "a", new SignOptions { PostQuantum = true }));
        Assert.Throws<VouchException>(() => held.Delegate(AgentIdentity.Create().Did, "read", "files", "reports"));
        Assert.NotEmpty(held.Delegate(AgentIdentity.Create().Did, "read", "files", "reports", new DelegateOptions { PostQuantum = false }));

        string other = AgentIdentity.Create().Did.Substring(8);
        Assert.Throws<VouchException>(() => AgentIdentity.FromBackend("did:web:a.example", other, sign).Sign("read", "files", "a", classical));
        Assert.Throws<VouchException>(() => AgentIdentity.FromBackend(did, multikey, _ => throw new IOException("down")).Sign("read", "files", "a", classical));
        Assert.Throws<VouchException>(() => AgentIdentity.FromBackend(did, "nonsense", sign));
        Assert.Throws<VouchException>(() => AgentIdentity.FromBackend(did, multikey, _ => new byte[64]).Sign("read", "files", "a", classical));
    }

    [Fact]
    public void TheShapeIsCheckedWithNoSignature()
    {
        string signed = AgentIdentity.Create().Sign("read", "files", "a");
        Assert.True(AgentIdentity.CheckStructureOnly(signed, "a").Valid);
        Assert.False(AgentIdentity.CheckStructureOnly(signed, "b").Valid);
        foreach (string bad in new[] { "not json", "[]", "{}", "{\"a\":1,\"a\":2}", signed + "{}" })
            Assert.False(AgentIdentity.CheckStructureOnly(bad).Valid, bad);
    }

    [Fact]
    public void AChainIsCheckedFromTheRootYouName()
    {
        AgentIdentity boss = AgentIdentity.Create(), helper = AgentIdentity.Create(), checker = AgentIdentity.Create();
        // A did:key names only its Ed25519 key: the checker pins each ML-DSA key.
        checker.Trust(boss.Did, boss.PublicKeyB64, boss.MldsaPublicKeyB64);
        checker.Trust(helper.Did, helper.PublicKeyB64, helper.MldsaPublicKeyB64);
        string grant = boss.Delegate(helper.Did, "pay", "bank", "accounts/7", new DelegateOptions { MaxSpend = 50 });
        Assert.Throws<VouchException>(() => helper.Sign("pay", "bank", "accounts/7", new SignOptions { ParentCredential = grant, Amount = 80 }));
        var pay = new SignOptions { ParentCredential = grant, Amount = 20 };
        string credential = helper.Sign("pay", "bank", "accounts/7", pay);
        Assert.Throws<VouchException>(() => helper.Sign("pay", "bank", "accounts/8", pay));
        Assert.Throws<VouchException>(() => helper.Sign("pay", "bank", "accounts/7", new SignOptions { ParentCredential = "not json", Amount = 1 }));

        var stranger = new AgentVerifyOptions { TrustedRoot = new[] { checker.Did } };
        Assert.False(checker.VerifyWithOptions(credential, stranger).Valid);
        var from = new AgentVerifyOptions { TrustedRoot = new[] { boss.Did } };
        Assert.False(checker.VerifyWithOptions(Swapped(credential, "accounts/7", "accounts/8"), from).Valid);
        Assert.True(checker.VerifyWithOptions(credential, from).Valid);
        Assert.Equal("this credential was already used", checker.VerifyWithOptions(credential, from).Reason);
        var classicalPay = new SignOptions { ParentCredential = grant, Amount = 20, PostQuantum = false };
        Assert.False(checker.VerifyWithOptions(helper.Sign("pay", "bank", "accounts/7", classicalPay), from).Valid);
        // The opt-out still refuses it: the helper's ML-DSA key is known.
        var loose = new AgentVerifyOptions { TrustedRoot = new[] { boss.Did }, RequirePostQuantum = false };
        Assert.False(checker.VerifyWithOptions(helper.Sign("pay", "bank", "accounts/7", classicalPay), loose).Valid);
        Assert.False(checker.VerifyWithOptions("not json", from).Valid);
    }
}
