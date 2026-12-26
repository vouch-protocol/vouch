using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Guard.Revoke, Unrevoke and Revoked, and the script calls in Revoking (new in 4.5.0), with the real core.</summary>
public sealed class GuardRevokeTests : IDisposable
{
    private const string InMemory = "This guard's policy is in memory, so it has no revoked list. Give the policy as a file, "
        + "or name a list with checks.revokedList.";

    private readonly AgentIdentity _agent = AgentIdentity.Create();
    private readonly List<string> _folders = new();

    [DllImport("libc")] private static extern uint geteuid();

    public void Dispose()
    {
        foreach (string folder in _folders)
        {
            File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(folder, recursive: true);
        }
    }

    private string Folder()
    {
        string folder = Directory.CreateTempSubdirectory("vouch-revoke-").FullName;
        _folders.Add(folder);
        return folder;
    }

    private static string Write(string folder, string name, string text, UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite)
    {
        string file = Path.Combine(folder, name);
        File.WriteAllText(file, text);
        File.SetUnixFileMode(file, mode);
        return file;
    }

    private string PolicyText(string checks = "")
        => "{\n  \"version\": 1,\n  \"target\": \"crm\",\n  \"trust\": {\"issuers\": [\"" + _agent.Did + "\"]},\n" + checks
            + "  \"rules\": [{\"did\": \"" + _agent.Did + "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"}]}]\n}\n";

    private static Guard GuardOf(string policy) => new(Policy.Load(policy), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { } });

    private static readonly Call Seven = new("read", "customers/7");

    private string Signed() => _agent.Sign("read", "crm", "customers/7");

    private static JsonElement Vector()
    {
        using JsonDocument document = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "revoked-list-edit-vector.json")));
        return document.RootElement.Clone();
    }

    private static string? ReadOrNull(string file)
    {
        try
        {
            return File.ReadAllText(file);
        }
        catch (FileNotFoundException)
        {
            return null; // none, or a link that leads nowhere
        }
    }

    private static Dictionary<string, string> EntryOf(JsonElement entry)
        => entry.EnumerateObject().Where(m => m.Value.ValueKind != JsonValueKind.Null)
            .ToDictionary(m => m.Name, m => m.Value.ValueKind == JsonValueKind.String ? m.Value.GetString()! : m.Value.GetRawText());

    [Fact]
    public void TheSharedVectorWritesTheSameBytes()
    {
        JsonElement vector = Vector();
        int count = 0;
        foreach (JsonElement c in vector.GetProperty("cases").EnumerateArray())
        {
            count++;
            string name = c.GetProperty("name").GetString()!;
            string folder = Folder();
            string policy = Write(folder, "vouch-policy.json", c.GetProperty("policy").GetString()!);
            string list = Path.Combine(folder, "vouch-revoked.json");
            string? link = c.TryGetProperty("listLink", out JsonElement l) ? l.GetString() : null;
            if (link == "nowhere") File.CreateSymbolicLink(list, Path.Combine(folder, "gone.json"));
            else if (link == "file")
            {
                Write(folder, "real-list.json", c.GetProperty("list").GetString()!);
                File.CreateSymbolicLink(list, "real-list.json");
            }
            else if (c.GetProperty("list").ValueKind == JsonValueKind.String)
            {
                string mode = c.TryGetProperty("listMode", out JsonElement m) && m.ValueKind == JsonValueKind.String ? m.GetString()! : "0600";
                Write(folder, "vouch-revoked.json", c.GetProperty("list").GetString()!, (UnixFileMode)Convert.ToInt32(mode, 8));
            }
            byte[] request = GuardNative.Request(c.GetProperty("undo").GetBoolean() ? "unrevoke" : "revoke", w =>
            {
                w.WriteString("policy", policy);
                w.WritePropertyName("what");
                c.GetProperty("what").WriteTo(w);
                w.WriteBoolean("new", c.GetProperty("new").GetBoolean());
                w.WriteString("now", vector.GetProperty("now").GetString());
            });
            JsonElement answer = GuardNative.Parse(GuardNative.RevokedListFile(request));
            JsonElement expect = c.GetProperty("expect");
            if (expect.GetProperty("error").ValueKind == JsonValueKind.String)
            {
                string words = expect.GetProperty("error").GetString() switch
                {
                    "gone" => "is not there",
                    "link" => "leads nowhere",
                    _ => "can be changed by other users",
                };
                Assert.True(answer.Text("error")?.Contains(words) == true, name + ": " + answer);
            }
            else
            {
                Assert.True(answer.Text("error") is null, name + ": " + answer);
                Assert.Equal(expect.GetProperty("changed").GetBoolean(), answer.GetProperty("changed").GetBoolean());
                Assert.Equal(EntryOf(c.GetProperty("entry")), EntryOf(answer.GetProperty("entry")));
            }
            string? wanted = expect.GetProperty("list").ValueKind == JsonValueKind.String ? expect.GetProperty("list").GetString() : null;
            Assert.True(wanted == ReadOrNull(list), name + ": the list's bytes");
            Assert.True(expect.GetProperty("policy").GetString() == File.ReadAllText(policy), name + ": the policy's bytes");
        }
        Assert.True(count >= 15);
    }

    [Fact]
    public void AGuardStopsAnAgentFromItsNextCallAndLetsItInAgain()
    {
        string folder = Folder();
        string policy = Write(folder, "vouch-policy.json", PolicyText());
        Guard gate = GuardOf(policy);
        Assert.True(gate.Check(Signed(), Seven).Allowed);

        RevokeResult done = gate.Revoke(_agent.Did);
        Assert.True(done.Changed);
        Assert.Equal(_agent.Did, done.Stopped);
        Assert.Equal("guard.Unrevoke(\"" + _agent.Did + "\")", done.Undo);
        Assert.StartsWith("Revoked: " + _agent.Did, done.Message);
        Assert.Equal(Path.Combine(folder, "vouch-revoked.json"), done.Path);
        Assert.Equal(_agent.Did, done.Entry["did"]);
        Assert.Equal(GuardReason.Revoked, gate.Check(Signed(), Seven).Reason);
        Assert.Equal(GuardReason.Revoked, GuardOf(policy).Check(Signed(), Seven).Reason); // as in a second process
        Assert.Equal(_agent.Did, Assert.Single(gate.Revoked())["did"]);
        Assert.Contains("\"revokedList\"", File.ReadAllText(policy));

        Assert.True(gate.Unrevoke(_agent.Did).Changed);
        Assert.True(gate.Check(Signed(), Seven).Allowed);
        Assert.False(gate.Unrevoke(_agent.Did).Changed);
        Assert.Empty(gate.Revoked());

        // A script with no guard.
        RevokeResult script = Revoking.Revoke(_agent.Did, policy);
        Assert.StartsWith("Revoking.Unrevoke(\"" + _agent.Did + "\", ", script.Undo);
        Assert.Single(Revoking.Revoked(policy));
        Assert.True(Revoking.Unrevoke(_agent.Did, policy).Changed);
        Assert.Contains("give the policy file", Assert.Throws<PolicyException>(() => Revoking.Revoke(_agent.Did, " ")).Message);
    }

    [Fact]
    public void AGrantGivenAsItsJsonTextIsSentAsJson()
    {
        JsonElement grant = Vector().GetProperty("cases").EnumerateArray().First(c => c.GetProperty("name").GetString() == "add a grant");
        string folder = Folder();
        Guard gate = GuardOf(Write(folder, "vouch-policy.json", PolicyText()));
        RevokeResult done = gate.Revoke("\n " + grant.GetProperty("what").GetRawText());
        Assert.Equal(grant.GetProperty("entry").GetProperty("grant").GetString(), done.Entry["grant"]);
        Assert.Contains("the grant", done.Stopped);
        Assert.Contains("not JSON", Assert.Throws<PolicyException>(() => gate.Revoke("{\"issuer\": ")).Message);
    }

    [Fact]
    public void APolicyInMemoryHasNoList()
    {
        var gate = new Guard(new Rules(target: "crm", issuers: _agent.Did).Allow("read", resource: "customers/**"));
        Assert.Equal(InMemory, Assert.Throws<PolicyException>(() => gate.Revoke(_agent.Did)).Message);
        Assert.Equal(InMemory, Assert.Throws<PolicyException>(() => gate.Unrevoke(_agent.Did)).Message);
        Assert.Equal(InMemory, Assert.Throws<PolicyException>(() => gate.Revoked()).Message);
    }

    [Fact]
    public void WhatIsNoAgentOrGrantChangesNothing()
    {
        string folder = Folder();
        Guard gate = GuardOf(Write(folder, "vouch-policy.json", PolicyText()));
        Assert.Contains("is not a whole did:key", Assert.Throws<PolicyException>(() => gate.Revoke("did:key:zNotAKey")).Message);
        Assert.Contains("not a DID or a domain name", Assert.Throws<PolicyException>(() => gate.Revoke("")).Message);
        string notes = Write(folder, "notes.json", "{\"hello\": 1}");
        Assert.EndsWith("notes.json holds no grant", Assert.Throws<PolicyException>(() => gate.Revoke(notes)).Message);
        Assert.False(File.Exists(Path.Combine(folder, "vouch-revoked.json")));
        Assert.False(gate.Unrevoke("did:web:never.example").Changed);
    }

    [Fact]
    public void AListThatIsALinkLeadingNowhereIsRefused()
    {
        string folder = Folder();
        string policy = Write(folder, "vouch-policy.json", PolicyText());
        File.CreateSymbolicLink(Path.Combine(folder, "vouch-revoked.json"), Path.Combine(folder, "gone.json"));
        Assert.Contains("leads nowhere", Assert.Throws<PolicyException>(() => Revoking.Revoke(_agent.Did, policy)).Message);
    }

    [Fact]
    public void APolicyWithNoListYetNamesItNow()
    {
        string folder = Folder();
        string policy = Write(folder, "vouch-policy.json", PolicyText("  \"checks\": {\"chain\": \"optional\"},\n"));
        Assert.True(Revoking.Revoke(_agent.Did, policy).Changed);
        string text = File.ReadAllText(policy);
        Assert.Contains("\"revokedList\": \"vouch-revoked.json\"", text);
        Assert.Contains("\"chain\": \"optional\"", text);
        Assert.True(File.Exists(Path.Combine(folder, "vouch-revoked.json")));
    }

    [Fact]
    public void TwoWritersAtOnceLoseNoEntry()
    {
        string folder = Folder();
        string policy = Write(folder, "vouch-policy.json", PolicyText());
        Write(folder, "vouch-revoked.json", "{\n  \"version\": 1,\n  \"revoked\": []\n}\n");
        Guard gate = GuardOf(policy);
        bool[] changed = new bool[12];
        Parallel.For(0, 12, new ParallelOptions { MaxDegreeOfParallelism = 12 }, n => changed[n] = gate.Revoke($"did:web:agent{n}.example").Changed);
        Assert.All(changed, Assert.True);
        string text = File.ReadAllText(Path.Combine(folder, "vouch-revoked.json"));
        for (int n = 0; n < 12; n++) Assert.Contains($"did:web:agent{n}.example", text);
        Assert.Equal(12, gate.Revoked().Count);
    }

    [Fact]
    public void AFolderThisUserCannotChange()
    {
        if (geteuid() == 0) return; // root may write anywhere
        string folder = Folder();
        string policy = Write(folder, "vouch-policy.json", PolicyText());
        string list = "{\n  \"version\": 1,\n  \"revoked\": [\n    {\"did\": \"" + _agent.Did + "\", \"at\": \"2026-12-20T08:00:00Z\"}\n  ]\n}\n";
        Write(folder, "vouch-revoked.json", list);
        File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserExecute | UnixFileMode.GroupRead
            | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        string problem;
        try
        {
            problem = Assert.Throws<PolicyException>(() => Revoking.Unrevoke(_agent.Did, policy)).Message;
        }
        finally
        {
            File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        Assert.Equal("cannot change " + folder + ": Permission denied", problem);
        Assert.Equal(list, File.ReadAllText(Path.Combine(folder, "vouch-revoked.json")));
    }
}
