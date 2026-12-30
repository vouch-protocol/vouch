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
        => "{\n  \"version\": 1,\n  \"target\": \"crm\",\n  \"trust\": {\"keys\": " + PinnedKeys.Text(_agent) + ", \"issuers\": [\"" + _agent.Did + "\"]},\n" + checks
            + "  \"rules\": [{\"did\": \"" + _agent.Did + "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"}]}]\n}\n";

    private static Guard GuardOf(string policy) => new(Policy.Load(policy), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { } });

    private static readonly Call Seven = new("read", "customers/7");

    private string Signed() => _agent.Sign("read", "crm", "customers/7");

    private static JsonElement Vector()
    {
        using JsonDocument document = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "revoked-list-edit-vector.json")));
        return document.RootElement.Clone();
    }

    private static string? Named(JsonElement c, string name)
        => c.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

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
            string? grantFile = Named(c, "grantFile"), textFile = Named(c, "textFile"), folderMode = Named(c, "folderMode");
            foreach (string? file in new[] { grantFile, textFile })
                if (file is not null) Write(folder, file, c.GetProperty("grant").GetRawText());
            byte[] request = GuardNative.Request(c.GetProperty("undo").GetBoolean() ? "unrevoke" : "revoke", w =>
            {
                w.WriteString("policy", policy);
                // A grant's file goes as a path (grantFile); textFile is its whole path as text.
                if (grantFile is not null) w.WriteString("grantFile", Path.Combine(folder, grantFile));
                else if (textFile is not null) w.WriteString("what", Path.Combine(folder, textFile));
                else
                {
                    w.WritePropertyName("what");
                    c.GetProperty("what").WriteTo(w);
                }
                w.WriteBoolean("new", c.GetProperty("new").GetBoolean());
                w.WriteString("now", vector.GetProperty("now").GetString());
            });
            if (folderMode is not null) File.SetUnixFileMode(folder, (UnixFileMode)Convert.ToInt32(folderMode, 8));
            JsonElement answer;
            try
            {
                answer = GuardNative.Parse(GuardNative.RevokedListFile(request));
            }
            finally
            {
                File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            JsonElement expect = c.GetProperty("expect");
            if (expect.GetProperty("error").ValueKind == JsonValueKind.String)
            {
                string words = expect.GetProperty("error").GetString() switch
                {
                    "gone" => "is not there",
                    "link" => "leads nowhere",
                    "others" => "can be changed by other users",
                    "folder" => "other users can change files in this folder",
                    "unconfirmed" => "could not be confirmed as its issuer signed it",
                    "text" => "as a path",
                    string kind => "(an error kind this test does not know: " + kind + ")",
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
        Assert.True(count >= 20);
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

    internal static JsonElement Case(string name)
        => Vector().GetProperty("cases").EnumerateArray().First(c => c.GetProperty("name").GetString() == name);

    /// <summary>A grant: as its JSON text, as a file given as a FileInfo, and never a file given as text. The policy pins the key of the grant's issuer.</summary>
    [Fact]
    public void AGrantIsItsJsonTextOrItsFileAndNeverAFileAsText()
    {
        JsonElement good = Case("add a grant");
        string digest = good.GetProperty("entry").GetProperty("grant").GetString()!;
        string folder = Folder();
        string policy = Write(folder, "vouch-policy.json", good.GetProperty("policy").GetString()!);
        string empty = good.GetProperty("list").GetString()!;
        string list = Write(folder, "vouch-revoked.json", empty);

        RevokeResult text = Revoking.Revoke("\n " + good.GetProperty("what").GetRawText(), policy);
        Assert.True(text.Changed);
        Assert.Equal(digest, text.Entry["grant"]);
        Assert.Contains("the grant", text.Stopped);
        Assert.True(Revoking.Unrevoke(digest, policy).Changed);
        Assert.Equal(empty, File.ReadAllText(list));
        Assert.Contains("not JSON", Assert.Throws<PolicyException>(() => Revoking.Revoke("{\"issuer\": ", policy)).Message);

        string file = Write(folder, "grant.json", good.GetProperty("what").GetRawText());
        Assert.Contains("as a path", Assert.Throws<PolicyException>(() => Revoking.Revoke(file, policy)).Message);
        Assert.Equal(empty, File.ReadAllText(list));
        RevokeResult asPath = Revoking.Revoke(new FileInfo(file), policy);
        Assert.True(asPath.Changed);
        Assert.Equal(digest, asPath.Entry["grant"]);
        Assert.True(Revoking.Unrevoke(new FileInfo(file), policy).Changed);

        string notes = Write(folder, "notes.json", "{\"hello\": 1}");
        Assert.EndsWith("notes.json holds no grant", Assert.Throws<PolicyException>(() => Revoking.Revoke(new FileInfo(notes), policy)).Message);

        string changed = Assert.Throws<PolicyException>(() => Revoking.Revoke(Case("a changed grant is refused").GetProperty("what").GetRawText(), policy)).Message;
        Assert.Contains("could not be confirmed as its issuer signed it", changed);
        Assert.Contains("To stop the agent it names: Revoking.Revoke(\"", changed);
        Assert.Equal(empty, File.ReadAllText(list));
    }

    [Fact]
    public void APolicyInMemoryHasNoList()
    {
        var gate = new Guard(new Rules(target: "crm", issuers: _agent.Did, sections: PinnedKeys.Sections(_agent)).Allow("read", resource: "customers/**"));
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
        Assert.EndsWith("notes.json holds no grant", Assert.Throws<PolicyException>(() => gate.Revoke(new FileInfo(notes))).Message);
        Assert.Contains("as a path", Assert.Throws<PolicyException>(() => gate.Revoke(notes)).Message);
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

/// <summary>Tests that change the working folder run by themselves.</summary>
[CollectionDefinition("working folder", DisableParallelization = true)]
public sealed class WorkingFolderCollection
{
}

/// <summary>A file in the working folder named like a DID is never read: the DID goes on the list.</summary>
[Collection("working folder")]
public sealed class GuardRevokeWorkingFolderTests
{
    [Fact]
    public void AFileNamedLikeTheDidIsNotRead()
    {
        JsonElement good = GuardRevokeTests.Case("add a grant");
        string folder = Directory.CreateTempSubdirectory("vouch-revoke-").FullName;
        string before = Directory.GetCurrentDirectory();
        try
        {
            string policy = Path.Combine(folder, "vouch-policy.json");
            File.WriteAllText(policy, good.GetProperty("policy").GetString()!);
            File.SetUnixFileMode(policy, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            string list = Path.Combine(folder, "vouch-revoked.json");
            File.WriteAllText(list, good.GetProperty("list").GetString()!);
            File.SetUnixFileMode(list, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            string did = AgentIdentity.Create().Did;
            File.WriteAllText(Path.Combine(folder, did), good.GetProperty("what").GetRawText());
            Directory.SetCurrentDirectory(folder);
            RevokeResult done = Revoking.Revoke(did, policy);
            Assert.Equal(did, done.Entry["did"]);
            Assert.False(done.Entry.ContainsKey("grant"));
        }
        finally
        {
            Directory.SetCurrentDirectory(before);
            Directory.Delete(folder, recursive: true);
        }
    }
}
