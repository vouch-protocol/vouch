using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>A folder of its own for one test, gone afterwards.</summary>
internal sealed class Folder : IDisposable
{
    internal string Root { get; } = PolicyFile.RealPath(Directory.CreateTempSubdirectory("vouch-dotnet-").FullName)!;

    internal string Put(string name, string text)
    {
        string path = Path.Combine(Root, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    public void Dispose() => Directory.Delete(Root, recursive: true);
}

/// <summary>Finding and reading the policy file, before the core sees it.</summary>
public class PolicyFileTests
{
    private const UnixFileMode Mine = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private static string Refused(string path)
    {
        var e = Assert.Throws<PolicyException>(() => PolicyFile.Read(path));
        Assert.StartsWith(path + ":", e.Message);
        return e.Message;
    }

    [Fact]
    public void AFileOfThisUserIsRead()
    {
        using var folder = new Folder();
        string path = folder.Put("vouch-policy.json", "{\"é\":1}");
        Assert.Equal("{\"é\":1}", GuardNative.Utf8.GetString(PolicyFile.Read(path)));
        File.WriteAllBytes(path, new byte[1024 * 1024]);
        Assert.Equal(1024 * 1024, PolicyFile.Read(path).Length);
    }

    [Fact]
    public void WhatIsNotAUsableFileIsRefused()
    {
        using var folder = new Folder();
        string gone = Path.Combine(folder.Root, "it's gone.json");
        Assert.Contains("there is no such file. To make it:", Refused(gone));
        Assert.Contains("'\"'\"'", Refused(gone));
        Refused(folder.Root);
        string large = folder.Put("large.json", "");
        File.WriteAllBytes(large, new byte[1024 * 1024 + 1]);
        Assert.EndsWith("policy file is larger than 1 MiB", Refused(large));
        Assert.Contains("reads a policy as JSON only", Refused(folder.Put("vouch-policy.YAML", "version: 1")));
        Assert.ThrowsAny<Exception>(() => PolicyFile.Read(folder.Root + "/a\0.json"));
    }

    [Fact]
    public void AFileOthersCanChangeIsRefused()
    {
        if (OperatingSystem.IsWindows()) return;
        using var folder = new Folder();
        string path = folder.Put("vouch-policy.json", "{}");
        File.SetUnixFileMode(path, Mine | UnixFileMode.OtherWrite);
        Assert.EndsWith($"policy file can be changed by other users (to fix it, run: chmod go-w {path})", Refused(path));
        File.SetUnixFileMode(path, Mine | UnixFileMode.OtherRead | UnixFileMode.GroupRead);
        Assert.Equal(2, PolicyFile.Read(path).Length);
        File.SetUnixFileMode(path, UnixFileMode.None);
        if (!Environment.IsPrivilegedProcess) Assert.EndsWith("cannot read the policy file (PermissionError)", Refused(path));
    }

    [Fact]
    public void AFileOfRootIsTakenAndADeviceIsNot()
    {
        if (OperatingSystem.IsWindows()) return;
        Assert.NotEmpty(PolicyFile.ReadOwn("/etc/passwd", "policy file"));
        Assert.EndsWith("cannot read the policy file (not a regular file)", Refused("/dev/null"));
    }

    [Fact]
    public async Task APipeIsRefusedAndNotWaitedFor()
    {
        if (OperatingSystem.IsWindows()) return;
        using var folder = new Folder();
        string pipe = Path.Combine(folder.Root, "vouch-policy.json");
        using (Process make = Process.Start("mkfifo", new[] { pipe })!) make.WaitForExit();
        Task<string> read = Task.Run(() => Refused(pipe));
        Assert.Same(read, await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(20))));
        Assert.EndsWith("(not a regular file)", await read);
    }

    [Theory]
    [InlineData(0x81A4u, 1000u, 1000u, false)] // rw-r--r--
    [InlineData(0x81B4u, 1000u, 1000u, false)] // rw-rw-r--, a group of its own
    [InlineData(0x81B4u, 1000u, 50u, true)] // not the owner's own group
    [InlineData(0x81B4u, 1000u, 9999u, true)] // a group nobody knows
    [InlineData(0x81B4u, 0u, 0u, true)] // root's group has another member
    [InlineData(0x81B6u, 1000u, 1000u, true)] // others can write
    [InlineData(0x81A4u, 1001u, 1001u, true)] // another user's file
    public void WhoCanWriteIsReadFromTheUsersAndTheGroups(uint mode, uint uid, uint gid, bool expected)
    {
        if (OperatingSystem.IsWindows()) return;
        using var folder = new Folder();
        string id = File.ReadLines("/proc/self/status").First(l => l.StartsWith("Uid:")).Split('\t')[2];
        // The user of this test stands for 1000.
        string passwd = folder.Put("passwd", $"root:x:0:0::/:/bin/sh\nme:x:{id}:1000::/:/bin/sh\nother:x:77001:77001::/:/bin/sh\n");
        string group = folder.Put("group", "root:x:0:me\nstaff:x:50:me\nmine:x:1000:me\n");
        var owner = new UnixFile.Owner(mode, uid == 1000 ? uint.Parse(id) : uid == 1001 ? 77001u : uid, gid);
        Assert.Equal(expected, UnixFile.OthersCanWrite(owner, passwd, group));
    }

    [Fact]
    public void AGroupIsSharedWhenItHasAnotherMemberOrCannotBeRead()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var folder = new Folder();
        string id = File.ReadLines("/proc/self/status").First(l => l.StartsWith("Uid:")).Split('\t')[2];
        var owner = new UnixFile.Owner(0x81B4, uint.Parse(id), 1000);
        string mine = $"me:x:{id}:1000::/:/bin/sh\n";
        bool Shared(string passwd, string group) => UnixFile.OthersCanWrite(owner, folder.Put("passwd", passwd), folder.Put("group", group));
        Assert.False(Shared(mine, "mine:x:1000:\n"));
        Assert.True(Shared(mine, "mine:x:1000:me,eve\n"));
        Assert.True(Shared(mine + "eve:x:77002:1000::/:/bin/sh\n", "mine:x:1000:\n"));
        Assert.True(Shared("", "mine:x:1000:\n"));
        Assert.True(UnixFile.OthersCanWrite(owner, Path.Combine(folder.Root, "none"), Path.Combine(folder.Root, "group")));
        Assert.True(UnixFile.OthersCanWrite(owner, folder.Put("passwd", mine), Path.Combine(folder.Root, "none")));
    }

    [Fact]
    public void ALinkIsFollowedToTheEnd()
    {
        if (OperatingSystem.IsWindows()) return;
        using var folder = new Folder();
        string real = folder.Put("b/shared/policy.json", "{}");
        Directory.CreateDirectory(Path.Combine(folder.Root, "b/release"));
        File.CreateSymbolicLink(Path.Combine(folder.Root, "b/release/policy.json"), "../shared/policy.json");
        Directory.CreateSymbolicLink(Path.Combine(folder.Root, "current"), "b/release");
        Assert.Equal(real, PolicyFile.RealPath(Path.Combine(folder.Root, "current/policy.json")));
        Assert.Null(PolicyFile.RealPath(Path.Combine(folder.Root, "none")));
    }
}

/// <summary>The list of agents and grants this server revoked for itself.</summary>
public class RevokedListTests
{
    private const string List = """{"version":1,"revoked":[{"did":"did:web:a.example"},{"grant":"u1"}]}""";
    private readonly List<string> _log = new();

    // A guard over a policy file, and what the core is told about the list.
    private (Func<string?> Told, Func<Decision> Check) Made(string policyFile, string? named = null)
    {
        Policy policy = Policy.Read("<test>", policyFile, w => w.WriteNull("document"), false, _ =>
            new JsonObject { ["policy"] = new JsonObject { ["checks"] = new JsonObject { ["revokedList"] = named }, ["network"] = new JsonObject { ["replayStore"] = "memory" } }, ["text"] = "{}", ["errors"] = new JsonArray() }.ToJsonString());
        var core = new FakeCore(_ => FakeCore.Done(FakeCore.No("why")));
        var gate = new Guard(policy, new GuardOptions { Log = _log.Add }, core.Answer);
        Decision Check() => gate.Check("c", new Call("read", "r"));
        return (() =>
        {
            Check();
            Assert.True(core.Asked[^1].ContainsKey("revokedList"));
            return core.Asked[^1]["revokedList"]?.GetValue<string>();
        }, Check);
    }

    [Fact]
    public void TheListIsReadAgainForEachCall()
    {
        using var folder = new Folder();
        var gate = Made(folder.Put("vouch-policy.json", "{}"));
        Assert.Null(gate.Told());
        string list = folder.Put("vouch-revoked.json", List);
        Assert.Equal(List, gate.Told());
        folder.Put("vouch-revoked.json", "");
        Assert.Equal("", gate.Told());
        // Once there has been one, a list that is gone refuses every call.
        File.Delete(list);
        _log.Clear();
        Assert.Equal("", gate.Told());
        Assert.Equal("", gate.Told());
        Assert.Contains("the revoked list is not there, so every call is refused", _log.First());
        Assert.Equal(3, _log.Count); // the reason once, and each decision
        // Also for a guard that is made later.
        Assert.Throws<PolicyException>(() => Made(Path.Combine(folder.Root, "vouch-policy.json")));
    }

    [Fact]
    public void AListThatIsNamedMustBeThere()
    {
        using var folder = new Folder();
        string policy = folder.Put("vouch-policy.json", "{}");
        Assert.Throws<PolicyException>(() => Made(policy, "lists/ours.json"));
        folder.Put("lists/ours.json", List);
        Assert.Equal(List, Made(policy, "lists/ours.json").Told());
        Assert.Equal(List, Made(policy, Path.Combine(folder.Root, "lists/ours.json")).Told());
    }

    [Fact]
    public void AListThatCannotBeReadRefusesEveryCall()
    {
        using var folder = new Folder();
        var gate = Made(folder.Put("vouch-policy.json", "{}"));
        string list = folder.Put("vouch-revoked.json", List);
        Assert.Equal(List, gate.Told());
        File.WriteAllBytes(list, new byte[] { 0xff, 0xfe });
        Assert.Equal("", gate.Told());
        if (OperatingSystem.IsWindows()) return;
        File.WriteAllText(list, List);
        File.SetUnixFileMode(list, UnixFileMode.UserRead | UnixFileMode.OtherWrite);
        Assert.Equal("", gate.Told());
        File.Delete(list);
        File.CreateSymbolicLink(list, "nowhere");
        Assert.Equal("", gate.Told());
        File.Delete(list);
        Directory.CreateDirectory(list);
        Assert.Equal("", gate.Told());
    }

    [Fact]
    public void ALinkedPolicyUsesTheListBesideTheRealFile()
    {
        if (OperatingSystem.IsWindows()) return;
        using var folder = new Folder();
        folder.Put("one/vouch-policy.json", "{}");
        folder.Put("two/vouch-policy.json", "{}");
        folder.Put("one/vouch-revoked.json", List);
        string current = Path.Combine(folder.Root, "current");
        Directory.CreateSymbolicLink(current, "one");
        var gate = Made(Path.Combine(current, "vouch-policy.json"));
        Assert.Equal(List, gate.Told());
        // A new release behind the same link comes without the list: refused, and not "nobody is revoked".
        Directory.Delete(current);
        Directory.CreateSymbolicLink(current, "two");
        Assert.Equal("", gate.Told());
    }

    [Fact]
    public void AStepUpAfterALinkMeansTheFolderTheLinkLeadsTo()
    {
        if (OperatingSystem.IsWindows()) return;
        using var folder = new Folder();
        Directory.CreateDirectory(Path.Combine(folder.Root, "real/release"));
        Directory.CreateSymbolicLink(Path.Combine(folder.Root, "current"), "real/release");
        folder.Put("real/shared/vouch-policy.json", "{}");
        folder.Put("real/shared/vouch-revoked.json", List);
        Assert.Equal(List, Made(folder.Root + "/current/../shared/vouch-policy.json").Told());
    }

    [Fact]
    public void ALogThatThrowsWhileItIsToldIsARefusal()
    {
        using var folder = new Folder();
        Policy policy = Policy.Read("<test>", folder.Put("vouch-policy.json", "{}"), w => w.WriteNull("document"), false,
            _ => """{"policy":{"network":{"replayStore":"memory"}},"text":"{}","errors":[]}""");
        bool broken = false;
        var gate = new Guard(policy, new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { if (broken) throw new IOException(); } }, new FakeCore(_ => FakeCore.Mark()).Answer);
        File.WriteAllBytes(Path.Combine(folder.Root, "vouch-revoked.json"), new byte[] { 0xff });
        broken = true;
        Assert.False(gate.Check("c", new Call("read", "r")).Allowed);
    }

    [Fact]
    public void TheLogSaysWhenAnotherListWouldStopMore()
    {
        using var folder = new Folder();
        string policy = folder.Put("vouch-policy.json", "{}");
        folder.Put("ours.json", """{"version":1,"revoked":[{"did":"did:web:a.example"}]}""");
        folder.Put("vouch-revoked.json", List);
        Made(policy, "ours.json");
        Assert.Contains("stops one agent or grant that this server lets in", Assert.Single(_log));
        _log.Clear();
        folder.Put("ours.json", List);
        Made(policy, "ours.json");
        Assert.Empty(_log);
        folder.Put("vouch-revoked.json", "not a list");
        Made(policy, "ours.json");
        Assert.Single(_log);
    }

    [Fact]
    public void ARulesPolicyHasNoFolderToLookIn()
    {
        var core = new FakeCore(FakeCore.Done(FakeCore.No("why")));
        new Guard(FakeCore.PolicyOf(), new GuardOptions { Log = _log.Add }, core.Answer).Check("c", new Call("read", "r"));
        Assert.Null(core.Asked[1]["revokedList"]);
    }
}

/// <summary>What <see cref="Policy"/> and <see cref="Rules"/> ask the core, and what they make of its answers.</summary>
public class PolicyRequestTests
{
    private readonly List<JsonObject> _asked = new();

    private string Core(byte[] request)
    {
        JsonObject asked = JsonNode.Parse(request.AsSpan(0, request.Length - 1))!.AsObject();
        _asked.Add(asked);
        if (asked["fn"]!.GetValue<string>() == "allow")
        {
            JsonObject document = asked["document"]!.DeepClone().AsObject();
            document["rules"]!.AsArray().Add(asked["entry"]!.DeepClone());
            return new JsonObject { ["document"] = document }.ToJsonString();
        }
        return """{"policy":{"target":"crm","network":{"replayStore":"memory"}},"text":"{}","errors":[]}""";
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"policy":null,"text":null,"errors":[]}""")]
    [InlineData("""{"policy":{},"text":null,"errors":[]}""")]
    [InlineData("""{"policy":{},"text":"{}"}""")]
    public void AnAnswerThatCannotBeUsedGivesNoPolicy(string answer)
        => Assert.ThrowsAny<Exception>(() => Policy.Read("<test>", null, w => w.WriteNull("document"), false, _ => answer));

    [Fact]
    public void EveryErrorIsGiven()
    {
        var e = Assert.Throws<PolicyException>(() => Policy.Read("<test>", null, w => w.WriteNull("document"), false, _ => """{"policy":null,"text":null,"errors":["a","b"]}"""));
        Assert.Equal(new[] { "a", "b" }, e.Errors);
    }

    [Fact]
    public void AnUnknownReplayStoreCountsAsShared()
    {
        foreach ((string network, bool shared) in new[] { ("{\"replayStore\":\"memory\"}", false), ("{\"replayStore\":\"redis://h\"}", true), ("{\"replayStore\":null}", true), ("{}", true) })
            Assert.Equal(shared, Policy.Read("<test>", null, w => w.WriteNull("document"), false, _ => $$"""{"policy":{"network":{{network}}},"text":"{}","errors":[]}""").SharesReplayStore);
        Assert.True(Policy.Read("<test>", null, w => w.WriteNull("document"), false, _ => """{"policy":{},"text":"{}","errors":[]}""").SharesReplayStore);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("")]
    [InlineData("""{"allow":"true","reason":"allowed"}""")]
    [InlineData("""{"allow":1,"reason":"allowed"}""")]
    public void TheRulesAloneSayNoWhenTheAnswerIsNotUsable(string answer)
    {
        bool loaded = false;
        Policy policy = Policy.Read("<test>", null, w => w.WriteNull("document"), false, _ =>
        {
            if (loaded) return answer;
            loaded = true;
            return """{"policy":{},"text":"{}","errors":[]}""";
        });
        Assert.False(policy.CheckRules("did:web:a.example", "read", "crm", "r").Allow);
        Assert.False(policy.CheckRules(null!, "read", "crm", "r").Allow);
        Assert.False(policy.CheckRules("did:web:a.example", "read", "crm", "\ud800").Allow);
    }

    [Fact]
    public void EachRuleIsAddedToANewPolicy()
    {
        var empty = new Rules("""{"version":1,"rules":[]}""", Core);
        Rules one = empty.Allow("read", "r/**");
        Rules two = one.Allow("send", "m/*", target: "mail", did: "did:web:a.example", tier: "critical", id: "x", except: new[] { "m/secret" });
        Assert.Equal("""{"version":1,"rules":[]}""", empty.ToJson());
        Assert.Equal("""{"version":1,"rules":[{"action":"read","resource":"r/**"}]}""", one.ToJson());
        Assert.Equal("""{"version":1,"rules":[{"action":"read","resource":"r/**"},{"action":"send","resource":"m/*","target":"mail","tier":"critical","id":"x","except":["m/secret"]}]}""", two.ToJson());
        JsonObject[] added = _asked.Where(a => a["fn"]!.GetValue<string>() == "allow").ToArray();
        Assert.Equal(new[] { "*", "did:web:a.example" }, added.Select(a => a["did"]!.GetValue<string>()));
        Assert.All(_asked.Where(a => a["fn"]!.GetValue<string>() == "load"), a => Assert.Equal("<rules>", a["source"]!.GetValue<string>()));
        // Half a character in a pattern is refused, so that no other pattern takes its place.
        Assert.ThrowsAny<ArgumentException>(() => empty.Allow("read", "r/\ud800"));
        Assert.ThrowsAny<ArgumentException>(() => empty.Allow("read", "r/**", except: new[] { "\ud800" }));
    }

    [Fact]
    public void WhatIsGivenTwiceIsRefused()
    {
        var e = Assert.Throws<ArgumentException>(() => new Rules(trustedRoot: "did:web:a", trustedRoots: new[] { "did:web:b" }));
        Assert.Equal("name the trusted root once, as trustedRoot or trustedRoots, not both", e.Message);
        Assert.Throws<ArgumentException>(() => new Rules(target: "a", sections: new JsonObject { ["target"] = "b" }));
        Assert.Throws<ArgumentException>(() => new Rules(sections: new JsonObject { ["rules"] = new JsonArray() }));
        Assert.Throws<ArgumentException>(() => new Rules(trustedRoot: "did:web:a", sections: new JsonObject { ["trust"] = new JsonObject { ["roots"] = new JsonArray() } }));
        Assert.Throws<ArgumentException>(() => new Rules(trustedRoot: "did:web:a", sections: new JsonObject { ["trust"] = "everyone" }));
    }
}
