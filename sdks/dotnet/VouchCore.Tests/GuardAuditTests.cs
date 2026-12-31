using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Audit by default (new in 5.0.0): a guard records each decision before its answer goes back, with the real core.</summary>
public sealed class GuardAuditTests : IDisposable
{
    private const string Trail = "vouch-audit.jsonl";
    private const UnixFileMode Owner = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode ReadOnly = UnixFileMode.UserRead | UnixFileMode.UserExecute;

    private readonly AgentIdentity _agent = AgentIdentity.Create();
    private readonly List<string> _folders = new();
    private readonly List<(string Level, string Text)> _said = new();

    [DllImport("libc")] private static extern uint geteuid();

    private static bool Root => geteuid() == 0;

    public void Dispose()
    {
        foreach (string folder in _folders)
        {
            foreach (string inside in Directory.GetDirectories(folder, "*", SearchOption.AllDirectories)) File.SetUnixFileMode(inside, Owner);
            File.SetUnixFileMode(folder, Owner);
            Directory.Delete(folder, recursive: true);
        }
    }

    private string Folder()
    {
        string folder = Directory.CreateTempSubdirectory("vouch-audit-").FullName;
        _folders.Add(folder);
        return folder;
    }

    private string PolicyText(string audit = "")
        => "{\"version\": 1, \"target\": \"crm\", \"trust\": {\"keys\": " + PinnedKeys.Text(_agent) + ", \"issuers\": [\"" + _agent.Did + "\"]}, " + audit
            + "\"rules\": [{\"did\": \"" + _agent.Did + "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"},"
            + " {\"action\": \"pay\", \"resource\": \"**\"}]}]}";

    /// <summary>A policy file in a folder of its own.</summary>
    private string PolicyIn(string folder, string audit = "")
    {
        string file = Path.Combine(folder, "vouch-policy.json");
        File.WriteAllText(file, PolicyText(audit));
        File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return file;
    }

    private GuardOptions Options(Audit? audit = null)
        => new() { ReplayStore = new MemoryReplayStore(), Log = _ => { }, Audit = audit, Say = (level, text) => { lock (_said) _said.Add((level, text)); } };

    private Guard GuardOf(string policyFile, Audit? audit = null) => new(Policy.Load(policyFile), Options(audit));

    private static readonly Call Seven = new("read", "customers/7");

    private string Signed() => _agent.Sign("read", "crm", "customers/7");

    private static List<JsonObject> Entries(string trail)
        => File.ReadAllLines(trail).Where(line => line.Length > 0).Select(line => JsonNode.Parse(line)!.AsObject()).ToList();

    /// <summary>How many entries the core's trail reader counts. It checks every line and the chain, and throws for a broken trail.</summary>
    private static long Verified(string trail)
    {
        string request = new JsonObject { ["fn"] = "open", ["path"] = trail }.ToJsonString();
        return JsonNode.Parse(AccountabilityCore.Trail(request))!["state"]!["count"]!.GetValue<long>();
    }

    private static JsonObject Vector()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string path = Path.Combine(dir.FullName, "test-vectors", "guard-audit", "vector.json");
            if (File.Exists(path)) return JsonNode.Parse(File.ReadAllText(path))!.AsObject();
        }
        throw new FileNotFoundException("test-vectors/guard-audit/vector.json");
    }

    [Fact]
    public void EveryDecisionIsRecordedNextToThePolicyByDefault()
    {
        string folder = Folder();
        Guard gate = GuardOf(PolicyIn(folder));
        string trail = Path.Combine(folder, Trail);
        Assert.Equal(trail, gate.AuditPath);
        Assert.Contains(("info", $"Vouch Protocol records every decision in {trail}. To change it, set \"audit\" in the policy file. To read it: vouch history <DID>."), _said);

        Assert.True(gate.Check(Signed(), Seven).Allowed);
        Assert.Equal(GuardReason.NoCredential, gate.Check(null, Seven).Reason);
        List<JsonObject> entries = Entries(trail);
        Assert.Equal(new[] { "allowed", "denied" }, entries.Select(e => e["decision"]!.GetValue<string>()));
        Assert.Equal(_agent.Did, entries[0]["actor"]!.GetValue<string>());
        Assert.Equal("customers/7", entries[0]["resource"]!.GetValue<string>());
        Assert.StartsWith("sha256:", entries[0]["metadata"]!["policyId"]!.GetValue<string>());
        Assert.Equal(GuardReason.NoCredential, entries[1]["metadata"]!["reason"]!.GetValue<string>());
        Assert.Equal(2, Verified(trail));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(trail));
    }

    [Fact]
    public void RulesWrittenInCodeRecordInTheWorkingDirectory()
    {
        var gate = new Guard(Policy.FromJson(PolicyText()), Options());
        Assert.Equal(Path.Combine(Directory.GetCurrentDirectory(), Trail), gate.AuditPath);
    }

    [Fact]
    public void ADefaultPlaceThatCannotBeWrittenWarnsAndKeepsServing()
    {
        if (Root) return; // root may write anywhere
        string folder = Folder();
        string policy = PolicyIn(folder);
        File.SetUnixFileMode(folder, ReadOnly);
        Guard gate = GuardOf(policy);
        Decision decision = gate.Check(Signed(), Seven);
        File.SetUnixFileMode(folder, Owner);

        Assert.True(decision.Allowed);
        (string level, string text) = Assert.Single(_said);
        Assert.Equal("warning", level);
        Assert.StartsWith($"Vouch Protocol cannot record decisions in {Path.Combine(folder, Trail)} (", text);
        Assert.Contains("\"audit\": {\"file\": \"...\"}", text);
        Assert.Contains("\"audit\": false", text);
        Assert.False(File.Exists(Path.Combine(folder, Trail)));
    }

    [Fact]
    public void ANamedFileThatCannotBeWrittenStopsTheStart()
    {
        if (Root) return;
        string folder = Folder();
        string policy = PolicyIn(folder);
        string locked = Directory.CreateDirectory(Path.Combine(folder, "locked")).FullName;
        File.SetUnixFileMode(locked, ReadOnly);
        try
        {
            var e = Assert.Throws<PolicyException>(() => GuardOf(policy, Audit.File(Path.Combine(locked, "audit.jsonl"))));
            Assert.Contains("cannot record decisions in", e.Message);
            string named = PolicyIn(Folder(), "\"audit\": {\"file\": \"" + Path.Combine(locked, "audit.jsonl") + "\"}, ");
            e = Assert.Throws<PolicyException>(() => GuardOf(named));
            Assert.Contains("cannot record decisions in", e.Message);
            // A name relative to the policy's folder.
            e = Assert.Throws<PolicyException>(() => GuardOf(policy, Audit.File("locked/audit.jsonl", required: true)));
            Assert.Contains(Path.Combine(locked, "audit.jsonl"), e.Message);
        }
        finally
        {
            File.SetUnixFileMode(locked, Owner);
        }
    }

    [Fact]
    public void RequiredRefusesACallWhoseEntryIsNotWrittenAndWorksAgainOnceItCanBe()
    {
        if (Root) return;
        string folder = Folder();
        string policy = PolicyIn(folder, "\"audit\": {\"required\": true}, ");
        File.SetUnixFileMode(folder, ReadOnly);
        Guard gate;
        Decision refused;
        try
        {
            gate = GuardOf(policy);
            refused = gate.Check(Signed(), Seven);
            Assert.Throws<RefusedException>(() => gate.Run(Signed(), Seven, () => 1));
        }
        finally
        {
            File.SetUnixFileMode(folder, Owner);
        }
        Assert.False(refused.Allowed);
        Assert.Equal(GuardReason.AuditNotWritten, refused.Reason);
        Assert.Null(refused.Detail);
        Assert.Null(refused.Code);
        Assert.Contains("audit trail", refused.Help);

        Assert.True(gate.Check(Signed(), Seven).Allowed);
        Assert.Equal(new[] { "allowed" }, Entries(Path.Combine(folder, Trail)).Select(e => e["decision"]!.GetValue<string>()));

        // The same in code: Audit.Required, and Audit.File(..., required: true).
        string other = Folder();
        string second = PolicyIn(other);
        File.SetUnixFileMode(other, ReadOnly);
        try
        {
            Assert.Equal(GuardReason.AuditNotWritten, GuardOf(second, Audit.Required).Check(Signed(), Seven).Reason);
        }
        finally
        {
            File.SetUnixFileMode(other, Owner);
        }
    }

    [Fact]
    public void ARefusalForAnEntryNotWrittenHasItsNoteAndLogsOneLine()
    {
        if (Root) return;
        string folder = Folder();
        string policy = PolicyIn(folder, "\"audit\": {\"required\": true}, ");
        var lines = new List<string>();
        var gate = new Guard(Policy.Load(policy), new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(),
            Log = line => lines.Add(line),
            Say = (_, _) => { },
        });
        File.SetUnixFileMode(folder, ReadOnly);
        Decision plain, tool;
        try
        {
            plain = gate.Check(Signed(), Seven);
            tool = gate.CheckToolCall("{\"name\":\"read\",\"arguments\":{}}");
        }
        finally
        {
            File.SetUnixFileMode(folder, Owner);
        }
        Assert.Equal(GuardReason.AuditNotWritten, plain.Reason);
        Assert.Equal("audit_not_written", plain.Note);
        Assert.Equal(GuardReason.AuditNotWritten, tool.Reason);
        Assert.Equal("audit_not_written", tool.Note);
        Assert.Equal(2, lines.Count);
        Assert.All(lines, line =>
        {
            Assert.Contains("audit not written", line);
            Assert.DoesNotContain("ALLOW", line);
        });
    }

    [Fact]
    public void EveryDoorRecordsOneEntryAndLogsOneLine()
    {
        string folder = Folder();
        string policy = Path.Combine(folder, "vouch-policy.json");
        File.WriteAllText(policy, "{\"version\": 1, \"target\": \"crm\", \"trust\": {\"keys\": " + PinnedKeys.Text(_agent) + ", \"issuers\": [\"" + _agent.Did + "\"]}, "
            + "\"rules\": [{\"did\": \"" + _agent.Did + "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"},"
            + " {\"action\": \"hasura.request\", \"resource\": \"graphql/orders\"}]}]}");
        File.SetUnixFileMode(policy, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var lines = new List<string>();
        var gate = new Guard(Policy.Load(policy), new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(),
            Log = line => lines.Add(line),
            Say = (_, _) => { },
        });
        const string secret = "4111-1111-1111-1111";
        string tool = "{\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"id\\\":7,\\\"card\\\":\\\"" + secret + "\\\"}\"}}";
        Assert.True(gate.CheckOpenAIToolCall(tool, Signed(), "customers/{id}").Allowed);
        Assert.False(gate.CheckOpenAIToolCall(tool, null).Allowed);
        Assert.False(gate.CheckOpenAIToolCall("[", null).Allowed);
        Assert.False(gate.CheckAgentCard("{}").Allowed);
        var webhook = new HasuraWebhook(gate, "graphql/orders");
        Assert.True(webhook.Authenticate(new[] { ("Vouch-Credential", _agent.Sign("hasura.request", "crm", "graphql/orders")) }).Allowed);
        Assert.False(webhook.Authenticate(Array.Empty<(string, string)>()).Allowed);
        Assert.False(gate.CheckWithAmount(null, Seven, () => 1).Allowed);

        string trail = Path.Combine(folder, Trail);
        List<JsonObject> entries = Entries(trail);
        Assert.Equal(7, entries.Count);
        Assert.Equal(7, lines.Count);
        Assert.Equal(7, Verified(trail));
        Assert.DoesNotContain(secret, File.ReadAllText(trail));
        Assert.Equal("read", entries[0]["action"]!.GetValue<string>());
        Assert.Equal("allowed", entries[0]["decision"]!.GetValue<string>());
        Assert.False(entries[0].ContainsKey("resource")); // the core's OpenAI call names no resource for the trail
        Assert.Equal("-", entries[2]["action"]!.GetValue<string>()); // a call not read names no action
        Assert.Equal("operate", entries[3]["action"]!.GetValue<string>());
        Assert.Equal("hasura.request", entries[4]["action"]!.GetValue<string>());
        Assert.Equal("allowed", entries[4]["decision"]!.GetValue<string>());
        Assert.Equal("customers/7", entries[6]["resource"]!.GetValue<string>());
    }

    [Fact]
    public void AClockThatFailsIsAnEntryNotWritten()
    {
        string folder = Folder();
        var gate = new Guard(Policy.Load(PolicyIn(folder)), new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(),
            Log = _ => { },
            Audit = Audit.Required,
            Say = (_, _) => { },
            Clock = () => throw new InvalidOperationException("no clock"),
        });
        Assert.Equal(GuardReason.AuditNotWritten, gate.Check(null, Seven).Reason);
    }

    [Fact]
    public void AnEntryNeverHoldsTheArgumentsOrTheCredential()
    {
        string folder = Folder();
        Guard gate = GuardOf(PolicyIn(folder));
        string credential = Signed();
        JsonArray proofs = JsonNode.Parse(credential)!["proof"]!.AsArray();
        Assert.Equal(2, proofs.Count);
        Assert.True(gate.Check(credential, Seven).Allowed);

        var arguments = new JsonObject { ["card"] = "4111-1111-1111-1111" };
        string paid = _agent.Sign("pay", "crm", arguments.ToJsonString());
        var call = new JsonObject
        {
            ["name"] = "pay",
            ["arguments"] = arguments.DeepClone(),
            ["_meta"] = new JsonObject { ["com.vouch-protocol/credential"] = paid },
        };
        gate.CheckToolCall(call.ToJsonString());
        gate.CheckToolCall(call.ToJsonString()); // used once already: a refusal

        string text = File.ReadAllText(Path.Combine(folder, Trail));
        Assert.DoesNotContain("4111-1111-1111-1111", text);
        foreach (JsonNode? proof in proofs) Assert.DoesNotContain(proof!["proofValue"]!.GetValue<string>(), text);
        foreach (JsonNode? proof in JsonNode.Parse(paid)!["proof"]!.AsArray())
            Assert.DoesNotContain(proof!["proofValue"]!.GetValue<string>(), text);
        List<JsonObject> entries = Entries(Path.Combine(folder, Trail));
        Assert.Equal(3, entries.Count);
        Assert.Equal("pay", entries[1]["action"]!.GetValue<string>());
        Assert.False(entries[1].ContainsKey("resource"));
        Assert.False(entries[2].ContainsKey("resource"));
    }

    [Fact]
    public void AToolCallWithATemplateShowsTheResourceItMade()
    {
        string folder = Folder();
        Guard gate = GuardOf(PolicyIn(folder));
        string credential = Signed();
        var call = new JsonObject
        {
            ["name"] = "read",
            ["arguments"] = new JsonObject { ["id"] = 7 },
            ["_meta"] = new JsonObject { ["com.vouch-protocol/credential"] = credential },
        };
        Assert.True(gate.CheckToolCall(call.ToJsonString(), resource: "customers/{id}").Allowed);
        JsonObject entry = Assert.Single(Entries(Path.Combine(folder, Trail)));
        Assert.Equal("customers/7", entry["resource"]!.GetValue<string>());
        Assert.Equal("allowed", entry["decision"]!.GetValue<string>());
    }

    [Fact]
    public void APlantedLinkIsNeverFollowed()
    {
        string folder = Folder();
        string policy = PolicyIn(folder);
        string elsewhere = Path.Combine(folder, "elsewhere.jsonl");
        File.WriteAllText(elsewhere, "");
        File.SetUnixFileMode(elsewhere, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.CreateSymbolicLink(Path.Combine(folder, Trail), elsewhere);

        Assert.True(GuardOf(policy).Check(Signed(), Seven).Allowed);
        Assert.Contains(_said, s => s.Level == "warning" && s.Text.Contains("symbolic link"));
        var e = Assert.Throws<PolicyException>(() => GuardOf(policy, Audit.File(Path.Combine(folder, Trail))));
        Assert.Contains("symbolic link", e.Message);
        Assert.Equal(GuardReason.AuditNotWritten, GuardOf(policy, Audit.Required).Check(Signed(), Seven).Reason);
        Assert.Equal("", File.ReadAllText(elsewhere));
    }

    [Fact]
    public void APlantedFileOthersCanWriteOrABrokenTrailIsRefusedWhenNamed()
    {
        string folder = Folder();
        string policy = PolicyIn(folder);
        string shared = Path.Combine(folder, "shared.jsonl");
        File.WriteAllText(shared, "");
        File.SetUnixFileMode(shared, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
        var e = Assert.Throws<PolicyException>(() => GuardOf(policy, Audit.File(shared)));
        Assert.Contains("other users", e.Message);

        string broken = Path.Combine(folder, "broken.jsonl");
        File.WriteAllText(broken, "{\"not\": \"a trail\"}\n");
        File.SetUnixFileMode(broken, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        e = Assert.Throws<PolicyException>(() => GuardOf(policy, Audit.File(broken)));
        Assert.Contains("cannot record decisions in", e.Message);
        Assert.Equal("{\"not\": \"a trail\"}\n", File.ReadAllText(broken));
    }

    [Fact]
    public void AuditOffInCodeOrInThePolicyWritesNothing()
    {
        string folder = Folder();
        Guard off = GuardOf(PolicyIn(folder), Audit.Off);
        Assert.Null(off.AuditPath);
        Assert.True(off.Check(Signed(), Seven).Allowed);
        off.Check(null, Seven);

        string other = Folder();
        Guard offInPolicy = GuardOf(PolicyIn(other, "\"audit\": false, "));
        Assert.Null(offInPolicy.AuditPath);
        offInPolicy.Check(null, Seven);

        Assert.False(File.Exists(Path.Combine(folder, Trail)));
        Assert.False(File.Exists(Path.Combine(other, Trail)));
        Assert.Empty(_said);
    }

    [Fact]
    public void TheCodeWinsOverThePolicy()
    {
        string folder = Folder();
        string policy = PolicyIn(folder, "\"audit\": false, ");
        Guard gate = GuardOf(policy, Audit.File("logs/audit.jsonl"));
        string trail = Path.Combine(folder, "logs", "audit.jsonl");
        Assert.Equal(trail, gate.AuditPath);
        gate.Check(null, Seven);
        Assert.Single(Entries(trail));
        Assert.Equal(Owner, File.GetUnixFileMode(Path.Combine(folder, "logs")));
        Assert.Throws<ArgumentNullException>(() => Audit.File(null!));
        Assert.Throws<PolicyException>(() => GuardOf(policy, Audit.File("")));
        Assert.Throws<PolicyException>(() => GuardOf(policy, Audit.File("a\nb")));
    }

    [Fact]
    public async Task TwoGuardsOnManyThreadsLoseNothing()
    {
        string folder = Folder();
        string policy = PolicyIn(folder);
        Guard[] guards = { GuardOf(policy), GuardOf(policy) };
        await Task.WhenAll(Enumerable.Range(0, 4).Select(seed => Task.Run(() =>
        {
            for (int n = 0; n < 25; n++) guards[seed % 2].Check(null, new Call("read", $"customers/{seed}/{n}"));
        })));
        string trail = Path.Combine(folder, Trail);
        List<JsonObject> entries = Entries(trail);
        Assert.Equal(100, entries.Count);
        Assert.Equal(
            Enumerable.Range(0, 4).SelectMany(s => Enumerable.Range(0, 25).Select(n => $"customers/{s}/{n}")).Order(StringComparer.Ordinal),
            entries.Select(e => e["resource"]!.GetValue<string>()).Order(StringComparer.Ordinal));
        Assert.Equal(100, Verified(trail));
    }

    [Fact]
    public void TheEntriesOfTheSharedVector()
    {
        int count = 0;
        foreach (JsonNode? one in Vector()["entries"]!.AsArray())
        {
            JsonObject c = one!.AsObject();
            string name = c["name"]!.GetValue<string>();
            JsonObject request = new() { ["now"] = c["now"]!.DeepClone(), ["policyId"] = c["policyId"]!.DeepClone(), ["call"] = c["call"]!.DeepClone(), ["decision"] = c["decision"]!.DeepClone() };
            JsonNode got = JsonNode.Parse(GuardNative.GuardAudit(Request("entry", request)))!["entry"]!;
            Assert.True(JsonNode.DeepEquals(c["entry"], got), $"{name}: {got.ToJsonString()}");
            string trail = Path.Combine(Folder(), "trail.jsonl");
            request["path"] = trail;
            JsonNode written = JsonNode.Parse(GuardNative.GuardAudit(Request("record", request)))!;
            Assert.True(written["written"]!.GetValue<bool>(), name);
            Assert.Equal(c["line"]!.GetValue<string>() + "\n", File.ReadAllText(trail));
            count++;
        }
        Assert.True(count > 3, $"only {count} entries");
    }

    [Fact]
    public void ThePlacesOfTheSharedVector()
    {
        int count = 0;
        foreach (JsonNode? one in Vector()["places"]!.AsArray())
        {
            JsonObject c = one!.AsObject();
            JsonObject request = new() { ["policy"] = c["policy"]!.DeepClone(), ["policyFile"] = c["policyFile"]?.DeepClone(), ["folder"] = c["folder"]!.DeepClone(), ["given"] = c["given"]?.DeepClone() };
            JsonNode got = JsonNode.Parse(GuardNative.GuardAudit(Request("place", request)))!;
            foreach (string member in new[] { "path", "required", "named", "policyId" })
                Assert.True(JsonNode.DeepEquals(c[member], got[member]), $"{c["name"]}: {member} is {got[member]?.ToJsonString()}");
            count++;
        }
        Assert.True(count > 3, $"only {count} places");
    }

    private static byte[] Request(string rule, JsonObject members)
        => GuardNative.Request(rule, w =>
        {
            foreach ((string key, JsonNode? value) in members)
            {
                w.WritePropertyName(key);
                if (value is null) w.WriteNullValue();
                else value.WriteTo(w);
            }
        });
}

/// <summary>A guard whose current folder was removed, run by itself because it changes the working folder.</summary>
[Collection("working folder")]
public sealed class GuardAuditWorkingFolderTests
{
    [Fact]
    public void AGuardFromAPolicyFileStartsWhenTheCurrentFolderWasRemoved()
    {
        var agent = AgentIdentity.Create();
        string folder = Directory.CreateTempSubdirectory("vouch-audit-").FullName;
        string gone = Directory.CreateTempSubdirectory("vouch-gone-").FullName;
        string before = Directory.GetCurrentDirectory();
        try
        {
            string policy = Path.Combine(folder, "vouch-policy.json");
            File.WriteAllText(policy, "{\"version\": 1, \"target\": \"crm\", \"trust\": {\"keys\": " + PinnedKeys.Text(agent) + ", \"issuers\": [\"" + agent.Did + "\"]}, "
                + "\"rules\": [{\"did\": \"" + agent.Did + "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"}]}]}");
            File.SetUnixFileMode(policy, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            Directory.SetCurrentDirectory(gone);
            Directory.Delete(gone);
            var gate = new Guard(Policy.Load(policy), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { }, Say = (_, _) => { } });
            Assert.Equal(Path.Combine(folder, "vouch-audit.jsonl"), gate.AuditPath);
            Assert.True(gate.Check(agent.Sign("read", "crm", "customers/7"), new Call("read", "customers/7")).Allowed);
            Assert.Single(File.ReadAllLines(Path.Combine(folder, "vouch-audit.jsonl")).Where(line => line.Length > 0));
        }
        finally
        {
            Directory.SetCurrentDirectory(before);
            Directory.Delete(folder, recursive: true);
        }
    }
}
