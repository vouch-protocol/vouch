using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

internal static class LimitShared
{
    internal static JsonElement Vector(string area, string file = "vector.json")
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null && !Directory.Exists(Path.Combine(dir, "test-vectors"))) dir = Path.GetDirectoryName(dir);
        return JsonDocument.Parse(File.ReadAllText(Path.Combine(dir!, "test-vectors", area, file)),
            new JsonDocumentOptions { MaxDepth = 256 }).RootElement;
    }

    internal static string Key(AgentIdentity who) => Multikey.EncodeEd25519Public(Convert.FromBase64String(who.PublicKeyB64));

    internal static string MldsaKey(AgentIdentity who) => Multikey.EncodeMldsaPublic(Convert.FromBase64String(who.MldsaPublicKeyB64!));

    internal static string Folder() => Directory.CreateTempSubdirectory("vouch-limits").FullName;

    internal sealed class Down : ILimitStore
    {
        public string? Read(string key) => throw new IOException("down");

        public bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil) => throw new IOException("down");
    }

    internal sealed class NeverWrites : ILimitStore
    {
        public string? Read(string key) => null;

        public bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil) => false;
    }
}

public class LimitBudgetsTests
{
    private readonly AgentIdentity _boss = AgentIdentity.Create();
    private readonly AgentIdentity _agent = AgentIdentity.Create();

    private string Budget(decimal daily)
        => Budgets.BuildBudgetCredential(_boss, new NewBudget(_agent.Did, "USD") { Daily = daily });

    private BudgetVerifier Verifier(string credential, ILimitStore store)
        => new(credential, LimitShared.Key(_boss), _agent.Did, store, mldsaPublicKey: LimitShared.MldsaKey(_boss));

    private static Payment Usd(string amount) => new(amount) { Currency = "USD" };

    private static string? Text(JsonElement step, string name)
        => step.TryGetProperty(name, out JsonElement v) ? v.GetString() : null;

    [Fact]
    public void TheSharedScenarios()
    {
        JsonElement vector = LimitShared.Vector("limits", "budget.json");
        string agentDid = vector.GetProperty("agentDid").GetString()!;
        int steps = 0;
        foreach (JsonElement scenario in vector.GetProperty("scenarios").EnumerateArray())
        {
            var store = new MemoryLimitStore();
            var verifiers = new Dictionary<string, BudgetVerifier>();
            JsonElement[] credentials = scenario.GetProperty("credentials").EnumerateArray().ToArray();
            foreach (JsonElement step in scenario.GetProperty("steps").EnumerateArray())
            {
                int c = step.TryGetProperty("credential", out JsonElement ci) ? ci.GetInt32() : 0;
                int n = step.TryGetProperty("verifier", out JsonElement ni) ? ni.GetInt32() : 0;
                if (!verifiers.TryGetValue($"{c}/{n}", out BudgetVerifier? v))
                    verifiers[$"{c}/{n}"] = v = new BudgetVerifier(credentials[c].GetRawText(),
                        scenario.GetProperty("publicKey").GetString()!, agentDid, store, requirePostQuantum: false);
                DateTimeOffset now = step.GetProperty("now").GetDateTimeOffset();
                string op = step.GetProperty("op").GetString()!;
                bool allowed = true;
                IReadOnlyList<string> reasons = Array.Empty<string>();
                try
                {
                    if (op == "reset")
                    {
                        v.ResetTotals(now);
                    }
                    else
                    {
                        var payment = new Payment(Text(step, "amount")!)
                        {
                            Now = now,
                            Counterparty = Text(step, "counterparty"),
                            Scope = Text(step, "scope"),
                            Currency = op == "record" ? null : Text(step, "currency"),
                        };
                        if (op == "record")
                        {
                            v.RecordPayment(payment);
                        }
                        else
                        {
                            BudgetVerdict verdict = op == "spend" ? v.CheckAndRecord(payment) : v.CheckPayment(payment);
                            allowed = verdict.Allowed;
                            reasons = verdict.Reasons;
                        }
                    }
                }
                catch (LimitRefusedException e)
                {
                    allowed = false;
                    reasons = e.Reasons;
                }
                Assert.Equal(step.GetProperty("allowed").GetBoolean(), allowed);
                Assert.Equal(step.GetProperty("reasons").EnumerateArray().Select(r => r.GetString()!), reasons);
                steps++;
            }
        }
        Assert.True(steps > 0);
    }

    [Fact]
    public void AnOverspendIsRefusedAndAReplayedPaymentCountsAgain()
    {
        BudgetVerifier v = Verifier(Budget(100), new MemoryLimitStore());
        Assert.True(v.CheckAndRecord(Usd("60")).Allowed);
        BudgetVerdict again = v.CheckAndRecord(Usd("60"));
        Assert.False(again.Allowed);
        Assert.Equal(new[] { "over_daily" }, again.Reasons);
        Assert.NotNull(again.Numbers);
        Assert.False(v.CheckAndRecord(new Payment(40.0000001m) { Currency = "USD" }).Allowed);
        Assert.True(v.CheckAndRecord(Usd("40")).Allowed);
        Assert.Throws<LimitRefusedException>(() => Verifier("{}", new MemoryLimitStore()).RecordPayment(Usd("1")));
    }

    [Fact]
    public void TheTotalSurvivesARestartAndACorruptFileRefuses()
    {
        string credential = Budget(100);
        string file = Path.Combine(LimitShared.Folder(), "limits.json");
        Assert.True(Verifier(credential, new FileLimitStore(file)).CheckAndRecord(Usd("70")).Allowed);
        BudgetVerifier restarted = Verifier(credential, new FileLimitStore(file));
        Assert.Equal(new[] { "over_daily" }, restarted.CheckAndRecord(Usd("40")).Reasons);
        Assert.True(restarted.CheckAndRecord(Usd("30")).Allowed);
        File.WriteAllText(file, "not json");
        Assert.False(restarted.CheckAndRecord(Usd("1")).Allowed);
        Assert.Throws<ArgumentException>(() => new FileLimitStore("limits.json"));
    }

    // Another program holds the folder: a change waits as long as it was
    // told, then fails and writes nothing.
    [Fact]
    public void AFileStoreWaitsAsLongAsItIsTold()
    {
        string folder = LimitShared.Folder();
        string file = Path.Combine(folder, "limits.json");
        Assert.Throws<ArgumentException>(() => new FileLimitStore(file, -1));
        Assert.Throws<ArgumentException>(() => new FileLimitStore(file, 86401));
        var quick = new FileLimitStore(file, 0.2);
        Assert.True(quick.Swap("k", null, "one", null));
        string held = Path.Combine(folder, ".vouch-revoked.lock");
        File.WriteAllText(held, "held");
        var started = System.Diagnostics.Stopwatch.StartNew();
        Assert.ThrowsAny<Exception>(() => quick.Swap("k", "one", "two", null));
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5));
        File.Delete(held);
        Assert.True(quick.Swap("k", "one", "two", null));
    }

    [Fact]
    public void ALimitFileThatWentAwayRefuses()
    {
        string file = Path.Combine(LimitShared.Folder(), "limits.json");
        BudgetVerifier verifier = Verifier(Budget(100), new FileLimitStore(file));
        Assert.True(verifier.CheckAndRecord(Usd("70")).Allowed);
        File.Delete(file);
        Assert.False(verifier.CheckAndRecord(Usd("70")).Allowed);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void AStoreThatThrowsOrNeverWritesRefuses()
    {
        Assert.Equal(new[] { "limit_store_unavailable" },
            Verifier(Budget(100), new LimitShared.Down()).CheckAndRecord(Usd("1")).Reasons);
        Assert.Equal(new[] { "limit_store_busy" },
            Verifier(Budget(100), new LimitShared.NeverWrites()).CheckAndRecord(Usd("1")).Reasons);
    }

    [Fact]
    public void SpendsAtOnceNeverPassTheLimit()
    {
        string credential = Budget(100);
        foreach (ILimitStore store in new ILimitStore[] { new MemoryLimitStore(), new FileLimitStore(Path.Combine(LimitShared.Folder(), "t.json")) })
        {
            int yes = 0;
            Parallel.For(0, 24, new ParallelOptions { MaxDegreeOfParallelism = 8 }, _ =>
            {
                if (Verifier(credential, store).CheckAndRecord(Usd("10")).Allowed) System.Threading.Interlocked.Increment(ref yes);
            });
            Assert.InRange(yes, 1, 10);
        }
    }

    [Fact]
    public void AnOutsideMandateIsHeldToTheLimits()
    {
        string credential = Budget(100);
        string key = LimitShared.Key(_boss);
        Assert.True(Budgets.VerifyMandateWithinBudget(credential, """{"amount":"100","currency":"USD"}""", key, _agent.Did, budgetMldsaPublicKey: LimitShared.MldsaKey(_boss)).Allowed);
        Assert.False(Budgets.VerifyMandateWithinBudget(credential, """{"amount":"100.000000000000000001","currency":"USD"}""", key, _agent.Did, budgetMldsaPublicKey: LimitShared.MldsaKey(_boss)).Allowed);
        Assert.False(Budgets.VerifyMandateWithinBudget(credential, "not json", key, _agent.Did, budgetMldsaPublicKey: LimitShared.MldsaKey(_boss)).Allowed);
        Assert.False(Budgets.VerifyMandateWithinBudget(credential, """{"amount":"1","amount":"2","currency":"USD"}""", key, _agent.Did, budgetMldsaPublicKey: LimitShared.MldsaKey(_boss)).Allowed);
    }

    [Fact]
    public void AFullMemoryStoreNeverDropsALiveRecord()
    {
        var store = new MemoryLimitStore(1);
        Assert.True(store.Swap("a", null, "1", null));
        Assert.Throws<InvalidOperationException>(() => store.Swap("b", null, "1", null));
        Assert.Equal("1", store.Read("a"));
    }
}
