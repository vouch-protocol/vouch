using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Races, odd stores, odd answers and text that is not plain ASCII, for every limit.</summary>
public class LimitHardeningTests
{
    private readonly AgentIdentity _boss = AgentIdentity.Create();
    private readonly AgentIdentity _agent = AgentIdentity.Create();

    private string Budget(decimal daily, IReadOnlyDictionary<string, decimal>? perPayee = null)
        => Budgets.BuildBudgetCredential(_boss, new NewBudget(_agent.Did, "USD") { Daily = daily, PerCounterparty = perPayee });

    private BudgetVerifier Verifier(string credential, ILimitStore store)
        => new(credential, LimitShared.Key(_boss), _agent.Did, store, mldsaPublicKey: LimitShared.MldsaKey(_boss));

    private static Payment Usd(string amount, string? payee = null) => new(amount) { Currency = "USD", Counterparty = payee };

    // Spend until the budget says yes or says the day is full. A busy store is asked again.
    private static bool SpendOnce(BudgetVerifier verifier)
    {
        for (int tries = 0; tries < 1000; tries++)
        {
            BudgetVerdict verdict = verifier.CheckAndRecord(Usd("10"));
            if (verdict.Allowed) return true;
            if (verdict.Reasons.SequenceEqual(new[] { "over_daily" })) return false;
            Assert.Equal(new[] { "limit_store_busy" }, verdict.Reasons);
        }
        throw new TimeoutException("the store stayed busy");
    }

    private void ExactlyTheCap(Func<ILimitStore> storeForEachThread)
    {
        string credential = Budget(100);
        int yes = 0;
        Parallel.For(0, 32, new ParallelOptions { MaxDegreeOfParallelism = 16 }, _ =>
        {
            BudgetVerifier mine = Verifier(credential, storeForEachThread());
            while (SpendOnce(mine)) Interlocked.Increment(ref yes);
        });
        Assert.Equal(10, yes);
        Assert.Equal(new[] { "over_daily" }, Verifier(credential, storeForEachThread()).CheckAndRecord(Usd("0.01")).Reasons);
    }

    [Fact]
    public void ManyThreadsOnOneMemoryStoreSpendExactlyTheCap()
    {
        var store = new MemoryLimitStore();
        ExactlyTheCap(() => store);
    }

    [Fact]
    public void ManyThreadsOnOneFileSpendExactlyTheCap()
    {
        string file = Path.Combine(LimitShared.Folder(), "race.json");
        // Each thread opens the file on its own, as separate programs would.
        ExactlyTheCap(() => new FileLimitStore(file));
    }

    // Read, add one, swap; a false swap is tried again. The total is the count of true swaps.
    // A file store that waited too long for the folder's lock says so and changes nothing:
    // on a busy computer 16 threads can keep one waiting, so that is tried again too.
    private static void CountersAgree(Func<ILimitStore> storeForEachThread)
    {
        int written = 0;
        Parallel.For(0, 16, new ParallelOptions { MaxDegreeOfParallelism = 16 }, _ =>
        {
            ILimitStore store = storeForEachThread();
            for (int i = 0; i < 25; i++)
            {
                while (true)
                {
                    try
                    {
                        string? old = store.Read("counter");
                        string next = ((old is null ? 0 : int.Parse(old)) + 1).ToString();
                        if (store.Swap("counter", old, next, null))
                        {
                            Interlocked.Increment(ref written);
                            break;
                        }
                    }
                    catch (VouchException e) when (e.Message.Contains("locked. Nothing was changed", StringComparison.Ordinal))
                    {
                        // Busy: nothing was written, so the count is still right. Try again.
                    }
                }
            }
        });
        Assert.Equal(16 * 25, written);
        Assert.Equal((16 * 25).ToString(), storeForEachThread().Read("counter"));
    }

    [Fact]
    public void ASwapIsOneStepInMemoryAndInAFile()
    {
        var memory = new MemoryLimitStore();
        CountersAgree(() => memory);
        string file = Path.Combine(LimitShared.Folder(), "counter.json");
        CountersAgree(() => new FileLimitStore(file));
    }

    [Fact]
    public void ManyThreadsChangingOneStandingLoseNoChange()
    {
        var store = new MemoryLimitStore();
        var engine = new ReputationEngine(store);
        string did = AgentIdentity.Create().Did;
        int counted = 0;
        Parallel.For(0, 64, new ParallelOptions { MaxDegreeOfParallelism = 16 }, _ =>
        {
            try
            {
                engine.RecordSuccess(did);
                Interlocked.Increment(ref counted);
            }
            catch (LimitRefusedException e)
            {
                Assert.Equal(new[] { "limit_store_busy" }, e.Reasons);
            }
        });
        Assert.True(counted > 0);
        Assert.Equal(counted, engine.GetScore(did).TotalActions);
    }

    // A swap that says false 19 times and then writes: the twentieth false is busy.
    private sealed class FalseFirst : ILimitStore
    {
        private readonly MemoryLimitStore _inner = new();
        private int _falses;

        internal FalseFirst(int falses) => _falses = falses;

        public string? Read(string key) => _inner.Read(key);

        public bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil)
            => Interlocked.Decrement(ref _falses) < 0 && _inner.Swap(key, old, next, keepUntil);
    }

    private sealed class SwapThrows : ILimitStore
    {
        public string? Read(string key) => null;

        public bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil) => throw new IOException("disk gone");
    }

    // A store that gives back text a JSON writer cannot hold.
    private sealed class HalfCharacter : ILimitStore
    {
        public string? Read(string key) => "{\"x\":\"\ud800\"}";

        public bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil) => true;
    }

    // A store that says it wrote and never keeps anything.
    private sealed class Liar : ILimitStore
    {
        public string? Read(string key) => "not a record";

        public bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil) => true;
    }

    private static void Refused(Func<BudgetVerdict> ask)
    {
        BudgetVerdict? verdict = null;
        try
        {
            verdict = ask();
        }
        catch (Exception)
        {
            return;
        }
        Assert.False(verdict.Allowed);
        Assert.NotEmpty(verdict.Reasons);
    }

    [Fact]
    public void AStoreThatMisbehavesNeverAllows()
    {
        string credential = Budget(100);
        Assert.True(Verifier(credential, new FalseFirst(19)).CheckAndRecord(Usd("1")).Allowed);
        Assert.Equal(new[] { "limit_store_busy" }, Verifier(credential, new FalseFirst(20)).CheckAndRecord(Usd("1")).Reasons);
        Assert.Equal(new[] { "limit_store_unavailable" }, Verifier(credential, new SwapThrows()).CheckAndRecord(Usd("1")).Reasons);
        Refused(() => Verifier(credential, new HalfCharacter()).CheckAndRecord(Usd("1")));
        Refused(() => Verifier(credential, new Liar()).CheckAndRecord(Usd("1")));
        Assert.Throws<LimitRefusedException>(() => new ReputationEngine(new SwapThrows()).RecordSuccess(_agent.Did));
        Assert.Throws<LimitRefusedException>(() => new ReputationEngine(new LimitShared.Down()).GetScore(_agent.Did));
    }

    [Fact]
    public void OnlyAJsonTrueAllows()
    {
        foreach (string allowed in new[] { "\"true\"", "1", "\"yes\"", "null", "{}", "[true]" })
        {
            var answer = (JsonObject)JsonNode.Parse("{\"allowed\":" + allowed + ",\"reasons\":[]}")!;
            Assert.False(LimitRules.Allowed(answer));
            Assert.False(new BudgetVerdict(answer).Allowed);
            Assert.Throws<LimitRefusedException>(() => LimitRules.MustAllow(answer));
        }
        Assert.False(LimitRules.Allowed(new JsonObject { ["reasons"] = new JsonArray() }));
        Assert.True(LimitRules.Allowed((JsonObject)JsonNode.Parse("{\"allowed\":true,\"reasons\":[]}")!));
        // A refusal with no reasons cannot be read, so it is not a quiet yes either.
        Assert.ThrowsAny<Exception>(() => LimitRules.MustAllow((JsonObject)JsonNode.Parse("{\"allowed\":false}")!));
        Assert.ThrowsAny<Exception>(() => new BudgetVerdict((JsonObject)JsonNode.Parse("{\"allowed\":true,\"reasons\":\"none\"}")!));
    }

    [Fact]
    public void AWholeNumberFromTheCoreIsExact()
    {
        Assert.Equal(9007199254740993L, LimitRules.Whole(JsonNode.Parse("9007199254740993")));
        Assert.Equal(-3L, LimitRules.Whole(JsonNode.Parse("-3")));
        Assert.ThrowsAny<Exception>(() => LimitRules.Whole(JsonNode.Parse("1.5")));
        Assert.ThrowsAny<Exception>(() => LimitRules.Whole(JsonNode.Parse("\"7\"")));
        Assert.ThrowsAny<Exception>(() => LimitRules.Whole(JsonNode.Parse("1e400")));
    }

    [Fact]
    public void TextBeyondAsciiGoesBothWays()
    {
        const string payee = "Café-Zoë-𝄞-東京";
        string credential = Budget(100, new Dictionary<string, decimal> { [payee] = 5 });
        string file = Path.Combine(LimitShared.Folder(), "lîmits 𝄞.json");
        BudgetVerifier verifier = Verifier(credential, new FileLimitStore(file));
        Assert.True(verifier.CheckAndRecord(Usd("5", payee)).Allowed);
        Assert.Equal(new[] { "over_counterparty" }, verifier.CheckAndRecord(Usd("1", payee)).Reasons);
        // The same name in capitals is the same payee, so the cap holds; another spelling of it never gets a cap of its own.
        Assert.Equal(new[] { "over_counterparty" }, verifier.CheckAndRecord(Usd("1", "CAFÉ-ZOË-𝄞-東京")).Reasons);
        Assert.False(verifier.CheckAndRecord(Usd("1", "cafe\u0301-ZOE\u0308-𝄞-東京")).Allowed);
        Assert.True(verifier.CheckAndRecord(Usd("6", "someone-else")).Allowed);
        // Half a character pair is refused before it reaches the core.
        Assert.Throws<VouchException>(() => verifier.CheckAndRecord(Usd("1", "pay\ud800ee")));
    }

    [Fact]
    public void TheCoreHashesTheExactUtf8BytesItWasGiven()
    {
        static string Sha(string text)
            => "sha256:" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
        foreach (string text in new[] { "plain", "Café Zoë 𝄞 東京", "a\0b", "\0", "line\nbreak\u2028" })
            Assert.Equal(Sha(text), Governor.ContentHash(JsonValue.Create(text)!));
        // A zero character is carried inside the JSON text, so nothing is cut short.
        Assert.NotEqual(Governor.ContentHash(JsonValue.Create("a")!), Governor.ContentHash(JsonValue.Create("a\0b")!));
        Assert.Throws<VouchException>(() => Governor.ContentHash(JsonValue.Create("half \udc00")!));
    }

    [Fact]
    public void ManyErrorsFromTheCoreAreFreedOnce()
    {
        // A double free or a leak of the error text would show here as a crash or as growing memory.
        Parallel.For(0, 20_000, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
        {
            var e = Assert.Throws<VouchException>(() => LimitRules.Ask(new JsonObject { ["fn"] = "no.such.rule", ["n"] = i }));
            Assert.False(string.IsNullOrEmpty(e.Message));
        });
        Assert.True(Verifier(Budget(1), new MemoryLimitStore()).CheckAndRecord(Usd("1")).Allowed);
    }
}
