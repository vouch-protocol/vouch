using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// The names every Vouch Protocol SDK shares. The list is
/// test-vectors/names/names.json. The earlier names keep working and give the
/// same answer.
/// </summary>
public class VouchNamesTests
{
    private static readonly JsonDocumentOptions VectorReading = new() { MaxDepth = 256 };

    private static JsonElement Shared(params string[] path)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            var file = Path.Combine(new[] { dir.FullName, "test-vectors" }.Concat(path).ToArray());
            if (File.Exists(file)) return Parse(File.ReadAllText(file));
            dir = dir.Parent;
        }
        throw new FileNotFoundException("test-vectors/" + string.Join("/", path));
    }

    private static JsonElement Parse(string json) => JsonDocument.Parse(json, VectorReading).RootElement.Clone();

    private static Type TypeNamed(string name)
        => typeof(Vouch).Assembly.GetType("VouchProtocol.Core." + name)
            ?? throw new Xunit.Sdk.XunitException("no public type " + name);

    private static IEnumerable<MethodInfo> Calls(string type, string name)
        => TypeNamed(type).GetMethods(BindingFlags.Public | BindingFlags.Static).Where(m => m.Name == name);

    // "VerifyWithKeys, VerifyWithRoots (positional)" to its names.
    private static IEnumerable<string> EarlierNames(string text)
    {
        int note = text.IndexOf(" (", StringComparison.Ordinal);
        if (note >= 0) text = text.Substring(0, note);
        return text.Split(',').Select(n => n.Trim()).Where(n => n.Length > 0);
    }

    [Fact]
    public void EveryNameInTheSharedListExists()
    {
        var doc = Shared("names", "names.json");
        var rows = doc.GetProperty("linked");
        Assert.True(rows.GetArrayLength() >= 19);
        int listed = 0;
        foreach (var row in rows.EnumerateArray())
        {
            if (!row.TryGetProperty("dotnet", out var entries)) continue;
            foreach (var entry in entries.EnumerateArray())
            {
                string name = entry.GetProperty("name").GetString()!;
                string kind = entry.GetProperty("kind").GetString()!;
                string? of = entry.TryGetProperty("of", out var owner) ? owner.GetString() : null;
                switch (kind)
                {
                    case "type":
                        Assert.True(TypeNamed(name).IsPublic, name);
                        break;
                    case "call":
                        Assert.True(Calls(of!, name).Any(), $"{of}.{name}");
                        break;
                    case "option":
                        PropertyInfo? option = TypeNamed(of!).GetProperty(name, BindingFlags.Public | BindingFlags.Instance);
                        Assert.True(option is { CanRead: true, CanWrite: true }, $"{of}.{name}");
                        break;
                    default:
                        Assert.Fail($"names.json has a kind this test does not know: {kind}");
                        break;
                }
                if (entry.TryGetProperty("old", out var old))
                {
                    foreach (string earlier in EarlierNames(old.GetString()!))
                    {
                        Assert.True(Calls(of!, earlier).Any(), $"the earlier name {of}.{earlier} still exists");
                    }
                }
                listed++;
            }
        }
        Assert.True(listed >= 16, $"only {listed} .NET names were listed");

        // The shared shape: VerifyWithKeys(credential, options).
        Assert.Contains(Calls("Vouch", "VerifyWithKeys"), m =>
            m.GetParameters().Select(p => p.ParameterType).SequenceEqual(new[] { typeof(string), typeof(VerifyOptions) }));
        // The earlier positional form is still there, with its order unchanged.
        Assert.Contains(Calls("Vouch", "VerifyWithKeys"), m =>
            m.GetParameters().Select(p => p.Name).SequenceEqual(new[]
            {
                "credentialJson", "ed25519PublicB64", "mldsaPublicB64", "nowIso", "rootsJson", "requirePostQuantum",
                "clockSkewSeconds", "slhdsaPublicB64",
            }));
        Assert.Contains(Calls("VouchFleet", "VerifyDelegatedChain"), m =>
            m.GetParameters().Select(p => p.ParameterType)
                .SequenceEqual(new[] { typeof(IReadOnlyList<string>), typeof(VerifyDelegatedChainOptions) }));

        // The two spellings are on different overloads: a call that takes the
        // options takes nothing else beside the credential.
        foreach (MethodInfo m in Calls("Vouch", "VerifyWithKeys").Concat(Calls("VouchFleet", "VerifyDelegatedChain")))
        {
            var types = m.GetParameters().Select(p => p.ParameterType).ToList();
            if (types.Contains(typeof(VerifyOptions)) || types.Contains(typeof(VerifyDelegatedChainOptions)))
            {
                Assert.Equal(2, types.Count);
            }
            // Left out on purpose: no positional call takes a TrustedRoot.
            Assert.DoesNotContain(typeof(TrustedRoot), types);
            Assert.DoesNotContain(typeof(TrustedRoot?), types);
        }
        Assert.Contains(doc.GetProperty("notAdded").GetProperty("dotnet").EnumerateArray(),
            n => n.GetProperty("name").GetString()!.Contains("positional TrustedRoot"));
    }

    [Fact]
    public void OptionDefaultsAreTheSharedOnes()
    {
        var row = Shared("names", "names.json").GetProperty("linked").EnumerateArray()
            .Single(r => r.GetProperty("shared").GetString() == "verifyWithKeys");
        var defaults = row.GetProperty("options").EnumerateArray()
            .ToDictionary(o => o.GetProperty("name").GetString()!, o => o.GetProperty("default").GetString()!);
        Assert.Equal(7, defaults.Count);
        var fresh = new VerifyOptions();
        Assert.Equal("required", defaults["publicKeyB64"]);
        Assert.Null(fresh.PublicKeyB64);
        Assert.Equal("none", defaults["mldsa44PublicKeyB64"]);
        Assert.Null(fresh.Mldsa44PublicKeyB64);
        Assert.Equal("none", defaults["slhdsa128PublicKeyB64"]);
        Assert.Null(fresh.Slhdsa128PublicKeyB64);
        Assert.Equal("the current time", defaults["now"]);
        Assert.Null(fresh.Now);
        Assert.Equal(defaults["clockSkewSeconds"], fresh.ClockSkewSeconds.ToString());
        Assert.Equal("nobody", defaults["trustedRoot"]);
        Assert.Null(fresh.TrustedRoot);
        Assert.Equal(defaults["requirePostQuantum"], fresh.RequirePostQuantum ? "true" : "false");

        var fleet = new VerifyDelegatedChainOptions();
        Assert.Null(fleet.TrustedRoot);
        Assert.Equal(30, fleet.ClockSkewSeconds);
        Assert.True(fleet.CheckStatus);
    }

    private sealed record ChainCase(string Name, string Credential, string Key, string Now, List<string> Roots, bool Expected);

    private static List<ChainCase> ChainCases(string file = "flat.json")
    {
        var cases = new List<ChainCase>();
        foreach (var c in Shared("delegation-chain", file).GetProperty("cases").EnumerateArray())
        {
            string credential = c.GetProperty("credential").GetRawText();
            string? key = VouchAgent.PublicKeyForIssuer(c.GetProperty("credential").GetProperty("issuer").GetString());
            Assert.NotNull(key);
            cases.Add(new ChainCase(
                c.GetProperty("name").GetString()!, credential, key!, c.GetProperty("now").GetString()!,
                c.GetProperty("trustedRoots").EnumerateArray().Select(r => r.GetString()!).ToList(),
                c.GetProperty("expected").ValueKind == JsonValueKind.Null));
        }
        return cases;
    }

    private static ChainCase AcceptedChain() => ChainCases().First(c => c.Expected && c.Roots.Count == 1);

    private static bool Flag(string answer, string name) => Parse(answer).GetProperty(name).GetBoolean();

    // What a check answered: its JSON, or the refusal the core threw.
    private static string Answer(Func<string> call)
    {
        try
        {
            return call();
        }
        catch (VouchException refused)
        {
            return "refused: " + refused.Message;
        }
    }

    [Fact]
    public void OptionsFormGivesTheSameAnswerAsEachEarlierCall()
    {
        var cases = ChainCases();
        var wider = ChainCases("vector.json");
        Assert.True(cases.Count >= 30 && wider.Count >= 70);
        cases.AddRange(wider);
        int good = 0, bad = 0, single = 0;
        foreach (ChainCase c in cases)
        {
            string rootsJson = JsonSerializer.Serialize(c.Roots);
            string withRoots = Answer(() => Vouch.VerifyWithRoots(c.Credential, c.Key, c.Now, rootsJson));
            Assert.Equal(withRoots, Answer(() => Vouch.VerifyWithKeys(c.Credential, c.Key, null, c.Now, rootsJson)));

            // A list of DIDs, in each form a caller may hold one.
            Assert.Equal(withRoots, Answer(() => Vouch.VerifyWithKeys(c.Credential,
                new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = c.Roots })));
            Assert.Equal(withRoots, Answer(() => Vouch.VerifyWithKeys(c.Credential,
                new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = c.Roots.ToArray() })));
            Assert.Equal(withRoots, Answer(() => Vouch.VerifyWithKeys(c.Credential,
                new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = TrustedRoot.Of(new HashSet<string>(c.Roots)) })));

            // One DID is a list of one.
            if (c.Roots.Count == 1)
            {
                Assert.Equal(withRoots, Answer(() => Vouch.VerifyWithKeys(c.Credential,
                    new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = c.Roots[0] })));
                single++;
            }

            // A map from DID to key gives the answer of VerifyWithRootKeys. A
            // root that is not a did:key has no key in these vectors.
            if (c.Roots.All(r => VouchAgent.PublicKeyForIssuer(r) is not null))
            {
                var keys = c.Roots.ToDictionary(r => r, r => VouchAgent.PublicKeyForIssuer(r)!);
                string withRootKeys = Answer(() => Vouch.VerifyWithRootKeys(c.Credential, c.Key, c.Now, keys));
                Assert.Equal(withRootKeys, Answer(() => Vouch.VerifyWithKeys(c.Credential,
                    new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = keys })));
                Assert.Equal(withRootKeys, Answer(() => Vouch.VerifyWithKeys(c.Credential,
                    new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = TrustedRoot.WithKeys(keys) })));
            }

            // A case the core refuses outright has no JSON answer.
            bool valid = !withRoots.StartsWith("refused: ", StringComparison.Ordinal) && Flag(withRoots, "valid");
            Assert.True(valid == c.Expected, c.Name);
            if (c.Expected) good++; else bad++;
        }
        Assert.True(good >= 10 && bad >= 60, $"{good} accepted and {bad} refused");
        Assert.True(single >= 5);
    }

    [Fact]
    public void AnEmptyListTrustsNobody()
    {
        ChainCase c = AcceptedChain();
        VerifyOptions With(TrustedRoot? root) => new() { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = root };

        Assert.True(Flag(Vouch.VerifyWithKeys(c.Credential, With(c.Roots[0])), "valid"));
        string refused = Vouch.VerifyWithRoots(c.Credential, c.Key, c.Now, "[]");
        Assert.Equal("untrusted_principal", Parse(refused).GetProperty("chainReason").GetString());
        Assert.False(Flag(refused, "valid"));

        Assert.Equal(refused, Vouch.VerifyWithKeys(c.Credential, With(Array.Empty<string>())));
        Assert.Equal(refused, Vouch.VerifyWithKeys(c.Credential, With(new List<string>())));
        Assert.Equal(refused, Vouch.VerifyWithKeys(c.Credential, With(null)));
        Assert.Equal(refused, Vouch.VerifyWithKeys(c.Credential, With(default(TrustedRoot))));
        Assert.Equal(refused, Vouch.VerifyWithKeys(c.Credential, With((string?)null)));
        Assert.Equal(refused, Vouch.VerifyWithKeys(c.Credential, With((string[]?)null)));
        Assert.Equal(refused, Vouch.VerifyWithKeys(c.Credential, With(TrustedRoot.Of(null))));
        Assert.Equal(refused, Vouch.VerifyWithKeys(c.Credential, With("did:web:someone-else.example")));
        Assert.False(Flag(Vouch.VerifyWithKeys(c.Credential, With(new Dictionary<string, string>())), "valid"));
        Assert.False(Flag(Vouch.VerifyWithKeys(c.Credential, With((Dictionary<string, string>?)null)), "valid"));
        Assert.False(Flag(Vouch.VerifyWithKeys(c.Credential, With(TrustedRoot.WithKeys(null))), "valid"));
        // A list that holds something that is not a DID is refused by the core.
        Assert.Throws<VouchException>(() => Vouch.VerifyWithKeys(c.Credential, With(new string[] { null! })));
        // Text that is not a DID is answered as the earlier call answers it,
        // and never accepted.
        foreach (string odd in new[] { "", " ", "not a did", "did:web:", "example.com" })
        {
            string earlier = Answer(() => Vouch.VerifyWithRoots(c.Credential, c.Key, c.Now, JsonSerializer.Serialize(new[] { odd })));
            Assert.Equal(earlier, Answer(() => Vouch.VerifyWithKeys(c.Credential, With(odd))));
            Assert.DoesNotContain("\"valid\":true", earlier);
        }
    }

    [Fact]
    public void ATrustedRootIsCopiedWhenItIsSet()
    {
        ChainCase c = AcceptedChain();
        var roots = new List<string> { c.Roots[0] };
        var options = new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = roots };
        roots.Clear();
        roots.Add("did:web:someone-else.example");
        Assert.True(Flag(Vouch.VerifyWithKeys(c.Credential, options), "valid"));
    }

    [Fact]
    public void AMapOfKeysCannotBeMixedWithAPostQuantumOption()
    {
        ChainCase c = AcceptedChain();
        var keys = c.Roots.ToDictionary(r => r, r => VouchAgent.PublicKeyForIssuer(r)!);
        Assert.True(Flag(Vouch.VerifyWithKeys(c.Credential,
            new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = keys }), "valid"));

        var mixes = new[]
        {
            new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = keys, RequirePostQuantum = true },
            new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = keys, Mldsa44PublicKeyB64 = "AAAA" },
            new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = keys, Slhdsa128PublicKeyB64 = "AAAA" },
            new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = new Dictionary<string, string>(), RequirePostQuantum = true },
        };
        foreach (VerifyOptions mix in mixes)
        {
            var refused = Assert.Throws<ArgumentException>(() => Vouch.VerifyWithKeys(c.Credential, mix));
            Assert.Contains("VerifyCredentialRequest", refused.Message);
            Assert.Contains("grantKeys", refused.Message);
        }
    }

    [Fact]
    public void TheIssuerKeyIsRequiredAndChecked()
    {
        ChainCase c = AcceptedChain();
        Assert.Throws<ArgumentNullException>(() => Vouch.VerifyWithKeys(c.Credential, (VerifyOptions)null!));
        foreach (string? missing in new[] { null, "" })
        {
            var refused = Assert.Throws<ArgumentException>(() => Vouch.VerifyWithKeys(c.Credential,
                new VerifyOptions { PublicKeyB64 = missing, Now = c.Now, TrustedRoot = c.Roots }));
            Assert.Contains("PublicKeyB64 is required", refused.Message);
        }

        using var other = JsonDocument.Parse(Vouch.GenerateEd25519());
        string otherKey = other.RootElement.GetProperty("public_b64").GetString()!;
        Assert.False(Flag(Vouch.VerifyWithKeys(c.Credential,
            new VerifyOptions { PublicKeyB64 = otherKey, Now = c.Now, TrustedRoot = c.Roots }), "proofValid"));
        string changed = c.Credential.Replace("calendar", "calendaR");
        Assert.NotEqual(c.Credential, changed);
        Assert.False(Flag(Vouch.VerifyWithKeys(changed,
            new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = c.Roots }), "proofValid"));
        Assert.Throws<VouchException>(() => Vouch.VerifyWithKeys("not json",
            new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now }));
        Assert.Throws<VouchException>(() => Vouch.VerifyWithKeys(c.Credential,
            new VerifyOptions { PublicKeyB64 = "not base64!", Now = c.Now }));
    }

    [Fact]
    public void TheClockDefaultsToNowAndThirtySeconds()
    {
        ChainCase c = AcceptedChain();
        var options = new VerifyOptions { PublicKeyB64 = c.Key, Now = c.Now, TrustedRoot = c.Roots };
        string answer = Vouch.VerifyWithKeys(c.Credential, options);
        options.ClockSkewSeconds = 30;
        Assert.Equal(answer, Vouch.VerifyWithKeys(c.Credential, options));
        options.ClockSkewSeconds = 121;
        Assert.Throws<VouchException>(() => Vouch.VerifyWithKeys(c.Credential, options));
        options.ClockSkewSeconds = 30;
        options.Now = "2126-01-01T00:00:00Z";
        Assert.False(Flag(Vouch.VerifyWithKeys(c.Credential, options), "timeValid"));

        // With no time given, the check runs at the current time.
        VouchAgent agent = VouchAgent.Create();
        string fresh = agent.Sign("read", "t", "https://x/y");
        Assert.True(Flag(Vouch.VerifyWithKeys(fresh, new VerifyOptions { PublicKeyB64 = agent.PublicKeyB64 }), "valid"));
        string old = agent.Sign("read", "t", "https://x/y", -600);
        Assert.False(Flag(Vouch.VerifyWithKeys(old, new VerifyOptions { PublicKeyB64 = agent.PublicKeyB64 }), "timeValid"));
    }

    private static List<string> SuitesOf(string credentialJson)
    {
        JsonElement proof = Parse(credentialJson).GetProperty("proof");
        IEnumerable<JsonElement> proofs = proof.ValueKind == JsonValueKind.Array ? proof.EnumerateArray() : new[] { proof };
        return proofs.Select(p => p.GetProperty("cryptosuite").GetString()!).ToList();
    }

    [Fact]
    public void TheThreeSignaturesAreCheckedByName()
    {
        var all = Shared("proof-set", "all-suites.json");
        var hybrid = Shared("hybrid-eddsa-mldsa44", "vector.json");
        var slh = Shared("slhdsa128-jcs-2024", "vector.json");
        string credential = all.GetProperty("credential").GetRawText();
        string now = all.GetProperty("now").GetString()!;
        string ed = hybrid.GetProperty("ed25519").GetProperty("public_key_b64").GetString()!;
        string ml = hybrid.GetProperty("mldsa44").GetProperty("public_key_b64").GetString()!;
        string slhKey = slh.GetProperty("keys").GetProperty("publicKey_b64").GetString()!;
        string slhOther = slh.GetProperty("otherKeys").GetProperty("publicKey_b64").GetString()!;
        Assert.Equal(new[] { "eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024" }, SuitesOf(credential));

        VerifyOptions Keys(string? mldsa, string? slhdsa, bool requirePq = false) => new()
        {
            PublicKeyB64 = ed, Mldsa44PublicKeyB64 = mldsa, Slhdsa128PublicKeyB64 = slhdsa, Now = now,
            RequirePostQuantum = requirePq,
        };

        // Ed25519, ML-DSA-44 and SLH-DSA: every signature present needs its key.
        string three = Vouch.VerifyWithKeys(credential, Keys(ml, slhKey));
        Assert.True(Flag(three, "valid"));
        Assert.Equal(Vouch.VerifyWithKeys(credential, ed, ml, now, slhdsaPublicB64: slhKey), three);
        Assert.True(Flag(Vouch.VerifyWithKeys(credential, Keys(ml, slhKey, requirePq: true)), "valid"));
        Assert.False(Flag(Vouch.VerifyWithKeys(credential, Keys(ml, null)), "proofValid"));
        Assert.Equal(Vouch.VerifyWithKeys(credential, ed, ml, now), Vouch.VerifyWithKeys(credential, Keys(ml, null)));
        Assert.False(Flag(Vouch.VerifyWithKeys(credential, Keys(null, slhKey)), "proofValid"));
        Assert.False(Flag(Vouch.VerifyWithKeys(credential, Keys(null, null)), "proofValid"));
        Assert.False(Flag(Vouch.VerifyWithKeys(credential, Keys(ml, slhOther)), "proofValid"));
        Assert.Throws<VouchException>(() => Vouch.VerifyWithKeys(credential, Keys(ml, ed + "AA")));

        // One signature (Ed25519): a post-quantum key given, or RequirePostQuantum,
        // asks for a signature it does not have.
        using var pair = JsonDocument.Parse(Vouch.GenerateEd25519());
        string seed = pair.RootElement.GetProperty("seed_b64").GetString()!;
        string pub = pair.RootElement.GetProperty("public_b64").GetString()!;
        string unsigned = VouchCredentials.Build("did:web:names.example", "read", "t", "https://x/y", null,
            "2026-12-01T10:00:00Z", "2026-12-01T10:05:00Z", "urn:uuid:1");
        string one = Vouch.AttachProof(unsigned, seed, "did:web:names.example#key-1", "2026-12-01T10:00:00Z");
        Assert.Equal(new[] { "eddsa-jcs-2022" }, SuitesOf(one));
        VerifyOptions One() => new() { PublicKeyB64 = pub, Now = "2026-12-01T10:01:00Z" };
        Assert.True(Flag(Vouch.VerifyWithKeys(one, One()), "valid"));
        VerifyOptions needsPq = One();
        needsPq.RequirePostQuantum = true;
        Assert.False(Flag(Vouch.VerifyWithKeys(one, needsPq), "proofValid"));
        VerifyOptions needsMl = One();
        needsMl.Mldsa44PublicKeyB64 = ml;
        Assert.False(Flag(Vouch.VerifyWithKeys(one, needsMl), "proofValid"));
        VerifyOptions needsSlh = One();
        needsSlh.Slhdsa128PublicKeyB64 = slhKey;
        Assert.False(Flag(Vouch.VerifyWithKeys(one, needsSlh), "proofValid"));
    }

    [Fact]
    public void AttachProofIsSignUnderTheSharedName()
    {
        using var pair = JsonDocument.Parse(Vouch.GenerateEd25519());
        string seed = pair.RootElement.GetProperty("seed_b64").GetString()!;
        string pub = pair.RootElement.GetProperty("public_b64").GetString()!;
        const string vm = "did:web:names.example#key-1";
        const string created = "2026-12-01T10:00:00Z";
        string unsigned = VouchCredentials.Build("did:web:names.example", "read", "t", "https://x/y", null,
            created, "2026-12-01T10:05:00Z", "urn:uuid:1");

        // One signature, Ed25519, and the same bytes as the earlier name gives.
        string attached = Vouch.AttachProof(unsigned, seed, vm, created);
        Assert.Equal(Vouch.Sign(unsigned, seed, vm, created), attached);
        Assert.Equal(new[] { "eddsa-jcs-2022" }, SuitesOf(attached));
        Assert.Equal(Parse(Vouch.BuildProof(unsigned, seed, vm, created)).GetProperty("proofValue").GetString(),
            Parse(attached).GetProperty("proof").GetProperty("proofValue").GetString());
        Assert.True(Vouch.VerifyProof(attached, pub));

        // A proof that was already there is replaced, on one signature and on a set.
        using var second = JsonDocument.Parse(Vouch.GenerateEd25519());
        string again = Vouch.AttachProof(attached, second.RootElement.GetProperty("seed_b64").GetString()!, vm, created);
        Assert.Equal(new[] { "eddsa-jcs-2022" }, SuitesOf(again));
        Assert.True(Vouch.VerifyProof(again, second.RootElement.GetProperty("public_b64").GetString()!));
        Assert.False(Vouch.VerifyProof(again, pub));
        string set = Shared("proof-set", "all-suites.json").GetProperty("credential").GetRawText();
        Assert.Equal(3, SuitesOf(set).Count);
        Assert.Equal(new[] { "eddsa-jcs-2022" }, SuitesOf(Vouch.AttachProof(set, seed, "did:web:pq.example#key-1", created)));

        // The same refusals under both names.
        Assert.Throws<VouchException>(() => Vouch.AttachProof(unsigned, "AAAA", vm, created));
        Assert.Throws<VouchException>(() => Vouch.Sign(unsigned, "AAAA", vm, created));
        Assert.Throws<VouchException>(() => Vouch.AttachProof("not json", seed, vm, created));
        Assert.Throws<VouchException>(() => Vouch.Sign("not json", seed, vm, created));
    }

    [Fact]
    public void GenerateSlhdsa128IsSlhdsa128GenerateUnderTheSharedName()
    {
        var made = Parse(Vouch.GenerateSlhdsa128());
        var earlier = Parse(Vouch.Slhdsa128Generate());
        foreach (JsonElement keys in new[] { made, earlier })
        {
            Assert.Equal(32, Convert.FromBase64String(keys.GetProperty("publicKey").GetString()!).Length);
            Assert.Equal(64, Convert.FromBase64String(keys.GetProperty("secretKey").GetString()!).Length);
            Assert.StartsWith("u", keys.GetProperty("publicKeyMultibase").GetString());
        }
        Assert.Equal(
            made.EnumerateObject().Select(p => p.Name).OrderBy(n => n),
            earlier.EnumerateObject().Select(p => p.Name).OrderBy(n => n));
        string message = Convert.ToBase64String(new byte[] { 1, 2, 3 });
        string signature = Vouch.Slhdsa128Sign(made.GetProperty("secretKey").GetString()!, message);
        Assert.True(Vouch.Slhdsa128Verify(made.GetProperty("publicKey").GetString()!, message, signature));
        Assert.False(Vouch.Slhdsa128Verify(earlier.GetProperty("publicKey").GetString()!, message, signature));
    }

    private static string Outcome(VouchFleet.ChainResult r) => $"{r.Ok}|{r.Reason}|{r.Code}|{r.RootDid}|{r.Leaf?.Id}";

    [Fact]
    public void TheFleetOptionsGiveTheSameAnswerAsThePositionalCall()
    {
        var fleet = Shared("delegation-chain", "flat.json").GetProperty("fleet");
        Assert.True(fleet.GetArrayLength() >= 12);
        int good = 0, bad = 0;
        foreach (var c in fleet.EnumerateArray())
        {
            string name = c.GetProperty("name").GetString()!;
            var credentials = c.GetProperty("credentials").EnumerateArray().Select(x => x.GetRawText()).ToList();
            var keys = c.GetProperty("trustedRoots").EnumerateObject()
                .ToDictionary(r => r.Name, r => VouchAgent.PublicKeyForIssuer(r.Name)!);
            IReadOnlyDictionary<string, string> held = keys;

            VouchFleet.ChainResult positional = VouchFleet.VerifyDelegatedChain(credentials, keys);
            Assert.True(positional.Ok == (c.GetProperty("expected").ValueKind == JsonValueKind.Null), name);
            if (positional.Ok) good++; else bad++;

            // The map, as a Dictionary and as any read-only map.
            Assert.Equal(Outcome(positional), Outcome(VouchFleet.VerifyDelegatedChain(credentials,
                new VerifyDelegatedChainOptions { TrustedRoot = keys })));
            Assert.Equal(Outcome(positional), Outcome(VouchFleet.VerifyDelegatedChain(credentials,
                new VerifyDelegatedChainOptions { TrustedRoot = TrustedRoot.WithKeys(held) })));
            // did:key roots carry their keys, so their DIDs are enough.
            Assert.Equal(Outcome(positional), Outcome(VouchFleet.VerifyDelegatedChain(credentials,
                new VerifyDelegatedChainOptions { TrustedRoot = keys.Keys.ToList() })));
            if (keys.Count == 1)
            {
                Assert.Equal(Outcome(positional), Outcome(VouchFleet.VerifyDelegatedChain(credentials,
                    new VerifyDelegatedChainOptions { TrustedRoot = keys.Keys.Single() })));
            }

            // Every other option is passed on as the positional call takes it.
            VouchFleet.RevocationCheck all = _ => true;
            Assert.Equal(
                Outcome(VouchFleet.VerifyDelegatedChain(credentials, keys, all, 0, "write", "t", "r", checkStatus: false)),
                Outcome(VouchFleet.VerifyDelegatedChain(credentials, new VerifyDelegatedChainOptions
                {
                    TrustedRoot = keys, Revoked = all, ClockSkewSeconds = 0, RequireAction = "write",
                    RequireTarget = "t", RequireResource = "r", CheckStatus = false,
                })));
            Assert.Equal(
                Outcome(VouchFleet.VerifyDelegatedChain(credentials, keys, requireAction: "write")),
                Outcome(VouchFleet.VerifyDelegatedChain(credentials,
                    new VerifyDelegatedChainOptions { TrustedRoot = keys, RequireAction = "write" })));
            Assert.Equal(
                Outcome(VouchFleet.VerifyDelegatedChain(credentials, keys, null, 30, null, null, null, true, "{}")),
                Outcome(VouchFleet.VerifyDelegatedChain(credentials,
                    new VerifyDelegatedChainOptions { TrustedRoot = keys, StatusListsJson = "{}" })));
        }
        Assert.True(good >= 3 && bad >= 5, $"{good} accepted and {bad} refused");
    }

    [Fact]
    public void TheFleetCheckTrustsNobodyUnlessTold()
    {
        var c = Shared("delegation-chain", "flat.json").GetProperty("fleet").EnumerateArray()
            .First(x => x.GetProperty("name").GetString() == "fleet_valid");
        var credentials = c.GetProperty("credentials").EnumerateArray().Select(x => x.GetRawText()).ToList();
        string root = c.GetProperty("trustedRoots").EnumerateObject().Single().Name;

        Assert.True(VouchFleet.VerifyDelegatedChain(credentials, new VerifyDelegatedChainOptions { TrustedRoot = root }).Ok);
        string nobody = Outcome(VouchFleet.VerifyDelegatedChain(credentials, new Dictionary<string, string>()));
        Assert.StartsWith("False|", nobody);
        foreach (TrustedRoot? none in new TrustedRoot?[]
        {
            null, default(TrustedRoot), Array.Empty<string>(), new List<string>(), new Dictionary<string, string>(), (string?)null,
        })
        {
            Assert.Equal(nobody, Outcome(VouchFleet.VerifyDelegatedChain(credentials,
                new VerifyDelegatedChainOptions { TrustedRoot = none })));
        }
        Assert.Throws<ArgumentNullException>(() =>
            VouchFleet.VerifyDelegatedChain(credentials, (VerifyDelegatedChainOptions)null!));

        // Another root is not trusted, with its key or without.
        VouchAgent stranger = VouchAgent.Create();
        Assert.False(VouchFleet.VerifyDelegatedChain(credentials,
            new VerifyDelegatedChainOptions { TrustedRoot = stranger.Did }).Ok);
        Assert.False(VouchFleet.VerifyDelegatedChain(credentials, new VerifyDelegatedChainOptions
        {
            TrustedRoot = new Dictionary<string, string> { [stranger.Did] = stranger.PublicKeyB64 },
        }).Ok);
        // The right DID under another key is refused.
        Assert.False(VouchFleet.VerifyDelegatedChain(credentials, new VerifyDelegatedChainOptions
        {
            TrustedRoot = new Dictionary<string, string> { [root] = stranger.PublicKeyB64 },
        }).Ok);

        // A DID that does not carry its key needs the key: nothing is fetched.
        foreach (TrustedRoot needsKey in new TrustedRoot[]
        {
            "did:web:yourcompany.com", new[] { root, "did:web:yourcompany.com" }, "yourcompany.com", "did:key:zNotAKey", "",
            new string[] { null! }, "did:key:", "DID:KEY:" + root.Substring("did:key:".Length), " " + root, root + " ",
            new[] { root, "" },
            // Keys of small order: all zero, and 01 00..00.
            "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP",
            new[] { root, "did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj" },
        })
        {
            VouchFleet.ChainResult refused = VouchFleet.VerifyDelegatedChain(credentials,
                new VerifyDelegatedChainOptions { TrustedRoot = needsKey });
            Assert.False(refused.Ok);
            // The same text in every SDK.
            Assert.Equal(
                "a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold",
                refused.Reason);
            Assert.Null(refused.Leaf);
        }
        // The roots are read before the chain, so an empty chain gets the same answer.
        Assert.Equal(
            "a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold",
            VouchFleet.VerifyDelegatedChain(new List<string>(),
            new VerifyDelegatedChainOptions { TrustedRoot = "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP" }).Reason);
    }
}
