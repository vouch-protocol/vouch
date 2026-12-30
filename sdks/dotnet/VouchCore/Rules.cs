using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>One DID, or a list of them. A string, a string array and a list of strings each turn into one.</summary>
public readonly struct DidList
{
    private DidList(IReadOnlyList<string>? dids) => Dids = dids;

    /// <summary>The DIDs, or null when none were given at all.</summary>
    internal IReadOnlyList<string>? Dids { get; }

    /// <summary>One DID.</summary>
    public static implicit operator DidList(string? did) => new(did is null ? null : new[] { did });

    /// <summary>A list of DIDs. An empty one names nobody.</summary>
    public static implicit operator DidList(string[]? dids) => new((string[]?)dids?.Clone());

    /// <summary>A list of DIDs. An empty one names nobody.</summary>
    public static implicit operator DidList(List<string>? dids) => new(dids?.ToArray());
}

/// <summary>
/// A policy written in code. It is checked exactly as <c>vouch-policy.json</c> is,
/// with the same messages. Nothing is allowed by default, and a policy that trusts
/// nobody accepts nobody.
/// </summary>
/// <example>
/// <code>
/// var rules = new Rules(target: "crm", trustedRoot: boss.Did)
///     .Allow("read_customer", resource: "customers/**")
///     .Allow("send_email", resource: "mail/**", tier: "sensitive");
/// var gate = new Guard(rules);
/// </code>
/// </example>
public sealed class Rules
{
    private const string Source = "<rules>";
    private readonly string _document;
    private readonly CoreRules? _core;

    /// <summary>A policy with no rule yet, so it allows nothing. Add rules with <see cref="Allow"/>.</summary>
    /// <param name="target">The name callers sign for. A rule without a target of its own is for this one.</param>
    /// <param name="trustedRoot">Whose grants a caller may act under: one DID or a list.</param>
    /// <param name="issuers">Who may call on their own, without a grant: one DID or a list.</param>
    /// <param name="sections">Any other part of a policy file, as the file writes it, such as <c>credential</c> or <c>checks</c>.</param>
    /// <exception cref="PolicyException">What is given is not part of a usable policy.</exception>
    /// <exception cref="ArgumentException">Something is given twice, or a rule is given here.</exception>
    public Rules(string? target = null, DidList trustedRoot = default, DidList issuers = default, JsonObject? sections = null)
        : this(Document(target, trustedRoot, issuers, sections), null)
    {
    }

    internal Rules(string document, CoreRules? core)
    {
        _document = document;
        _core = core;
        Read(environment: false);
    }

    private static string Document(string? target, DidList trustedRoot, DidList issuers, JsonObject? sections)
    {
        JsonObject document = sections?.DeepClone().AsObject() ?? new JsonObject();
        if (document.ContainsKey("rules")) throw new ArgumentException("add rules with Allow(...), one at a time", nameof(sections));
        if (!document.ContainsKey("version")) document["version"] = 1;
        if (target is not null && !document.TryAdd("target", target))
            throw new ArgumentException("the target is given twice: as target and in sections", nameof(sections));
        foreach ((string name, IReadOnlyList<string>? dids) in new[] { ("roots", trustedRoot.Dids), ("issuers", issuers.Dids) })
        {
            if (dids is null) continue;
            var list = new JsonArray();
            foreach (string did in dids) list.Add(did);
            if (!document.ContainsKey("trust")) document["trust"] = new JsonObject();
            if (document["trust"] is not JsonObject trust) throw new ArgumentException("trust is an object", nameof(sections));
            if (!trust.TryAdd(name, list)) throw new ArgumentException($"trust.{name} is given twice", nameof(sections));
        }
        document["rules"] = new JsonArray();
        return document.ToJsonString();
    }

    /// <summary>A new policy that also allows <paramref name="action"/> on <paramref name="resource"/>. The one you call it on does not change.</summary>
    /// <param name="action">The tool or action, or "*" for any.</param>
    /// <param name="resource">What it may act on: a pattern such as "reports/**" (any depth) or "reports/*" (one level).</param>
    /// <param name="target">The target, when it is not the one these rules have.</param>
    /// <param name="did">Whose calls the rule is for. "*" is every caller the policy trusts.</param>
    /// <param name="tier">"routine", "sensitive" or "critical".</param>
    /// <param name="id">A name for the rule, shown in each decision it makes.</param>
    /// <param name="except">Patterns for the part of the resource that the rule leaves out.</param>
    /// <exception cref="PolicyException">The policy file would not take this rule.</exception>
    public Rules Allow(string action, string resource, string? target = null, string did = "*", string? tier = null, string? id = null, IEnumerable<string>? except = null)
    {
        CoreRules core = _core ?? GuardNative.PolicyRules;
        JsonElement answer = GuardNative.Parse(core(GuardNative.Request("allow", w =>
        {
            w.WriteJson("document", _document);
            w.WriteText("did", did);
            w.WriteStartObject("entry");
            w.WriteText("action", action);
            w.WriteText("resource", resource);
            if (target is not null) w.WriteText("target", target);
            if (tier is not null) w.WriteText("tier", tier);
            if (id is not null) w.WriteText("id", id);
            if (except is not null) w.WriteTexts("except", except);
            w.WriteEndObject();
        })));
        if (answer.TryGetProperty("errors", out _))
        {
            List<string> errors = answer.Errors();
            if (errors.Count > 0) throw new PolicyException(errors);
        }
        return new Rules(answer.GetProperty("document").GetRawText(), _core);
    }

    /// <summary>
    /// A new policy that pins <paramref name="did"/>'s keys: its Ed25519
    /// Multikey ("z...") and its ML-DSA Multikey ("u...") for its post-quantum
    /// proof. A did:key names only its Ed25519 key, so pin its ML-DSA key here:
    /// without it, its post-quantum credentials and grants are refused. Once
    /// pinned, its ML-DSA proof is always required. Written to the policy's
    /// <c>trust.keys</c>.
    /// </summary>
    /// <exception cref="PolicyException">The keys of this DID are pinned already, or the policy would not take them.</exception>
    public Rules TrustKey(string did, string ed25519, string? mldsa = null)
    {
        JsonObject document = JsonNode.Parse(_document)!.AsObject();
        if (document["trust"] is not JsonObject trust) document["trust"] = trust = new JsonObject();
        if (trust["keys"] is not JsonObject keys) trust["keys"] = keys = new JsonObject();
        if (keys.ContainsKey(did)) throw new PolicyException($"the keys of {did} are pinned twice: pin them once");
        var pin = new JsonObject { ["ed25519"] = ed25519 };
        if (mldsa is not null) pin["mldsa"] = mldsa;
        keys[did] = pin;
        return new Rules(document.ToJsonString(), _core);
    }

    /// <summary>The same for an identity you hold: its DID, its Ed25519 key, and its ML-DSA key when it has one.</summary>
    /// <exception cref="PolicyException">The keys of this DID are pinned already.</exception>
    public Rules TrustKey(AgentIdentity identity)
    {
        if (identity is null) throw new ArgumentNullException(nameof(identity));
        string standard = identity.PublicKeyB64.Replace('-', '+').Replace('_', '/');
        byte[] ed25519 = Convert.FromBase64String(standard.PadRight(standard.Length + (4 - standard.Length % 4) % 4, '='));
        string? mldsa = identity.MldsaPublicKeyB64 is string key ? Multikey.EncodeMldsaPublic(Convert.FromBase64String(key)) : null;
        return TrustKey(identity.Did, Multikey.EncodeEd25519Public(ed25519), mldsa);
    }

    /// <summary>The policy these rules are.</summary>
    /// <exception cref="PolicyException">VOUCH_REPLAY_STORE makes it unusable.</exception>
    public Policy ToPolicy() => Read(environment: true);

    /// <summary>The policy document, as <c>vouch-policy.json</c> holds it. Save it when the rules outgrow the code.</summary>
    public string ToJson() => _document;

    private Policy Read(bool environment)
        => Policy.Read(Source, null, w => w.WriteJson("document", _document), environment, _core);
}
