using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>What <see cref="AgentIdentity.Helper"/> can also say.</summary>
public sealed class HelperOptions
{
    /// <summary>
    /// The job card (or the chain down to this agent's grant, root first), as JSON, to make the
    /// helper under. Left out, it is the chain this identity was made with, else the grant
    /// VOUCH_GRANT names.
    /// </summary>
    public string? ParentCredential { get; init; }

    /// <summary>
    /// Sign the helper's grant with both keys, Ed25519 and ML-DSA (the default). The grant names the
    /// helper's own ML-DSA key, so no guard has to be told of it. False signs the grant with Ed25519
    /// alone and names no key. Such a helper's calls need false too, and a guard whose policy sets
    /// requirePostQuantum to false.
    /// </summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>What <see cref="AgentIdentity.SignCall"/> can also say.</summary>
public sealed class SignCallOptions
{
    /// <summary>The guard's target. Left out, it is the card's.</summary>
    public string? Target { get; init; }

    /// <summary>As for <see cref="HelperOptions.ParentCredential"/>.</summary>
    public string? ParentCredential { get; init; }

    /// <summary>
    /// Sign the call with both keys, Ed25519 and ML-DSA (the default). False signs with the Ed25519
    /// key alone, for a guard whose policy sets requirePostQuantum to false and a card or grant that
    /// names no key.
    /// </summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>
/// What else came with a call that <see cref="Guard.CheckCall"/> decides, as in <see cref="Call"/>.
/// The action, resource and arguments are not here: they come only from the signed request.
/// </summary>
public sealed class CheckCallOptions
{
    /// <summary>The target the credential must name. Leave it out for the policy's own.</summary>
    public string? Target { get; init; }

    /// <summary>"routine", "sensitive" or "critical". Leave it out for what the rule or the policy says.</summary>
    public string? Tier { get; init; }

    /// <summary>What this call really spends, read from its own arguments. The credential must then state the same amount.</summary>
    public double? Amount { get; init; }

    /// <summary>The live pass that came with the call, as JSON. Under a card counted at a vitals service, the job pass.</summary>
    public string? LivePass { get; init; }

    /// <summary>The session proof that came with the call, as JSON, for a card counted at a vitals service.</summary>
    public string? SessionProof { get; init; }

    /// <summary>The caller's workload, as your server read it from its mTLS certificate.</summary>
    public string? PeerSpiffeId { get; init; }

    /// <summary>A <c>VouchSpiffeBinding</c> that came with the call, as JSON.</summary>
    public string? SpiffeBinding { get; init; }

    /// <summary>The client certificate the caller's TLS connection showed, in DER, leaf first, for a guard that reads certificates (<see cref="GuardOptions.PeerCertificate"/>).</summary>
    public IReadOnlyList<byte[]>? PeerCertificate { get; init; }

    /// <summary>Your server looked which workload calls, whatever it found.</summary>
    public bool PeerRead { get; init; }

    /// <summary>The DIDs your own code gives something to, outside the policy, as <see cref="Call.CallersByName"/>.</summary>
    public IReadOnlyCollection<string>? CallersByName { get; init; }
}

public partial class AgentIdentity
{
    private const string NoCard = "this agent holds no job card. Give the card the owner signed for it once, as "
        + "ParentCredential, or run it under: vouch job";

    /// <summary>
    /// Make a helper: a new identity, kept in memory, with a grant from this agent for
    /// <paramref name="actions"/> under the job card this agent holds. The helper's calls count
    /// against the card's limits with the whole family's. It may do only what this agent may, and
    /// only the actions named. It remembers its chain, so its own <see cref="SignCall"/>,
    /// <c>Sign</c> and <see cref="Helper"/> need no parent credential. An agent that held no
    /// chain remembers the card it was given here, so its next helper needs none either.
    /// </summary>
    /// <example>
    /// <code>
    /// AgentIdentity helper = lead.Helper(new[] { "crm_lookup" });
    /// string request = helper.SignCall("crm_lookup", """{"customer_id":"C1"}""");
    /// Decision decision = guard.CheckCall(request);
    /// </code>
    /// </example>
    /// <param name="actions">The tool names the helper may call.</param>
    /// <param name="options">The card to make it under, when this agent does not hold one already.</param>
    /// <exception cref="VouchException">This agent holds no job card, or the actions are not ones it may hand on.</exception>
    public AgentIdentity Helper(IReadOnlyList<string> actions, HelperOptions? options = null)
    {
        if (actions is null || actions.Count == 0 || actions.Any(string.IsNullOrEmpty))
            throw new VouchException("actions must be a list of tool names");
        JsonArray chain = HeldChain(options?.ParentCredential);
        if (chain[0]?["credentialSubject"]?["intent"]?["policy"] is not JsonObject policy || !policy.ContainsKey("job"))
            throw new VouchException("this agent holds no job card: the first grant of its chain is not one. "
                + "A helper is made under a job card (vouch job, or owner.JobCard(...))");
        JsonObject own = chain[chain.Count - 1]?["credentialSubject"]?["intent"] as JsonObject ?? new JsonObject();
        AgentIdentity made = AgentIdentity.Create();
        bool both = options?.PostQuantum ?? true;
        var names = new JsonArray(actions.Distinct(StringComparer.Ordinal).OrderBy(a => a, StringComparer.Ordinal)
            .Select(a => (JsonNode?)JsonValue.Create(a)).ToArray());
        var sign = new JsonObject
        {
            ["action"] = names,
            ["target"] = own["target"]?.DeepClone(),
            ["resource"] = own["resource"]?.DeepClone(),
            ["delegatee"] = both ? made.AgentLine() : made.Did,
        };
        string grant = Made(sign, null, null, chain.ToJsonString(TrustNative.Writing), both);
        ((AgentIdentity)made)._held = GrantChain(chain, ParseGrant(grant));
        Keep(chain, options?.ParentCredential);
        return made;
    }

    /// <summary>
    /// Sign one tool call under the job card this agent holds. What comes back is the signed call,
    /// <c>{"action", "arguments", "credential"}</c> as JSON text: send it to the tool's server,
    /// which checks it with <see cref="Guard.CheckCall"/> and runs the tool with exactly these
    /// arguments.
    /// </summary>
    /// <param name="action">The tool's name.</param>
    /// <param name="argumentsJson">The tool's arguments, as the text of a JSON object.</param>
    /// <param name="options">The target, or the card to sign under.</param>
    /// <exception cref="VouchException">This agent holds no job card, or the action is not on the card or not in this agent's grant.</exception>
    /// <exception cref="ArgumentException">The arguments are not a JSON object.</exception>
    public string SignCall(string action, string argumentsJson, SignCallOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(action);
        JsonArray chain = HeldChain(options?.ParentCredential);
        JsonObject arguments = LimitRules.Object(argumentsJson ?? "{}", "arguments");
        JsonObject made;
        try
        {
            made = Job.Ask("job.callIntent", ("chain", chain.DeepClone()), ("action", action),
                ("arguments", arguments.DeepClone()), ("target", options?.Target));
        }
        catch (VouchException e)
        {
            throw new VouchException($"cannot sign '{action}': {e.Message}");
        }
        JsonObject intent = LimitRules.Obj(made["intent"]);
        string credential = Made(Intent(LimitRules.Text(intent["action"]), LimitRules.Text(intent["target"]),
            LimitRules.Text(intent["resource"])), null, null, chain.ToJsonString(TrustNative.Writing),
            options?.PostQuantum ?? true);
        string request = new JsonObject
        {
            ["action"] = action,
            ["arguments"] = arguments,
            ["credential"] = ParseGrant(credential),
        }.ToJsonString(TrustNative.Writing);
        Keep(chain, options?.ParentCredential);
        return request;
    }

    // Remember the card given once, after the call that used it worked, so later calls need no
    // parent credential. A chain this identity already holds is kept.
    private void Keep(JsonArray chain, string? given)
    {
        if (!string.IsNullOrEmpty(given) && _held is null) _held = (JsonArray)chain.DeepClone();
    }

    // The whole chain this identity works under, root first: the one given, the one it was made
    // with, or the one VOUCH_GRANT names.
    private JsonArray HeldChain(string? parentCredential)
    {
        JsonNode? held = !string.IsNullOrEmpty(parentCredential)
            ? ParseGrant(parentCredential)
            : _held?.DeepClone() ?? Store(new JsonObject { ["fn"] = "grant", ["did"] = _did })["parentCredential"]?.DeepClone();
        return held switch
        {
            JsonArray { Count: > 0 } chain when chain.All(g => g is JsonObject) => chain,
            JsonObject grant => new JsonArray(grant),
            _ => throw new VouchException(NoCard),
        };
    }

    // One of the core's grant chain rules: {"ok": value} or {"error", "kind"}.
    internal static JsonObject GrantRule(JsonObject request)
        => Call(text => { IntPtr r = vouch_grant_chain_rules(text, out IntPtr e); return (r, e); }, request);

    // The chain a new grant makes under its parent (the core's grantChain).
    private static JsonArray GrantChain(JsonNode parent, JsonNode grant)
    {
        JsonObject chain = GrantRule(new JsonObject { ["fn"] = "grantChain", ["parent"] = parent.DeepClone(), ["grant"] = grant.DeepClone() });
        if (chain["error"] is JsonValue error) throw new VouchException(error.GetValue<string>());
        return chain["ok"] as JsonArray ?? throw new VouchException("the core gave no grant chain");
    }
}
