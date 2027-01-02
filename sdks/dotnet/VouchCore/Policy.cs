using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>A policy cannot be used, so nothing starts on it. <see cref="Exception.Message"/> has one line for each problem.</summary>
public sealed class PolicyException : Exception
{
    internal PolicyException(string error) : this(new[] { error }) { }

    internal PolicyException(IReadOnlyList<string> errors) : base(string.Join("\n", errors)) => Errors = errors;

    /// <summary>Every problem found, such as <c>vouch-policy.json: /rules/0/did: must be a DID or "*"</c>.</summary>
    public IReadOnlyList<string> Errors { get; }
}

/// <summary>What the rules alone say about a call. A yes here says nothing about who is calling: only <see cref="Guard"/> checks that.</summary>
/// <param name="Allow">True when a rule allows it.</param>
/// <param name="Reason">Why, in fixed words.</param>
/// <param name="RuleId">The id of the rule that allowed it.</param>
/// <param name="Tier">The consequence tier of that rule.</param>
public sealed record RuleDecision(bool Allow, string Reason, string? RuleId, string? Tier);

/// <summary>
/// Who may call, what a credential must look like, and what each caller may do.
/// Nothing is allowed unless a rule allows it. Read it from
/// <c>vouch-policy.json</c>, or write it in code with <see cref="Rules"/>.
/// </summary>
public sealed class Policy
{
    private readonly CoreRules _core;

    private Policy(JsonElement answer, string source, string? file, CoreRules core)
    {
        JsonElement policy = answer.GetProperty("policy");
        Text = answer.GetProperty("text").GetString() ?? throw new JsonException("the policy has no text");
        Target = policy.Text("target");
        // A store that is not named exactly "memory" is somewhere else, or not known.
        bool hasNetwork = policy.TryGetProperty("network", out JsonElement network);
        SharesReplayStore = !hasNetwork || network.Text("replayStore") != "memory";
        FetchBudget = Duration(hasNetwork ? network.Text("fetchBudget") : null) ?? TimeSpan.FromSeconds(20);
        bool hasCredential = policy.TryGetProperty("credential", out JsonElement credential);
        ClockSkew = Duration(hasCredential ? credential.Text("clockSkew") : null) ?? TimeSpan.Zero;
        RevokedListName = policy.TryGetProperty("checks", out JsonElement checks) ? checks.Text("revokedList") : null;
        if (policy.TryGetProperty("trust", out JsonElement trust) && trust.TryGetProperty("roots", out JsonElement roots))
            foreach (JsonElement root in roots.EnumerateArray())
                if (root.GetString() is string did) Roots.Add(did);
        SignsBoth = !(policy.TryGetProperty("signing", out JsonElement signing) && signing.TryGetProperty("hybrid", out JsonElement hybrid)
            && hybrid.ValueKind == JsonValueKind.False);
        if (policy.TryGetProperty("trust", out JsonElement pinned) && pinned.TryGetProperty("keys", out JsonElement keys)
            && keys.ValueKind == JsonValueKind.Object)
            TrustKeys = System.Text.Json.Nodes.JsonNode.Parse(keys.GetRawText()) as System.Text.Json.Nodes.JsonObject ?? new();
        Source = source;
        File = file;
        _core = core;
    }

    /// <summary>The name callers sign for, or null when the policy gives none.</summary>
    public string? Target { get; }

    /// <summary>Where the policy came from.</summary>
    public string Source { get; }

    /// <summary>The policy as the core reads it again for each call.</summary>
    internal string Text { get; }

    internal string? File { get; }

    internal string? RevokedListName { get; }

    /// <summary>False when signing.hybrid is false: the guard signs its reports with the Ed25519 key alone.</summary>
    internal bool SignsBoth { get; }

    /// <summary>The policy's trust.keys, the keys it pins by DID.</summary>
    internal System.Text.Json.Nodes.JsonObject TrustKeys { get; } = new();

    /// <summary>The DIDs a chain of grants may start from.</summary>
    internal List<string> Roots { get; } = new();

    /// <summary>True when the policy names a replay store that several servers share. Its address can hold a password, so it is kept nowhere.</summary>
    internal bool SharesReplayStore { get; }

    /// <summary>The clock difference a credential is allowed.</summary>
    internal TimeSpan ClockSkew { get; }

    /// <summary>After this long nothing more is fetched for a call.</summary>
    internal TimeSpan FetchBudget { get; }

    /// <summary>
    /// Read the policy file: <paramref name="path"/>, else the one VOUCH_POLICY names,
    /// else vouch-policy.json in the working directory.
    /// </summary>
    /// <exception cref="PolicyException">There is no such file, other users can change it, or it is not a usable policy.</exception>
    public static Policy Load(string? path = null)
    {
        string file = PolicyFile.Find(path);
        // Kept as it was given: a ".." after a link means the folder the link leads to.
        string full = Path.IsPathRooted(file) ? file : Path.Combine(Directory.GetCurrentDirectory(), file);
        return Read(file, full, w => w.WriteBase64String("textB64", PolicyFile.Read(file)));
    }

    /// <summary>Read a policy from its JSON text.</summary>
    /// <exception cref="PolicyException">It is not a usable policy.</exception>
    public static Policy FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        return Read("<json>", null, w => w.WriteBase64String("textB64", GuardNative.Utf8.GetBytes(json)));
    }

    internal static Policy Read(string source, string? file, Action<Utf8JsonWriter> document, bool environment = true, CoreRules? core = null)
    {
        core ??= GuardNative.PolicyRules;
        JsonElement answer = GuardNative.Parse(core(GuardNative.Request("load", w =>
        {
            document(w);
            w.WriteText("source", source);
            w.WriteText("replayStoreEnv", environment ? Environment.GetEnvironmentVariable("VOUCH_REPLAY_STORE") : null);
        })));
        List<string> errors = answer.Errors();
        if (errors.Count > 0) throw new PolicyException(errors);
        return new Policy(answer, source, file, core);
    }

    /// <summary>A duration as a policy writes it, such as "90s" or "5m".</summary>
    private static TimeSpan? Duration(string? text)
    {
        int seconds = text is null || text.Length < 2 ? 0 : text[^1] switch { 's' => 1, 'm' => 60, 'h' => 3600, 'd' => 86400, _ => 0 };
        return seconds > 0 && ushort.TryParse(text.AsSpan(0, text!.Length - 1), out ushort count) ? TimeSpan.FromSeconds((double)count * seconds) : null;
    }

    /// <summary>
    /// Ask the rules alone. It checks no credential, so never let a call run on this
    /// answer. Use it to test your rules, or to show someone what they may do.
    /// </summary>
    /// <param name="did">Who would call.</param>
    /// <param name="action">The tool or action.</param>
    /// <param name="target">The target.</param>
    /// <param name="resource">What the call acts on.</param>
    /// <param name="chain">The DIDs of the caller's delegation chain, root first. Empty for a caller without one. Leave it out when you do not know: then every "except" counts.</param>
    public RuleDecision CheckRules(string did, string action, string target, string resource, IReadOnlyList<string>? chain = null)
    {
        try
        {
            JsonElement answer = GuardNative.Parse(_core(GuardNative.Request("check", w =>
            {
                w.WriteText("policy", Text);
                w.WriteText("did", did);
                w.WriteText("action", action);
                w.WriteText("target", target);
                w.WriteText("resource", resource);
                if (chain is null) w.WriteNull("chain");
                else w.WriteTexts("chain", chain);
            })));
            bool allow = answer.TryGetProperty("allow", out JsonElement yes) && yes.ValueKind == JsonValueKind.True;
            return new RuleDecision(allow, answer.Text("reason") ?? GuardReason.MalformedRules, answer.Text("ruleId"), answer.Text("tier"));
        }
        catch (Exception)
        {
            return new RuleDecision(false, GuardReason.MalformedRules, null, null);
        }
    }
}
