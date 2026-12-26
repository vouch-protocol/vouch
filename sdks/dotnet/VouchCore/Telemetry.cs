using System;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>
/// Trace spans for signing and checking, for your own tracer. Off by default. The names and
/// fields are those of the Python SDK. A guard gives its own spans to
/// <see cref="GuardOptions.OnSpan"/>.
/// </summary>
public static class Telemetry
{
    private static volatile Action<string>? _hook;

    /// <summary>
    /// Give each span of a <see cref="VouchAgent"/> sign or verify in this process to
    /// <paramref name="onSpan"/>, as JSON: <c>name</c>, <c>attributes</c> and <c>events</c>. A span
    /// never changes a result.
    /// </summary>
    public static void Enable(Action<string> onSpan) => _hook = onSpan ?? throw new ArgumentNullException(nameof(onSpan));

    /// <summary>Turn the spans off again.</summary>
    public static void Disable() => _hook = null;

    internal static bool Enabled => _hook is not null;

    /// <summary>A null credential is a refused signing: no text the caller chose goes on it.</summary>
    internal static void Signed(string did, string action, string target, string resource, string? credential)
    {
        if (!Enabled) return;
        Emit(() =>
        {
            var request = new JsonObject
            {
                ["fn"] = "span",
                ["kind"] = "sign",
                ["did"] = did,
                ["intent"] = new JsonObject
                {
                    ["action"] = credential is null ? "<action>" : action,
                    ["target"] = target,
                    ["resource"] = resource,
                },
            };
            if (credential is not null) request["credential"] = credential;
            return request.ToJsonString();
        });
    }

    /// <summary><paramref name="decision"/> is the core's answer, or null for a refusal with <paramref name="reason"/>.</summary>
    internal static void Verified(string? decision, string? reason, string credential)
    {
        if (!Enabled) return;
        Emit(() => new JsonObject
        {
            ["fn"] = "span",
            ["kind"] = "verify",
            ["decision"] = decision is not null ? JsonNode.Parse(decision) : new JsonObject { ["valid"] = false, ["reason"] = reason },
            ["credential"] = credential,
        }.ToJsonString());
    }

    private static void Emit(Func<string> request)
    {
        Action<string>? to = _hook;
        if (to is null) return;
        try
        {
            to(GuardNative.GuardRules(System.Text.Encoding.UTF8.GetBytes(request())));
        }
        catch (Exception)
        {
            // A span, and a tracer that fails, change nothing.
        }
    }
}
