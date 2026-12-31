using System.Text.Json.Nodes;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// The per-call opt-out for robot credentials that carry the Ed25519 proof
/// alone, such as the shared vectors the Python reference signed. The SDK
/// itself keeps the real defaults: builders sign with both proofs and checks
/// ask for both.
/// </summary>
internal static class Classical
{
    /// <summary>The check rule that accepts the Ed25519 proof alone.</summary>
    internal const string Rule = "{\"requirePostQuantum\":false}";

    /// <summary>A builder's params with <c>postQuantum</c> false. Text that is
    /// not a JSON object is returned as it is, so a test of bad params still
    /// sends them.</summary>
    internal static string Params(string paramsJson)
    {
        try
        {
            if (JsonNode.Parse(paramsJson) is not JsonObject o || o.ContainsKey("postQuantum")) return paramsJson;
            o["postQuantum"] = false;
            return o.ToJsonString();
        }
        catch (System.Exception e) when (e is System.Text.Json.JsonException or System.ArgumentException or System.InvalidOperationException)
        {
            // Not one JSON object (or a name twice): sent as it is.
            return paramsJson;
        }
    }
}
