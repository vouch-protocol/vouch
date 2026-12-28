using System;
using System.Text.Json.Nodes;
using VouchProtocol.Core;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// A did:key names only the agent's Ed25519 key. A policy pins each agent's
/// ML-DSA key too, in trust.keys, because the guard asks for both proofs by
/// default.
/// </summary>
internal static class PinnedKeys
{
    /// <summary>The trust.keys object for these agents.</summary>
    internal static JsonObject Node(params AgentIdentity[] agents)
    {
        var keys = new JsonObject();
        foreach (AgentIdentity agent in agents)
        {
            keys[agent.Did] = new JsonObject
            {
                ["ed25519"] = agent.Did.Substring("did:key:".Length),
                ["mldsa"] = Multikey.EncodeMldsaPublic(Convert.FromBase64String(agent.MldsaPublicKeyB64!)),
            };
        }
        return keys;
    }

    /// <summary>The same, as JSON text.</summary>
    internal static string Text(params AgentIdentity[] agents) => Node(agents).ToJsonString();

    /// <summary>Policy sections that pin these agents' keys.</summary>
    internal static JsonObject Sections(params AgentIdentity[] agents)
        => new() { ["trust"] = new JsonObject { ["keys"] = Node(agents) } };
}
