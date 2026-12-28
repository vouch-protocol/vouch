namespace VouchProtocol.Core;

/// <summary>
/// The clearer name for <see cref="VouchAgent"/>: it holds an identity and
/// signs with it. It is a VouchAgent and adds nothing, so it works everywhere a
/// VouchAgent is taken (such as <see cref="VouchFleet"/>), and code that uses
/// VouchAgent keeps working unchanged. The Python, TypeScript, C++, Swift, .NET
/// and Java SDKs all use this name.
/// </summary>
public sealed class AgentIdentity : VouchAgent
{
    private AgentIdentity(string did, string seedB64, string publicB64, int defaultExpiry, bool freshKeys = false)
        : base(did, seedB64, publicB64, defaultExpiry, freshKeys)
    {
    }

    /// <summary>Mint a fresh identity. With a domain it is did:web, without one did:key.</summary>
    public static new AgentIdentity Create(string? domain = null, int defaultExpirySeconds = DefaultExpirySeconds)
    {
        VouchAgent fresh = VouchAgent.Create(domain, defaultExpirySeconds);
        var agent = new AgentIdentity(fresh.Did, fresh.SeedB64, fresh.PublicKeyB64, defaultExpirySeconds, freshKeys: true);
        agent.Adopt(ExtraOf(fresh), null);
        return agent;
    }

    /// <summary>The identity this computer saved (see <see cref="VouchAgent.Load(string?)"/>).</summary>
    public static new AgentIdentity Load(string? did = null)
    {
        System.Text.Json.Nodes.JsonObject keys = SavedKeys(did);
        var agent = new AgentIdentity(Text(keys, "did"), Text(keys, "ed25519Seed"), Text(keys, "ed25519PublicKey"),
            DefaultExpirySeconds, freshKeys: true);
        agent.Adopt(PostQuantumKeys(keys), null);
        return agent;
    }

    /// <summary>An identity whose key is held elsewhere (see <see cref="VouchAgent.FromBackend"/>).</summary>
    public static new AgentIdentity FromBackend(string did, string publicKey, System.Func<byte[], byte[]> sign)
    {
        var agent = new AgentIdentity(did, "", PublicKeyOfBackend(did, publicKey, sign), DefaultExpirySeconds, freshKeys: true);
        agent.Adopt(new System.Text.Json.Nodes.JsonObject(), sign);
        agent.CheckBackend();
        return agent;
    }

    /// <summary>Rehydrate an identity from stored key material (no new identity is minted).</summary>
    public static new AgentIdentity Load(string did, string seedB64, string publicB64)
        => new(did, seedB64, publicB64, DefaultExpirySeconds);
}
