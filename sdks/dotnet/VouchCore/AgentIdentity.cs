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
    private AgentIdentity(string did, string seedB64, string publicB64, int defaultExpiry)
        : base(did, seedB64, publicB64, defaultExpiry)
    {
    }

    /// <summary>Mint a fresh identity. With a domain it is did:web, without one did:key.</summary>
    public static new AgentIdentity Create(string? domain = null, int defaultExpirySeconds = DefaultExpirySeconds)
    {
        VouchAgent fresh = VouchAgent.Create(domain, defaultExpirySeconds);
        return new AgentIdentity(fresh.Did, fresh.SeedB64, fresh.PublicKeyB64, defaultExpirySeconds);
    }

    /// <summary>Rehydrate an identity from stored key material (no new identity is minted).</summary>
    public static new AgentIdentity Load(string did, string seedB64, string publicB64)
        => new(did, seedB64, publicB64, DefaultExpirySeconds);
}
