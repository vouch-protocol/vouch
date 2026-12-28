using System;
using System.Collections.Generic;
using System.Linq;

namespace VouchProtocol.Core;

/// <summary>
/// Who you trust to start a chain of grants: one DID, a list of DIDs, or a map
/// from each DID to its Ed25519 public key (base64). A <c>string</c>, a
/// <c>string[]</c>, a <c>List&lt;string&gt;</c> or a
/// <c>Dictionary&lt;string, string&gt;</c> turns into one on its own, so
/// <c>TrustedRoot = "did:web:yourcompany.com"</c> works as written. For any
/// other collection use <see cref="Of"/> or <see cref="WithKeys"/>. An empty
/// list trusts nobody, and so does a value that was never set.
/// </summary>
public readonly struct TrustedRoot
{
    private readonly string[]? _dids;
    private readonly Dictionary<string, string>? _keys;

    private TrustedRoot(string[]? dids, Dictionary<string, string>? keys)
    {
        _dids = dids;
        _keys = keys;
    }

    /// <summary>A list of root DIDs. An empty list trusts nobody.</summary>
    public static TrustedRoot Of(IEnumerable<string>? dids)
        => new(dids is null ? Array.Empty<string>() : dids.ToArray(), null);

    /// <summary>A map from each root DID to its Ed25519 public key (base64). An empty map trusts nobody.</summary>
    public static TrustedRoot WithKeys(IReadOnlyDictionary<string, string>? keysByDid)
    {
        var copy = new Dictionary<string, string>(StringComparer.Ordinal);
        if (keysByDid is not null)
        {
            foreach (KeyValuePair<string, string> entry in keysByDid) copy[entry.Key] = entry.Value;
        }
        return new TrustedRoot(null, copy);
    }

    /// <summary>One root DID.</summary>
    public static implicit operator TrustedRoot(string? did)
        => new(did is null ? Array.Empty<string>() : new[] { did }, null);

    /// <summary>A list of root DIDs.</summary>
    public static implicit operator TrustedRoot(string[]? dids) => Of(dids);

    /// <summary>A list of root DIDs.</summary>
    public static implicit operator TrustedRoot(List<string>? dids) => Of(dids);

    /// <summary>A map from each root DID to its Ed25519 public key (base64).</summary>
    public static implicit operator TrustedRoot(Dictionary<string, string>? keysByDid) => WithKeys(keysByDid);

    /// <summary>True when the roots came with their keys.</summary>
    internal bool HasKeys => _keys is not null;

    /// <summary>The root DIDs, when they came without keys.</summary>
    internal IReadOnlyList<string> Dids => _dids ?? Array.Empty<string>();

    /// <summary>The root DIDs with their keys. Empty when they came without keys.</summary>
    internal IReadOnlyDictionary<string, string> Keys => _keys ?? new Dictionary<string, string>();
}

/// <summary>
/// The options of <see cref="Vouch.VerifyWithKeys(string, VerifyOptions)"/>. The
/// C++, Java and Swift SDKs use the same option names.
/// </summary>
public sealed class VerifyOptions
{
    /// <summary>The issuer's Ed25519 public key, base64. Required.</summary>
    public string? PublicKeyB64 { get; set; }

    /// <summary>The issuer's ML-DSA public key (ML-DSA-44 or ML-DSA-65), base64. Giving it makes the ML-DSA signature required. Default: none.</summary>
    public string? MldsaPublicKeyB64 { get; set; }

    /// <summary>The issuer's SLH-DSA public key (SLH-DSA-SHA2-128s), base64. Giving it makes the SLH-DSA signature required. Default: none.</summary>
    public string? Slhdsa128PublicKeyB64 { get; set; }

    /// <summary>The time to check at, as protocol time text such as <c>2026-12-01T10:01:00Z</c>. Default: the current time.</summary>
    public string? Now { get; set; }

    /// <summary>How far two clocks may differ, in seconds, from 0 to 120. Default: 30.</summary>
    public long ClockSkewSeconds { get; set; } = 30;

    /// <summary>Who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. Default: nobody, so a credential with a chain is refused.</summary>
    public TrustedRoot? TrustedRoot { get; set; }

    /// <summary>Ask for a post-quantum signature (ML-DSA or SLH-DSA) on the credential and on every grant. Default: true. Set it to false to accept a credential with the Ed25519 signature alone.</summary>
    public bool RequirePostQuantum { get; set; } = true;

    /// <summary>ML-DSA public keys (base64) of grant issuers, by DID: a grant whose issuer has a key here has its ML-DSA signature checked. A did:key names only its Ed25519 key, so pin each ML-DSA key here. Default: none.</summary>
    public IReadOnlyDictionary<string, string>? MldsaKeys { get; set; }
}

/// <summary>
/// The options of <see cref="VouchFleet.VerifyDelegatedChain(IReadOnlyList{string}, VerifyDelegatedChainOptions)"/>.
/// </summary>
public sealed class VerifyDelegatedChainOptions
{
    /// <summary>
    /// Who may issue the first credential: a map from each root DID to its
    /// Ed25519 public key (base64), or one did:key DID, or a list of did:key
    /// DIDs. A did:key carries its own key. Any other DID needs its key in the
    /// map, because a fleet root is always a key you hold. Default: nobody, so
    /// nothing passes.
    /// </summary>
    public TrustedRoot? TrustedRoot { get; set; }

    /// <summary>Your own lookup of revoked device DIDs and credential ids. Default: none.</summary>
    public VouchFleet.RevocationCheck? Revoked { get; set; }

    /// <summary>How far two clocks may differ, in seconds, from 0 to 120. Default: 30.</summary>
    public long ClockSkewSeconds { get; set; } = 30;

    /// <summary>The action the last credential must name. Default: any.</summary>
    public string? RequireAction { get; set; }

    /// <summary>The target the last credential must name. Default: any.</summary>
    public string? RequireTarget { get; set; }

    /// <summary>The resource the last credential must name. Default: any.</summary>
    public string? RequireResource { get; set; }

    /// <summary>Check the status of each credential that carries one. Default: true.</summary>
    public bool CheckStatus { get; set; } = true;

    /// <summary>The status lists you fetched: a JSON object from each list URL to its list. Default: none.</summary>
    public string? StatusListsJson { get; set; }

    /// <summary>
    /// DID to ML-DSA public key (base64), for each issuer whose ML-DSA key you
    /// pinned. A did:key names only its Ed25519 key, so pin the ML-DSA keys of
    /// the root and of each device here. A pinned key's proof is always
    /// required. Default: none.
    /// </summary>
    public IReadOnlyDictionary<string, string>? MldsaKeys { get; set; }

    /// <summary>Refuse a credential or grant without its post-quantum proof. Default: true; false accepts a chain signed with the Ed25519 key alone.</summary>
    public bool RequirePostQuantum { get; set; } = true;
}
