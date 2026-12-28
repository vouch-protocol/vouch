using System;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>What <see cref="AgentIdentity.IssueReplica"/> can also say.</summary>
public sealed class ReplicaOptions
{
    /// <summary>The replica's identity. Left out, a fresh did:key identity is made.</summary>
    public AgentIdentity? Replica { get; init; }

    /// <summary>How long the grant lasts, in seconds. Left out, one day.</summary>
    public int? ValidSeconds { get; init; }

    /// <summary>A status list entry (JSON text), so the parent can revoke the grant later.</summary>
    public string? CredentialStatus { get; init; }

    /// <summary>Sign the grant with the post-quantum keys too. Default: true. False signs with the Ed25519 key alone.</summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>A replica identity and the grant it acts under.</summary>
/// <param name="Replica">The replica's own identity, with its own DID.</param>
/// <param name="Grant">The replica grant, as JSON. The replica signs with it as its parent credential.</param>
public sealed record ReplicaIdentity(AgentIdentity Replica, string Grant);

public partial class AgentIdentity
{
    /// <summary>How long a replica grant lasts when nothing is said: one day.</summary>
    public const int DefaultReplicaSeconds = 86400;

    // A replica grant, signed by this identity alone. It is never signed under
    // the grant VOUCH_GRANT names: the replica copies this identity, it is not
    // a step further down a chain.
    private string ReplicaGrant(string replicaDid, string action, string target, string resource,
        int validSeconds, string? credentialStatus, bool postQuantum)
    {
        if (replicaDid == _did) throw new VouchException("a replica needs a DID of its own");
        var sign = new JsonObject
        {
            ["action"] = action,
            ["target"] = target,
            ["resource"] = resource,
            ["delegatee"] = replicaDid,
            ["replicaOf"] = _did,
            ["validSeconds"] = validSeconds,
        };
        if (credentialStatus is not null)
        {
            JsonNode? status;
            try
            {
                status = JsonNode.Parse(credentialStatus);
            }
            catch (JsonException)
            {
                throw new VouchException("credentialStatus must be an object, or a list of them");
            }
            if (status is not (JsonObject or JsonArray))
                throw new VouchException("credentialStatus must be an object, or a list of them");
            sign["credentialStatus"] = status;
        }
        if (_backend is null)
        {
            return SignedByCore(new JsonObject
            {
                ["fn"] = "sign",
                ["keys"] = Keys(),
                ["now"] = Iso(DateTimeOffset.UtcNow),
                ["sign"] = sign,
                ["postQuantum"] = postQuantum,
            }).ToJsonString();
        }
        if (postQuantum)
            throw new VouchException($"the key of {_did} is held elsewhere, so this identity signs with the Ed25519 key alone: a post-quantum proof set needs every key in this process. Set PostQuantum = false in the options");
        JsonObject prepared = Prepare(sign);
        byte[] signature;
        try
        {
            signature = _backend(Convert.FromBase64String(Text(prepared, "signingInput")));
        }
        catch (Exception e) when (e is not VouchException)
        {
            throw new VouchException("the signing backend did not sign");
        }
        return Rules(new JsonObject
        {
            ["fn"] = "attach",
            ["prepared"] = prepared["prepared"]!.DeepClone(),
            ["publicKey"] = _publicB64,
            ["signature"] = Convert.ToBase64String(signature ?? Array.Empty<byte>()),
        })["credential"]!.ToJsonString();
    }

    /// <summary>
    /// Make a replica identity of this agent: a running copy with a DID of its
    /// own, and the grant it acts under. The replica may do this action, at
    /// this service, on this resource and what is under it, and no more. It
    /// signs with <see cref="ReplicaIdentity.Grant"/> as its parent credential.
    /// It cannot hand the grant on: every verifier refuses a chain that goes on
    /// past a replica grant (<c>replica_chain_too_long</c>).
    /// </summary>
    /// <exception cref="VouchException">The replica has this identity's own DID, the status entry is not a JSON object or list, or the core refuses to sign.</exception>
    public ReplicaIdentity IssueReplica(string action, string target, string resource, ReplicaOptions? options = null)
    {
        options ??= new ReplicaOptions();
        AgentIdentity replica = options.Replica ?? AgentIdentity.Create();
        string grant = ReplicaGrant(replica.Did, action, target, resource,
            options.ValidSeconds ?? DefaultReplicaSeconds, options.CredentialStatus, options.PostQuantum);
        return new ReplicaIdentity(replica, grant);
    }

    // True when the Ed25519 key is held elsewhere, so no seed is here.
    internal bool KeyHeldElsewhere => _backend is not null;
}
