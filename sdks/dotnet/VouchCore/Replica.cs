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

public partial class AgentIdentity
{
    /// <summary>How long a replica grant lasts when nothing is said: one day.</summary>
    public const int DefaultReplicaSeconds = 86400;

    // A replica grant, signed by this identity, under the chain it holds when it
    // was made by Helper (so the replica works under the same job card), else
    // alone. It is never signed under the grant VOUCH_GRANT names: the replica
    // copies this identity, it is not a step further down a chain.
    private string ReplicaGrant(AgentIdentity replica, string action, string target, string resource,
        int validSeconds, string? credentialStatus, bool postQuantum)
    {
        if (replica.Did == _did) throw new VouchException("a replica needs a DID of its own");
        var sign = new JsonObject
        {
            ["action"] = action,
            ["target"] = target,
            ["resource"] = resource,
            // The grant names the copy's post-quantum key, so no server has to be told of a
            // copy made a moment ago.
            ["delegatee"] = postQuantum ? replica.AgentLine() : replica.Did,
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
        if (_held is not null) sign["parentCredential"] = _held.DeepClone();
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
        JsonNode grant = Rules(new JsonObject
        {
            ["fn"] = "attach",
            ["prepared"] = prepared["prepared"]!.DeepClone(),
            ["publicKey"] = _publicB64,
            ["signature"] = Convert.ToBase64String(signature ?? Array.Empty<byte>()),
        })["credential"]!;
        // prepare gives the grant alone; under a held chain it goes on as the chain.
        return (_held is null ? grant : GrantChain(_held, grant)).ToJsonString();
    }

    /// <summary>
    /// Make a replica identity of this agent: a running copy with a DID of its
    /// own, and the grant it acts under. The replica may do this action, at
    /// this service, on this resource and what is under it, and no more. It
    /// remembers its grant, so its own <c>Sign</c> and <see cref="SignCall"/>
    /// need no parent credential. Without a job card it cannot hand the grant
    /// on: every verifier refuses a chain that goes on past a replica grant
    /// (<c>replica_chain_too_long</c>). An identity made by <see cref="Helper"/>
    /// signs the replica grant under the chain it holds, so the replica works
    /// under the same job card, and may make helpers there, never more copies.
    /// </summary>
    /// <returns>The replica, and its grant as JSON: under a held chain, the whole chain, root first.</returns>
    /// <exception cref="VouchException">The replica has this identity's own DID, the status entry is not a JSON object or list, or the core refuses to sign.</exception>
    public (AgentIdentity Replica, string Grant) IssueReplica(string action, string target, string resource, ReplicaOptions? options = null)
    {
        options ??= new ReplicaOptions();
        AgentIdentity replica = options.Replica ?? AgentIdentity.Create();
        string grant = ReplicaGrant(replica, action, target, resource,
            options.ValidSeconds ?? DefaultReplicaSeconds, options.CredentialStatus, options.PostQuantum);
        ((AgentIdentity)replica)._held = ParseGrant(grant) switch
        {
            JsonArray chain => chain,
            JsonNode one => new JsonArray(one),
        };
        return (replica, grant);
    }

    // True when the Ed25519 key is held elsewhere, so no seed is here.
    internal bool KeyHeldElsewhere => _backend is not null;
}
