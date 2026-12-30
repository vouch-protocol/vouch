using System.Collections.Generic;

namespace VouchProtocol.Core;

/// <summary>
/// Who looks up whether a credential was cancelled. An issuer cancels one in
/// its status list, a signed file on its website, and the credential names that
/// file. <see cref="AgentIdentity.Verify(string)"/> does not fetch it, so it refuses
/// such a credential (<c>status_unavailable</c>) unless the call says one of
/// these.
/// </summary>
public sealed class StatusCheck
{
    internal static readonly StatusCheck NoLists = new(new Dictionary<string, string>());

    /// <summary>The lists handed over, or null when the caller checks the status.</summary>
    internal IReadOnlyDictionary<string, string>? StatusLists { get; }

    private StatusCheck(IReadOnlyDictionary<string, string>? statusLists) => StatusLists = statusLists;

    /// <summary>
    /// Here are the lists: the URL in credentialStatus.statusListCredential, to
    /// the text you fetched there. Verify checks each one and reads it.
    /// </summary>
    public static StatusCheck Lists(IReadOnlyDictionary<string, string> statusLists)
        => new(new Dictionary<string, string>(statusLists));

    /// <summary>Your own code checks the status. Verify does not look at it.</summary>
    public static StatusCheck ByCaller { get; } = new(null);
}

/// <summary>What Verify answers: good or not, and why not.</summary>
public sealed class VerifyOutcome
{
    /// <summary>True when the credential is good.</summary>
    public bool Valid { get; }

    /// <summary>Why it was refused, such as <c>status_unavailable</c> or <c>revoked</c>. Null when it is good.</summary>
    public string? Reason { get; }

    private VerifyOutcome(bool valid, string? reason)
    {
        Valid = valid;
        Reason = reason;
    }

    internal static readonly VerifyOutcome Good = new(true, null);

    internal static VerifyOutcome Refused(string? reason) => new(false, reason ?? "credential did not verify");
}
