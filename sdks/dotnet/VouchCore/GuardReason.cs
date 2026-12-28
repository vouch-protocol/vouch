using System;
using System.Collections.Generic;

namespace VouchProtocol.Core;

/// <summary>The fixed words of <see cref="Decision.Reason"/>, the same in every Vouch Protocol SDK.</summary>
public static class GuardReason
{
#pragma warning disable CS1591 // each name says what its text says
    public const string NoCredential = "no credential";
    public const string NotReadable = "credential not readable";
    public const string BodyTooLarge = "request body too large";
    public const string UntrustedIssuer = "untrusted issuer";
    public const string DidNotVerify = "credential did not verify";
    public const string Mismatch = "credential does not match request";
    public const string AlreadyUsed = "credential already used";
    public const string Revoked = "credential revoked";
    public const string Suspended = "credential suspended";
    public const string StatusUnavailable = "revocation status unavailable";
    public const string GrantRevoked = "grant revoked";
    public const string GrantSuspended = "grant suspended";
    public const string GrantStatusUnavailable = "grant status unavailable";
    public const string NotProtected = "tool is not protected";
    public const string Busy = "too many credential checks in progress";
    public const string BusyIssuer = "too many credential checks in progress for this issuer";
    public const string NoSession = "no live session";
    public const string LowTrust = "trust below threshold";
    public const string AuthorityNotFresh = "authority not fresh";
    public const string IntentNotFresh = "intent not fresh";
    public const string UnknownDid = "unknown did";
    public const string NoMatchingRule = "no matching rule";
    public const string ResourceOutsideScope = "resource outside scope";
    public const string InvalidResource = "invalid resource";
    public const string MalformedRules = "malformed rules";
    public const string AuditNotWritten = "audit not written";
#pragma warning restore CS1591

    /// <summary>Every reason a guard can give.</summary>
    public static IReadOnlyList<string> All { get; } = Array.AsReadOnly(new[]
    {
        NoCredential, NotReadable, BodyTooLarge, UntrustedIssuer, DidNotVerify, Mismatch, AlreadyUsed, Revoked, Suspended,
        StatusUnavailable, GrantRevoked, GrantSuspended, GrantStatusUnavailable, NotProtected, Busy, BusyIssuer, NoSession,
        LowTrust, AuthorityNotFresh, IntentNotFresh, UnknownDid, NoMatchingRule, ResourceOutsideScope, InvalidResource, MalformedRules,
        AuditNotWritten,
    });
}
