/// Who looks up whether a credential was cancelled. An issuer cancels one in its
/// status list, a signed file on its website, and the credential names that
/// file. ``AgentIdentity/verify(_:)`` does not fetch it, so it refuses such a
/// credential (`status_unavailable`) unless the call says one of these.
public struct StatusCheck: Sendable {
    /// The lists handed over, URL to text. Nil when your own code checks the status.
    let statusLists: [String: String]?

    /// Here are the lists: the URL in `credentialStatus.statusListCredential`, to
    /// the text you fetched there. verify checks each one and reads it.
    public static func lists(_ statusLists: [String: String]) -> StatusCheck {
        StatusCheck(statusLists: statusLists)
    }

    /// Your own code checks the status. verify does not look at it.
    public static let byCaller = StatusCheck(statusLists: nil)
}

/// What verify answers: good or not, and why not.
public struct VerifyOutcome {
    /// True when the credential is good.
    public let valid: Bool

    /// Why it was refused, such as `status_unavailable` or `revoked`. Nil when it is good.
    public let reason: String?

    static let good = VerifyOutcome(valid: true, reason: nil)

    static func refused(_ reason: String? = nil) -> VerifyOutcome {
        VerifyOutcome(valid: false, reason: reason ?? "credential did not verify")
    }
}
