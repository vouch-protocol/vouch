import Foundation

/// Trace spans for signing and checking, for your own tracer. Off by default.
/// The names and fields are those of the Python SDK. A guard gives its own spans
/// to its `onSpan`.
public enum Telemetry {
    private final class State: @unchecked Sendable {
        let lock = NSLock()
        var hook: (@Sendable (String) throws -> Void)?
    }

    private static let state = State()

    /// Give each span of a ``AgentIdentity`` sign, delegate or verify, and of a
    /// ``LivePass`` check, in this process to `onSpan`, as JSON: `name`, `attributes` and `events`. A span never
    /// changes a result.
    public static func enable(_ onSpan: @escaping @Sendable (String) throws -> Void) {
        state.lock.lock()
        defer { state.lock.unlock() }
        state.hook = onSpan
    }

    /// Turn the spans off again.
    public static func disable() {
        state.lock.lock()
        defer { state.lock.unlock() }
        state.hook = nil
    }

    private static var hook: (@Sendable (String) throws -> Void)? {
        state.lock.lock()
        defer { state.lock.unlock() }
        return state.hook
    }

    /// The span of a signing, or of a grant when there is a `delegatee`. A nil
    /// credential is a refused signing: no text the caller chose goes on it.
    static func signed(did: String, action: String?, delegatee: String?, credential: String?) {
        guard let to = hook else { return }
        var intent: [String: Any] = [:]
        if let action = action { intent["action"] = credential == nil ? "<action>" : action }
        if let delegatee = delegatee {
            // An agent's line holds its keys after the =: a span shows the DID.
            let shown = delegatee.split(separator: "=", omittingEmptySubsequences: false).first.map(String.init)
            intent["delegatee"] = credential == nil ? "<did>" : shown ?? delegatee
        }
        var request: [String: Any] = ["fn": "span", "kind": "sign", "did": did, "intent": intent]
        if let credential = credential {
            // Under VOUCH_GRANT the answer is the whole chain: the new grant is its last link.
            let links = (try? JSONSerialization.jsonObject(with: Data(credential.utf8))) as? [Any]
            request["credential"] = links?.last ?? credential
        }
        emit(request, to: to)
    }

    /// The span of a live pass check, with the live pass as its text.
    static func livePassChecked(ok: Bool, reason: String, livePass: String) {
        guard let to = hook else { return }
        let decision: [String: Any] = ["ok": ok, "reason": reason]
        emit(["fn": "span", "kind": "live_pass.verify", "decision": decision, "livePass": livePass], to: to)
    }

    /// `answer` is the core's answer, or nil for a refusal with `reason`.
    static func verified(answer: String?, reason: String?, credential: String) {
        guard let to = hook else { return }
        var decision: Any = ["valid": false, "reason": reason ?? ""] as [String: Any]
        if let answer = answer, let read = try? JSONSerialization.jsonObject(with: Data(answer.utf8)) {
            decision = read
        }
        emit(["fn": "span", "kind": "verify", "decision": decision, "credential": credential], to: to)
    }

    private static func emit(_ request: [String: Any], to: @Sendable (String) throws -> Void) {
        // A span, and a tracer that fails, change nothing.
        guard let text = try? AgentIdentity.jsonText(request),
            let span = try? GuardCore().guardRules(text)
        else { return }
        try? to(span)
    }
}
