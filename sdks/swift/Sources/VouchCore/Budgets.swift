import Foundation

// A budget credential caps what an agent may spend per payment, day, month and
// payee. The person with the money signs it, and whoever takes the payment
// checks it and counts what was spent in a LimitStore.
// New in the next release.

/// An amount of money, as exact decimal text. A binary floating point number
/// is not one.
public protocol LimitAmount {
    var limitAmountText: String { get }
}

extension String: LimitAmount {
    public var limitAmountText: String { self }
}

extension Decimal: LimitAmount {
    public var limitAmountText: String { description }
}

extension Int: LimitAmount {
    public var limitAmountText: String { String(self) }
}

/// A budget credential signed by `issuer`, as JSON text. Only the limits given
/// are enforced. It lasts one day when `validSeconds` is nil.
public func buildBudgetCredential(
    _ issuer: RecordSigner, subjectDid: String, currency: String, perTransaction: LimitAmount? = nil,
    daily: LimitAmount? = nil, monthly: LimitAmount? = nil, perCounterparty: [String: LimitAmount]? = nil,
    scope: [String]? = nil, validSeconds: Int? = nil, now: Date? = nil
) throws -> String {
    let answer = try Limits.rule(
        "budget.build",
        [
            ("issuer", .string(issuer.did)), ("subjectDid", .string(subjectDid)), ("currency", .string(currency)),
            ("perTransaction", Limits.string(perTransaction?.limitAmountText)),
            ("daily", Limits.string(daily?.limitAmountText)),
            ("monthly", Limits.string(monthly?.limitAmountText)),
            ("perCounterparty", Limits.map(perCounterparty?.mapValues(\.limitAmountText))),
            ("scope", Limits.list(scope)), ("validSeconds", Limits.number(validSeconds)),
            ("now", try Limits.time(now)),
        ])
    return try Limits.signed(issuer, try Limits.need(answer["credential"]), now: now).text
}

/// Whether a payment is within the budget.
public struct BudgetVerdict: Sendable, Equatable {
    public let allowed: Bool
    /// Why not, as codes such as `over_daily`.
    public let reasons: [String]
    /// The figures behind the first limit that was passed, as JSON.
    public let numbers: String?

    fileprivate init(_ answer: Json) throws {
        allowed = try Limits.allowed(answer)
        reasons = try Limits.reasons(answer)
        numbers = answer["numbers"].flatMap { $0.isNull ? nil : $0.text }
    }
}

/// Checks payments against one budget credential, and counts them.
public struct BudgetVerifier {
    private let credential: String
    private let publicKey: String
    private let agentDid: String
    private let store: LimitStore
    private let issuerDid: String?

    /// - Parameters:
    ///   - credential: the budget, as JSON text.
    ///   - publicKey: the issuer's key, as Multikey text or a JWK.
    ///   - agentDid: the agent that pays.
    ///   - store: where the totals are kept. The default is one store in memory
    ///     that everything in this program shares.
    ///   - issuerDid: the issuer you looked the key up for. A credential from any
    ///     other is refused.
    public init(
        _ credential: String, publicKey: String, agentDid: String, store: LimitStore? = nil,
        issuerDid: String? = nil
    ) {
        self.credential = credential
        self.publicKey = publicKey
        self.agentDid = agentDid
        self.store = store ?? MemoryLimitStore.shared
        self.issuerDid = issuerDid
    }

    private func ask(_ rule: String, now: Date?, payment: [(String, Json?)]?) throws -> Json {
        try Limits.run(
            store, rule,
            [
                ("credential", .string(credential)), ("publicKey", .string(publicKey)),
                ("agentDid", .string(agentDid)), ("now", try Limits.time(now)),
                ("issuerDid", Limits.string(issuerDid)),
                ("payment", payment.map { .object(Limits.object($0)) }),
            ])
    }

    private func judged(
        _ rule: String, _ amount: LimitAmount, _ counterparty: String?, _ currency: String?, _ scope: String?,
        _ now: Date?
    ) throws -> BudgetVerdict {
        try BudgetVerdict(
            ask(
                rule, now: now,
                payment: [
                    ("amount", .string(amount.limitAmountText)), ("counterparty", Limits.string(counterparty)),
                    ("currency", Limits.string(currency)), ("scope", Limits.string(scope)),
                ]))
    }

    /// Whether a payment would be allowed. Nothing is counted: use
    /// ``checkAndRecord(_:counterparty:currency:scope:now:)`` for real spending.
    public func checkPayment(
        _ amount: LimitAmount, counterparty: String? = nil, currency: String? = nil, scope: String? = nil,
        now: Date? = nil
    ) throws -> BudgetVerdict {
        try judged("budget.check", amount, counterparty, currency, scope, now)
    }

    /// Check a payment and count it, in one step.
    public func checkAndRecord(
        _ amount: LimitAmount, counterparty: String? = nil, currency: String? = nil, scope: String? = nil,
        now: Date? = nil
    ) throws -> BudgetVerdict {
        try judged("budget.spend", amount, counterparty, currency, scope, now)
    }

    /// Count a payment that was already made. Throws ``LimitRefused`` with the
    /// reasons when it was not counted.
    public func recordPayment(_ amount: LimitAmount, counterparty: String? = nil, now: Date? = nil) throws {
        try Limits.mustAllow(
            ask(
                "budget.record", now: now,
                payment: [
                    ("amount", .string(amount.limitAmountText)), ("counterparty", Limits.string(counterparty)),
                ]))
    }

    /// Start the totals again at zero. For the person who runs the verifier,
    /// after a wrong clock or a record that cannot be read.
    public func resetTotals(now: Date? = nil) throws {
        try Limits.mustAllow(ask("budget.reset", now: now, payment: nil))
    }
}

/// Whether one payment that a mandate states is within the limits alone.
/// Nothing is read from a store or counted. `mandate` is JSON text:
/// `{"amount", "currency", "payee"?, "counterparty"?, "payer"?, "agent"?}`.
public func verifyMandateWithinBudget(
    _ credential: String, mandate: String, budgetPublicKey: String, agentDid: String, now: Date? = nil,
    scope: String? = nil
) throws -> BudgetVerdict {
    try BudgetVerdict(
        Limits.rule(
            "budget.mandate",
            [
                ("credential", .string(credential)), ("mandate", try JsonReader.read(mandate)),
                ("publicKey", .string(budgetPublicKey)), ("agentDid", .string(agentDid)),
                ("now", try Limits.time(now)), ("scope", Limits.string(scope)),
            ]))
}
