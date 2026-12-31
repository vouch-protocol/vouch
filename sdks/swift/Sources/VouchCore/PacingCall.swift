import Foundation

/// One call of a pacing rule: its members, and its answer checked for shape.
struct PacingCall {
    private let name: String
    private let members: [(String, Json?)]

    init(_ name: String, _ members: [(String, Json?)]) {
        self.name = "noted.pacing." + name
        self.members = members
    }

    /// A rule that reads signed records, with how to read their proofs.
    init(_ name: String, proofs: String?, _ members: [(String, Json?)]) throws {
        self.init(name, members + (try PacingCall.proofs(proofs)))
    }

    /// The members of `{"mldsaKeys", "requirePostQuantum"}`. None for nil.
    static func proofs(_ text: String?) throws -> [(String, Json?)] {
        guard let given = try Limits.parse(text) else { return [] }
        guard let members = given.members,
            members.allSatisfy({ ["mldsaKeys", "requirePostQuantum"].contains($0.name) })
        else { throw VouchError.Core(message: "postQuantumJson takes mldsaKeys and requirePostQuantum") }
        return members.map { ($0.name, $0.value) }
    }

    private func answer() throws -> Json { try Limits.rule(name, members) }

    private func one(_ member: String) throws -> Json { try Limits.need(answer()[member]) }

    func text(_ member: String) throws -> String { try Limits.text(one(member)) }

    func textOrNil(_ member: String) throws -> String? {
        let value = try one(member)
        return value.isNull ? nil : try Limits.text(value)
    }

    func whole(_ member: String) throws -> Int { try Limits.int(one(member)) }

    func wholeOrNil(_ member: String) throws -> Int? {
        let value = try one(member)
        return value.isNull ? nil : try Limits.int(value)
    }

    func flag(_ member: String) throws -> Bool { try Limits.flag(one(member)) }

    func number(_ member: String) throws -> Double { try Limits.double(one(member)) }

    func json(_ member: String) throws -> String {
        let value = try one(member)
        guard !value.isNull else { throw Limits.noStep }
        return value.text
    }

    func jsonOrNil(_ member: String) throws -> String? {
        let value = try one(member)
        return value.isNull ? nil : value.text
    }

    func jsonList(_ member: String) throws -> String {
        let value = try one(member)
        guard case .array = value else { throw Limits.noStep }
        return value.text
    }

    func texts(_ member: String) throws -> [String] { try Limits.texts(one(member)) }

    private func checked(_ wanted: [String]) throws -> Json {
        let answer = try answer()
        for member in wanted {
            let value = try Limits.need(answer[member])
            if member == "reasons" { _ = try Limits.texts(value) }
        }
        return answer
    }

    /// The whole answer, as JSON text, which must hold every one of `wanted`.
    func object(_ wanted: [String]) throws -> String { try checked(wanted).text }

    /// The unsigned credential the rule made, signed by `signer`.
    func signed(_ signer: RecordSigner, now: Date, postQuantum: Bool) throws -> String {
        try Limits.signedWithBoth(signer, try one("credential"), now: now, postQuantum: postQuantum).text
    }

    /// The whole answer, with its member `unsigned` signed by `signer`.
    func signedMember(
        _ signer: RecordSigner, now: Date, postQuantum: Bool, _ unsigned: String, mayBeNull: Bool, _ wanted: [String]
    ) throws -> String {
        let answer = try checked(wanted)
        let credential = try Limits.need(answer[unsigned])
        if credential.isNull {
            guard mayBeNull else { throw Limits.noStep }
            return answer.text
        }
        return answer.with(
            unsigned, try Limits.signedWithBoth(signer, credential, now: now, postQuantum: postQuantum)
        ).text
    }

    /// A number as it is given: a whole one is written with no fraction.
    static func number(_ value: Double?) throws -> Json? {
        guard let value = value else { return nil }
        guard value.isFinite else { throw VouchError.Core(message: "not a usable number") }
        if value.magnitude <= 9_007_199_254_740_992, let whole = Int64(exactly: value) {
            return .number(String(whole))
        }
        return .number(String(value))
    }

    static func numbers(_ values: [String: Double]?) throws -> Json? {
        guard let values = values else { return nil }
        return .object(
            try values.sorted { $0.key < $1.key }.map { Json.Member($0.key, try Limits.need(number($0.value))) })
    }

    static func wholes(_ values: [Int]?) -> Json? {
        values.map { .array($0.map { .number(String($0)) }) }
    }

    static func wholes(_ values: [String: Int]?) -> Json? {
        values.map { all in
            .object(all.sorted { $0.key < $1.key }.map { Json.Member($0.key, .number(String($0.value))) })
        }
    }

    static func nullable(_ values: [String?]?) -> Json? {
        values.map { .array($0.map(Json.text)) }
    }
}
