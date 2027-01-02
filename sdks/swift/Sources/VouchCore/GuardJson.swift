import Foundation

/// The two entry points of the Rust core that the policy and the guard use,
/// and the guard's audit trail. Tests put their own answers here.
struct GuardCore {
    var policyRules: (String) throws -> String = { try VouchCore.policyRules(requestJson: $0) }
    var guardRules: (String) throws -> String = { try VouchCore.guardRules(requestJson: $0) }
    /// Where a guard records each decision, and the writer of one entry. With none,
    /// as for a core written for a test, the guard records nothing.
    var guardAudit: ((String) throws -> String)? = nil

    /// The core a guard uses: every rule is the native library's.
    static var native: GuardCore { GuardCore(guardAudit: { try VouchCore.guardAudit(requestJson: $0) }) }

    func askPolicy(_ request: [Json.Member]) throws -> Json {
        try JsonReader.read(policyRules(Json.object(request).text))
    }

    func askGuard(_ request: [Json.Member]) throws -> Json {
        try JsonReader.read(guardRules(Json.object(request).text))
    }

    func askAudit(_ request: [Json.Member]) throws -> Json {
        guard let guardAudit = guardAudit else { throw VouchError.Core(message: "this core records nothing") }
        return try JsonReader.read(guardAudit(Json.object(request).text))
    }
}

/// One JSON value, kept as it was written. A yes or no is never a number, a
/// number keeps its digits, and the members of an object keep their order.
/// `JSONSerialization` gives none of these three.
enum Json: Sendable {
    case null
    case bool(Bool)
    case number(String)
    case string(String)
    case array([Json])
    case object([Member])

    struct Member: Sendable {
        let name: String
        let value: Json

        init(_ name: String, _ value: Json) {
            self.name = name
            self.value = value
        }
    }

    /// Text, or null for nil.
    static func text(_ value: String?) -> Json { value.map(Json.string) ?? .null }

    /// The members of an object, or nil for anything else.
    var members: [Member]? {
        if case .object(let members) = self { return members }
        return nil
    }

    var string: String? {
        if case .string(let text) = self { return text }
        return nil
    }

    /// The texts of a list that holds nothing but text, else nil.
    var strings: [String]? {
        guard case .array(let items) = self else { return nil }
        let texts = items.compactMap(\.string)
        return texts.count == items.count ? texts : nil
    }

    var isList: Bool {
        if case .array = self { return true }
        return false
    }

    var isFalse: Bool {
        if case .bool(false) = self { return true }
        return false
    }

    var isNull: Bool {
        if case .null = self { return true }
        return false
    }

    /// A member by its name, letter for letter. (`==` on two Swift strings
    /// also takes different letters that look the same.)
    subscript(_ name: String) -> Json? {
        members?.first { $0.name.utf8.elementsEqual(name.utf8) }?.value
    }

    /// This object with one member put in or replaced.
    func with(_ name: String, _ value: Json) -> Json {
        let others = (members ?? []).filter { !$0.name.utf8.elementsEqual(name.utf8) }
        return .object(others + [Member(name, value)])
    }

    /// The value as JSON text.
    var text: String {
        var out: [UInt8] = []
        write(to: &out)
        return String(decoding: out, as: UTF8.self)
    }

    private func write(to out: inout [UInt8]) {
        switch self {
        case .null: out += Array("null".utf8)
        case .bool(let yes): out += Array((yes ? "true" : "false").utf8)
        case .number(let digits): out += Array(digits.utf8)
        case .string(let text): Json.quote(text, to: &out)
        case .array(let items):
            out.append(UInt8(ascii: "["))
            for (index, item) in items.enumerated() {
                if index > 0 { out.append(UInt8(ascii: ",")) }
                item.write(to: &out)
            }
            out.append(UInt8(ascii: "]"))
        case .object(let members):
            out.append(UInt8(ascii: "{"))
            for (index, member) in members.enumerated() {
                if index > 0 { out.append(UInt8(ascii: ",")) }
                Json.quote(member.name, to: &out)
                out.append(UInt8(ascii: ":"))
                member.value.write(to: &out)
            }
            out.append(UInt8(ascii: "}"))
        }
    }

    private static func quote(_ text: String, to out: inout [UInt8]) {
        let hex = Array("0123456789abcdef".utf8)
        out.append(UInt8(ascii: "\""))
        for byte in text.utf8 {
            switch byte {
            case UInt8(ascii: "\""), UInt8(ascii: "\\"):
                out += [UInt8(ascii: "\\"), byte]
            case 0..<0x20:
                out += Array("\\u00".utf8) + [hex[Int(byte >> 4)], hex[Int(byte & 15)]]
            default:
                out.append(byte)
            }
        }
        out.append(UInt8(ascii: "\""))
    }
}

/// Reads one JSON value by the letter of RFC 8259. It refuses an object that
/// names a member twice, half of a Unicode character, anything after the
/// value, and nesting deeper than 128 levels.
struct JsonReader {
    struct NotJson: Error {}

    private var deepest = 128
    private let bytes: [UInt8]
    private var at = 0

    static func read(_ text: String) throws -> Json { try read(text, deepest: 128) }

    /// ``read(_:)`` with another nesting limit.
    static func read(_ text: String, deepest: Int) throws -> Json {
        var reader = JsonReader(bytes: Array(text.utf8))
        reader.deepest = deepest
        let value = try reader.value(depth: 0)
        reader.skipSpace()
        guard reader.at == reader.bytes.count else { throw NotJson() }
        return value
    }

    private init(bytes: [UInt8]) { self.bytes = bytes }

    private var next: UInt8? { at < bytes.count ? bytes[at] : nil }

    private mutating func skipSpace() {
        while let byte = next, byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D { at += 1 }
    }

    /// Steps over one letter when it is there.
    private mutating func take(_ letter: Unicode.Scalar) -> Bool {
        guard next == UInt8(ascii: letter) else { return false }
        at += 1
        return true
    }

    private mutating func need(_ letter: Unicode.Scalar) throws {
        guard take(letter) else { throw NotJson() }
    }

    private mutating func word(_ word: String, _ value: Json) throws -> Json {
        let letters = Array(word.utf8)
        guard bytes[at...].starts(with: letters) else { throw NotJson() }
        at += letters.count
        return value
    }

    private mutating func value(depth: Int) throws -> Json {
        guard depth <= deepest else { throw NotJson() }
        skipSpace()
        switch next {
        case UInt8(ascii: "{"): return try object(depth: depth)
        case UInt8(ascii: "["): return try array(depth: depth)
        case UInt8(ascii: "\""): return .string(try string())
        case UInt8(ascii: "t"): return try word("true", .bool(true))
        case UInt8(ascii: "f"): return try word("false", .bool(false))
        case UInt8(ascii: "n"): return try word("null", .null)
        default: return .number(try number())
        }
    }

    private mutating func object(depth: Int) throws -> Json {
        try need("{")
        skipSpace()
        if take("}") { return .object([]) }
        var members: [Json.Member] = []
        var names = Set<[UInt8]>()
        repeat {
            skipSpace()
            let name = try string()
            guard names.insert(Array(name.utf8)).inserted else { throw NotJson() }
            skipSpace()
            try need(":")
            members.append(Json.Member(name, try value(depth: depth + 1)))
            skipSpace()
        } while take(",")
        try need("}")
        return .object(members)
    }

    private mutating func array(depth: Int) throws -> Json {
        try need("[")
        skipSpace()
        if take("]") { return .array([]) }
        var items: [Json] = []
        repeat {
            items.append(try value(depth: depth + 1))
            skipSpace()
        } while take(",")
        try need("]")
        return .array(items)
    }

    private mutating func string() throws -> String {
        try need("\"")
        var out: [UInt8] = []
        while let byte = next {
            at += 1
            switch byte {
            case UInt8(ascii: "\""): return String(decoding: out, as: UTF8.self)
            case UInt8(ascii: "\\"): out += Array(String(Character(try escape())).utf8)
            case 0..<0x20: throw NotJson()
            default: out.append(byte)
            }
        }
        throw NotJson()
    }

    private mutating func escape() throws -> Unicode.Scalar {
        guard let byte = next else { throw NotJson() }
        at += 1
        switch byte {
        case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"): return Unicode.Scalar(byte)
        case UInt8(ascii: "b"): return "\u{08}"
        case UInt8(ascii: "f"): return "\u{0C}"
        case UInt8(ascii: "n"): return "\n"
        case UInt8(ascii: "r"): return "\r"
        case UInt8(ascii: "t"): return "\t"
        case UInt8(ascii: "u"):
            var code = try hex4()
            if (0xD800..<0xDC00).contains(code) {
                try need("\\")
                try need("u")
                let low = try hex4()
                guard (0xDC00..<0xE000).contains(low) else { throw NotJson() }
                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
            }
            guard let scalar = Unicode.Scalar(code) else { throw NotJson() }
            return scalar
        default: throw NotJson()
        }
    }

    private mutating func hex4() throws -> UInt32 {
        var code: UInt32 = 0
        for _ in 0..<4 {
            guard let byte = next, let digit = Character(Unicode.Scalar(byte)).hexDigitValue else { throw NotJson() }
            code = code << 4 | UInt32(digit)
            at += 1
        }
        return code
    }

    private mutating func digits() throws {
        let start = at
        while let byte = next, (0x30...0x39).contains(byte) { at += 1 }
        guard at > start else { throw NotJson() }
    }

    private mutating func number() throws -> String {
        let start = at
        _ = take("-")
        if !take("0") { try digits() }
        if take(".") { try digits() }
        if take("e") || take("E") {
            _ = take("+") || take("-")
            try digits()
        }
        return String(decoding: bytes[start..<at], as: UTF8.self)
    }
}
