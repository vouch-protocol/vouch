import Foundation

/// The per-call opt-out for robot credentials that carry the Ed25519 proof
/// alone, such as the shared vectors the Python reference signed. The SDK
/// itself keeps the real defaults: builders sign with both proofs and checks
/// ask for both.
enum Classical {
    /// The check rule that accepts the Ed25519 proof alone.
    static let rule = "{\"requirePostQuantum\":false}"

    /// A builder's params with `postQuantum` false. Text that is not one JSON
    /// object is returned as it is, so a test of bad params still sends them.
    static func params(_ paramsJson: String) -> String {
        guard let object = (try? JSONSerialization.jsonObject(with: Data(paramsJson.utf8))) as? [String: Any],
              object["postQuantum"] == nil,
              let open = paramsJson.firstIndex(of: "{")
        else { return paramsJson }
        let rest = paramsJson[paramsJson.index(after: open)...]
        return String(paramsJson[...open]) + "\"postQuantum\":false" + (object.isEmpty ? "" : ",") + rest
    }
}
