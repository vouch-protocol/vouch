import Foundation

// Printing a value that holds a private key shows its public parts only.
// `print`, string interpolation, `String(reflecting:)`, `dump` and a debugger
// read these, so none of them ever shows a seed or a secret key.

extension AgentIdentity: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        var parts = ["did: \(String(reflecting: did))", "publicKey: \(publicKey.base64EncodedString())"]
        if let key = mldsaPublicKey { parts.append("mldsaPublicKey: \(key.count) bytes") }
        parts.append("secret keys: hidden")
        return "AgentIdentity(\(parts.joined(separator: ", ")))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["did": did, "publicKey": publicKey, "mldsaPublicKey": mldsaPublicKey as Any],
               displayStyle: .struct)
    }
}

extension RobotTools: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "RobotTools(robotDid: \(String(reflecting: robotDid)), secret keys: hidden)" }

    public var debugDescription: String { description }

    public var customMirror: Mirror { Mirror(self, children: ["robotDid": robotDid], displayStyle: .class) }
}

extension Ed25519KeyPair: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "Ed25519KeyPair(didKey: \(String(reflecting: didKey)), seed: hidden)" }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["publicKey": publicKey, "multikey": multikey, "didKey": didKey], displayStyle: .struct)
    }
}

extension MlDsaKeyPair: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "MlDsaKeyPair(publicKey: \(publicKey.count) bytes, secretKey: hidden)" }

    public var debugDescription: String { description }

    public var customMirror: Mirror { Mirror(self, children: ["publicKey": publicKey], displayStyle: .struct) }
}

extension SlhDsaKeyPair: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "SlhDsaKeyPair(multikey: \(String(reflecting: multikey)), secretKey: hidden)" }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["publicKey": publicKey, "multikey": multikey], displayStyle: .struct)
    }
}
