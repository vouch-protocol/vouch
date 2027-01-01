import Foundation
#if canImport(Network)
import Network
import Security
#endif
#if canImport(Glibc)
import Glibc
#else
import Darwin
#endif

/// A fetch the rules refuse, or one that failed.
public struct SafeFetchError: Error, CustomStringConvertible {
    public let message: String
    /// The HTTP status, when the server answered with one that is refused; else 0.
    public let status: Int
    /// The server answered, and it is no document or log.
    let unusable: Bool
    public var description: String { message }

    public init(_ message: String, status: Int = 0) {
        self.init(message, status: status, unusable: false)
    }

    init(_ message: String, status: Int, unusable: Bool) {
        self.message = message
        self.status = status
        self.unusable = unusable
    }
}

/// An open connection.
public protocol VouchStream: AnyObject {
    func send(_ bytes: Data) throws
    /// The next bytes; empty when the other side is done.
    func receive() throws -> Data
    /// How long the next send or receive may take, in seconds.
    func setTimeout(_ seconds: Double)
    func close()
}

/// How names are looked up and connections are made. Left as it is, it uses the
/// system's.
///
/// On Apple platforms https works as it is: the system's TLS (the Network
/// framework) connects to the address that was checked, uses no proxy, and
/// checks the certificate for the host. `connect` is then not used for https.
/// URLSession is not used, because it looks the name up again by itself and so
/// could connect to an address nobody checked.
///
/// On Linux, Swift has no TLS of its own here, so https needs `tls`: your
/// function that runs TLS over an open stream and checks the certificate for
/// the host.
public struct VouchNetwork {
    public var resolve: (String) throws -> [String] = SocketStream.resolve
    /// Only ever given an address that has passed the checks.
    public var connect: (String, Int, Double) throws -> VouchStream = { try SocketStream(ip: $0, port: $1, timeout: $2) }
    public var tls: ((VouchStream, String) throws -> VouchStream)?

    public init() {}

    // One request to the first address that answers, and its answer.
    func exchange(_ addresses: [String], _ port: Int, _ host: String, secure: Bool, request: Data,
                  kind: String, deadline: Date) throws -> String {
        #if !canImport(Network)
        // No system TLS here: refuse before connecting.
        if secure, tls == nil { throw SafeFetchError("https needs a TLS connector: set VouchNetwork.tls") }
        #endif
        var last: Error = SafeFetchError("no address was found")
        for ip in addresses {
            let plain: VouchStream
            let secured: Bool
            do {
                #if canImport(Network)
                secured = secure && tls == nil
                #else
                secured = false
                #endif
                plain = secured
                    ? try systemTLS(ip, port, host, try left(deadline))
                    : try connect(ip, port, try left(deadline))
            } catch {
                last = error
                continue
            }
            defer { plain.close() }
            var stream = plain
            stream.setTimeout(try left(deadline))
            if secure, !secured {
                guard let tls = tls else {
                    throw SafeFetchError("https needs a TLS connector: set VouchNetwork.tls")
                }
                stream = try tls(plain, host)
            }
            try stream.send(request)
            return try read(stream, kind, deadline)
        }
        throw last
    }

    // Only reached where the system has TLS.
    private func systemTLS(_ ip: String, _ port: Int, _ host: String, _ timeout: Double) throws -> VouchStream {
        #if canImport(Network)
        return try SystemTLSStream(ip: ip, port: port, host: host, timeout: timeout)
        #else
        throw SafeFetchError("https needs a TLS connector: set VouchNetwork.tls")
        #endif
    }

    // The core reads the answer as it comes.
    private func read(_ stream: VouchStream, _ kind: String, _ deadline: Date) throws -> String {
        var got = Data()
        var needed = 0
        while true {
            stream.setTimeout(try left(deadline))
            let chunk = try stream.receive()
            // A connection shut at the deadline can read as a clean end.
            if chunk.isEmpty { _ = try left(deadline) }
            got.append(chunk)
            if !chunk.isEmpty, got.count < needed { continue }
            let answer = try coreRule([
                Json.Member("fn", .string("httpAnswer")), Json.Member("kind", .string(kind)),
                Json.Member("bytesB64", .string(got.base64EncodedString())),
                Json.Member("ended", .bool(chunk.isEmpty)),
            ])
            if let why = answer["refusal"]?.string {
                var status = 0
                if case .number(let digits)? = answer["status"] { status = Int(digits) ?? 0 }
                throw SafeFetchError(why, status: status, unusable: answer["unusable"] != nil)
            }
            if let text = answer["text"]?.string { return text }
            if chunk.isEmpty { throw SafeFetchError("the answer ended early") }
            var more = 0
            if case .number(let digits)? = answer["more"] { more = Int(digits) ?? 0 }
            needed = got.count + min(more, 8 << 20)
        }
    }
}

// The seconds left, or an error when there are none.
func left(_ deadline: Date) throws -> Double {
    let seconds = deadline.timeIntervalSinceNow
    if seconds <= 0 { throw SafeFetchError("it did not answer in time") }
    return seconds
}

/// A plain TCP connection to an address given as numbers.
final class SocketStream: VouchStream {
    private var socketNumber: Int32 = -1

    static func resolve(_ host: String) throws -> [String] {
        var list: UnsafeMutablePointer<addrinfo>?
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        guard getaddrinfo(host, nil, &hints, &list) == 0 else {
            throw SafeFetchError("the host could not be resolved")
        }
        defer { freeaddrinfo(list) }
        var found: [String] = []
        var next = list
        while let entry = next {
            var name = [CChar](repeating: 0, count: 1025)
            if getnameinfo(entry.pointee.ai_addr, entry.pointee.ai_addrlen, &name, 1025, nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: name)
                if !found.contains(ip) { found.append(ip) }
            }
            next = entry.pointee.ai_next
        }
        return found
    }

    init(ip: String, port: Int, timeout: Double) throws {
        var list: UnsafeMutablePointer<addrinfo>?
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_flags = AI_NUMERICHOST
        #if canImport(Glibc)
        hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
        #else
        hints.ai_socktype = SOCK_STREAM
        #endif
        guard getaddrinfo(ip, String(port), &hints, &list) == 0, let entry = list else {
            throw SafeFetchError("that is not an address: \(ip)")
        }
        defer { freeaddrinfo(list) }
        socketNumber = socket(entry.pointee.ai_family, entry.pointee.ai_socktype, entry.pointee.ai_protocol)
        if socketNumber < 0 { throw SafeFetchError("no connection could be opened") }
        #if canImport(Darwin)
        var on: Int32 = 1
        setsockopt(socketNumber, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        #endif
        // The send limit is also how long the connection may take.
        setTimeout(timeout)
        if connect(socketNumber, entry.pointee.ai_addr, entry.pointee.ai_addrlen) != 0 {
            close()
            throw SafeFetchError("could not connect to \(ip)")
        }
    }

    deinit { close() }

    func setTimeout(_ seconds: Double) {
        var limit = timeval()
        let whole = min(seconds, 1e9)
        limit.tv_sec = .init(whole)
        limit.tv_usec = .init(max((whole - whole.rounded(.down)) * 1_000_000, 1))
        let size = socklen_t(MemoryLayout<timeval>.size)
        setsockopt(socketNumber, SOL_SOCKET, SO_RCVTIMEO, &limit, size)
        setsockopt(socketNumber, SOL_SOCKET, SO_SNDTIMEO, &limit, size)
    }

    func send(_ bytes: Data) throws {
        #if canImport(Glibc)
        let flags = Int32(MSG_NOSIGNAL)
        #else
        let flags: Int32 = 0
        #endif
        var sent = 0
        let all = [UInt8](bytes)
        while sent < all.count {
            let count = all.withUnsafeBytes { raw in
                #if canImport(Glibc)
                Glibc.send(socketNumber, raw.baseAddress! + sent, all.count - sent, flags)
                #else
                Darwin.send(socketNumber, raw.baseAddress! + sent, all.count - sent, flags)
                #endif
            }
            if count <= 0 { throw SafeFetchError("the connection was lost") }
            sent += count
        }
    }

    func receive() throws -> Data {
        var buffer = [UInt8](repeating: 0, count: 65536)
        let count = recv(socketNumber, &buffer, buffer.count, 0)
        if count < 0 { throw SafeFetchError(errno == EAGAIN ? "it did not answer in time" : "the connection was lost") }
        return Data(buffer[0..<count])
    }

    func close() {
        if socketNumber >= 0 {
            #if canImport(Glibc)
            _ = Glibc.close(socketNumber)
            #else
            _ = Darwin.close(socketNumber)
            #endif
            socketNumber = -1
        }
    }
}

#if canImport(Network)
/// TLS from the system, to an address that has passed the checks. The
/// certificate is checked for `host`, and no proxy is used.
final class SystemTLSStream: VouchStream {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "com.vouch-protocol.fetch")
    private var limit: Double
    private var ended = false

    init(ip: String, port: Int, host: String, timeout: Double) throws {
        guard let number = UInt16(exactly: port), let at = NWEndpoint.Port(rawValue: number) else {
            throw SafeFetchError("no connection could be opened")
        }
        let options = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, host)
        sec_protocol_options_set_min_tls_protocol_version(options.securityProtocolOptions, .TLSv12)
        let parameters = NWParameters(tls: options)
        parameters.preferNoProxies = true
        connection = NWConnection(host: NWEndpoint.Host(ip), port: at, using: parameters)
        limit = timeout
        let settled = DispatchSemaphore(value: 0)
        var ready = false
        var failure: NWError?
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                ready = true
                settled.signal()
            case .failed(let error), .waiting(let error):
                failure = error
                settled.signal()
            default:
                break
            }
        }
        connection.start(queue: queue)
        try wait(settled)
        if !ready {
            connection.cancel()
            throw SafeFetchError("could not connect to \(ip): \(failure.map { "\($0)" } ?? "it was closed")")
        }
    }

    deinit { close() }

    private func wait(_ done: DispatchSemaphore) throws {
        if done.wait(timeout: .now() + min(limit, 1e9)) == .timedOut {
            connection.cancel()
            throw SafeFetchError("it did not answer in time")
        }
    }

    func setTimeout(_ seconds: Double) { limit = seconds }

    func send(_ bytes: Data) throws {
        let done = DispatchSemaphore(value: 0)
        var failure: NWError?
        connection.send(content: bytes, completion: .contentProcessed { error in
            failure = error
            done.signal()
        })
        try wait(done)
        if failure != nil { throw SafeFetchError("the connection was lost") }
    }

    func receive() throws -> Data {
        while !ended {
            let done = DispatchSemaphore(value: 0)
            var got = Data()
            var failure: NWError?
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, error in
                got = data ?? Data()
                if complete { self.ended = true }
                failure = error
                done.signal()
            }
            try wait(done)
            if !got.isEmpty { return got }
            if failure != nil, !ended { throw SafeFetchError("the connection was lost") }
        }
        return Data()
    }

    func close() { connection.cancel() }
}
#endif

/// Gets DID documents, did:webvh logs and status lists from the web safely:
/// https only, public addresses only, one look-up whose addresses are all
/// checked, no proxy, no redirect, one deadline and a size limit.
public enum VouchFetch {
    /// A JSON object at an https address, such as a status list: at most 5 MiB.
    public static func safeFetchJson(_ url: String, network: VouchNetwork) throws -> String {
        try fetch([Json.Member("kind", .string("statusList")), Json.Member("url", .string(url))], "statusList", network)
    }

    /// The DID document of a did:web DID. `hosts`, when not empty, are the only
    /// hosts it may come from.
    public static func safeFetchDidDocument(_ did: String, hosts: [String] = [], network: VouchNetwork) throws -> String {
        try fetch(didRequest("document", did, hosts), "document", network)
    }

    /// The log of a did:webvh DID. Verify it before you use it.
    public static func safeFetchDidLog(_ did: String, hosts: [String] = [], network: VouchNetwork) throws -> String {
        try fetch(didRequest("log", did, hosts), "log", network)
    }

    private static func didRequest(_ kind: String, _ did: String, _ hosts: [String]) -> [Json.Member] {
        [Json.Member("kind", .string(kind)), Json.Member("did", .string(did)),
         Json.Member("hosts", .array(hosts.map(Json.string)))]
    }

    private static func fetch(_ request: [Json.Member], _ kind: String, _ network: VouchNetwork) throws -> String {
        do {
            let at = try coreRule([Json.Member("fn", .string("fetchUrl"))] + request)
            if let why = at["refusal"]?.string { throw SafeFetchError(why) }
            guard let host = at["host"]?.string, case .number(let port)? = at["port"], let portNumber = Int(port),
                  case .number(let limit)? = at["seconds"], let seconds = Double(limit),
                  let bytes = at["request"]?.string.flatMap({ Data(base64Encoded: $0) })
            else { throw SafeFetchError("the core gave an answer that cannot be read") }
            let deadline = Date(timeIntervalSinceNow: seconds)
            let found = try network.resolve(host)
            let allowed = try coreRule([
                Json.Member("fn", .string("addresses")), Json.Member("ips", .array(found.map(Json.string))),
            ])
            if let why = allowed["refusal"]?.string { throw SafeFetchError(why) }
            return try network.exchange(found, portNumber, host, secure: true, request: bytes, kind: kind,
                                        deadline: deadline)
        } catch VouchError.Core(let message) {
            throw SafeFetchError(message)
        }
    }
}
