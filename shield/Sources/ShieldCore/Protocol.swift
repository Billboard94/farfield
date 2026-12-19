import Foundation

/// The helper protocol (§10.2), Shield side. Newline-delimited JSON, a fixed
/// command set, strict validation (SEC-3): unknown ops and unknown fields are
/// errors, identities and CIDRs are parsed, timestamps are bounded. Mirrors
/// `helper.rs`; the wire format is checked by `ProtocolTests`.
public enum ProtocolError: Error, Equatable, CustomStringConvertible {
    case invalid(String)
    public var description: String {
        switch self { case .invalid(let s): return s }
    }
}

public let protocolVersion = 1
/// Longest line accepted, in bytes.
public let maxLine = 4 << 20
/// Year 2200, as `MAX_TIMESTAMP`.
public let maxTimestamp: Int64 = 7_258_118_400_000
public let maxNearNetworks = 256

public typealias Millis = Int64

public enum Op: Equatable, Sendable {
    case hello
    case snapshot
    case subscribe
    case silence(id: ServiceID, until: Millis?, lan: Bool, untilRestart: Bool)
    case release(id: ServiceID)
    case releaseAll
    case blockDest(CIDR)
    case unblockDest(CIDR)
    case rules
    case airlock(id: ServiceID, on: Bool)
    case zones(lanNear: Bool, near: [CIDR])

    /// Ops that change rules: only the console user may send them (§10.2).
    public var mutates: Bool {
        switch self {
        case .hello, .snapshot, .subscribe, .rules: return false
        default: return true
        }
    }
}

public struct Request: Equatable, Sendable {
    public let op: Op

    /// Parses and validates one request line.
    public static func parse(_ data: Data, now: Millis) throws -> Request {
        guard data.count <= maxLine else { throw ProtocolError.invalid("request too long") }
        guard let obj = try? JSONSerialization.jsonObject(with: data), let d = obj as? [String: Any] else {
            throw ProtocolError.invalid("request is not a JSON object")
        }
        guard let vn = d["v"] as? NSNumber, !isBool(vn), let v = Int(exactly: vn.doubleValue) else { throw ProtocolError.invalid("missing protocol version") }
        guard v == protocolVersion else { throw ProtocolError.invalid("unsupported protocol version \(v)") }
        guard let name = d["op"] as? String else { throw ProtocolError.invalid("missing op") }

        func only(_ keys: Set<String>, optional: Set<String> = []) throws {
            let extra = Set(d.keys).subtracting(keys.union(optional).union(["v", "op"]))
            if let k = extra.sorted().first { throw ProtocolError.invalid("unknown field `\(k)`") }
            for k in keys where d[k] == nil { throw ProtocolError.invalid("missing field `\(k)`") }
        }
        func id() throws -> ServiceID {
            guard let s = d["id"] as? String else { throw ProtocolError.invalid("`id` must be a string") }
            return try ServiceID(parsing: s)
        }
        func bool(_ k: String, default def: Bool? = nil) throws -> Bool {
            if d[k] == nil, let def { return def }
            guard let n = d[k] as? NSNumber, isBool(n) else { throw ProtocolError.invalid("`\(k)` must be true or false") }
            return n.boolValue
        }
        func cidr(_ any: Any?) throws -> CIDR {
            guard let s = any as? String, let c = CIDR(s) else { throw ProtocolError.invalid("invalid CIDR") }
            return c
        }

        let op: Op
        switch name {
        case "hello": try only([]); op = .hello
        case "snapshot": try only([]); op = .snapshot
        case "subscribe": try only([]); op = .subscribe
        case "rules": try only([]); op = .rules
        case "release_all": try only([]); op = .releaseAll
        case "silence":
            try only(["id", "until"], optional: ["lan", "until_restart"])
            var until: Millis?
            if !(d["until"] is NSNull) {
                guard let n = d["until"] as? NSNumber, !isBool(n), let u = Int64(exactly: n.doubleValue) else {
                    throw ProtocolError.invalid("`until` must be a timestamp or null")
                }
                guard u > now, u <= maxTimestamp else { throw ProtocolError.invalid("silence `until` is out of range") }
                until = u
            }
            op = .silence(id: try id(), until: until, lan: try bool("lan", default: false), untilRestart: try bool("until_restart", default: false))
        case "release": try only(["id"]); op = .release(id: try id())
        case "airlock": try only(["id", "on"]); op = .airlock(id: try id(), on: try bool("on"))
        case "block_dest", "unblock_dest":
            try only(["cidr"])
            let c = try cidr(d["cidr"])
            guard c.prefix != 0 else { throw ProtocolError.invalid("refusing to block the whole address space") }
            op = name == "block_dest" ? .blockDest(c) : .unblockDest(c)
        case "zones":
            try only(["lan"], optional: ["near"])
            guard let lan = d["lan"] as? String, lan == "near" || lan == "far" else { throw ProtocolError.invalid("`lan` must be \"near\" or \"far\"") }
            let raw = d["near"].map { $0 as? [Any] } ?? []
            guard let list = raw else { throw ProtocolError.invalid("`near` must be a list") }
            guard list.count <= maxNearNetworks else { throw ProtocolError.invalid("at most \(maxNearNetworks) near networks") }
            let near = try list.map(cidr)
            guard !near.contains(where: { $0.prefix == 0 }) else { throw ProtocolError.invalid("a near network cannot cover the whole address space") }
            op = .zones(lanNear: lan == "near", near: near)
        default:
            throw ProtocolError.invalid("unknown op")
        }
        return Request(op: op)
    }
}

/// JSON `true`/`false` arrive as NSNumber too; only CF can tell them apart.
func isBool(_ n: NSNumber) -> Bool {
    CFGetTypeID(n as CFTypeRef) == CFBooleanGetTypeID()
}

/// Reply and event encoding. Keys sorted, so output is stable for tests.
public enum Wire {
    /// A loosening change that the user has not approved yet. The bridge
    /// asks, then repeats the request with approval, or passes the refusal on.
    public static func needsApproval(_ what: String, requester: String) -> Data {
        line(["v": 1, "ok": false, "needs_approval": true, "error": "the change (\(what)) was not approved in Farfield Shield's prompt", "what": what,
              "requester": requester])
    }

    /// What the change does and who asks, if `reply` asks for approval.
    public static func isApprovalRequest(_ reply: Data) -> (what: String, requester: String)? {
        guard let o = (try? JSONSerialization.jsonObject(with: reply)) as? [String: Any], o["needs_approval"] as? Bool == true,
              let what = o["what"] as? String, let who = o["requester"] as? String else { return nil }
        return (ServiceIdentity.printable(what), ServiceIdentity.printable(who))
    }

    public static func line(_ obj: [String: Any]) -> Data {
        var d = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data("{}".utf8)
        d.append(0x0A)
        return d
    }

    public static func ack(_ error: String? = nil) -> Data {
        var o: [String: Any] = ["v": protocolVersion, "ok": error == nil]
        if let error { o["error"] = error }
        return line(o)
    }

    public static func hello(caps: [String], version: String) -> Data {
        line(["v": protocolVersion, "caps": caps, "version": version])
    }

    public static func rules(_ r: RuleSet) -> Data {
        line([
            "v": protocolVersion,
            "silenced": r.silences.values.sorted { $0.id < $1.id }.map { ["id": $0.id.raw, "until": $0.until.map { NSNumber(value: $0) } ?? NSNull(), "lan": $0.lan] as [String: Any] },
            "blocked_dests": r.blocked.map(\.description).sorted(),
            "airlocked": r.airlocked.map(\.raw).sorted(),
        ])
    }
}
