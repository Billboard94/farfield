import Darwin
import Foundation

/// An IP address, IPv4-mapped IPv6 normalised to IPv4 (as the engine does).
public enum IPAddress: Hashable, CustomStringConvertible, Sendable {
    case v4(UInt32)
    case v6(hi: UInt64, lo: UInt64)

    public init?(_ string: String) {
        var s = string.trimmingCharacters(in: .whitespaces)
        if s.hasPrefix("["), s.hasSuffix("]") { s = String(s.dropFirst().dropLast()) }
        if let pct = s.firstIndex(of: "%") { s = String(s[..<pct]) }
        var a4 = in_addr()
        if inet_pton(AF_INET, s, &a4) == 1 {
            self = .v4(UInt32(bigEndian: a4.s_addr))
            return
        }
        var a6 = in6_addr()
        guard inet_pton(AF_INET6, s, &a6) == 1 else { return nil }
        self = IPAddress(in6: a6)
    }

    public init(in6 a: in6_addr) {
        let b = withUnsafeBytes(of: a) { Array($0) }
        var hi: UInt64 = 0, lo: UInt64 = 0
        for i in 0..<8 { hi = hi << 8 | UInt64(b[i]) }
        for i in 8..<16 { lo = lo << 8 | UInt64(b[i]) }
        // ::ffff:a.b.c.d
        if hi == 0, lo >> 32 == 0xffff {
            self = .v4(UInt32(truncatingIfNeeded: lo))
        } else {
            self = .v6(hi: hi, lo: lo)
        }
    }

    public var description: String {
        switch self {
        case .v4(let v):
            var a = in_addr(s_addr: v.bigEndian)
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &a, &buf, socklen_t(buf.count))
            return String(cString: buf)
        case .v6(let hi, let lo):
            var a = in6_addr()
            withUnsafeMutableBytes(of: &a) { p in
                for i in 0..<8 { p[i] = UInt8(truncatingIfNeeded: hi >> (56 - 8 * UInt64(i))) }
                for i in 0..<8 { p[8 + i] = UInt8(truncatingIfNeeded: lo >> (56 - 8 * UInt64(i))) }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &a, &buf, socklen_t(buf.count))
            return String(cString: buf)
        }
    }
}

/// `ip:port` / `[ip]:port`, the engine's `SocketAddr` text form.
public struct SocketAddress: Hashable, CustomStringConvertible, Sendable {
    public var ip: IPAddress
    public var port: UInt16

    public init(ip: IPAddress, port: UInt16) {
        self.ip = ip
        self.port = port
    }

    public init?(_ s: String) {
        guard let colon = s.lastIndex(of: ":"), let port = UInt16(s[s.index(after: colon)...]) else { return nil }
        let host = String(s[..<colon])
        if host.contains(":") && !(host.hasPrefix("[") && host.hasSuffix("]")) { return nil }
        guard let ip = IPAddress(host) else { return nil }
        self.init(ip: ip, port: port)
    }

    public var description: String {
        switch ip {
        case .v4: return "\(ip):\(port)"
        case .v6: return "[\(ip)]:\(port)"
        }
    }
}

public struct CIDR: Hashable, CustomStringConvertible, Sendable {
    public let network: IPAddress
    public let prefix: UInt8

    public init?(_ s: String) {
        let parts = s.trimmingCharacters(in: .whitespaces).split(separator: "/", maxSplits: 1).map(String.init)
        guard let first = parts.first, let ip = IPAddress(first) else { return nil }
        let max: UInt8
        switch ip { case .v4: max = 32; case .v6: max = 128 }
        var p = max
        if parts.count == 2 {
            guard let v = UInt8(parts[1]), v <= max else { return nil }
            p = v
        }
        prefix = p
        network = CIDR.mask(ip, p)
    }

    static func mask(_ ip: IPAddress, _ p: UInt8) -> IPAddress {
        switch ip {
        case .v4(let v):
            let m: UInt32 = p == 0 ? 0 : ~UInt32(0) << (32 - UInt32(p))
            return .v4(v & m)
        case .v6(let hi, let lo):
            let mhi: UInt64 = p == 0 ? 0 : (p >= 64 ? ~0 : ~UInt64(0) << (64 - UInt64(p)))
            let mlo: UInt64 = p <= 64 ? 0 : (p == 128 ? ~0 : ~UInt64(0) << (128 - UInt64(p)))
            return .v6(hi: hi & mhi, lo: lo & mlo)
        }
    }

    public func contains(_ ip: IPAddress) -> Bool {
        switch (network, ip) {
        case (.v4, .v4), (.v6, .v6): return CIDR.mask(ip, prefix) == network
        default: return false
        }
    }

    public var description: String { "\(network)/\(prefix)" }
}

public enum Zone: Sendable { case near, far }

/// The engine's zone classifier (net.rs `ZoneMap`), kept identical: the
/// Shield and farfield must agree on what "far field" means.
public struct ZoneMap: Sendable {
    public var lanNear: Bool
    public var userNear: [CIDR]

    public init(lanNear: Bool = true, userNear: [CIDR] = []) {
        self.lanNear = lanNear
        self.userNear = userNear
    }

    private static let privateV4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].compactMap(CIDR.init)

    public static func alwaysNear(_ ip: IPAddress) -> Bool {
        switch ip {
        case .v4(let v):
            let o0 = v >> 24
            return o0 == 127 // loopback
                || (v & 0xFFFF_0000) == 0xA9FE_0000 // 169.254/16 link-local
                || (o0 & 0xF0) == 0xE0 // 224/4 multicast
                || v == 0xFFFF_FFFF // broadcast
                || o0 == 0 // 0/8 "this network", unspecified
        case .v6(let hi, let lo):
            let seg0 = UInt16(truncatingIfNeeded: hi >> 48)
            return (hi == 0 && lo == 1) // ::1
                || (hi == 0 && lo == 0) // ::
                || (seg0 & 0xFF00) == 0xFF00 // ff00::/8 multicast
                || (seg0 & 0xFFC0) == 0xFE80 // fe80::/10
        }
    }

    public static func isPrivate(_ ip: IPAddress) -> Bool {
        switch ip {
        case .v4: return privateV4.contains { $0.contains(ip) }
        case .v6(let hi, _): return (UInt16(truncatingIfNeeded: hi >> 48) & 0xFE00) == 0xFC00
        }
    }

    public func classify(_ ip: IPAddress) -> Zone {
        if ZoneMap.alwaysNear(ip) { return .near }
        if lanNear && ZoneMap.isPrivate(ip) { return .near }
        if userNear.contains(where: { $0.contains(ip) }) { return .near }
        return .far
    }
}
