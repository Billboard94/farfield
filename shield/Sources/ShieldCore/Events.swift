import Foundation

public enum Proto: String, Sendable {
    case tcp, udp, quic
}

/// A flow or attempt event, encoded exactly as `helper::Event` reads it.
public enum ShieldEvent: Equatable, Sendable {
    case flow(FlowRecord)
    case attempt(service: ServiceID, pid: Int32, remote: SocketAddress, at: Millis, reason: DropReason)

    public var json: [String: Any] {
        switch self {
        case .flow(let f):
            var o: [String: Any] = [
                "event": "flow", "flow": NSNumber(value: f.id), "pid": f.pid, "service": f.service.raw, "proto": f.proto.rawValue,
                "remote": f.remote.description, "inbound": f.inbound, "opened": NSNumber(value: f.opened),
                "up": NSNumber(value: f.up), "down": NSNumber(value: f.down),
                "local": f.local.map { $0.description as Any } ?? NSNull(),
                "closed": f.closed.map { NSNumber(value: $0) as Any } ?? NSNull(),
            ]
            if let p = f.ppid { o["ppid"] = p }
            if let a = f.appPID { o["app_pid"] = a }
            return o
        case .attempt(let service, let pid, let remote, let at, let reason):
            return ["event": "attempt", "service": service.raw, "pid": pid, "remote": remote.description, "at": NSNumber(value: at), "reason": reason.rawValue]
        }
    }
}

public struct FlowRecord: Equatable, Sendable {
    public var id: UInt64
    public var pid: Int32
    public var ppid: Int32?
    public var appPID: Int32?
    public var service: ServiceID
    public var proto: Proto
    public var local: SocketAddress?
    public var remote: SocketAddress
    public var inbound: Bool
    public var opened: Millis
    public var closed: Millis?
    public var up: UInt64 = 0
    public var down: UInt64 = 0

    public init(id: UInt64, pid: Int32, ppid: Int32?, appPID: Int32?, service: ServiceID, proto: Proto, local: SocketAddress?, remote: SocketAddress,
                inbound: Bool, opened: Millis) {
        self.id = id
        self.pid = pid
        self.ppid = ppid
        self.appPID = appPID
        self.service = service
        self.proto = proto
        self.local = local
        self.remote = remote
        self.inbound = inbound
        self.opened = opened
    }
}

extension UInt64 {
    /// `EventLog.drain(since:)` with this returns no events, only the newest sequence.
    public static let headOnly = UInt64.max
}

/// A bounded ring of events with sequence numbers. The extension appends;
/// the bridge drains everything after the last sequence it saw. If the
/// bridge falls behind, the oldest events go and `drain` reports how many.
public final class EventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var buf: [(UInt64, ShieldEvent)] = []
    private var head = 0
    private var next: UInt64 = 1
    public let capacity: Int

    public init(capacity: Int = 65_536) {
        self.capacity = max(1, capacity)
    }

    public func append(_ e: ShieldEvent) {
        lock.lock()
        defer { lock.unlock() }
        if buf.count < capacity {
            buf.append((next, e))
        } else {
            buf[head] = (next, e)
            head = (head + 1) % capacity
        }
        next += 1
    }

    /// Events with sequence > `since`, oldest first, the newest sequence,
    /// and how many events after `since` were overwritten before draining.
    public func drain(since: UInt64, limit: Int = 4096) -> (events: [ShieldEvent], last: UInt64, lost: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        // `.max` asks only where the log is now: a new subscriber wants new
        // events, not the backlog.
        if since == .headOnly { return ([], next - 1, 0) }
        // A `since` from the future means the log restarted (the extension
        // was relaunched): start over from the beginning.
        let since = since >= next ? 0 : since
        let ordered = buf.count < capacity ? buf : Array(buf[head...] + buf[..<head])
        let oldest = ordered.first?.0 ?? next
        let lost = since + 1 < oldest ? oldest - since - 1 : 0
        let fresh = ordered.lazy.filter { $0.0 > since }.prefix(limit)
        let events = fresh.map(\.1)
        let last = fresh.last?.0 ?? max(since, next - 1)
        return (Array(events), last, lost)
    }
}
