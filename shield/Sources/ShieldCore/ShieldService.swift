import Foundation
import os

/// The XPC interface between the bridge (LaunchAgent, runs as the user) and
/// the filter extension (runs as root). Lines in, lines out: the extension
/// parses and validates every request itself (SEC-3), whatever the bridge
/// already checked.
@objc public protocol ShieldXPC {
    /// One protocol request line. `mayChange` is the bridge's verdict that
    /// the peer is the console user (§10.2); `peerToken` is the requesting
    /// process's audit token (LOCAL_PEERTOKEN), so the extension can check
    /// who is asking. A change that loosens the rules needs `approved`: the
    /// user said yes in the bridge's prompt for this client.
    func request(_ line: Data, mayChange: Bool, peerToken: Data?, approved: Bool, reply: @escaping (Data) -> Void)
    /// Event lines after sequence `since`, the newest sequence, and how many
    /// events were lost to overflow.
    func events(since: UInt64, reply: @escaping (Data, UInt64, UInt64) -> Void)
}

public enum ShieldConstants {
    public static let subsystem = "com.nearfield.farfield.shield"
    /// Capabilities announced in `hello` (helper.rs `Cap`).
    public static let caps = ["silence", "block_dest", "airlock", "events", "delegation"]
    /// The extension's rules file. Root-owned; `farfield release --all`
    /// deletes it with an authorization prompt when the bridge is gone.
    public static let rulesPath = "/Library/Application Support/Farfield Shield/rules.json"
}

/// The process behind a request, as far as the extension could tell.
public enum Requester: Sendable {
    case known(service: ServiceID, ancestors: [ServiceID])
    case unknown
}

public final class ShieldService: @unchecked Sendable {
    private let lock = NSLock()
    private var rules: RuleSet
    private let store: URL?
    private let bootID: String
    private var written: (Date, UInt64)?
    public let log: EventLog
    public let version: String
    /// Called after every rule change, outside the lock.
    public var onChange: ((RuleSet) -> Void)?
    private let logger = Logger(subsystem: ShieldConstants.subsystem, category: "rules")

    public init(store: URL?, bootID: String = currentBootID(), version: String, now: Millis, log: EventLog = EventLog()) {
        self.store = store
        self.bootID = bootID
        self.version = version
        self.log = log
        if let store, let data = try? Data(contentsOf: store) {
            rules = RuleSet.decode(data, bootID: bootID, now: now)
        } else {
            rules = RuleSet()
        }
        written = store.flatMap(Self.stamp)
    }

    public var current: RuleSet {
        lock.lock()
        defer { lock.unlock() }
        return rules
    }

    public func decide(service: ServiceID, ancestors: [ServiceID], remote: IPAddress?, now: Millis) -> Decision {
        current.decide(service: service, ancestors: ancestors, remote: remote, now: now)
    }

    /// Handles one request line and returns the reply line.
    public func handle(_ line: Data, mayChange: Bool, requester: Requester, approved: Bool, now: Millis) -> Data {
        let req: Request
        do {
            req = try Request.parse(line, now: now)
        } catch {
            return Wire.ack("\(error)")
        }
        switch req.op {
        case .hello:
            return Wire.hello(caps: ShieldConstants.caps, version: version)
        case .rules:
            lock.lock()
            rules.expire(now: now)
            let r = rules
            lock.unlock()
            return Wire.rules(r)
        case .subscribe:
            // The bridge turns the connection into an event stream.
            return Wire.ack()
        case .snapshot:
            return Wire.ack("snapshot is farfieldd's (Linux); the Shield streams events instead")
        default:
            guard mayChange else {
                logger.notice("refused a rule change from a non-console user")
                return Wire.ack("only the console user may change rules")
            }
            lock.lock()
            if let refusal = refusal(req.op, requester: requester, now: now) {
                lock.unlock()
                logger.notice("refused a rule change: \(refusal, privacy: .public)")
                return Wire.ack(refusal)
            }
            if rules.loosens(req.op) && !approved {
                lock.unlock()
                // Only an identified requester gets as far as a prompt
                // (`refusal` turned away unknown ones), and the prompt names
                // it as the filter resolved it from the audit token.
                guard case .known(let who, _) = requester else { return Wire.ack("could not identify the process asking") }
                return Wire.needsApproval(Self.describe(req.op), requester: ServiceIdentity.printable(who.raw))
            }
            let error = rules.apply(req.op)
            rules.expire(now: now)
            let r = rules
            if error == nil { persist(r) }
            lock.unlock()
            if let error { return Wire.ack(error) }
            logger.log("rule change: \(String(describing: req.op), privacy: .public)")
            onChange?(r)
            return Wire.ack()
        }
    }

    /// What a loosening change does, for the approval prompt.
    public static func describe(_ op: Op) -> String {
        ServiceIdentity.printable(describeRaw(op))
    }

    private static func describeRaw(_ op: Op) -> String {
        switch op {
        case .release(let id): return "release the silence on \(id.raw)"
        case .releaseAll: return "release every silence, block and airlock"
        case .unblockDest(let c): return "unblock \(c)"
        case .airlock(let id, _): return "lift the airlock on \(id.raw)"
        case .silence(let id, _, _, _): return "change the silence on \(id.raw)"
        case .zones: return "treat more networks as near field"
        default: return "change Farfield Shield's rules"
        }
    }

    /// Caller holds the lock.
    private func refusal(_ op: Op, requester: Requester, now: Millis) -> String? {
        switch requester {
        case .known(let service, let ancestors) where rules.restricts(service: service, ancestors: ancestors, now: now):
            return "a silenced or airlocked service (or a process it started) cannot change Farfield Shield's rules; run farfield from a terminal that isn't silenced"
        case .unknown where rules.loosens(op):
            return "could not identify the process asking to loosen a rule"
        default:
            return nil
        }
    }

    /// Picks up an outside change to the rules file: `farfield release
    /// --all` deleting it while the bridge is down. A missing file means no
    /// rules; that is the fail-safe direction.
    public func reloadIfChanged(now: Millis) {
        guard let store else { return }
        let stamp = Self.stamp(store)
        lock.lock()
        guard stamp?.0 != written?.0 || stamp?.1 != written?.1 else {
            lock.unlock()
            return
        }
        written = stamp
        rules = stamp == nil ? RuleSet() : (try? Data(contentsOf: store)).map { RuleSet.decode($0, bootID: bootID, now: now) } ?? RuleSet()
        let r = rules
        lock.unlock()
        logger.log("rules file changed outside the Shield; reloaded (\(r.silences.count, privacy: .public) silences)")
        onChange?(r)
    }

    /// Uninstall (§16 M2): every rule goes, and so does the file, so a
    /// later reinstall starts clean.
    public func forgetAll() {
        lock.lock()
        rules = RuleSet()
        if let store { unlink(store.path) }
        written = nil
        let r = rules
        lock.unlock()
        logger.log("filter configuration removed: all rules deleted")
        onChange?(r)
    }

    private func persist(_ r: RuleSet) {
        guard let store else { return }
        let dir = store.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
            let tmp = dir.appendingPathComponent(".rules.\(getpid()).tmp")
            try r.encoded(bootID: bootID).write(to: tmp, options: .atomic)
            chmod(tmp.path, 0o600)
            guard rename(tmp.path, store.path) == 0 else { throw POSIXError(.EIO) }
            written = Self.stamp(store)
        } catch {
            logger.error("could not save rules: \(String(describing: error), privacy: .public)")
        }
    }

    private static func stamp(_ url: URL) -> (Date, UInt64)? {
        guard let a = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return ((a[.modificationDate] as? Date) ?? .distantPast, (a[.systemFileNumber] as? UInt64) ?? 0)
    }
}
