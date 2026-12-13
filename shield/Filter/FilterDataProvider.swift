import Foundation
import Network
import NetworkExtension
import ShieldCore
import os

/// Farfield Shield's content filter (§10.4).
///
/// - Near-field flows: `.allow()` at once, no further callbacks.
/// - Far-field flows from silenced, airlocked or blocked identities:
///   `.drop()`, and an attempt event.
/// - Other far-field flows: allowed with data filtering, so a flow that is
///   silenced later is cut at its next data callback (F-ACT-3). Only byte
///   *counts* are read, never payload (P3). Totals come from filter reports.
final class FilterDataProvider: NEFilterDataProvider {
    private let logger = Logger(subsystem: ShieldConstants.subsystem, category: "filter")
    private let identities = IdentityResolver()
    private let flows = FlowTable()
    private var xpc: XPCServer?
    private var watch: DispatchSourceTimer?
    /// How many bytes may pass before the next data callback. Larger is
    /// cheaper; smaller cuts newly-silenced flows sooner.
    private let peekWindow = 1 << 20

    static let service: ShieldService = {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        return ShieldService(store: URL(fileURLWithPath: ShieldConstants.rulesPath), version: version, now: nowMs())
    }()

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        let service = Self.service
        xpc = XPCServer(service: service, identities: identities)
        xpc?.start()
        // The rules file can change behind our back (`farfield release
        // --all` while the bridge is down). Check once a second.
        let t = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        t.schedule(deadline: .now() + 1, repeating: 1)
        t.setEventHandler { service.reloadIfChanged(now: nowMs()) }
        t.resume()
        watch = t

        // Every TCP and UDP flow comes to handleNewFlow; near-field ones are
        // let go immediately.
        let any = NENetworkRule(remoteNetwork: nil, remotePrefix: 0, localNetwork: nil, localPrefix: 0, protocol: .any, direction: .any)
        let settings = NEFilterSettings(rules: [NEFilterRule(networkRule: any, action: .filterData)], defaultAction: .allow)
        apply(settings) { error in
            if let error { self.logger.error("could not apply filter settings: \(error.localizedDescription, privacy: .public)") }
            completionHandler(error)
        }
        logger.log("filter started with \(service.current.silences.count, privacy: .public) silences")
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        watch?.cancel()
        xpc?.stop()
        // The configuration goes when Farfield Shield is uninstalled (by its
        // Uninstall button, or by deleting the app): leave no rules behind.
        if reason == .configurationRemoved { Self.service.forgetAll() }
        logger.log("filter stopped (\(reason.rawValue, privacy: .public))")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        switch evaluate(flow, isNew: true) {
        case .drop:
            return .drop()
        case .pass:
            return .allow()
        case .watch:
            let verdict = NEFilterNewFlowVerdict.filterDataVerdict(withFilterInbound: true, peekInboundBytes: peekWindow, filterOutbound: true,
                                                                  peekOutboundBytes: peekWindow)
            verdict.shouldReport = true
            verdict.statisticsReportFrequency = .medium
            return verdict
        }
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        stillAllowed(flow) ? NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: peekWindow) : .drop()
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        stillAllowed(flow) ? NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: peekWindow) : .drop()
    }

    override func handleInboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        stillAllowed(flow) ? .allow() : .drop()
    }

    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        stillAllowed(flow) ? .allow() : .drop()
    }

    private enum Outcome {
        /// Let it go with no further callbacks.
        case pass
        /// Allow, but keep seeing its data so a later silence can cut it.
        case watch
        case drop
    }

    /// The one place a verdict is made, for new flows and for data callbacks
    /// on flows the table doesn't know (evicted, or opened before a restart).
    /// Every doubt resolves towards the rules: fail closed.
    private func evaluate(_ flow: NEFilterFlow, isNew: Bool) -> Outcome {
        guard let sf = flow as? NEFilterSocketFlow else { return .pass }
        let rules = Self.service.current
        let now = nowMs()
        let remote = Endpoints.remote(sf)
        let zone = remote.map { rules.zones.classify($0.ip) } ?? .far
        // Blocked destinations need no identity: check them first.
        let blocked = rules.isBlocked(remote?.ip)
        if !blocked && zone == .near && !rules.silences.values.contains(where: \.lan) { return .pass }

        let who: IdentityResolver.Identity
        switch identities.resolve(token: sf.sourceProcessAuditToken) {
        case .known(let id): who = id
        case .kernel: return blocked ? .drop : .pass
        case .unknown:
            // Nobody to attribute it to: with identity rules in force, it
            // could be any of them.
            return blocked || rules.hasIdentityRules ? .drop : (zone == .near ? .pass : .watch)
        }
        // Delegated traffic (§6.5): the originating app, when it differs.
        var app: IdentityResolver.Identity?
        if case .known(let a) = identities.resolve(token: sf.sourceAppAuditToken), a.pid != who.pid { app = a }
        let owner = app ?? who
        let ancestors = owner.ancestors + who.ancestors + (app != nil ? [who.service] : [])

        if case .drop(let reason) = rules.decide(service: owner.service, ancestors: ancestors, remote: remote?.ip, now: now) {
            if let remote { Self.service.log.append(.attempt(service: owner.service, pid: owner.pid, remote: remote, at: now, reason: reason)) }
            return .drop
        }
        guard zone == .far, let remote else { return .pass }
        let proto: Proto = sf.socketProtocol == IPPROTO_TCP ? .tcp : (remote.port == 443 ? .quic : .udp)
        let record = flows.open(uuid: flow.identifier, pid: who.pid, ppid: who.ppid, appPID: app?.pid, service: owner.service, ancestors: ancestors,
                                proto: proto, local: Endpoints.local(sf), remote: remote, inbound: sf.direction == .inbound, now: now)
        if isNew { Self.service.log.append(.flow(record)) }
        return .watch
    }

    /// F-ACT-3: a flow whose service was silenced after it opened is cut.
    private func stillAllowed(_ flow: NEFilterFlow) -> Bool {
        guard let t = flows.get(flow.identifier) else { return evaluate(flow, isNew: false) != .drop }
        let now = nowMs()
        if case .drop(let reason) = Self.service.decide(service: t.record.service, ancestors: t.ancestors, remote: t.record.remote.ip, now: now) {
            Self.service.log.append(.attempt(service: t.record.service, pid: t.record.pid, remote: t.record.remote, at: now, reason: reason))
            return false
        }
        return true
    }

    /// Byte counts and closes, from the system's own accounting.
    override func handle(_ report: NEFilterReport) {
        guard let uuid = report.flow?.identifier else { return }
        let closed = report.event == .flowClosed
        if let r = flows.update(uuid: uuid, up: UInt64(report.bytesOutboundCount), down: UInt64(report.bytesInboundCount), closed: closed ? nowMs() : nil) {
            Self.service.log.append(.flow(r))
        }
    }

}

/// Open far-field flows by the system's flow UUID.
final class FlowTable: @unchecked Sendable {
    struct Entry {
        var record: FlowRecord
        let ancestors: [ServiceID]
    }

    private let lock = NSLock()
    private var byUUID: [UUID: Entry] = [:]
    private var next: UInt64 = 1
    private let limit = 100_000

    func open(uuid: UUID, pid: pid_t, ppid: pid_t, appPID: pid_t?, service: ServiceID, ancestors: [ServiceID], proto: Proto, local: SocketAddress?,
              remote: SocketAddress, inbound: Bool, now: Millis) -> FlowRecord {
        lock.lock()
        defer { lock.unlock() }
        let r = FlowRecord(id: next, pid: pid, ppid: ppid > 0 ? ppid : nil, appPID: appPID, service: service, proto: proto, local: local, remote: remote,
                           inbound: inbound, opened: now)
        next += 1
        // Bounded: if reports never arrive for some flows, don't grow forever.
        if byUUID.count >= limit, let oldest = byUUID.min(by: { $0.value.record.opened < $1.value.record.opened })?.key {
            byUUID.removeValue(forKey: oldest)
        }
        byUUID[uuid] = Entry(record: r, ancestors: ancestors)
        return r
    }

    func get(_ uuid: UUID) -> Entry? {
        lock.lock()
        defer { lock.unlock() }
        return byUUID[uuid]
    }

    func update(uuid: UUID, up: UInt64, down: UInt64, closed: Millis?) -> FlowRecord? {
        lock.lock()
        defer { lock.unlock() }
        guard var e = byUUID[uuid] else { return nil }
        e.record.up = max(e.record.up, up)
        e.record.down = max(e.record.down, down)
        e.record.closed = closed
        if closed != nil { byUUID.removeValue(forKey: uuid) } else { byUUID[uuid] = e }
        return e.record
    }
}

enum Endpoints {
    static func remote(_ f: NEFilterSocketFlow) -> SocketAddress? {
        if #available(macOS 15.0, *) {
            return f.remoteFlowEndpoint.flatMap(address)
        }
        return legacy(f, remote: true)
    }

    static func local(_ f: NEFilterSocketFlow) -> SocketAddress? {
        if #available(macOS 15.0, *) {
            return f.localFlowEndpoint.flatMap(address)
        }
        return legacy(f, remote: false)
    }

    static func address(_ e: Network.NWEndpoint) -> SocketAddress? {
        guard case .hostPort(let host, let port) = e else { return nil }
        let ip: ShieldCore.IPAddress?
        switch host {
        case .ipv4(let a): ip = ShieldCore.IPAddress("\(a)")
        case .ipv6(let a): ip = ShieldCore.IPAddress("\(a)")
        case .name: ip = nil // never resolved here (P2)
        @unknown default: ip = nil
        }
        return ip.map { SocketAddress(ip: $0, port: port.rawValue) }
    }

    /// macOS 13 and 14: the NetworkExtension endpoint classes.
    @available(macOS, deprecated: 15.0)
    static func legacy(_ f: NEFilterSocketFlow, remote: Bool) -> SocketAddress? {
        let e: AnyObject? = remote ? f.remoteEndpoint : f.localEndpoint
        guard let h = e as? NWHostEndpoint, let ip = ShieldCore.IPAddress(h.hostname), let port = UInt16(h.port) else { return nil }
        return SocketAddress(ip: ip, port: port)
    }
}

func nowMs() -> Millis {
    Millis(Date().timeIntervalSince1970 * 1000)
}
