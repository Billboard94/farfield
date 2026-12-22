import Foundation
import Network
import NetworkExtension
import ShieldCore
import os

/// Farfield Shield's content filter (§10.4).
///
/// A flow is judged once, when it opens:
///
/// - Far-field flows from silenced, airlocked or blocked identities:
///   `.drop()`, and an attempt event.
/// - Everything else: `.allow()`. Byte totals come from the system's own
///   reports.
///
/// The filter never asks for a flow's data. Data filtering makes the kernel
/// hold every packet until the extension answers, for the life of the flow:
/// the likely cause of FaceTime calls losing their outgoing audio and video
/// while the Shield was on. The price is
/// that a flow already open when its service is silenced runs until it closes
/// (F-ACT-3, §10.4). Do not return `filterDataVerdict` here.
final class FilterDataProvider: NEFilterDataProvider {
    private let logger = Logger(subsystem: ShieldConstants.subsystem, category: "filter")
    /// Timing (§10.4): a summary line every `summaryEvery` seconds while
    /// flows arrive, and a line at once for any flow held past `slowVerdict`.
    /// `log stream --predicate 'subsystem == "com.nearfield.farfield.shield" AND category == "timing"'`
    private let timingLog = Logger(subsystem: ShieldConstants.subsystem, category: "timing")
    private let signposter = OSSignposter(subsystem: ShieldConstants.subsystem, category: "timing")
    private let timings: FilterTimings
    private let summaryEvery = 10
    private let slowVerdict: UInt64 = 20_000
    private let identities: IdentityResolver
    private let flows = FlowTable()
    private var watch: DispatchSourceTimer?
    /// Records flows off the verdict path. Serial, so a flow's reports are
    /// handled after the flow itself. Not a low priority: a process has to be
    /// identified before it exits.
    private let recorder = DispatchQueue(label: "\(ShieldConstants.subsystem).recorder", qos: .userInitiated)

    override init() {
        let t = FilterTimings()
        timings = t
        identities = IdentityResolver(timings: t)
        super.init()
    }

    static let service: ShieldService = {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        return ShieldService(store: URL(fileURLWithPath: ShieldConstants.rulesPath), version: version, now: nowMs())
    }()

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        let service = Self.service
        // The rules file can change behind our back (`farfield release
        // --all` while the bridge is down). Check once a second.
        let t = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        t.schedule(deadline: .now() + 1, repeating: 1)
        var tick = 0
        t.setEventHandler { [weak self] in
            service.reloadIfChanged(now: nowMs())
            tick += 1
            if tick % (self?.summaryEvery ?? 10) == 0 { self?.logTimings() }
        }
        t.resume()
        watch = t

        // Every TCP and UDP flow comes to handleNewFlow; near-field ones are
        // let go immediately.
        let any = NENetworkRule(remoteNetwork: nil, remotePrefix: 0, localNetwork: nil, localPrefix: 0, protocol: .any, direction: .any)
        let settings = NEFilterSettings(rules: [NEFilterRule(networkRule: any, action: .filterData)], defaultAction: .allow)
        apply(settings) { error in
            if let error {
                self.logger.error("could not apply filter settings: \(error.localizedDescription, privacy: .public)")
            } else {
                // H1: only serve XPC once the settings are actually applied, so
                // a failed apply never reports the filter as active.
                XPCServer.shared.activate(service: service, identities: self.identities)
            }
            completionHandler(error)
        }
        logger.log("filter started with \(service.current.silences.count, privacy: .public) silences")
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        watch?.cancel()
        XPCServer.shared.deactivate()
        // The configuration goes when Farfield Shield is uninstalled (by its
        // Uninstall button, or by deleting the app): leave no rules behind.
        if reason == .configurationRemoved { Self.service.forgetAll() }
        logger.log("filter stopped (\(reason.rawValue, privacy: .public))")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        let start = FilterTimings.now()
        let signpost = signposter.beginInterval("verdict")
        var service: ServiceID?
        let outcome = evaluate(flow, service: &service)
        signposter.endInterval("verdict", signpost)
        let took = FilterTimings.micros(since: start)
        timings.record(.verdict, micros: took)
        if took >= slowVerdict {
            // The service only, never the endpoint.
            timingLog.log("slow verdict: \(FilterTimings.ms(took), privacy: .public) for \(service?.description ?? "an unidentified process", privacy: .public)")
        }
        switch outcome {
        case .drop:
            return .drop()
        case .pass:
            return .allow()
        case .report:
            let verdict = NEFilterNewFlowVerdict.allow()
            verdict.shouldReport = true
            verdict.statisticsReportFrequency = .medium
            return verdict
        }
    }

    // Never called: no verdict asks for data. Allow, should that ever change.
    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict { .allow() }
    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict { .allow() }
    override func handleInboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict { .allow() }
    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict { .allow() }

    private func logTimings() {
        let summaries = timings.drain()
        let counts = identities.drainCounts()
        guard !summaries.isEmpty else { return }
        timingLog.log("\(FilterTimings.line(summaries, hits: counts.hits, misses: counts.misses), privacy: .public)")
    }

    private enum Outcome {
        /// Allow; nothing to record.
        case pass
        /// Allow, and have the system report byte counts and the close.
        case report
        case drop
    }

    /// The one place a verdict is made. When a rule could match, every doubt
    /// resolves towards the rules: fail closed. `service` is set to the
    /// flow's owner if the verdict needed it (for the timing log).
    private func evaluate(_ flow: NEFilterFlow, service: inout ServiceID?) -> Outcome {
        guard let sf = flow as? NEFilterSocketFlow else { return .pass }
        let rules = Self.service.current
        let now = nowMs()
        let seen = Seen(sf, now: now)
        let far = seen.remote.map { rules.zones.classify($0.ip) } != .near

        switch rules.gate(remote: seen.remote?.ip, now: now) {
        case .near:
            return .pass
        case .open:
            recorder.async { [self] in
                if case .known(let o) = self.owner(of: seen) { self.record(seen, o) }
            }
            return .report
        case .identify:
            break
        }

        let blocked = rules.isBlocked(seen.remote?.ip)
        let owner: Owner
        switch self.owner(of: seen) {
        case .known(let o): owner = o
        case .kernel: return blocked ? .drop : .pass
        case .unknown:
            // Nobody to attribute it to: with identity rules in force, it
            // could be any of them.
            return blocked || rules.hasIdentityRules(now: now) ? .drop : .pass
        }
        service = owner.service
        if case .drop(let reason) = rules.decide(service: owner.service, ancestors: owner.ancestors, remote: seen.remote?.ip, now: now) {
            if let remote = seen.remote {
                Self.service.log.append(.attempt(service: owner.service, pid: owner.pid, remote: remote, at: now, reason: reason))
            }
            return .drop
        }
        guard far else { return .pass }
        recorder.async { [self] in self.record(seen, owner) }
        return .report
    }

    /// What a flow says about itself, read once when it opens.
    private struct Seen {
        let uuid: UUID
        let processToken: Data?
        let appToken: Data?
        let local: SocketAddress?
        let remote: SocketAddress?
        let tcp: Bool
        let inbound: Bool
        let opened: Millis

        init(_ f: NEFilterSocketFlow, now: Millis) {
            uuid = f.identifier
            processToken = f.sourceProcessAuditToken
            appToken = f.sourceAppAuditToken
            local = Endpoints.local(f)
            remote = Endpoints.remote(f)
            tcp = f.socketProtocol == IPPROTO_TCP
            inbound = f.direction == .inbound
            opened = now
        }
    }

    private struct Owner {
        let process: IdentityResolver.Identity
        /// The originating app of delegated traffic (§6.5), when it differs.
        let app: IdentityResolver.Identity?

        var service: ServiceID { (app ?? process).service }
        var pid: pid_t { (app ?? process).pid }
        var ancestors: [ServiceID] { (app ?? process).ancestors + process.ancestors + (app != nil ? [process.service] : []) }
    }

    private enum Ownership {
        case known(Owner)
        case kernel
        case unknown
    }

    private func owner(of seen: Seen) -> Ownership {
        switch identities.resolve(token: seen.processToken) {
        case .kernel: return .kernel
        case .unknown: return .unknown
        case .known(let who):
            var app: IdentityResolver.Identity?
            if case .known(let a) = identities.resolve(token: seen.appToken), a.pid != who.pid { app = a }
            return .known(Owner(process: who, app: app))
        }
    }

    /// Adds an allowed far-field flow to the table and the event stream.
    /// On `recorder` only.
    private func record(_ seen: Seen, _ owner: Owner) {
        guard let remote = seen.remote else { return }
        let proto: Proto = seen.tcp ? .tcp : (remote.port == 443 ? .quic : .udp)
        let r = flows.open(uuid: seen.uuid, pid: owner.process.pid, ppid: owner.process.ppid, appPID: owner.app?.pid, service: owner.service,
                           proto: proto, local: seen.local, remote: remote, inbound: seen.inbound, now: seen.opened)
        Self.service.log.append(.flow(r))
    }

    /// Byte counts and closes, from the system's own accounting.
    override func handle(_ report: NEFilterReport) {
        guard let uuid = report.flow?.identifier else { return }
        let closed = report.event == .flowClosed ? nowMs() : nil
        let up = UInt64(report.bytesOutboundCount), down = UInt64(report.bytesInboundCount)
        recorder.async { [flows] in
            if let r = flows.update(uuid: uuid, up: up, down: down, closed: closed) { Self.service.log.append(.flow(r)) }
        }
    }
}

/// Open far-field flows by the system's flow UUID.
final class FlowTable: @unchecked Sendable {
    private let lock = NSLock()
    private var byUUID: [UUID: FlowRecord] = [:]
    private var next: UInt64 = 1
    private let limit = 100_000

    func open(uuid: UUID, pid: pid_t, ppid: pid_t, appPID: pid_t?, service: ServiceID, proto: Proto, local: SocketAddress?,
              remote: SocketAddress, inbound: Bool, now: Millis) -> FlowRecord {
        lock.lock()
        defer { lock.unlock() }
        let r = FlowRecord(id: next, pid: pid, ppid: ppid > 0 ? ppid : nil, appPID: appPID, service: service, proto: proto, local: local, remote: remote,
                           inbound: inbound, opened: now)
        next += 1
        // Bounded: if reports never arrive for some flows, don't grow forever.
        // NEW-16: at the cap, evict a batch of the oldest so the O(n) scan is
        // amortized over the batch instead of run on every new flow.
        if byUUID.count >= limit {
            let toRemove = byUUID.count - limit * 9 / 10
            if toRemove > 0 {
                var ordered: [(Millis, UUID)] = byUUID.map { ($0.value.opened, $0.key) }
                ordered.sort { $0.0 < $1.0 }
                for entry in ordered.prefix(toRemove) {
                    byUUID.removeValue(forKey: entry.1)
                }
            }
        }
        byUUID[uuid] = r
        return r
    }

    func update(uuid: UUID, up: UInt64, down: UInt64, closed: Millis?) -> FlowRecord? {
        lock.lock()
        defer { lock.unlock() }
        guard var r = byUUID[uuid] else { return nil }
        r.up = max(r.up, up)
        r.down = max(r.down, down)
        r.closed = closed
        if closed != nil { byUUID.removeValue(forKey: uuid) } else { byUUID[uuid] = r }
        return r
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
