import Foundation
import ShieldCore
import os

/// The extension's Mach service for the bridge. Only the bridge signed by
/// the same team, with its own identifier, may connect.
///
/// One per process, for the life of the process: a Mach service can be
/// checked in only once, so a listener invalidated by `stopFilter` could not
/// be brought back when NetworkExtension calls `startFilter` again in the
/// same process (Shield turned off, then on). The bridge's look-ups then
/// failed and farfield fell back to watch-only. Instead the listener stays,
/// and `activate`/`deactivate` say whether it serves.
final class XPCServer: NSObject, NSXPCListenerDelegate, ShieldXPC {
    static let shared = XPCServer()

    private let lock = NSLock()
    private var listener: NSXPCListener?
    /// The running filter's state; nil while the filter is stopped.
    private var active: (service: ShieldService, identities: IdentityResolver)?
    private let logger = Logger(subsystem: ShieldConstants.subsystem, category: "xpc")

    private override init() {}

    /// Serves `service` from now on, checking the Mach service in on first use.
    func activate(service: ShieldService, identities: IdentityResolver) {
        lock.lock()
        defer { lock.unlock() }
        active = (service, identities)
        guard listener == nil else { return }
        guard let mach = Self.machServiceName else {
            logger.fault("no NEMachServiceName in Info.plist")
            return
        }
        let l = NSXPCListener(machServiceName: mach)
        l.delegate = self
        l.resume()
        listener = l
    }

    /// The filter stopped: answer that it is not active, but keep the
    /// listener so a later `activate` serves again.
    func deactivate() {
        lock.lock()
        active = nil
        lock.unlock()
    }

    private var current: (service: ShieldService, identities: IdentityResolver)? {
        lock.lock()
        defer { lock.unlock() }
        return active
    }

    static var machServiceName: String? {
        (Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any])?["NEMachServiceName"] as? String
    }

    /// `anchor apple generic` + our Team ID + the bridge's identifier.
    static var clientRequirement: String? {
        guard let team = Bundle.main.object(forInfoDictionaryKey: "FarfieldTeamID") as? String, !team.isEmpty,
              team.allSatisfy({ $0.isLetter || $0.isNumber }) else { return nil }
        return "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and identifier \"com.nearfield.farfield.shield.bridge\""
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        // Fail closed: without a requirement there is no way to tell our
        // bridge from any other process, so nobody gets in.
        guard let req = Self.clientRequirement else {
            logger.fault("no FarfieldTeamID in Info.plist; refusing XPC clients")
            return false
        }
        c.setCodeSigningRequirement(req)
        c.exportedInterface = NSXPCInterface(with: ShieldXPC.self)
        c.exportedObject = self
        c.resume()
        return true
    }

    func request(_ line: Data, mayChange: Bool, peerToken: Data?, approved: Bool, reply: @escaping (Data) -> Void) {
        guard let (service, identities) = current else {
            reply(Wire.ack("Farfield Shield's filter is not active. Open Farfield Shield and turn it on."))
            return
        }
        let requester: Requester
        if case .known(let who) = identities.resolve(token: peerToken) {
            requester = .known(service: who.service, ancestors: who.ancestors)
        } else {
            requester = .unknown
        }
        reply(service.handle(line, mayChange: mayChange, requester: requester, approved: approved, now: nowMs()))
    }

    func events(since: UInt64, reply: @escaping (Data, UInt64, UInt64) -> Void) {
        guard let (service, _) = current else {
            reply(Data(), since, 0)
            return
        }
        let d = service.log.drain(since: since)
        var out = Data()
        for e in d.events { out.append(Wire.line(e.json)) }
        reply(out, d.last, d.lost)
    }
}
