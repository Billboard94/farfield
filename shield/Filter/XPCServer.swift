import Foundation
import ShieldCore
import os

/// The extension's Mach service for the bridge. Only the bridge signed by
/// the same team, with its own identifier, may connect.
final class XPCServer: NSObject, NSXPCListenerDelegate, ShieldXPC {
    private let service: ShieldService
    private let identities: IdentityResolver
    private var listener: NSXPCListener?
    private let logger = Logger(subsystem: ShieldConstants.subsystem, category: "xpc")

    init(service: ShieldService, identities: IdentityResolver) {
        self.service = service
        self.identities = identities
    }

    func start() {
        guard let mach = Self.machServiceName else {
            logger.fault("no NEMachServiceName in Info.plist")
            return
        }
        let l = NSXPCListener(machServiceName: mach)
        l.delegate = self
        l.resume()
        listener = l
    }

    func stop() {
        listener?.invalidate()
        listener = nil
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
        let requester: Requester
        if case .known(let who) = identities.resolve(token: peerToken) {
            requester = .known(service: who.service, ancestors: who.ancestors)
        } else {
            requester = .unknown
        }
        reply(service.handle(line, mayChange: mayChange, requester: requester, approved: approved, now: nowMs()))
    }

    func events(since: UInt64, reply: @escaping (Data, UInt64, UInt64) -> Void) {
        let d = service.log.drain(since: since)
        var out = Data()
        for e in d.events { out.append(Wire.line(e.json)) }
        reply(out, d.last, d.lost)
    }
}
