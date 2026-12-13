import Foundation

public struct Silence: Equatable, Sendable {
    public let id: ServiceID
    public let until: Millis?
    public let lan: Bool
    /// Ends with this boot session (F-ACT-1 "until restart").
    public let untilRestart: Bool
}

public enum DropReason: String, Sendable {
    case silence
    case blockDest = "block_dest"
    case airlock
}

public enum Decision: Equatable, Sendable {
    case allow
    case drop(DropReason)
}

/// Every rule the Shield enforces, and the decision for one flow. Pure, so
/// the extension's only job is to feed it flows.
public struct RuleSet: Equatable, Sendable {
    public var silences: [ServiceID: Silence] = [:]
    public var blocked: Set<CIDR> = []
    public var airlocked: Set<ServiceID> = []
    public var zones = ZoneMap()

    public init() {}

    public static func == (a: RuleSet, b: RuleSet) -> Bool {
        a.silences == b.silences && a.blocked == b.blocked && a.airlocked == b.airlocked && a.zones.lanNear == b.zones.lanNear
            && a.zones.userNear == b.zones.userNear
    }

    /// Applies one rule-changing op. Returns an error text for the ack, or
    /// nil. A description of each change goes to the unified log (§10.2).
    @discardableResult
    public mutating func apply(_ op: Op) -> String? {
        switch op {
        case .silence(let id, let until, let lan, let untilRestart):
            silences[id] = Silence(id: id, until: until, lan: lan, untilRestart: untilRestart)
        case .release(let id):
            if silences.removeValue(forKey: id) == nil { return "not silenced" }
        case .releaseAll:
            silences.removeAll()
            blocked.removeAll()
            airlocked.removeAll()
        case .blockDest(let c):
            blocked.insert(c)
        case .unblockDest(let c):
            if blocked.remove(c) == nil { return "not blocked" }
        case .airlock(let id, let on):
            if on { airlocked.insert(id) } else { airlocked.remove(id) }
        case .zones(let lanNear, let near):
            zones = ZoneMap(lanNear: lanNear, userNear: near)
        case .hello, .snapshot, .subscribe, .rules:
            return "not a rule change"
        }
        return nil
    }

    public mutating func expire(now: Millis) {
        silences = silences.filter { $0.value.until.map { $0 > now } ?? true }
    }

    /// The verdict for a flow from `service` (or a process descending from
    /// one of `ancestors`, for airlock's spawned scope) to `remote`.
    public func decide(service: ServiceID, ancestors: [ServiceID] = [], remote: IPAddress, now: Millis) -> Decision {
        if blocked.contains(where: { $0.contains(remote) }) { return .drop(.blockDest) }
        let silence = silences[service].flatMap { s in s.until.map { $0 > now } ?? true ? s : nil }
        switch zones.classify(remote) {
        case .near:
            return silence?.lan == true ? .drop(.silence) : .allow
        case .far:
            if silence != nil { return .drop(.silence) }
            if airlocked.contains(service) || ancestors.contains(where: airlocked.contains) { return .drop(.airlock) }
            return .allow
        }
    }

    /// True when nothing would ever be dropped: the filter can stay out of
    /// the data path entirely.
    public var isEmpty: Bool { silences.isEmpty && blocked.isEmpty && airlocked.isEmpty }

    // MARK: persistence

    /// Rules survive extension restarts and reboots, except "until restart"
    /// silences, which end with the boot session they were made in.
    public func encoded(bootID: String) -> Data {
        let obj: [String: Any] = [
            "v": 1,
            "boot": bootID,
            "silences": silences.values.sorted { $0.id < $1.id }.map { s -> [String: Any] in
                ["id": s.id.raw, "until": s.until.map { NSNumber(value: $0) } ?? NSNull(), "lan": s.lan, "until_restart": s.untilRestart]
            },
            "blocked": blocked.map(\.description).sorted(),
            "airlocked": airlocked.map(\.raw).sorted(),
            "lan_near": zones.lanNear,
            "near": zones.userNear.map(\.description),
        ]
        return (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .prettyPrinted])) ?? Data()
    }

    /// Reads a rules file. Invalid entries are skipped, not fatal: a damaged
    /// file must never leave the Shield without its other rules.
    public static func decode(_ data: Data, bootID: String, now: Millis) -> RuleSet {
        var r = RuleSet()
        guard let d = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return r }
        let sameBoot = (d["boot"] as? String) == bootID
        for s in d["silences"] as? [[String: Any]] ?? [] {
            guard let raw = s["id"] as? String, let id = try? ServiceID(parsing: raw) else { continue }
            let until = (s["until"] as? NSNumber).map { $0.int64Value }
            let restart = (s["until_restart"] as? Bool) ?? false
            if restart && !sameBoot { continue }
            if let u = until, u <= now { continue }
            r.silences[id] = Silence(id: id, until: until, lan: (s["lan"] as? Bool) ?? false, untilRestart: restart)
        }
        r.blocked = Set((d["blocked"] as? [String] ?? []).compactMap(CIDR.init).filter { $0.prefix != 0 })
        r.airlocked = Set((d["airlocked"] as? [String] ?? []).compactMap { try? ServiceID(parsing: $0) })
        r.zones = ZoneMap(lanNear: (d["lan_near"] as? Bool) ?? true, userNear: (d["near"] as? [String] ?? []).compactMap(CIDR.init).filter { $0.prefix != 0 })
        return r
    }
}

/// Identifies the current boot session (`kern.bootsessionuuid`).
public func currentBootID() -> String {
    var size = 0
    guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0 else { return "unknown" }
    var buf = [CChar](repeating: 0, count: size)
    guard sysctlbyname("kern.bootsessionuuid", &buf, &size, nil, 0) == 0 else { return "unknown" }
    return String(cString: buf)
}
