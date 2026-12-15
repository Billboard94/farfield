import Darwin
import Foundation
import Security
import ShieldCore

/// Who is behind a flow: the process from its audit token, its code
/// identity as the kernel sees the *running* code (SecCode with the audit
/// token, not the file on disk), and the service id farfield's engine would
/// give it. Cached per (pid, pidversion), so pid reuse can't inherit an
/// identity.
final class IdentityResolver: @unchecked Sendable {
    struct Identity {
        let pid: pid_t
        let ppid: pid_t
        let service: ServiceID
        /// Services of the parent chain, nearest first (airlock's spawned scope).
        let ancestors: [ServiceID]
    }

    private struct Key: Hashable {
        let pid: pid_t
        let version: Int32
    }

    private let lock = NSLock()
    private var cache: [Key: (Identity, Date)] = [:]
    private let ttl: TimeInterval = 300
    private let timings: FilterTimings?
    private var hits = 0
    private var misses = 0

    init(timings: FilterTimings? = nil) {
        self.timings = timings
    }

    /// Cache hits and misses since the last call, which resets them.
    func drainCounts() -> (hits: Int, misses: Int) {
        lock.lock()
        defer { hits = 0; misses = 0; lock.unlock() }
        return (hits, misses)
    }

    enum Resolution {
        case known(Identity)
        /// The kernel itself (pid 0): never subject to rules.
        case kernel
        /// A process that couldn't be identified (gone, or unreadable).
        case unknown
    }

    func resolve(token data: Data?) -> Resolution {
        guard let data, data.count == MemoryLayout<audit_token_t>.size else { return .unknown }
        let token = data.withUnsafeBytes { $0.load(as: audit_token_t.self) }
        let key = Key(pid: audit_token_to_pid(token), version: audit_token_to_pidversion(token))
        if key.pid == 0 { return .kernel }
        guard key.pid > 0 else { return .unknown }
        lock.lock()
        if let (id, at) = cache[key], Date().timeIntervalSince(at) < ttl {
            hits += 1
            lock.unlock()
            return .known(id)
        }
        misses += 1
        lock.unlock()
        let start = FilterTimings.now()
        // Path and parent are read by pid first; the token is validated after
        // (inside `service`), so a pid that was reused or exec'd in between
        // fails the check instead of lending its identity.
        let ppid = Self.parent(of: key.pid)
        guard let service = Self.service(token: data, pid: key.pid) else { return .unknown }
        let walk = FilterTimings.now()
        let chain = ancestors(from: ppid)
        timings?.record(.ancestors, micros: FilterTimings.micros(since: walk))
        timings?.record(.identity, micros: FilterTimings.micros(since: start))
        let id = Identity(pid: key.pid, ppid: ppid, service: service, ancestors: chain)
        lock.lock()
        if cache.count > 8192 { cache.removeAll(keepingCapacity: true) }
        cache[key] = (id, Date())
        lock.unlock()
        return .known(id)
    }

    /// Parent services up to launchd, at most 16 levels. Ancestors are
    /// identified by pid (no audit token for them), so code facts come from
    /// SecCode by pid; good enough for airlock's "descends from the runtime".
    private func ancestors(from start: pid_t) -> [ServiceID] {
        var out: [ServiceID] = []
        var pid = start
        var seen = Set<pid_t>()
        while pid > 1, out.count < 16, seen.insert(pid).inserted {
            if let s = Self.service(token: nil, pid: pid) { out.append(s) }
            pid = Self.parent(of: pid)
        }
        return out
    }

    static func parent(of pid: pid_t) -> pid_t {
        var info = proc_bsdinfo()
        let n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size))
        return n == Int32(MemoryLayout<proc_bsdinfo>.size) ? pid_t(info.pbi_ppid) : 0
    }

    static func path(of pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        return n > 0 ? String(cString: buf) : nil
    }

    static func service(token: Data?, pid: pid_t) -> ServiceID? {
        guard let exe = path(of: pid), let code = facts(token: token, pid: pid) else { return nil }
        // Only an id the bundle's own valid signature binds, from the same
        // signer as the running code; never the editable Info.plist on disk.
        let bundleID = ServiceIdentity.outerBundle(exe).flatMap(bundles.signer).flatMap { $0.vouches(for: code) ? $0.id : nil }
        return ServiceIdentity.derive(exe: exe, bundleID: bundleID, code: code)
    }

    static let bundles = BundleSignerCache()

    /// The running code's signing facts. Unsigned code is `.unsigned`, which
    /// identifies by path, as the engine does. `nil` when an audit token no
    /// longer names a live process image (exited, or exec'd since): the
    /// caller must not fall back to whatever the pid is now.
    static func facts(token: Data?, pid: pid_t) -> CodeFacts? {
        let attrs: [CFString: Any] = token.map { [kSecGuestAttributeAudit: $0] } ?? [kSecGuestAttributePid: pid]
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess, let code else {
            return token == nil ? .unsigned : nil
        }
        let valid = SecCodeCheckValidity(code, [], nil) == errSecSuccess
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return .unsigned }
        var info: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        guard SecCodeCopySigningInformation(staticCode, flags, &info) == errSecSuccess, let d = info as? [CFString: Any] else { return .unsigned }
        let ident = d[kSecCodeInfoIdentifier] as? String
        let team = d[kSecCodeInfoTeamIdentifier] as? String
        let csFlags = (d[kSecCodeInfoFlags] as? NSNumber)?.uint32Value ?? 0
        let platform = ((d[kSecCodeInfoPlatformIdentifier] as? NSNumber)?.intValue ?? 0) != 0
        // kSecCodeSignatureAdhoc, and linker-signed (0x20000).
        let adhoc = csFlags & (0x2 | 0x20000) != 0
        return CodeFacts(valid: valid, adhoc: adhoc, platform: platform, identifier: ident, teamID: team)
    }
}

/// Bundle signatures by path, re-validated when the Info.plist or the
/// executables change.
final class BundleSignerCache: @unchecked Sendable {
    private let lock = NSLock()
    private var map: [String: (stamp: [Date?], signer: BundleSigner?)] = [:]

    func signer(_ bundle: String) -> BundleSigner? {
        let stamp = [bundle + "/Contents/Info.plist", bundle + "/Contents/MacOS"].map {
            (try? FileManager.default.attributesOfItem(atPath: $0))?[.modificationDate] as? Date
        }
        lock.lock()
        if let hit = map[bundle], hit.stamp == stamp {
            lock.unlock()
            return hit.signer
        }
        lock.unlock()
        let s = Self.validate(bundle)
        lock.lock()
        if map.count > 4096 { map.removeAll(keepingCapacity: true) }
        map[bundle] = (stamp, s)
        lock.unlock()
        return s
    }

    static func validate(_ bundle: String) -> BundleSigner? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: bundle) as CFURL, [], &code) == errSecSuccess, let code,
              // Code directory and special slots (Info.plist among them), not every resource.
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil) == errSecSuccess else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [CFString: Any], let plist = d[kSecCodeInfoPList] as? [String: Any],
              let raw = plist["CFBundleIdentifier"] as? String else { return nil }
        let id = ServiceIdentity.cleanName(raw)
        guard !id.isEmpty, id.utf8.count <= 256 else { return nil }
        let flags = (d[kSecCodeInfoFlags] as? NSNumber)?.uint32Value ?? 0
        let platform = ((d[kSecCodeInfoPlatformIdentifier] as? NSNumber)?.intValue ?? 0) != 0
        if flags & 0x2 != 0 && !platform { return nil } // ad hoc
        return BundleSigner(id: id, teamID: d[kSecCodeInfoTeamIdentifier] as? String, platform: platform)
    }
}
