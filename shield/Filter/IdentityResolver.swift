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

    func resolve(token data: Data?) -> Identity? {
        guard let data, data.count == MemoryLayout<audit_token_t>.size else { return nil }
        let token = data.withUnsafeBytes { $0.load(as: audit_token_t.self) }
        let key = Key(pid: audit_token_to_pid(token), version: audit_token_to_pidversion(token))
        guard key.pid > 0 else { return nil }
        lock.lock()
        if let (id, at) = cache[key], Date().timeIntervalSince(at) < ttl {
            lock.unlock()
            return id
        }
        lock.unlock()
        guard let service = Self.service(token: data, pid: key.pid) else { return nil }
        let ppid = Self.parent(of: key.pid)
        let id = Identity(pid: key.pid, ppid: ppid, service: service, ancestors: ancestors(from: ppid))
        lock.lock()
        if cache.count > 8192 { cache.removeAll(keepingCapacity: true) }
        cache[key] = (id, Date())
        lock.unlock()
        return id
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
        guard let exe = path(of: pid) else { return nil }
        let bundleID = ServiceIdentity.outerBundle(exe).flatMap { Bundle(path: $0)?.bundleIdentifier }
        return ServiceIdentity.derive(exe: exe, bundleID: bundleID, code: facts(token: token, pid: pid))
    }

    /// The running code's signing facts. Unsigned or unreadable is
    /// `.unsigned`, which identifies by path, as the engine does.
    static func facts(token: Data?, pid: pid_t) -> CodeFacts {
        let attrs: [CFString: Any] = token.map { [kSecGuestAttributeAudit: $0] } ?? [kSecGuestAttributePid: pid]
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess, let code else { return .unsigned }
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
