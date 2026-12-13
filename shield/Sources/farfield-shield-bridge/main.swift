// farfield-shield-bridge: the LaunchAgent half of Farfield Shield (§10.4).
//
// Serves the §10.2 socket at ~/Library/Application Support/farfield/
// shield.sock for farfield (unprivileged) and relays to the filter
// extension (root) over XPC. It holds no rules itself, makes no network
// connections (P1), and accepts only the user it runs as; rule changes only
// from the console user.

import CoreFoundation
import Darwin
import Foundation
import ShieldCore
import SystemConfiguration
import os

let logger = Logger(subsystem: ShieldConstants.subsystem, category: "bridge")
let maxClients = 16

// MARK: XPC to the extension

final class ExtensionLink: @unchecked Sendable {
    private let lock = NSLock()
    private var conn: NSXPCConnection?
    let machService: String

    init(machService: String) {
        self.machService = machService
    }

    private func proxy(_ onError: @escaping (Error) -> Void) -> ShieldXPC? {
        lock.lock()
        defer { lock.unlock() }
        if conn == nil {
            // .privileged: the extension's Mach service lives in the system
            // domain. The extension checks this bridge's code signature.
            let c = NSXPCConnection(machServiceName: machService, options: .privileged)
            c.remoteObjectInterface = NSXPCInterface(with: ShieldXPC.self)
            c.invalidationHandler = { [weak self] in self?.drop() }
            c.interruptionHandler = { [weak self] in self?.drop() }
            c.resume()
            conn = c
        }
        return conn?.remoteObjectProxyWithErrorHandler(onError) as? ShieldXPC
    }

    private func drop() {
        lock.lock()
        conn = nil
        lock.unlock()
    }

    /// Synchronous call with a 3 s budget, like the protocol's own timeouts.
    func request(_ line: Data, mayChange: Bool, peerToken: Data?, approved: Bool) -> Data {
        let done = DispatchSemaphore(value: 0)
        var out = Wire.ack("Farfield Shield's filter is not active. Open Farfield Shield and allow it in System Settings → General → Login Items & Extensions.")
        let box = NSLock()
        guard let p = proxy({ _ in done.signal() }) else { return out }
        p.request(line, mayChange: mayChange, peerToken: peerToken, approved: approved) { reply in
            box.lock()
            out = reply
            box.unlock()
            done.signal()
        }
        if done.wait(timeout: .now() + 3) == .timedOut {
            return Wire.ack("Farfield Shield's filter did not answer in time")
        }
        box.lock()
        defer { box.unlock() }
        return out
    }

    func events(since: UInt64) -> (Data, UInt64, UInt64)? {
        let done = DispatchSemaphore(value: 0)
        var out: (Data, UInt64, UInt64)?
        let box = NSLock()
        guard let p = proxy({ _ in done.signal() }) else { return nil }
        p.events(since: since) { data, last, lost in
            box.lock()
            out = (data, last, lost)
            box.unlock()
            done.signal()
        }
        guard done.wait(timeout: .now() + 3) == .success else { return nil }
        box.lock()
        defer { box.unlock() }
        return out
    }
}

// MARK: peers

/// The console user's uid, or nil when nobody is logged in at the console.
func consoleUID() -> uid_t? {
    var uid: uid_t = 0
    guard let name = SCDynamicStoreCopyConsoleUser(nil, &uid, nil) as String?, name != "loginwindow" else { return nil }
    return uid
}

/// The connecting process's audit token, so the extension can tell which
/// service is asking (a silenced one may not change rules).
func peerToken(_ fd: Int32) -> Data? {
    var token = audit_token_t()
    var len = socklen_t(MemoryLayout<audit_token_t>.size)
    guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0, len == MemoryLayout<audit_token_t>.size else { return nil }
    return withUnsafeBytes(of: &token) { Data($0) }
}

func peerUID(_ fd: Int32) -> uid_t? {
    var uid: uid_t = 0, gid: gid_t = 0
    return getpeereid(fd, &uid, &gid) == 0 ? uid : nil
}

// MARK: approval

/// Asks the user whether a client may loosen the rules. One prompt at a
/// time; "Don't Allow" is the default button, so a stray Return never
/// approves. Programs can't click it without Accessibility access.
enum Approval {
    private static let lock = NSLock()

    static func ask(program: String, pid: pid_t, service: String, what: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let message = """
        \(program) (pid \(pid), identified as \(service)) wants to \(what).

        Allow only if you just asked farfield to do this. If you allow it, this program can loosen Farfield Shield's rules until it quits.
        """
        var response: CFOptionFlags = 0
        let r = CFUserNotificationDisplayAlert(
            120, CFOptionFlags(kCFUserNotificationCautionAlertLevel), nil, nil, nil,
            "Loosen Farfield Shield's rules?" as CFString, message as CFString,
            "Don't Allow" as CFString, "Allow" as CFString, nil, &response)
        let allowed = r == 0 && (response & 0x3) == CFOptionFlags(kCFUserNotificationAlternateResponse)
        logger.log("approval for \(program, privacy: .public) to \(what, privacy: .public): \(allowed ? "allowed" : "refused", privacy: .public)")
        return allowed
    }

    /// The program behind a connection, read through its audit token (not
    /// its pid, which could have been reused). `nil` when the token no
    /// longer names a live image: then nobody is asked anything.
    static func program(_ token: Data?) -> (String, pid_t)? {
        guard let token, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        var t = token.withUnsafeBytes { $0.load(as: audit_token_t.self) }
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath_audittoken(&t, &buf, UInt32(buf.count)) > 0 else { return nil }
        return ("“\(ServiceIdentity.printable(String(cString: buf)))”", audit_token_to_pid(t))
    }
}

// MARK: socket

func socketPath() -> String {
    if let p = ProcessInfo.processInfo.environment["FARFIELD_SHIELD_SOCKET"], p.hasPrefix("/") { return p }
    return NSHomeDirectory() + "/Library/Application Support/farfield/shield.sock"
}

func unixAddress(_ path: String) -> sockaddr_un? {
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
    withUnsafeMutableBytes(of: &addr.sun_path) { p in
        for (i, b) in bytes.enumerated() { p[i] = b }
        p[bytes.count] = 0
    }
    return addr
}

/// True when something accepts connections at `path`.
func isLive(_ path: String) -> Bool {
    guard var addr = unixAddress(path) else { return false }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    return withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } } == 0
}

func listen(at path: String) -> Int32 {
    let dir = (path as NSString).deletingLastPathComponent
    mkdir(dir, 0o700)
    // Never follow or replace something that isn't our own stale socket,
    // and never take over from a bridge that is still serving.
    var st = stat()
    if lstat(path, &st) == 0 {
        guard (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == getuid() else {
            logger.fault("refusing to replace \(path, privacy: .public): not our socket")
            exit(1)
        }
        if isLive(path) {
            logger.notice("another bridge is serving \(path, privacy: .public); exiting")
            exit(0)
        }
        unlink(path)
    }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { exit(1) }
    guard var addr = unixAddress(path) else {
        logger.fault("socket path too long")
        exit(1)
    }
    let old = umask(0o177) // socket created 0600
    let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    umask(old)
    guard ok == 0, Darwin.listen(fd, 8) == 0 else {
        logger.fault("cannot listen on \(path, privacy: .public): \(String(cString: strerror(errno)), privacy: .public)")
        exit(1)
    }
    return fd
}

/// Reads newline-terminated lines, at most `maxLine` bytes each.
final class LineReader {
    let fd: Int32
    private var buf = Data()

    init(fd: Int32) {
        self.fd = fd
    }

    func next() -> Data? {
        while true {
            if let nl = buf.firstIndex(of: 0x0A) {
                let line = buf[buf.startIndex..<nl]
                buf.removeSubrange(buf.startIndex...nl)
                return Data(line)
            }
            if buf.count > maxLine { return nil }
            var chunk = [UInt8](repeating: 0, count: 65_536)
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { return nil }
            buf.append(contentsOf: chunk[0..<n])
        }
    }
}

func writeAll(_ fd: Int32, _ data: Data) -> Bool {
    data.withUnsafeBytes { p in
        var off = 0
        while off < p.count {
            let n = write(fd, p.baseAddress! + off, p.count - off)
            if n <= 0 { return false }
            off += n
        }
        return true
    }
}

func isSubscribe(_ line: Data) -> Bool {
    ((try? JSONSerialization.jsonObject(with: line)) as? [String: Any])?["op"] as? String == "subscribe"
}

func serve(_ fd: Int32, link: ExtensionLink) {
    defer { close(fd) }
    var on: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    guard let uid = peerUID(fd), uid == getuid() else {
        logger.notice("refused a connection from another user")
        return
    }
    // Taken once, at connect: the process that opened the connection.
    let token = peerToken(fd)
    // Approval holds for this connection (this client process) only.
    var approved = false
    var refusedUntil = Date.distantPast
    let reader = LineReader(fd: fd)
    while let line = reader.next() {
        let mayChange = consoleUID() == uid
        var reply = link.request(line, mayChange: mayChange, peerToken: token, approved: approved)
        if let (what, service) = Wire.isApprovalRequest(reply), mayChange, Date() >= refusedUntil, let (program, pid) = Approval.program(token) {
            if Approval.ask(program: program, pid: pid, service: service, what: what) {
                approved = true
                reply = link.request(line, mayChange: mayChange, peerToken: token, approved: true)
            } else {
                // No prompt storms: a refusal stands for a while.
                refusedUntil = Date().addingTimeInterval(30)
            }
        }
        guard writeAll(fd, reply) else { return }
        if isSubscribe(line), reply.range(of: Data("\"ok\":true".utf8)) != nil {
            stream(fd, link: link)
            return
        }
    }
}

/// Streams events until the peer goes away.
func stream(_ fd: Int32, link: ExtensionLink) {
    // Start from "now": a subscriber wants new events, not the backlog.
    var since = link.events(since: .headOnly)?.1 ?? 0
    var lostCarry: UInt64 = 0
    while true {
        if let (data, last, lost) = link.events(since: since) {
            since = last
            lostCarry += lost
            if lostCarry > 0, writeAll(fd, Wire.line(["event": "lost", "count": NSNumber(value: lostCarry)])) {
                lostCarry = 0
            }
            if !data.isEmpty, !writeAll(fd, data) { return }
        }
        // A peer that hung up shows as readable with 0 bytes.
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        if poll(&pfd, 1, 200) > 0 {
            var b: UInt8 = 0
            if recv(fd, &b, 1, MSG_PEEK) <= 0 { return }
        }
    }
}

// MARK: main

let mach = (Bundle.main.object(forInfoDictionaryKey: "FarfieldShieldMachService") as? String)
    ?? ProcessInfo.processInfo.environment["FARFIELD_SHIELD_MACH_SERVICE"]
guard let mach, !mach.isEmpty else {
    logger.fault("no FarfieldShieldMachService in Info.plist")
    exit(1)
}
signal(SIGPIPE, SIG_IGN)
// launchd stops the bridge with SIGTERM: take the socket away with it.
let socketFile = socketPath()
signal(SIGTERM, SIG_IGN)
let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
term.setEventHandler {
    unlink(socketFile)
    exit(0)
}
term.resume()
let link = ExtensionLink(machService: mach)
let server = listen(at: socketPath())
logger.log("listening on \(socketPath(), privacy: .public), relaying to \(mach, privacy: .public)")
let slots = DispatchSemaphore(value: maxClients)
while true {
    let c = accept(server, nil, nil)
    if c < 0 { continue }
    guard slots.wait(timeout: .now()) == .success else {
        close(c)
        continue
    }
    Thread.detachNewThread {
        serve(c, link: link)
        slots.signal()
    }
}
