import XCTest
@testable import ShieldCore

final class ServiceTests: XCTestCase {
    var dir: URL!

    override func setUp() {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("shield-\(UUID().uuidString)")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: dir)
    }

    let farfield = Requester.known(service: try! ServiceID(parsing: "path:/opt/homebrew/bin/farfield"), ancestors: [try! ServiceID(parsing: "mac:com.apple.Terminal")])

    func call(_ s: ShieldService, _ line: String, may: Bool = true, from: Requester? = nil, approved: Bool = true) -> [String: Any] {
        let reply = s.handle(Data(line.utf8), mayChange: may, requester: from ?? farfield, approved: approved, now: 1_000)
        XCTAssertEqual(reply.last, 0x0A)
        return (try? JSONSerialization.jsonObject(with: reply)) as? [String: Any] ?? [:]
    }

    func testHelloRulesAndAuthorisation() {
        let store = dir.appendingPathComponent("rules.json")
        let s = ShieldService(store: store, bootID: "b", version: "test", now: 0)
        var changes = 0
        s.onChange = { _ in changes += 1 }
        XCTAssertEqual(call(s, #"{"v":1,"op":"hello"}"#)["caps"] as? [String], ShieldConstants.caps)
        let refused = call(s, #"{"v":1,"op":"silence","id":"mac:a","until":null}"#, may: false)
        XCTAssertEqual(refused["ok"] as? Bool, false)
        XCTAssertEqual(changes, 0)
        XCTAssertEqual(call(s, #"{"v":1,"op":"silence","id":"mac:a","until":null}"#)["ok"] as? Bool, true)
        XCTAssertEqual(changes, 1)
        XCTAssertEqual((call(s, #"{"v":1,"op":"rules"}"#)["silenced"] as? [[String: Any]])?.count, 1)
        XCTAssertEqual(call(s, #"{"v":1,"op":"bogus"}"#)["ok"] as? Bool, false)

        // Persisted 0600, and a new instance (extension restart) reloads it.
        let attrs = try? FileManager.default.attributesOfItem(atPath: store.path)
        XCTAssertEqual((attrs?[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let again = ShieldService(store: store, bootID: "b", version: "test", now: 0)
        XCTAssertEqual(again.current.silences.count, 1)
    }

    /// `farfield release --all` with the bridge gone deletes the file; the
    /// extension must drop every rule.
    func testDeletedRulesFileReleasesEverything() throws {
        let store = dir.appendingPathComponent("rules.json")
        let s = ShieldService(store: store, bootID: "b", version: "test", now: 0)
        _ = call(s, #"{"v":1,"op":"silence","id":"mac:a","until":null}"#)
        s.reloadIfChanged(now: 2_000)
        XCTAssertEqual(s.current.silences.count, 1, "own write is not an outside change")
        try FileManager.default.removeItem(at: store)
        var seen: RuleSet?
        s.onChange = { seen = $0 }
        s.reloadIfChanged(now: 2_000)
        XCTAssertEqual(s.current, RuleSet())
        XCTAssertTrue(seen == RuleSet())
    }

    func testUninstallLeavesNoRulesBehind() {
        let store = dir.appendingPathComponent("rules.json")
        let s = ShieldService(store: store, bootID: "b", version: "test", now: 0)
        _ = call(s, #"{"v":1,"op":"silence","id":"mac:a","until":null}"#)
        _ = call(s, #"{"v":1,"op":"airlock","id":"mac:b","on":true}"#)
        s.forgetAll()
        XCTAssertEqual(s.current, RuleSet())
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.path))
        XCTAssertEqual(ShieldService(store: store, bootID: "b", version: "test", now: 0).current, RuleSet(), "a reinstall starts clean")
    }

    /// A silenced binary must not be able to release itself, directly or
    /// by starting farfield, and an unidentified caller may only tighten.
    func testSilencedServicesCannotLoosenRules() {
        let s = ShieldService(store: nil, bootID: "b", version: "test", now: 0)
        let bad = try! ServiceID(parsing: "path:/tmp/x/uploader")
        XCTAssertEqual(call(s, #"{"v":1,"op":"silence","id":"path:/tmp/x/uploader","until":null}"#)["ok"] as? Bool, true)

        let itself = Requester.known(service: bad, ancestors: [])
        let child = Requester.known(service: try! ServiceID(parsing: "path:/opt/homebrew/bin/farfield"), ancestors: [bad])
        for who in [itself, child] {
            for op in [#"{"v":1,"op":"release_all"}"#, #"{"v":1,"op":"release","id":"path:/tmp/x/uploader"}"#,
                       #"{"v":1,"op":"silence","id":"path:/tmp/x/uploader","until":2000}"#, #"{"v":1,"op":"silence","id":"mac:other","until":null}"#] {
                let r = call(s, op, from: who)
                XCTAssertEqual(r["ok"] as? Bool, false, op)
                XCTAssertTrue((r["error"] as? String)?.contains("cannot change") == true)
            }
        }
        XCTAssertNotNil(s.current.silences[bad], "still silenced")

        // Unknown requester: tightening is fine, loosening is not.
        XCTAssertEqual(call(s, #"{"v":1,"op":"block_dest","cidr":"203.0.113.0/24"}"#, from: .unknown)["ok"] as? Bool, true)
        XCTAssertEqual(call(s, #"{"v":1,"op":"unblock_dest","cidr":"203.0.113.0/24"}"#, from: .unknown)["ok"] as? Bool, false)
        XCTAssertEqual(call(s, #"{"v":1,"op":"release_all"}"#, from: .unknown)["ok"] as? Bool, false)
        XCTAssertEqual(call(s, #"{"v":1,"op":"rules"}"#, from: itself)["v"] as? Int, 1, "reading is always fine")

        // farfield from an ordinary terminal can.
        XCTAssertEqual(call(s, #"{"v":1,"op":"release_all"}"#)["ok"] as? Bool, true)
        XCTAssertEqual(s.current, RuleSet())
    }

    /// Loosening needs the user's approval; tightening never asks.
    func testLooseningNeedsApproval() {
        let s = ShieldService(store: nil, bootID: "b", version: "test", now: 0)
        XCTAssertEqual(call(s, #"{"v":1,"op":"silence","id":"mac:a","until":null}"#, approved: false)["ok"] as? Bool, true)
        XCTAssertEqual(call(s, #"{"v":1,"op":"airlock","id":"mac:b","on":true}"#, approved: false)["ok"] as? Bool, true)
        XCTAssertEqual(call(s, #"{"v":1,"op":"zones","lan":"near","near":[]}"#, approved: false)["ok"] as? Bool, true, "unchanged zones")
        for (op, what) in [(#"{"v":1,"op":"release","id":"mac:a"}"#, "release the silence on mac:a"),
                           (#"{"v":1,"op":"airlock","id":"mac:b","on":false}"#, "lift the airlock on mac:b"),
                           (#"{"v":1,"op":"release_all"}"#, "release every silence, block and airlock"),
                           (#"{"v":1,"op":"zones","lan":"near","near":["100.64.0.0/10"]}"#, "treat more networks as near field")] {
            let line = s.handle(Data(op.utf8), mayChange: true, requester: farfield, approved: false, now: 1_000)
            XCTAssertEqual(Wire.isApprovalRequest(line)?.what, what, op)
            XCTAssertEqual(Wire.isApprovalRequest(line)?.requester, "path:/opt/homebrew/bin/farfield")
        }
        XCTAssertNotNil(s.current.silences[try! ServiceID(parsing: "mac:a")], "nothing changed without approval")
        XCTAssertEqual(call(s, #"{"v":1,"op":"release","id":"mac:a"}"#, approved: true)["ok"] as? Bool, true)
        XCTAssertNil(Wire.isApprovalRequest(Wire.ack("x")))
        // An unidentified requester never reaches a prompt.
        let anon = s.handle(Data(#"{"v":1,"op":"release","id":"mac:a"}"#.utf8), mayChange: true, requester: .unknown, approved: false, now: 1_000)
        XCTAssertNil(Wire.isApprovalRequest(anon))
    }

    func testEventLog() {
        let log = EventLog(capacity: 4)
        let id = try! ServiceID(parsing: "mac:a")
        func ev(_ i: Int32) -> ShieldEvent { .attempt(service: id, pid: i, remote: SocketAddress("1.1.1.1:443")!, at: 0, reason: .silence) }
        for i in 1...3 { log.append(ev(Int32(i))) }
        var d = log.drain(since: 0)
        XCTAssertEqual(d.events.count, 3)
        XCTAssertEqual(d.last, 3)
        XCTAssertEqual(d.lost, 0)
        for i in 4...9 { log.append(ev(Int32(i))) }
        d = log.drain(since: 3)
        XCTAssertEqual(d.events, [ev(6), ev(7), ev(8), ev(9)])
        XCTAssertEqual(d.lost, 2, "4 and 5 were overwritten")
        XCTAssertEqual(log.drain(since: 9).events.count, 0)
        // A subscriber from before an extension restart starts over.
        XCTAssertEqual(log.drain(since: 1_000).events.count, 4)
        // A new subscriber learns where the log is, without the backlog.
        let head = log.drain(since: .headOnly)
        XCTAssertEqual(head.events.count, 0)
        XCTAssertEqual(head.last, 9)
        XCTAssertEqual(head.lost, 0)
        log.append(ev(10))
        XCTAssertEqual(log.drain(since: head.last).events, [ev(10)])
    }
}
