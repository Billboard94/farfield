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

    func call(_ s: ShieldService, _ line: String, may: Bool = true) -> [String: Any] {
        let reply = s.handle(Data(line.utf8), mayChange: may, now: 1_000)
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
        XCTAssertEqual((call(s, #"{"v":1,"op":"rules"}"#)["silenced"] as? [[Any]])?.count, 1)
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
        XCTAssertTrue(s.current.isEmpty)
        XCTAssertEqual(seen?.isEmpty, true)
    }

    func testUninstallLeavesNoRulesBehind() {
        let store = dir.appendingPathComponent("rules.json")
        let s = ShieldService(store: store, bootID: "b", version: "test", now: 0)
        _ = call(s, #"{"v":1,"op":"silence","id":"mac:a","until":null}"#)
        _ = call(s, #"{"v":1,"op":"airlock","id":"mac:b","on":true}"#)
        s.forgetAll()
        XCTAssertTrue(s.current.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.path))
        XCTAssertTrue(ShieldService(store: store, bootID: "b", version: "test", now: 0).current.isEmpty, "a reinstall starts clean")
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
