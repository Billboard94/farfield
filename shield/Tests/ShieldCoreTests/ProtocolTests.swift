import XCTest
@testable import ShieldCore

final class ProtocolTests: XCTestCase {
    let now: Millis = 1_000_000

    func parse(_ s: String) throws -> Op {
        try Request.parse(Data(s.utf8), now: now).op
    }

    /// Lines exactly as farfield (helper.rs) writes them.
    func testRustWireFormat() throws {
        XCTAssertEqual(try parse(#"{"v":1,"op":"hello"}"#), .hello)
        XCTAssertEqual(try parse(#"{"v":1,"op":"silence","id":"mac:com.spotify.client","until":null,"lan":false}"#),
                       .silence(id: try ServiceID(parsing: "mac:com.spotify.client"), until: nil, lan: false, untilRestart: false))
        XCTAssertEqual(try parse(#"{"v":1,"op":"silence","id":"mac:a","until":null,"lan":true,"until_restart":true}"#),
                       .silence(id: try ServiceID(parsing: "mac:a"), until: nil, lan: true, untilRestart: true))
        XCTAssertEqual(try parse(#"{"v":1,"op":"release_all"}"#), .releaseAll)
        XCTAssertEqual(try parse(#"{"v":1,"op":"block_dest","cidr":"203.0.113.0/24"}"#), .blockDest(CIDR("203.0.113.0/24")!))
        XCTAssertEqual(try parse(#"{"v":1,"op":"airlock","id":"mac:com.electron.ollama","on":true}"#),
                       .airlock(id: try ServiceID(parsing: "mac:com.electron.ollama"), on: true))
        XCTAssertEqual(try parse(#"{"v":1,"op":"zones","lan":"near","near":["100.101.0.0/16"]}"#), .zones(lanNear: true, near: [CIDR("100.101.0.0/16")!]))
        XCTAssertEqual(try parse(#"{"v":1,"op":"silence","id":"mac:a","until":2000000}"#),
                       .silence(id: try ServiceID(parsing: "mac:a"), until: 2_000_000, lan: false, untilRestart: false))
    }

    func testRejectsBadRequests() {
        let bad = [
            #"{"v":1,"op":"exec","cmd":"rm -rf /"}"#,
            #"{"v":1,"op":"silence","id":"bogus:x","until":null}"#,
            #"{"v":1,"op":"release","id":"path:relative"}"#,
            #"{"v":1,"op":"silence","id":"unit:x.service","until":5}"#,
            #"{"v":1,"op":"silence","id":"unit:x.service","until":99999999999999999}"#,
            #"{"v":1,"op":"silence","id":"unit:x.service","until":true}"#,
            #"{"v":1,"op":"silence","id":"unit:x.service"}"#,
            #"{"v":1,"op":"block_dest","cidr":"0.0.0.0/0"}"#,
            #"{"v":1,"op":"block_dest","cidr":"not a cidr"}"#,
            #"{"v":2,"op":"hello"}"#,
            #"{"v":true,"op":"hello"}"#,
            #"{"op":"hello"}"#,
            #"{"v":1,"op":"release","id":"unit:a","extra":1}"#,
            #"{"v":1,"op":"airlock","id":"mac:a","on":1}"#,
            #"{"v":1,"op":"zones","lan":"maybe"}"#,
            #"{"v":1,"op":"zones","lan":"near","near":["::/0"]}"#,
            #"[1,2,3]"#,
            #"not json"#,
        ]
        for b in bad {
            XCTAssertThrowsError(try parse(b), b)
        }
        let many = (0...maxNearNetworks).map { "\"10.\($0 % 250).0.0/16\"" }.joined(separator: ",")
        XCTAssertThrowsError(try parse(#"{"v":1,"op":"zones","lan":"near","near":["# + many + "]}"))
    }

    /// The event lines the Shield writes. A Rust test reads the same golden
    /// file through `helper::Event`, so the two sides can't drift apart.
    func testEventsMatchTheGoldenFile() throws {
        var flow = FlowRecord(id: 42, pid: 90, ppid: 1, appPID: 500, service: try ServiceID(parsing: "mac:com.spotify.client"), proto: .tcp,
                              local: SocketAddress("192.168.1.10:50000"), remote: SocketAddress("[2a00:1450:4001::5]:443")!, inbound: false, opened: 1_700_000_000_000)
        flow.gen = 1 // a fixed generation keeps the golden file deterministic (M15)
        var closed = flow
        closed.closed = 1_700_000_001_500
        closed.up = 4_000
        closed.down = 90_000
        closed.local = nil
        closed.ppid = nil
        closed.appPID = nil
        let attempt = ShieldEvent.attempt(service: try ServiceID(parsing: "mac:com.microsoft.autoupdate"), pid: 77,
                                          remote: SocketAddress("13.107.4.50:443")!, at: 1_700_000_002_000, reason: .silence)
        var out = Data()
        for e in [ShieldEvent.flow(flow), .flow(closed), attempt] { out.append(Wire.line(e.json)) }
        out.append(Wire.line(["event": "lost", "count": 3]))
        let golden = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Golden/events.jsonl")
        if ProcessInfo.processInfo.environment["UPDATE_GOLDEN"] == "1" { try out.write(to: golden) }
        XCTAssertEqual(String(decoding: out, as: UTF8.self), try String(contentsOf: golden, encoding: .utf8))
    }

    func testReplies() throws {
        var r = RuleSet()
        r.apply(.silence(id: try ServiceID(parsing: "mac:b"), until: 5_000, lan: false, untilRestart: false))
        r.apply(.silence(id: try ServiceID(parsing: "mac:a"), until: nil, lan: false, untilRestart: false))
        r.apply(.blockDest(CIDR("203.0.113.0/24")!))
        XCTAssertEqual(String(decoding: Wire.rules(r), as: UTF8.self),
                       #"{"airlocked":[],"blocked_dests":["203.0.113.0/24"],"silenced":[{"id":"mac:a","lan":false,"until":null},{"id":"mac:b","lan":false,"until":5000}],"v":1}"# + "\n")
        XCTAssertEqual(String(decoding: Wire.ack("nope"), as: UTF8.self), #"{"error":"nope","ok":false,"v":1}"# + "\n")
    }
}
