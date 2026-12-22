import XCTest
@testable import ShieldCore

final class RulesTests: XCTestCase {
    let spotify = try! ServiceID(parsing: "mac:com.spotify.client")
    let ollama = try! ServiceID(parsing: "mac:com.electron.ollama")
    let curl = try! ServiceID(parsing: "path:/usr/bin/curl")
    let far = IPAddress("93.184.216.34")!
    let lan = IPAddress("192.168.1.20")!

    func testDecisions() {
        var r = RuleSet()
        XCTAssertEqual(r.decide(service: spotify, remote: far, now: 0), .allow)
        r.apply(.silence(id: spotify, until: nil, lan: false, untilRestart: false))
        XCTAssertEqual(r.decide(service: spotify, remote: far, now: 0), .drop(.silence))
        XCTAssertEqual(r.decide(service: spotify, remote: lan, now: 0), .allow, "near field unaffected without lan")
        r.apply(.silence(id: spotify, until: nil, lan: true, untilRestart: false))
        XCTAssertEqual(r.decide(service: spotify, remote: lan, now: 0), .drop(.silence))
        XCTAssertEqual(r.decide(service: spotify, remote: IPAddress("127.0.0.1")!, now: 0), .drop(.silence), "lan silence covers loopback too")

        // Airlock covers the runtime and what it spawns, far field only.
        r.apply(.airlock(id: ollama, on: true))
        XCTAssertEqual(r.decide(service: ollama, remote: far, now: 0), .drop(.airlock))
        XCTAssertEqual(r.decide(service: curl, ancestors: [ollama], remote: far, now: 0), .drop(.airlock))
        XCTAssertEqual(r.decide(service: curl, remote: far, now: 0), .allow)
        XCTAssertEqual(r.decide(service: ollama, remote: IPAddress("127.0.0.1")!, now: 0), .allow, "callers on loopback keep working")

        r.apply(.blockDest(CIDR("93.184.216.0/24")!))
        XCTAssertEqual(r.decide(service: curl, remote: far, now: 0), .drop(.blockDest))
        XCTAssertEqual(r.apply(.unblockDest(CIDR("10.0.0.0/8")!)), "not blocked")
        XCTAssertEqual(r.apply(.release(id: curl)), "not silenced")
        r.apply(.releaseAll)
        XCTAssertEqual(r, RuleSet())
    }

    func testUnknownRemoteFailsClosed() {
        var r = RuleSet()
        XCTAssertEqual(r.decide(service: spotify, remote: nil, now: 0), .allow)
        r.apply(.silence(id: spotify, until: nil, lan: false, untilRestart: false))
        r.apply(.airlock(id: ollama, on: true))
        XCTAssertEqual(r.decide(service: spotify, remote: nil, now: 0), .drop(.silence), "unknown counts as far")
        XCTAssertEqual(r.decide(service: curl, ancestors: [ollama], remote: nil, now: 0), .drop(.airlock))
        XCTAssertEqual(r.decide(service: curl, remote: nil, now: 0), .allow)
        XCTAssertTrue(r.hasIdentityRules(now: 0))
    }

    /// Without a rule that could match, a flow never waits for its owner's
    /// identity: a Shield with no rules must not slow or break anything.
    func testGateWaitsOnlyWhenARuleCouldMatch() {
        var r = RuleSet()
        XCTAssertEqual(r.gate(remote: far, now: 0), .open)
        XCTAssertEqual(r.gate(remote: nil, now: 0), .open)
        XCTAssertEqual(r.gate(remote: lan, now: 0), .near)

        r.apply(.blockDest(CIDR("93.184.216.0/24")!))
        XCTAssertEqual(r.gate(remote: far, now: 0), .identify, "the attempt names its owner")
        XCTAssertEqual(r.gate(remote: IPAddress("1.1.1.1")!, now: 0), .open, "other destinations are unaffected")
        r.apply(.releaseAll)

        r.apply(.silence(id: spotify, until: 10_000, lan: false, untilRestart: false))
        XCTAssertEqual(r.gate(remote: far, now: 9_999), .identify)
        XCTAssertEqual(r.gate(remote: nil, now: 9_999), .identify, "unknown counts as far")
        XCTAssertEqual(r.gate(remote: lan, now: 9_999), .near)
        XCTAssertEqual(r.gate(remote: far, now: 10_000), .open, "expired even before expire() runs")

        r.apply(.silence(id: spotify, until: 10_000, lan: true, untilRestart: false))
        XCTAssertEqual(r.gate(remote: lan, now: 9_999), .identify)
        XCTAssertEqual(r.gate(remote: lan, now: 10_000), .near)
        r.apply(.releaseAll)

        r.apply(.airlock(id: ollama, on: true))
        XCTAssertEqual(r.gate(remote: far, now: 0), .identify)
        XCTAssertEqual(r.gate(remote: lan, now: 0), .near)
    }

    func testLoosening() {
        var r = RuleSet()
        XCTAssertFalse(r.loosens(.silence(id: spotify, until: nil, lan: false, untilRestart: false)), "a new silence tightens")
        r.apply(.silence(id: spotify, until: nil, lan: true, untilRestart: false))
        XCTAssertTrue(r.loosens(.silence(id: spotify, until: 5, lan: false, untilRestart: false)), "replacing one can shorten it")
        XCTAssertTrue(r.loosens(.airlock(id: ollama, on: false)))
        XCTAssertFalse(r.loosens(.airlock(id: ollama, on: true)))
        XCTAssertFalse(r.loosens(.zones(lanNear: true, near: [])), "same as now")
        XCTAssertTrue(r.loosens(.zones(lanNear: true, near: [CIDR("100.64.0.0/10")!])), "more near networks")
        r.apply(.zones(lanNear: false, near: [CIDR("100.64.0.0/10")!]))
        XCTAssertTrue(r.loosens(.zones(lanNear: true, near: [])), "LAN becomes near")
        XCTAssertFalse(r.loosens(.zones(lanNear: false, near: [])), "fewer near networks tightens")
        XCTAssertFalse(r.loosens(.blockDest(CIDR("10.0.0.0/8")!)))
        XCTAssertTrue(r.restricts(service: curl, ancestors: [spotify], now: 0))
        XCTAssertFalse(r.restricts(service: curl, ancestors: [], now: 0))
    }

    func testExpiry() {
        var r = RuleSet()
        r.apply(.silence(id: spotify, until: 10_000, lan: false, untilRestart: false))
        XCTAssertEqual(r.decide(service: spotify, remote: far, now: 9_999), .drop(.silence))
        XCTAssertEqual(r.decide(service: spotify, remote: far, now: 10_000), .allow, "expired even before expire() runs")
        r.expire(now: 10_000)
        XCTAssertTrue(r.silences.isEmpty)
    }

    func testZonesFollowFarfield() {
        var r = RuleSet()
        r.apply(.silence(id: spotify, until: nil, lan: false, untilRestart: false))
        r.apply(.zones(lanNear: false, near: [CIDR("100.101.0.0/16")!]))
        XCTAssertEqual(r.decide(service: spotify, remote: lan, now: 0), .drop(.silence), "lan = far")
        XCTAssertEqual(r.decide(service: spotify, remote: IPAddress("100.101.1.1")!, now: 0), .allow, "user near network")
    }

    func testPersistenceAcrossBoots() {
        var r = RuleSet()
        r.apply(.silence(id: spotify, until: nil, lan: true, untilRestart: false))
        r.apply(.silence(id: curl, until: nil, lan: false, untilRestart: true))
        r.apply(.silence(id: ollama, until: 5_000, lan: false, untilRestart: false))
        r.apply(.airlock(id: ollama, on: true))
        r.apply(.blockDest(CIDR("203.0.113.0/24")!))
        r.apply(.zones(lanNear: false, near: [CIDR("100.101.0.0/16")!]))
        let data = r.encoded(bootID: "boot-1")
        XCTAssertEqual(RuleSet.decode(data, bootID: "boot-1", now: 0), r)
        let rebooted = RuleSet.decode(data, bootID: "boot-2", now: 6_000)
        XCTAssertNotNil(rebooted.silences[spotify], "always survives a reboot")
        XCTAssertNil(rebooted.silences[curl], "until restart does not")
        XCTAssertNil(rebooted.silences[ollama], "expired")
        XCTAssertTrue(rebooted.airlocked.contains(ollama))
        XCTAssertEqual(rebooted.blocked, [CIDR("203.0.113.0/24")!])
        XCTAssertFalse(rebooted.zones.lanNear)
    }

    func testDamagedFileKeepsTheGoodRules() {
        let json = #"{"silences":[{"id":"bogus:x"},{"id":"mac:com.spotify.client","until":null}],"blocked":["0.0.0.0/0","nope","10.0.0.0/8"],"airlocked":["path:rel"]}"#
        let r = RuleSet.decode(Data(json.utf8), bootID: "b", now: 0)
        XCTAssertEqual(Set(r.silences.keys), [spotify])
        XCTAssertEqual(r.blocked, [CIDR("10.0.0.0/8")!], "never the whole address space")
        XCTAssertTrue(r.airlocked.isEmpty)
        XCTAssertEqual(RuleSet.decode(Data("garbage".utf8), bootID: "b", now: 0), RuleSet())
    }
}
