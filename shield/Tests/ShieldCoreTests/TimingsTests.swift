import XCTest
@testable import ShieldCore

final class TimingsTests: XCTestCase {
    func testSummariesAndReset() {
        let t = FilterTimings()
        for us in 1...100 { t.record(.verdict, micros: UInt64(us)) }
        t.record(.identity, micros: 40_000)
        let s = t.drain()
        XCTAssertEqual(s.map(\.stage), [.verdict, .identity], "stages in a fixed order, empty ones left out")
        XCTAssertEqual(s[0], FilterTimings.Summary(stage: .verdict, count: 100, p50: 50, p95: 95, max: 100))
        XCTAssertEqual(s[1].max, 40_000)
        XCTAssertTrue(t.drain().isEmpty, "drain resets")
    }

    func testCapKeepsCountAndMax() {
        let t = FilterTimings(cap: 3)
        for us in [5, 6, 7, 900, 8] { t.record(.verdict, micros: UInt64(us)) }
        let s = t.drain()[0]
        XCTAssertEqual(s.count, 5)
        XCTAssertEqual(s.max, 900, "the max survives the cap")
        XCTAssertEqual(s.p95, 7, "percentiles from the kept samples")
    }

    func testLine() {
        let line = FilterTimings.line([.init(stage: .verdict, count: 2, p50: 40, p95: 1_200, max: 38_000)], hits: 9, misses: 1)
        XCTAssertEqual(line, "verdict n=2 p50=0.04ms p95=1.20ms max=38ms; identity cache 9 hit / 1 miss")
    }
}
