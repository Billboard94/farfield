import XCTest
@testable import ShieldCore

final class NetTests: XCTestCase {
    func testParsing() {
        XCTAssertEqual(IPAddress("93.184.216.34")?.description, "93.184.216.34")
        XCTAssertEqual(IPAddress("2001:db8::1")?.description, "2001:db8::1")
        XCTAssertEqual(IPAddress("::ffff:10.0.0.1"), IPAddress("10.0.0.1"), "v4-mapped is v4")
        XCTAssertEqual(IPAddress("fe80::1%en0"), IPAddress("fe80::1"))
        XCTAssertNil(IPAddress("nope"))
        XCTAssertEqual(SocketAddress("[2001:db8::1]:443")?.description, "[2001:db8::1]:443")
        XCTAssertEqual(SocketAddress("1.2.3.4:80")?.port, 80)
        XCTAssertNil(SocketAddress("2001:db8::1:443"), "v6 needs brackets")
    }

    func testCIDR() {
        let c = CIDR("100.64.0.0/10")!
        XCTAssertTrue(c.contains(IPAddress("100.100.1.1")!))
        XCTAssertFalse(c.contains(IPAddress("100.128.0.1")!))
        XCTAssertEqual(CIDR("203.0.113.7")?.description, "203.0.113.7/32")
        XCTAssertEqual(CIDR("10.1.2.3/8")?.description, "10.0.0.0/8", "host bits masked")
        let v6 = CIDR("2001:db8::/32")!
        XCTAssertTrue(v6.contains(IPAddress("2001:db8:ffff::1")!))
        XCTAssertFalse(v6.contains(IPAddress("10.0.0.1")!))
        XCTAssertTrue(CIDR("2001:db8::/80")!.contains(IPAddress("2001:db8::ffff:1")!))
        XCTAssertNil(CIDR("10.0.0.0/33"))
    }

    /// The same cases as net.rs: both sides must agree on near and far.
    func testZonesMatchTheEngine() {
        let z = ZoneMap()
        for near in ["127.0.0.1", "169.254.1.1", "224.0.0.251", "255.255.255.255", "0.0.0.0", "10.1.2.3", "172.16.5.4", "192.168.1.1",
                     "::1", "::", "fe80::1", "ff02::fb", "fd00::1", "::ffff:192.168.1.1"] {
            XCTAssertEqual(z.classify(IPAddress(near)!), .near, near)
        }
        for far in ["93.184.216.34", "172.32.0.1", "100.64.0.1", "2606:4700::1111", "8.8.8.8"] {
            XCTAssertEqual(z.classify(IPAddress(far)!), .far, far)
        }
        let lanFar = ZoneMap(lanNear: false, userNear: [CIDR("100.101.0.0/16")!])
        XCTAssertEqual(lanFar.classify(IPAddress("192.168.1.1")!), .far)
        XCTAssertEqual(lanFar.classify(IPAddress("127.0.0.1")!), .near)
        XCTAssertEqual(lanFar.classify(IPAddress("100.101.3.4")!), .near)
    }
}
