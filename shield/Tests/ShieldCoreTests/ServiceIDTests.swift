import XCTest
@testable import ShieldCore

/// Mirrors grouping.rs: the Shield must name every flow's service exactly as
/// the engine does, or rules would miss.
final class ServiceIDTests: XCTestCase {
    let team = CodeFacts(valid: true, adhoc: false, platform: false, identifier: "com.google.Chrome.helper", teamID: "EQHXZ8M8AV")

    func testBundleHelpersShareTheAppsId() {
        let exe = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
        XCTAssertEqual(ServiceIdentity.outerBundle(exe), "/Applications/Google Chrome.app")
        XCTAssertEqual(ServiceIdentity.derive(exe: exe, bundleID: "com.google.Chrome", code: team).raw, "mac:com.google.Chrome")
    }

    func testPlatformDaemonAndUnsignedCli() {
        let apple = CodeFacts(valid: true, adhoc: false, platform: true, identifier: "com.apple.mDNSResponder", teamID: nil)
        XCTAssertEqual(ServiceIdentity.derive(exe: "/usr/sbin/mDNSResponder", bundleID: nil, code: apple).raw, "platform:com.apple.mDNSResponder")
        XCTAssertEqual(ServiceIdentity.derive(exe: "/tmp/x/node", bundleID: nil, code: .unsigned).raw, "path:/tmp/x/node")
        let adhoc = CodeFacts(valid: true, adhoc: true, platform: false, identifier: "node-55554944", teamID: nil)
        XCTAssertEqual(ServiceIdentity.derive(exe: "/opt/homebrew/bin/node", bundleID: nil, code: adhoc).raw, "path:/opt/homebrew/bin/node")
        let invalid = CodeFacts(valid: false, adhoc: false, platform: false, identifier: "com.example", teamID: "T")
        XCTAssertEqual(ServiceIdentity.derive(exe: "/Applications/X.app/Contents/MacOS/X", bundleID: "com.example", code: invalid).raw, "path:/Applications/X.app")
    }

    func testPlatformBinaryInAFakeBundleCannotClaimItsBundleId() {
        let curl = CodeFacts(valid: true, adhoc: false, platform: true, identifier: "com.apple.curl", teamID: nil)
        for bundle in ["/Users/u/Desktop/Mail.app", "/System/Volumes/Data/Users/u/Mail.app", "/System/Applications/../Volumes/Data/x/Mail.app"] {
            XCTAssertEqual(ServiceIdentity.derive(exe: bundle + "/Contents/MacOS/Mail", bundleID: "com.apple.mail", code: curl).raw, "platform:com.apple.curl", bundle)
        }
        let mail = CodeFacts(valid: true, adhoc: false, platform: true, identifier: "com.apple.mail", teamID: nil)
        XCTAssertEqual(ServiceIdentity.derive(exe: "/System/Applications/Mail.app/Contents/MacOS/Mail", bundleID: "com.apple.mail", code: mail).raw,
                       "platform:com.apple.mail")
    }

    func testOnlyTheSameSignerVouchesForABundleId() {
        let chrome = BundleSigner(id: "com.google.Chrome", teamID: "EQHXZ8M8AV", platform: false)
        XCTAssertTrue(chrome.vouches(for: team))
        let other = CodeFacts(valid: true, adhoc: false, platform: false, identifier: "x", teamID: "OTHERTEAM1")
        XCTAssertFalse(chrome.vouches(for: other), "another team's code in Chrome's bundle")
        XCTAssertFalse(chrome.vouches(for: .unsigned))
        XCTAssertFalse(chrome.vouches(for: CodeFacts(valid: true, adhoc: true, platform: false, identifier: "x", teamID: nil)))
        XCTAssertFalse(chrome.vouches(for: CodeFacts(valid: false, adhoc: false, platform: false, identifier: "x", teamID: "EQHXZ8M8AV")))
        let mail = BundleSigner(id: "com.apple.mail", teamID: nil, platform: true)
        XCTAssertTrue(mail.vouches(for: CodeFacts(valid: true, adhoc: false, platform: true, identifier: "com.apple.mail", teamID: nil)))
        XCTAssertFalse(mail.vouches(for: team), "a third party can't claim an Apple bundle's id")
    }

    func testHostileNamesAreCleaned() {
        XCTAssertEqual(ServiceIdentity.derive(exe: "/tmp/\u{1b}[2J/x", bundleID: nil, code: .unsigned).raw, "path:/tmp/?[2J/x")
        let id = ServiceIdentity.derive(exe: "/Applications/W.app/Contents/MacOS/W", bundleID: "\u{200E}net.whatsapp.WhatsApp ",
                                        code: CodeFacts(valid: true, adhoc: false, platform: false, identifier: "x", teamID: "T"))
        XCTAssertEqual(id.raw, "mac:net.whatsapp.WhatsApp")
        XCTAssertEqual(ServiceIdentity.outerBundle("/x/.app/y"), nil)
    }

    func testParseMatchesTheEngine() throws {
        XCTAssertNoThrow(try ServiceID(parsing: "mac:com.spotify.client"))
        for bad in ["bogus:x", "path:relative", "mac:", "nocolon", "mac:a\u{7}b", String(repeating: "a", count: 1100),
                    "mac:a\u{2028}b", "mac:a\u{2029}b", "mac:\u{202E}evil", "mac:a\u{2066}b", "mac:a\u{E0041}b", "mac:a\u{200B}b"] {
            XCTAssertThrowsError(try ServiceID(parsing: bad), bad)
        }
    }
}
