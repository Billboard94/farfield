import Foundation

/// A service identity (§5.1), the same string farfield's engine uses:
/// `scheme:value`. Rules target these, never PIDs (F-ACT-2).
public struct ServiceID: Hashable, CustomStringConvertible, Sendable, Comparable {
    public static let schemes: Set<String> = ["platform", "mac", "unit", "flatpak", "snap", "path", "self"]
    public static let maxLength = 1024

    public let raw: String

    /// Validates like `ServiceId::parse` (SEC-3).
    public init(parsing s: String) throws {
        guard s.utf8.count <= ServiceID.maxLength else { throw ProtocolError.invalid("service id too long") }
        guard let colon = s.firstIndex(of: ":") else { throw ProtocolError.invalid("service id has no scheme") }
        let scheme = String(s[..<colon]), value = String(s[s.index(after: colon)...])
        guard ServiceID.schemes.contains(scheme) else { throw ProtocolError.invalid("unknown service id scheme `\(scheme)`") }
        guard !value.isEmpty else { throw ProtocolError.invalid("empty service id value") }
        guard !value.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
            throw ProtocolError.invalid("service id contains control characters")
        }
        if scheme == "path" && !value.hasPrefix("/") { throw ProtocolError.invalid("path service id must be absolute") }
        raw = s
    }

    init(unchecked scheme: String, _ value: String) {
        raw = "\(scheme):\(value)"
    }

    public var description: String { raw }
    public var scheme: Substring { raw[..<raw.firstIndex(of: ":")!] }
    public static func < (a: ServiceID, b: ServiceID) -> Bool { a.raw < b.raw }
}

/// What the kernel says about the running code (csops / SecCode with the
/// flow's audit token).
public struct CodeFacts: Equatable, Sendable {
    public var valid: Bool
    public var adhoc: Bool
    public var platform: Bool
    public var identifier: String?
    public var teamID: String?

    public init(valid: Bool, adhoc: Bool, platform: Bool, identifier: String?, teamID: String?) {
        self.valid = valid
        self.adhoc = adhoc
        self.platform = platform
        self.identifier = identifier
        self.teamID = teamID
    }

    public static let unsigned = CodeFacts(valid: false, adhoc: false, platform: false, identifier: nil, teamID: nil)
}

/// The engine's grouping for macOS (grouping.rs), reduced to what decides
/// the id. Kept in lockstep; `ServiceIDTests` mirrors the Rust tests.
public enum ServiceIdentity {
    /// The outermost `.app` in the executable's path.
    public static func outerBundle(_ exe: String) -> String? {
        var acc = ""
        for comp in exe.split(separator: "/", omittingEmptySubsequences: true) {
            acc += "/" + comp
            if comp.hasSuffix(".app") && comp.count > 4 { return acc }
        }
        return nil
    }

    /// Roots of the sealed system volume and Apple's cryptexes. Only there
    /// can a platform binary's bundle name its service.
    public static func onSealedVolume(_ path: String) -> Bool {
        let sealed = ["/System/Applications/", "/System/Library/", "/System/Cryptexes/", "/System/Volumes/Preboot/Cryptexes/"]
        let parts = path.split(separator: "/")
        return !parts.contains("..") && sealed.contains { path.hasPrefix($0) }
    }

    public static func derive(exe: String, bundleID: String?, code: CodeFacts) -> ServiceID {
        let exe = printable(exe)
        let bundle = outerBundle(exe)
        let bundleID = bundleID.map(cleanName).flatMap { $0.isEmpty || $0.utf8.count > 256 ? nil : $0 }
        if let bundle {
            let trusted = code.platform && !onSealedVolume(bundle) ? nil : bundleID
            return signed(code, trusted) ?? ServiceID(unchecked: "path", bundle)
        }
        return signed(code, nil) ?? ServiceID(unchecked: "path", exe)
    }

    /// `signed_id`: Apple platform code, or code with a Team ID. Ad-hoc,
    /// unsigned and invalid code is identified by path.
    static func signed(_ c: CodeFacts, _ bundleID: String?) -> ServiceID? {
        guard c.valid, let ident = c.identifier, !ident.isEmpty else { return nil }
        if c.platform { return ServiceID(unchecked: "platform", bundleID ?? ident) }
        if c.adhoc { return nil }
        if c.teamID != nil { return ServiceID(unchecked: "mac", bundleID ?? ident) }
        return nil
    }

    // format.rs `is_unsafe`, `clean_name` and `printable`.
    static func isUnsafe(_ u: Unicode.Scalar) -> Bool {
        if u.properties.generalCategory == .control { return true }
        switch u.value {
        case 0x200B...0x200F, 0x202A...0x202E, 0x2060...0x2069, 0xFEFF, 0x00AD, 0x061C, 0x180E: return true
        default: return false
        }
    }

    public static func cleanName(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.filter { !isUnsafe($0) })).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public static func printable(_ s: String) -> String {
        guard s.unicodeScalars.contains(where: isUnsafe) else { return s }
        return String(String.UnicodeScalarView(s.unicodeScalars.map { isUnsafe($0) ? "?" : $0 }))
    }
}

/// A bundle's identity as its own valid signature states it (mirrors the
/// engine's `BundleSigner`).
public struct BundleSigner: Equatable, Sendable {
    public let id: String
    public let teamID: String?
    public let platform: Bool

    public init(id: String, teamID: String?, platform: Bool) {
        self.id = id
        self.teamID = teamID
        self.platform = platform
    }

    /// The bundle's signer also signed the running code, so the bundle id
    /// may name it. An id in someone else's bundle never qualifies.
    public func vouches(for code: CodeFacts) -> Bool {
        guard code.valid, !code.adhoc else { return false }
        if code.platform { return platform }
        guard let team = code.teamID else { return false }
        return !platform && teamID == team
    }
}
