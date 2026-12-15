import Foundation

/// Where the filter's time goes (§10.4): how long a new flow waits for its
/// verdict, how much of that is identity resolution, and how long data
/// callbacks take. Durations only: no endpoints, no payload (P3).
public final class FilterTimings: @unchecked Sendable {
    public enum Stage: String, CaseIterable, Sendable {
        /// `handleNewFlow`, start to verdict: the flow's first packet waits this long.
        case verdict
        /// Identity resolution on a cache miss (code signature checks).
        case identity
        /// The parent-chain walk on a cache miss.
        case ancestors
        /// One data callback.
        case data
    }

    public struct Summary: Equatable, Sendable {
        public let stage: Stage
        public let count: Int
        public let p50: UInt64
        public let p95: UInt64
        public let max: UInt64
    }

    private struct Bucket {
        var samples: [UInt64] = []
        var count = 0
        var max: UInt64 = 0
    }

    private let lock = NSLock()
    private var buckets: [Stage: Bucket] = [:]
    /// Samples kept per stage between drains; past it, only count and max.
    private let cap: Int

    public init(cap: Int = 10_000) {
        self.cap = cap
    }

    /// Records one duration, in microseconds.
    public func record(_ stage: Stage, micros: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        var b = buckets[stage] ?? Bucket()
        b.count += 1
        b.max = Swift.max(b.max, micros)
        if b.samples.count < cap { b.samples.append(micros) }
        buckets[stage] = b
    }

    /// Summaries of what was recorded since the last drain, which resets.
    public func drain() -> [Summary] {
        lock.lock()
        let taken = buckets
        buckets = [:]
        lock.unlock()
        return Stage.allCases.compactMap { stage in
            guard let b = taken[stage], b.count > 0 else { return nil }
            let sorted = b.samples.sorted()
            return Summary(stage: stage, count: b.count, p50: Self.rank(sorted, 0.50), p95: Self.rank(sorted, 0.95), max: b.max)
        }
    }

    /// Nearest-rank percentile of sorted samples.
    static func rank(_ sorted: [UInt64], _ q: Double) -> UInt64 {
        guard !sorted.isEmpty else { return 0 }
        let i = Int((q * Double(sorted.count)).rounded(.up)) - 1
        return sorted[Swift.min(Swift.max(i, 0), sorted.count - 1)]
    }

    /// One log line: `verdict n=120 p50=0.04ms p95=1.2ms max=38ms; …; identity cache 97 hit / 3 miss`.
    public static func line(_ summaries: [Summary], hits: Int, misses: Int) -> String {
        let parts = summaries.map { "\($0.stage.rawValue) n=\($0.count) p50=\(ms($0.p50)) p95=\(ms($0.p95)) max=\(ms($0.max))" }
        return (parts + ["identity cache \(hits) hit / \(misses) miss"]).joined(separator: "; ")
    }

    public static func ms(_ micros: UInt64) -> String {
        micros < 10_000 ? String(format: "%.2fms", Double(micros) / 1000) : "\(micros / 1000)ms"
    }

    /// Microseconds since `start` (from `now()`).
    public static func micros(since start: UInt64) -> UInt64 {
        (DispatchTime.now().uptimeNanoseconds &- start) / 1000
    }

    public static func now() -> UInt64 {
        DispatchTime.now().uptimeNanoseconds
    }
}
