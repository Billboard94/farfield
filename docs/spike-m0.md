# M0 spike: what works without root on macOS

Recorded 2026-12-13 on an Apple M4, macOS 26.6 (25G), as an ordinary user.
§17 M0 asks for three checks. This note records what was measured; it is the
basis for the M1 collector.

## (a) Per-process GPU time from IORegistry: works, no root

`IOAccelerator` has one child user client per process using the GPU. Each
client carries:

- `IOUserClientCreator` = `"pid 1234, ollama"`
- `AppUsage` = an array of dictionaries; `accumulatedGPUTime` is in
  **nanoseconds**. Checked: `lastSubmittedTime` on the same dictionaries
  matches `clock_gettime_nsec_np(CLOCK_UPTIME_RAW)`, so the unit is ns.

56 clients were visible as an unprivileged user while writing this note. The
collector reads them with `IOServiceGetMatchingServices` +
`IORegistryEntryCreateCFProperties` (`src/collector/macos/iokit.rs`). Cost:
well under a millisecond per sample.

## (b) Neural Engine: client attribution yes, power no

- **Attribution:** ANE clients are children of the `H11ANEIn` service. They
  carry the same `IOUserClientCreator` string, so "which process has an ANE
  client open" is visible without root. `ANEClientHints` children are
  bookkeeping, not clients, and are skipped. There is **no per-client usage
  counter**: farfield knows a process *uses* the ANE, not how much.
- **System-wide ANE power:** only through `powermetrics`, which needs root.
  farfield does not use it. Inference watch therefore treats an open ANE client
  as an accelerator signal (the `ANE` badge) together with CPU time, and does
  not claim ANE activity levels.

## (c) Apple Intelligence / Private Cloud Compute processes

Present and running on macOS 26.6:

| Process | Path |
|---|---|
| `privatecloudcomputed` | `/System/Library/PrivateFrameworks/PrivateCloudCompute.framework/privatecloudcomputed.app` |
| `generativeexperiencesd` | `/System/Library/PrivateFrameworks/GenerativeExperiencesRuntime.framework/Versions/A/` |
| `intelligenceplatformd` | `/System/Library/PrivateFrameworks/IntelligencePlatformCore.framework/Versions/A/` |
| `modelmanagerd` | (running; path not resolvable without root) |

Also seen, not yet in the catalogue: `intelligencecontextd`,
`intelligencetasksd`, `siriinferenced`, `IntelligencePlatformComputeService`.

`privatecloudcomputed` is the process that makes the PCC requests, so a
hybrid session's far-field bytes are attributed to it. The catalogue entry
uses `hybrid_label = "Private Cloud Compute"`, so a session that reaches PCC
is reported as `REMOTE (Private Cloud Compute)`, by design, not as SENDING.
**Not yet verified:** a recorded on-device session versus a PCC session with
byte counts. That needs an Apple Intelligence request made by hand while
farfield watches (M1 manual checklist).

## Other findings that shaped the collector

- **nettop buffers when piped.** Run through a pipe, samples arrive several
  seconds late. farfield runs it on a pseudo-terminal, where it flushes every
  interval. On a terminal nettop also adds a leading `time` column, so the
  parser finds columns by header name.
- **Other users' processes.** `proc_pidinfo(PROC_PIDTBSDINFO)` refuses root's
  processes to an ordinary user. `sysctl(KERN_PROC_PID)` does not, so farfield
  falls back to it (layout checked against its own process at startup).
- **Running-code identity.** `csops(CS_OPS_STATUS / IDENTITY / TEAMID /
  CDHASH)` works for every process, root's included, in ~30 µs. That is
  faster than Security.framework and describes the code actually running, not
  the file on disk. Linker-signed binaries report `CS_LINKER_SIGNED`
  (0x20000), not `CS_ADHOC`.
- **Measured cost** (release build, 72 sockets, ~460 processes): first full
  sample 0.9 s; steady state 7.6 ms CPU per 1 s sample (≈ 0.8 % of a core);
  `status --short` with no running instance ≈ 20 ms.

## Not done in this spike

- **Network Extension entitlement.** Enabling the content-filter capability
  on the Developer ID and producing a signed, notarised test extension needs
  the Apple Developer account and cannot be done from this repository. The
  Shield sources (M2) are written against it, but they are unsigned until the
  entitlement is granted.
