# Farfield audit verification & supplementary audit

- **Date:** 2026-12-18. **Source:** HEAD `6cae5bf`; `git diff 22eca10..HEAD` over all
  source paths is empty (6cae5bf adds only `audit/` artifacts), so both prior audits
  describe exactly this tree.
- **Documents checked:** `AUDIT.md` (external audit: 1 High / 16 Medium / 52 Low) and the
  deep-profile run-1 artifacts in `audit/` (`REPORT.md`, `findings.json` — 7
  confirmed-low + 23 needs-validation, `NEEDS-VALIDATION.md`, `FINDINGS-DETAIL.md`,
  `coverage-ledger.json`, `bookkeeping/*`, `architecture.md`, `notes/surface-gaps.json`).
- **Method:** three verification subagents (AUDIT.md H/M; deep artifacts incl. bookkeeping
  counts and contested claims; fresh hunts over Rust engine/collectors and
  enforce/TUI/CLI), spot-verification by the parent of every load-bearing claim, a full
  baseline rerun, and 14 parent-side execution experiments (§7) — most of which neither
  prior audit performed despite both proposing them. The Shield/plumbing fresh hunt
  initially died on a provider usage limit; its retry completed and is folded in
  as NEW-14…NEW-20 (§4).
- **No source was modified.** Temporary harness files used for experiments were deleted;
  `git status` is clean.

## 1. Baseline rerun (parent-executed)

| Check | Result | vs AUDIT.md §2 |
|---|---|---|
| `cargo test --offline` | **210 passed** (202 unit + 8 CLI), 0 failed, 2 ignored at exactly `src/collector/macos/mod.rs:528`, `src/tui/tests.rs:183` | exact match |
| `cargo clippy --all-targets` (default) | 0 warnings | exact match |
| `swift test` (shield/) | **29 passed, 0 failed** (Swift 6.4.4 is installed) | neither prior audit ran these (AUDIT.md §9 says not run; deep `architecture.md` calls the toolchain "not confirmed present" — it is) |
| LOC | Rust `src+tests+xtask+fuzz` 21,743; Swift 2,726; 4 scripts; 3 workflows; 5 fuzz targets | matches AUDIT.md §1/§2 |
| Smoke | `doctor` clean (self-check ✓, nettop healthy), `status` exit 1 = NOISY, `--version` ok | — |
| `cargo-deny` | not installed on this host; config/CI wiring verified by reading (`deny.toml`, `ci.yml:103-110`) | execution unverified |

AUDIT.md §2's strict-lint row (650 `arithmetic_side_effects`, 479 unwrap/expect, 298
index candidates, 16 `panic!`, 11 undocumented `unsafe`) is **not reproducible as
documented** — no lint set or command is recorded anywhere in the repo. Grep counts are
the right order of magnitude (455 `.unwrap()/.expect(` in `src/`; 15 `panic!` sites), and
**every cited `panic!` is in test code**, which the row does not mention.

## 2. Verdict on `AUDIT.md` High/Medium (H1, M1–M16)

Every finding was re-read at its citations. "Final" is this pass's adjudicated severity.

| ID | AUDIT.md verdict | This pass | Final |
|---|---|---|---|
| H1 Shield "On" without liveness probe | High | Mechanism **confirmed** (`ShieldApp.swift:89-90` prefs-only; XPC activated `FilterDataProvider.swift:46` before `apply` :64; mode frozen at load `app.rs:188-192`). Fail-open consequence remains platform inference, as AUDIT.md marks it. | **High** (retained) |
| M1 `worst_identity` ignores `Unsigned` | Medium | **Confirmed, execution-verified** (X6): with co-grouped processes (service_hint), Signed-lower-pid hides Unsigned-higher-pid (PRIVATE, no D3); flip pids → D3. Nuance AUDIT.md omits: macOS *bundle* grouping splits Signed (`mac:`) from Unsigned (`path:`) services — executed — so the live route is hint/systemd-unit grouping (Linux farfieldd). | **Medium** |
| M2 AppTranslocation substring | Medium | Confirmed (`rules.rs:16`). Deep audit's Low calibration is the better one: only D1/exit-2 suppressed, D3/N3 unaffected. | Low |
| M3 catalog HashMap nondeterminism | Medium | Mechanism confirmed in source (deep NV3 agrees); deployment reachability (two catalog entries in one service) unexecuted. | **Medium*** (conditional) |
| M4 `spawned_pids` no start binding | Medium | Confirmed in source (deep NV5 agrees). Deployment-conditional (pid reuse inside a session). | **Medium*** (conditional) |
| M5 nettop `last_net` reuse | Medium | Confirmed, but a warning is emitted per sample (`macos/mod.rs:113`) — AUDIT.md omits it. Display staleness only. | Low |
| M6 EventMerger trusts Shield pids | Medium | Confirmed; needs late delivery + reuse; display attribution only. | Low |
| M7 supplementary-group pid reuse | Medium | **Not sustained as written.** Socket is 0660 group-gated (`daemon.rs:449`): a non-member cannot `connect()` at all; auth runs once per connection at serve entry (:337) immediately after spawn, so the stated connect→reuse→admit chain is unreachable. Residual bare-pid `/proc` read is hardening (record start time). Deep hunter-daemon note is substantially right. | Hardening only |
| M8 sock_diag wipe (fail-open) | Medium | Mechanism real, **threshold misstated**: the cap is 10,000 *recv iterations* of 64 KiB buffers (`src/collector/linux.rs:864-878`), not 10,000 sockets — each recv can return many entries, so the precondition is orders of magnitude larger than stated; wipe is per-family and the cgroup-connect fallback still drops. | Low |
| M9 `dest_table` O(n²·prefix)/sync | Medium | **Confirmed and measured** (X10): release build, 4,366 entries → **1.39 s** (adversarial shared-prefix) / 1.11 s (benign) *per call*, rebuilt every 1 s tick under the `rules` mutex. Goes beyond invariance; at caps the tick itself exceeds its interval. | **Medium** |
| M10 two-/1 whole-space bypass | Medium | Fact confirmed (all layers check only `prefix==0`), but a group member already holds machine-wide silence/block/zones authority (`enforce/mod.rs:51-91`); /1s add no new authority class. The prefix-0 rail is an accident guard, incomplete as one. Deep demotion correct. | Low |
| M11 collector thread dies on UI stall | Medium | **WRONG — retracted.** Crossbeam bounded `send` *blocks* when full; it errors only on receiver drop (`src/runner.rs:51-53`). The `osascript` scenario is CLI `release --all`-only (`cli.rs:161`) where no collector thread exists. Deep hunter-collectors2 was right. | Retracted |
| M12 `release()`/`unblock_dest()` false success | Medium | **Confirmed, execution-verified** (X12): dead helper → "Released EvilSvc. It can reach the far field again.", exit 0, `rules.toml` emptied, no Shield-file fallback (contrast `release_all`). Deep audit **missed this entirely** (its confirmed #1 is only the `release_all` ordering, AUDIT.md L-P6). Citations partly wrong: `unblock_dest` is `app.rs:441-454` (not 405-420), `release_all` 407-429 (not 421-434). | **Medium** |
| M13 demo→real farfieldd (Linux) | Medium | Confirmed mechanism, **overstated impact**: `zones`/`sync_rules`/silences/`drive_airlock` all gate on `Cap::Silence`/`Cap::Airlock`, which a watch-only farfieldd does not advertise (`daemon.rs:215-220`) — with the packaged default unit the impact is mode mislabel only. With the eBPF drop-in daemon it is real machine-wide ops from a demo. macOS unaffected (barring env overrides). | **Medium*** (eBPF only; Low otherwise) |
| M14 doctor counts only far-field | Medium | Confirmed (`doctor.rs:78-80`: `ok: far == 0`; LAN/listener/unconnected pass; all three gates assert only `far`). No live violation (AUDIT.md says so). **Deep audit missed this flaw** — its confirmed #4 is the different vacuous-pass defect. | Low |
| M15 flow-id restart collision | Medium | Confirmed (`FilterDataProvider.swift:222` per-process `next=1`; merger never clears, `events.rs:93,138`). Citation fix: `since >= next` handling is `Events.swift:102`, not :73. | Low |
| M16 privacy gate exempts Shield binaries | Medium | Confirmed (`privacy-check.sh:30` src-only grep; :32 single-binary `nm`; CI runs it on farfield/farfieldd only). No live violation. Citation fix: `bin=` is :32, not :35. | Low |

\* deployment-conditional Mediums.

**AUDIT.md Low bookkeeping:** §5 contains exactly 52 numbered bullets (51 findings +
L-S2 informational, matching §3), **plus a 53rd unnumbered bullet** (dead-code note,
`RuleSet.isEmpty`) silently excluded from the count; §10's "52 Low findings" contradicts
§3's phrasing. L-P3's "~40 named crates" in `deny.toml` is actually **31**
(`deny.toml:38-75`). All 116 `file:line` citations in AUDIT.md resolve to existing files
within range (parent script); the content errors are the ones tabled above. The 52 Lows
were spot-verified extensively this pass (several executed: L-E2 linger — with the
correction that `u64::MAX` is rejected by TOML's i64 range and **i64::MAX** is the panic
trigger, X8; L-C4 fixture underflow, X9; dead-code claims `RuleSet.isEmpty` /
`SampleSplitter` / bare-`Pid` `prev_gpu` verified unused/keyed as claimed) but were not
every line re-read; treat individual Low line citations as ±small drift risk.

## 3. Verdict on the deep audit (`audit/` run-1)

**Bookkeeping headlines are exact** (parent + subagent counts): 49 ledger units
(23 covered / 26 candidate / 0 blocked), 94 hardening notes over 17 hunters, 30 records
(7 confirmed / 23 needs-validation) consistent across `findings.json`, `REPORT.md`,
`NEEDS-VALIDATION.md`, `report-scope.json`; every candidate fingerprint accounted for.

**All 7 confirmed findings are real and low is defensible** (one, fixture→trust, carries
a medium impact component). This pass's executions upgrade three of them from
source-derived to executed: #2 fixture trust write (X1), #4 doctor vacuous pass (X7 —
with nettop denial independently verified), #7 sanitize omission (X3/X4, with the
split verdict in §4). #1 `release_all` ordering, #3 delegation recount, #5
AppTranslocation, #6 unpinned ASN remain source-verified (subagent-traced end-to-end).

**Artifact defects found:**

1. **Phase-5 line corrections were never applied.** `bookkeeping/line-corrections.md`
   instructed applying corrections "directly to findings.json in the final batch";
   29/30 records in `findings.json` are identical to `bookkeeping/findings.pre-phase6.json`
   (only the sockdiag replacement differs). The corrections are absent from the final
   file. `REPORT.md:289` ("consolidated in line-corrections.md") overstates this.
   **The corrections themselves are not reliable** (re-checked in the addendum pass,
   ~20 entries sampled): most are right, but several "fix" a citation that was already
   correct, introducing an off-by-one —
   - "`src/app.rs:387` should be :388": the silence sentence is on **:387** (record right).
   - "`verdict()` Shared return at ai.rs:622": it is **:621** (record's 620-621 right).
   - "doctor.rs liveness lines are :63-65 (caps is :65)": caps is **:64**; record's
     62-64 right.
   - "Transient first-sample line is view.rs:1178": it is **:1179** (record right).
   - "D5 rule starts rules.rs:70": the exfil condition is at **:69**.
   - "paths.rs socket override is at :28": :28 is the `FARFIELD_CONFIG_DIR` override,
     not a socket (location right, label wrong).
   Apply them per-entry against source, never in bulk.
2. **NV #7 (eBPF drop-in CapabilityBoundingSet) is a false lead.** Its description asserts
   the drop-in *replaces* the bounding set while its own blocker admits the semantics
   are unsettled. Settled this pass from the primary source (X14): `systemd.exec(5)` —
   "This option may appear more than once, in which case the bounding sets are **merged
   by OR**" (worked CAP_A/B/C example). AUDIT.md §8/U1 was correct; deep NV7 should be
   closed. (The deep run's sandbox barred fetching the man page; asserting replacement
   as fact was still an error.)
3. **Missed findings:** AUDIT.md M12 (`release()`/`unblock_dest()` false success — not
   mentioned anywhere in the deep artifacts) and M14's far-only doctor counting (the
   ledger's doctor unit notes `remote.is_some()` in passing while calling classification
   "sound"; the far==0 gate flaw and CI/Homebrew facets are absent). Deep #4 is a
   different, additional doctor defect.
4. **Execution wording:** `harness-observations.json` records executed tests for only
   2 of 7 confirmed findings; REPORT §4 labels #2/#4/#6 reproductions "owner-observed"
   while their `observed_result` fields honestly say "From source". Minor.
5. Correctly demoted vs AUDIT.md: M7 (mechanism unreachable as written), M10 (no new
   authority), M11 (wrong channel semantics) — AUDIT.md's three weakest Mediums.
   NV traces spot-checked (12/23 + sink executions) are accurate at their anchors.

### Needs-validation dispositions after this pass

| NV | Disposition |
|---|---|
| 1 blocked-service-id unvalidated | **Sink execution-confirmed** (X3: raw ESC in CLI `list --all`). Linux eBPF producer still unexecuted; fixture producer proven. Promote to confirmed-low for the sink half. |
| 2 codesigning ident unsanitized | **Split:** CLI `list` identity-derived name emits raw ESC (**executed**, X4); TUI detail sink **refuted as framed** — ESC stripped by renderer, only literal `[8m` text remains (X5). |
| 3 catalog HashMap nondeterminism | Mechanism source-confirmed; deployment reachability unexecuted. Stays NV (Medium-if-reachable). |
| 4 comm-fallback forged exe | Stays NV (platform facts). |
| 5 spawned-pid reuse (= M4) | Mechanism confirmed; deployment-conditional. |
| 6 worst_identity (= M1) | **Execution-confirmed** via hint co-grouping (X6); bundle route refuted (grouping splits). Promote to confirmed Medium. |
| 7 eBPF drop-in caps | **False lead — close** (X14, systemd.exec OR-merge). |
| 8 pid-namespace requester | Stays NV. |
| 9 demo→farfieldd (= M13) | Mechanism confirmed; impact capped by advertised caps. Medium only with eBPF daemon. |
| 10 notary password argv | Stays NV (cross-user `ps` visibility not observed; both audits agree platform-side). |
| 11 airlock ppid reparenting | Stays NV. |
| 12 stale mayChange after prompt | Stays NV. |
| 13 F3 peek window | Stays NV. |
| 14 hostname remote skip | Stays NV (endpoint-class platform fact; cf. new finding N-C5). |
| 15 non-socket traffic | Stays NV. |
| 16 Shield liveness (= H1) | Mechanism confirmed; fail-open consequence platform-only. |
| 17 XPC clause-only requirement | Stays NV (AUDIT.md L-S10 frames the same trust boundary as Low). |
| 18 flow-id collision (= M15) | Mechanism confirmed. Low. |
| 19 Swift rules no cap (= L-S1) | Mechanism confirmed. Low. |
| 20 rules-persist tmp exposure | Stays NV (Foundation tmp-mode platform fact). |
| 21 nettop name-steering | **Refuted as framed, new variant confirmed** (X13): no impersonation/misattribution — parser drops the row; but a comma in the ≤16-char comm makes the process *invisible* to the sampler (evasion). See NEW-11. |
| 22 sock_diag skip (= M8) | Mechanism confirmed; threshold/mitigation corrections above. Low. |
| 23 dest_table cost (= M9) | **Magnitude execution-confirmed** (X10). Medium. |

## 4. New findings from this pass (in neither prior audit)

### NEW-1 — Medium — `(pid, start)` collector caches never invalidate on `execve`
`src/collector/macos/mod.rs:122-153` (`known()` returns the cached clone on a
`(pid,start)` hit without re-reading exe/identity), `src/collector/linux.rs:316-353`
(same; fingerprint refresh uses the *stale* `k.exe`). `execve` changes image, signature,
bundle and group but not pid or start time (macOS start-retention verified empirically
this pass; Linux stat field 22). A signed/trusted child sampled once can `execve` an
unsigned payload and keep the old service, identity and fingerprint for life: D3
suppressed, trust persists, grouping/AI-classification describe the wrong binary.
All prior pid findings concern reuse by a *different* process (new start); this is the
same pid, same start, different image. Fix: re-read exe link per sample; rebuild on change.

### NEW-2 — Low, execution-confirmed — `farfield airlock` reports success without sending any seal
`src/app.rs:553-572`, `src/cli.rs:210-218`. `set_airlock(Some)` only capability-checks
the helper, writes `config.toml`, and prints "Airlock on for {name}: it can never reach
the far field." — it never calls `h.airlock(...)`; seals are sent only by
`drive_airlock` during live ingest (`app.rs:276`), which the CLI airlock path never
reaches. Executed against a fake helper (X11): ops received were `hello`, `zones`,
`rules` — no `airlock` op — with exit 0 and the success text. Until the TUI next runs
(and detects the runtime), nothing is sealed.

### NEW-3 — Low — airlock driver never reconnects a broken helper
`src/app.rs:476-519` uses `self.helper` directly (cached caps survive); once a call
fails the client is `broken` (`helper.rs:382-402`) and every later call bails instantly,
but the driver only sets a 5 s retry — it never goes through `helper_for`, the sole
reconnect path. Helper restart mid-session wedges airlock driving until an unrelated
action key reconnects. (Distinct from H1's labelling issue.)

### NEW-4 — Low — watch-only helper presented as enforcing in Rules views
`src/cli.rs:432-466`, `src/tui/view.rs:944-945`. A watch-only farfieldd (the packaged
default unit, no `--ebpf`) advertises only `Attribution` yet answers `Op::Rules`;
`cli::rules` treats any successful reply as "enforced" and prints file rules with `✕`
and no caveat (the warning fires only when `enforced` is `None`). Neither surface checks
`can(&Cap::Silence)`. Default Linux install: `farfield rules` lists silences as in force
while nothing is enforced.

### NEW-5 — Low (conditional) — non-full scans blind to exec/cgroup moves for up to 10 s
`src/enforce/linux.rs:264-284`, `RESCAN :29`, status claim `:199`. The fast path skips
`read_proc` when start-ticks match; exec/cgroup migration don't change start, so a known
pid exec'ing into a silenced-by-path program keeps stale identity until the 10 s rescan.
Bites when proc-connector events are unavailable (the Exec event normally fixes it) —
contradicting the "matched within a second" caveat in that state.

### NEW-6 — Low — `sync_rules` is blind to the `lan` flag
`src/app.rs:86` considers a file rule "held" on id+until match because
`RulesReply.silenced` is `(ServiceId, Option<Millis>)` (`helper.rs:145-154`) and
`reply()` drops `lan` (`enforce/mod.rs:133-140`). Editing `lan` in the documented
plain-text `rules.toml` (either direction) never converges to the helper until restart
or re-add.

### NEW-7 — Low — `silence`/`block_dest` enforce before persisting; errors lie the other way
`src/app.rs:375` (helper) then `:381-383` (load/save); `block_dest` same shape
(`:432`/`:436`). A save failure propagates as failure *after* machine-wide enforcement
is live: the user is told it failed while the service is blocked, the daemon's own
`rules.json` keeps the rule across restarts, and `release <name>` (which consults only
file+session) can no longer resolve it. Mirror image of the covered release-path defects.

### NEW-8 — Low — Linux UDP carrier flips recount cumulative bytes; close rows recount connections
`src/collector/linux.rs:450` (carrier = connected peer, else first global peer, else
first — recomputed per sample), `:539,550-560` (close rows keyed by `short_flow_key`
vs open rows' inode key) → engine key misses at `src/engine/mod.rs:404-441` count full
cumulative counters and `new_conns` again. Ordinary trigger: reused DNS socket talking
to LAN resolver first, then a public one. Source-verified (eBPF-only; not executed here).

### NEW-9 — Low — AI recent-session `take_while` runs before the runtime filter
`src/engine/ai.rs:559-563`: `sessions.iter().rev().take_while(in-window).filter(runtime)`
over *all* runtimes' finished sessions. `ended` times are not monotonic in push order
(a long-idle session is pushed late with a stale `ended`), so an expired head entry
truncates the scan and hides another runtime's in-window Sending session (D8/N4 lost
after the 10-minute latch/ack). Fix: filter first, then take_while.

### NEW-10 — Low, execution-confirmed — unchecked `u64` additions on crafted counters
`src/engine/mod.rs:436` (`orgs += cin + cout + 1`) panics in debug on a fixture with
`bytes_in = u64::MAX` (executed by subagent; line verified by parent) and wraps silently
in release; sibling sites at `mod.rs:443,447,527,537-538,653-657`, `ai.rs:393-395,
484-486,598-601`, and history/report aggregations over file JSONL (`history.rs:69,89-94`,
`report.rs:121-138,155`). Same family as L-E2/L-C4 (X8/X9) but on the *addition* side
and reachable via `--fixture` and history files.

### NEW-11 — Low, execution-confirmed — comma in process name makes it invisible to the macOS sampler
Refinement of deep NV21 (X13). Real `nettop -x` on macOS 26 prints a comma-bearing,
~16-char-truncated comm verbatim and unquoted (`weird,name with.86022,,0,0,`). Fed to
`collector::nettop::parse_sample`, the row **and its flow rows are dropped** — no
misattribution and no flow-prefix impersonation (both refuted by execution), but a
process whose executable name contains a comma hides its traffic from the sampling
collector entirely (watch-only mode; the Shield event path still synthesizes flows).

### NEW-12 — Low (speculative trigger) — EventMerger socket matching is many-to-one
`src/collector/events.rs:195-209`: per-flow match never records claimed sampled sockets;
two Shield flows to the same remote with `local == None` (realistic for `.name`
endpoints, `FilterDataProvider.swift:266-271`) both claim sampled socket #0, and the
pid rewrite is last-writer-wins in HashMap order. Code flaw definite; trigger frequency
platform-dependent.

### NEW-13 — Info (speculative precondition) — daemon `bind()` applies chown/chmod by path
`src/daemon.rs:420-451`: after `UnixListener::bind`, group/mode are set via the path
(follows symlinks). Only reachable with a custom `--socket` in an attacker-writable
directory (packaged `/run/farfield` is root-owned): a replaced socket path could get an
arbitrary file chowned to `farfield` and chmodded 0660.

### NEW-14 — Low — expired timed silences keep haunting unknown-identity verdicts
`shield/Sources/ShieldCore/Rules.swift:95` (`hasIdentityRules` = dict non-emptiness, no
`now`), consumed at `shield/Filter/FilterDataProvider.swift:170` (`.unknown` +
identity-rules → `.drop` for near *and* far). `decide()` is expiry-aware
(`Rules.swift:90-92`), but expiry only runs on `.rules` ops/mutations
(`ShieldService.swift:83,112`); the 1 s `reloadIfChanged` timer early-returns on an
unchanged file stamp without expiring. After a timed silence lapses, unidentifiable
flows keep dropping indefinitely (fail-closed availability bug) until any client sends
`.rules` or mutates rules — contradicting `docs/shield.md:47-48` ("while any silence or
airlock **is in force**"). Verified by the parent at both sites.

### NEW-15 — Low (speculative NE cadence) — mid-flow cut can log the same attempt repeatedly
`shield/Filter/FilterDataProvider.swift:180,192-199`: every drop decision appends an
`.attempt` event and the table entry is retained after a cut (`FlowTable.Entry` has no
counted marker); complete/data callbacks re-enter `stillAllowed` (:128-134) and can each
log again, inflating "attempts blocked" 2–3× per cut (Rust counts verbatim,
`events.rs:161-168`). Missing dedup is certain from code; how many extra callbacks
NetworkExtension delivers post-drop is platform behaviour. Distinct from the known
peek-window (bytes *before* the cut) issue.

### NEW-16 — Low — hot-path O(n) work under lock in the root filter
`shield/Sources/ShieldCore/Events.swift:94-109`: `drain` materializes a full ~65,536-entry
ring copy under `EventLog.lock` on *every* poll once full (bridge polls every 200 ms,
`main.swift:293,302-303`), blocking `append` from the verdict path even when there is
nothing new. Separately `FilterDataProvider.swift:233-235`: at the 100k `FlowTable` cap,
each new watched flow runs a full `min(by: opened)` scan under lock. A local process
holding ≥100k watched far flows can keep the root extension paying both costs.

### NEW-17 — Low — `privacy-check.sh` symbol gate is vacuous in three branches; ELF anchor misses versioned symbols
`scripts/privacy-check.sh:34-45` (parent-verified): missing binary → "skipping the symbol
check" with `fail` still 0 and `privacy: ok` printed; no `nm` → skipped; both `nm`
invocations failing → `|| true` → empty list → pass. The pattern anchors names with `$`,
but GNU `nm -u` on ELF prints versioned symbols (`U getaddrinfo@GLIBC_2.2.5`), so the
symbol layer never matches on the Linux CI/release legs — dead exactly where a
Linux-only resolver import would need catching (Mach-O leg works). Gate-integrity only;
no live violation. Fix: allow `@` suffix; fail closed when the binary is missing or
`nm` cannot run.

### NEW-18 — Low — `release-macos.sh` "clean tree" check ignores untracked files that still ship signed
`scripts/release-macos.sh:30` (parent-verified): `git diff --quiet && git diff --cached
--quiet` sees tracked changes only, but Cargo auto-discovers untracked `src/**/*.rs` and
xcodegen includes whole directories (`shield/project.yml:34,72`). A stray or planted
untracked `.rs`/`.swift` file on the maintainer's Mac ships inside the Developer-ID
signed/notarised binaries while the script's own invariant ("the tree has uncommitted
changes" → abort) passes. Fix: require `git status --porcelain` empty.

### NEW-19 — Low (hardening) — CI checkouts persist the GITHUB_TOKEN where PR-controlled code runs
No `persist-credentials: false` in `ci.yml` (checkout `:24`, then `cargo test` `:34`,
`swift test` `:84`, nightly `cargo fuzz` `:122-123`), `release.yml:59`, or `seal.yml:47-49`.
`actions/checkout@v4` defaults to writing the token into `.git/config`, readable by build
scripts/tests/fuzz targets from a fork PR. Bounded here (CI token is `contents: read`;
public repo; seal executes only signature-checked binaries), so hardening only.

### NEW-20 — Info — two SPEC claims contradicted by code
`SPEC.md:162` says unsigned macOS binaries fall back to "path + cdhash" identity; the
Shield derives path-only IDs (`ServiceID.swift:75-84`) and SPEC itself says the opposite
at `:688`. `SPEC.md:7` declares "macOS 14+", but shipped targets are macOS 13
(`shield/Package.swift:11`, `project.yml:10-11`) with a legacy-endpoint path for 13/14
(`FilterDataProvider.swift:285-291`). Conservative drift; no security effect.

*(Corroboration: the Shield-side occurrence of NEW-6 — `Wire.rules` dropping `lan` at
`Protocol.swift:155-162` — was found independently by both the Rust-side and Swift-side
hunts; counted once as NEW-6.)*

### NEW-21 — Low/Info — `--record` file is created with default (umask) permissions
`src/tui/mod.rs:928`: `std::fs::File::create(p)` for the `--record FILE` snapshot log,
so the file is typically 0644 (world-readable). Every other file farfield writes is
explicitly owner-only (`paths::write_atomic` 0600 `src/paths.rs:111-122`; history
JSONL 0600 `src/history.rs:201`). A recording holds full snapshots — process names,
executable paths, remote endpoints — and the flag is documented for bug reports, so
it is the artifact most likely to sit in a shared location. Found in the addendum
pass; in neither prior audit nor the deep ledger. Fix: open with
`OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)`.

## 5. Consolidated severity picture (adjudicated)

- **Critical:** 0. **High:** 1 (H1; misleading-state verified, fail-open platform half).
- **Medium:** M1 (executed), M3*, M4*, M9 (measured), M12 (executed), M13* (eBPF daemon
  only), NEW-1 (execve cache staleness). (*deployment-conditional.)
- **Low:** AUDIT.md M2/M5/M6/M8/M10/M14/M15/M16; the 51 numbered AUDIT.md Lows (+L-S2
  informational, +1 unnumbered dead-code note); deep confirmed #1–#7 (all real);
  NEW-2…NEW-12, NEW-14…NEW-19 and NEW-21 (NEW-15 speculative trigger, NEW-19 hardening).
- **Retracted:** AUDIT.md M11 (wrong mechanism). **Not sustained as written:** M7
  (hardening only). **False lead closed:** deep NV7.
AUDIT.md overstates ~8 severities and contains one outright wrong Medium; the deep audit
correctly demotes M7/M10/M11 but misses M12/M14, leaves NV7's false premise asserted,
and didn't apply its own line corrections. Neither audit executed the cheap decisive
experiments (§7) — several of its "needs_validation"/"source-derived" items were
settleable locally all along.

## 6. Citation errors in AUDIT.md (for correction)

- M12: `unblock_dest` `app.rs:405-420` → actual 441-454; `release_all` `421-434` → 407-429.
- M15: `Events.swift:73` → `since >= next` at :102. M16: `privacy-check.sh:35` → :32.
- M4: guarded path is `ai.rs:342` (`:572` is where start is stored).
- H1: session freeze site is `app.rs:188-192,265`; `cli.rs:278-279` is the one-shot path.
- §2 strict-lint row: no reproducing command/lint set; all cited `panic!`s are test code.
- L-P3: deny list names 31 crates, not ~40. §3/§10 Low-count phrasing; 53rd unnumbered bullet.
- M1: bundle-grouping split nuance missing (see §2). M5: per-sample warning exists.
- M8: "≥10k sockets" → 10,000 recv iterations; per-family; cgroup fallback.

## 7. Parent execution log (this pass; all in temp dirs, dead/fake helpers only)

- **X1** `--fixture evil.jsonl trust EvilSvc` → attacker-chosen `path:/tmp/evil-attacker`
  + fingerprint written to (temp-root) `trust.toml`, exit 0. Deep #2 executed.
- **X2** `--fixture … silence` with no helper → correct refusal, no `rules.toml`.
- **X3** blocked `service` with `ESC[31m` → raw ESC bytes in `list --all` stdout (`cat -v`).
- **X4** identity-derived service name with `ESC[8m`, empty name/exe → raw ESC in CLI `list`.
- **X5** same identity in TUI (pty, 120×40) → ESC absent from capture (`bad[8mhidden`
  literal); renderer strips controls. NV2 TUI sink refuted.
- **X6** M1 fixtures: bundle-grouped signed+unsigned → split services, D3 on unsigned
  (12/12 runs); hint-grouped signed(pid100)+unsigned(101) → PRIVATE/no D3, flipped pids
  → DANGER/D3. Pid-order mechanism executed; bundle route refuted.
- **X7** `sandbox-exec` denying `/usr/bin/nettop` exec (denial verified: `execvp … failed:
  Operation not permitted`) → `doctor --json` still `self_check.ok=true, sockets=0, far=0`.
  Deep #4 executed.
- **X8** `linger_s = i64::MAX` → panic `src/engine/mod.rs:550` multiply overflow on
  `status` and `list` (debug). `u64::MAX` itself is rejected by TOML (i64 range) — AUDIT
  L-E2's trigger value is imprecise, mechanism correct.
- **X9** Decreasing-`at` fixture in TUI → collector thread panics (`collector/mod.rs:129`
  subtract overflow); TUI process stays alive on a frozen frame with no error surfaced
  (debug). L-C4 executed (+silent-freeze observation).
- **X10** `dest_table` benchmark (temp test, deleted): 4,096 blocked + 256 near →
  4,366 entries; adversarial shared-prefix **1.39 s**, benign 1.11 s per call (release).
- **X11** Fake Shield helper (python unix socket, all caps) + `farfield airlock Ollama
  --always` → received ops `hello, zones, rules`; **no `airlock` op**; stdout "Airlock on
  for Ollama: it can never reach the far field.", exit 0. NEW-2 executed.
- **X12** Dead helper socket + seeded `rules.toml` silence → `release EvilSvc` prints
  "Released EvilSvc. It can reach the far field again.", exit 0, file emptied. M12 executed.
- **X13** Renamed connector binary (`weird,name with spaces`) against real `nettop -x`:
  row printed verbatim/unquoted with 16-char truncation; `parse_sample` drops the row and
  its flows (no misattribution, impersonation attempt also dropped). NEW-11 executed.
- **X14** Fetched `systemd.exec(5)` from freedesktop.org: CapabilityBoundingSet merges by
  OR across repeated assignments. Deep NV7 premise false; AUDIT.md §8 correct.

## 8. Not verified in this pass

- Linux eBPF runtime paths (M8/M9 real-kernel behaviour, NEW-5, NEW-8) — source-verified
  only; this host is macOS. X10 measures the pure Rust cost, not kernel enforcement.
- macOS Shield runtime behaviour (H1 fail-open consequence, NV11–NV15, NEW-12 trigger
  frequency) — needs a signed install + NE approval.
- Fuzz targets were not run (CI runs 60 s each); `cargo-deny` not installed here.
- Cross-user `ps` argv visibility (NV10) and pid-namespace requester identity (NV8).
- Shield/plumbing fresh hunt completed on retry (NEW-14…NEW-20); its "noted but not
  counted" items (integration-script cleanup sharp edges `farfieldd-integration.sh:14-26`,
  uninstall rules-file deletion relying solely on `.configurationRemoved`
  `ShieldApp.swift:186-205`) are recorded there as speculation/sharp-edges, not findings.

*Bottom line: the tree at 22eca10/6cae5bf has no Critical issues and one High (H1,
platform-dependent half). AUDIT.md's mechanism detection is strong but its severity
calibration overstates roughly half its Mediums and M11 is simply wrong; the deep audit
is the stricter artifact (all 7 confirmed real, bookkeeping exact) but misses M12/M14,
asserts a false systemd premise in NV7, and left its line corrections unapplied (and several of those corrections are themselves wrong). Twenty-one
additional items (NEW-1…NEW-21) were found by this pass — one Medium (NEW-1), eighteen
Low (NEW-15 speculative-trigger, NEW-19 hardening), two Info — with NEW-2, NEW-10 and
NEW-11 execution-confirmed, plus X1/X3/X4/X6/X7/X12-class upgrades of prior items from
source-only/NV to executed.*

## Addendum — re-check of this document (2026-12-18)

Source-only spot-check of this document's own claims. **Re-confirmed at the cited
lines:** M7 (`daemon.rs:337,449`), M11 retraction, M12 and its citation fixes, M8
threshold correction, H1 citations, NEW-1 (`check_replaced` only re-checks the cached
old exe path, so an `execve` to a different path is not detected), NEW-2, NEW-4
(watch-only farfieldd answers `Op::Rules` at `daemon.rs:226`), NEW-6, NEW-9, NEW-10,
NEW-14, NEW-17, NEW-18; bookkeeping counts (30 = 7 + 23; ledger 49 = 23 + 26; 29/30
identical to pre-phase6); 52 + 1 Low bullets; 31 deny-list crates. **Corrected:** the
§3 claim that the Phase-5 line corrections are source-correct (several are not; see
§3 item 1); ambiguous `runner.rs` / `linux.rs` citations in §2. **Added:** NEW-21.
**Also corrected:** NEW-18's guard is at `release-macos.sh:30` (`:29` is the tag check). **Folded into the run-1 artifacts:** the annotations in `AUDIT.md` and `audit/*.md`, and `audit/findings.json` and `audit/coverage-ledger.json` were updated on 2026-12-18 to match: 53 records (29 confirmed / 22 needs_validation / 2 rejected) and 59 coverage units (38 candidate / 21 covered); both validators pass. New units and records are owned by agent id `verifier-run1` (wave 3). Line corrections in `audit/bookkeeping/line-corrections.md` were applied only where re-verified; the farfieldd.rs:68 entry is also wrong (bail at :67).
**Not re-run:** X1–X14, the `cargo`/`swift` baselines, Linux eBPF paths.
