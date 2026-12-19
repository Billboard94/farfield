# Farfield — needs-validation leads (no severity assigned)

- **Run:** `run-1` · **Profile:** `deep` · **Source ref:** `22eca10793d81f883a205c93c16199de55b4db59` (v0.1.3)

These 23 records are source-grounded candidates whose decisive fact could not be settled within the sandboxed source-and-local-only execution boundary. They are **prioritized leads, not confirmed vulnerabilities**. No severity is assigned; none may be presented as a live test guidance or as an assumed deployment fact. Each lead lists the source trace, the exact blocker, the affected boundary, and the bounded local / owner-observed resolution plan.

> **Post-verification (2026-12-18):** each lead below now carries a disposition from `AUDIT-VERIFICATION.md` §3 (executed experiments X1–X14). Leads 1, 2, 6, 21 and 23 were settled locally; lead 7 is closed as a false lead. In `findings.json`, leads 6 and 23 are now `confirmed` (medium), leads 7 and 21 are `rejected`, and three new leads from the verification pass were added (`collector/events.rs/socket-match-many-to-one`, `daemon.rs/bind-chmod-by-path`, `shield/mid-flow-cut-duplicate-attempts`), for 22 `needs_validation` records in total.

---

### 1. `collector-linux-blocked-service-id-unvalidated` — farfieldd blocked-attempt service ids bypass ServiceId validation and the snapshot sanitize backstop
- **Post-verification:** **Sink execution-confirmed** (X3: raw ESC in CLI `list --all`). Linux eBPF producer still unexecuted. Promote the sink half to confirmed-low.
- **Trace:** `src/collector/ebpf.rs:528` (BLOCK_SLOT AttemptRecord) → `src/enforce/linux.rs:152` → `src/enforce/plan.rs:240` → `src/daemon.rs:311` → `src/snapshot.rs:167` → `src/engine/mod.rs:499` → `src/tui/view.rs:736`.
- **Blocker:** whether ratatui 0.29/crossterm 0.28 pass control characters through on the TUI path is dependency behavior not settled from repo source; the eBPF producer runs only on Linux ≥5.7/cgroup v2/CAP_BPF (audit host is macOS arm64), so no end-to-end producer observation is possible here; source-first run permitted no fixture replay.
- **Boundary:** Linux `farfieldd` blocked-attempt path → snapshot sanitize backstop → TUI detail view / `list --all` / resolve error.
- **Resolution:** local — unit assertion that `Snapshot::is_clean` returns false for a snapshot whose only unsafe field is `blocked[0].service`, and that `sanitize()` leaves it untouched; replay a one-frame `--fixture` JSONL whose `blocked[0].service` carries an escaped control byte with `FARFIELD_CONFIG_DIR` at a temp root, run `farfield list --all --fixture f.jsonl`, capture stdout (`| cat -v`). Deployment — owner observes on a Linux ≥5.7 host with the eBPF drop-in.

### 2. `collector-macos-signing-ident-unsanitized` — macOS code-signing identifiers bypass the snapshot cleaning backstop
- **Post-verification:** **Split.** CLI `list` identity-derived name emits raw ESC (executed, X4); TUI detail sink refuted — the renderer strips ESC, leaving only literal `[8m` text (X5).
- **Trace:** `src/collector/macos/libproc.rs:338` (cs_blob ident) → `src/collector/macos/mod.rs:158` → `src/engine/grouping.rs:116` → `src/snapshot.rs:167` → `src/tui/view.rs:736` → `src/model.rs:138`.
- **Blocker:** whether `codesign --identifier` acceptance and the kernel's `csops` CS_OPS_IDENTITY output preserve control characters in the signing identifier is a platform fact not settled from source; whether ratatui/crossterm pass control chars on the TUI path is library behavior; source-only run permitted no signing experiment.
- **Boundary:** macOS code-signing identity collection → snapshot cleaning backstop → TUI detail view.
- **Resolution:** local — ad-hoc sign a small test binary with a control-byte identifier and observe what `libproc::cs_identity` returns via the existing libproc test harness; unit assertion that a Snapshot whose only unsafe field is `processes[0].identity` makes `is_clean()` return true (the gap); run `farfield` at Full depth. Deployment — owner observes on a macOS host.

### 3. `engine/ai.rs/by_service-slot/hashmap-order-nondeterminism` — AI catalogue slot resolution depends on HashMap iteration order
- **Post-verification:** Mechanism source-confirmed (= AUDIT.md M3); deployment reachability unexecuted. Stays NV (Medium if reachable).
- **Trace:** `src/engine/mod.rs:338` (`procs` HashMap) → `src/engine/ai.rs:227` (slot fill) → `src/engine/ai.rs:297`.
- **Blocker:** reachability of a service hosting two processes matching different catalogue entries is deployment/config behaviour; the HashMap-order dependence is a language fact and the code path is source-verified, but the security-relevant transitions (entry flip, Shared suppression, session-accounting reset) were not observed.
- **Boundary:** AI-runtime catalogue slot resolution → D8/verdict + session accounting.
- **Resolution:** local — world-harness test with a custom Catalogue where two entries match different exe names within one bundle/unit service; tick, record which entry wins, repeat across fresh process launches (new HashMap seeds) and process-set churn; after the fix (iterate procs in pid order) assert stability.

### 4. `engine/ai.rs/classify/comm-fallback-forged-exe-name` — classify falls back to prctl-forgeable comm when exe is unreadable (Linux)
- **Post-verification:** Stays NV (platform facts).
- **Trace:** `src/collector/linux.rs:329` (readlink exe) → `src/engine/ai.rs:201` (classify) → `src/engine/ai.rs:393`.
- **Blocker:** two platform facts not settleable from source — (1) `readlink('/proc/<pid>/exe')` fails for an unprivileged same-uid farfield when the target has `PR_SET_DUMPABLE=0` or a different uid; (2) `prctl(PR_SET_NAME)` sets the `comm` used as fallback; no harness was run in this source-only audit.
- **Boundary:** Linux process-identity collection → AI classify → runtime session attribution.
- **Resolution:** local — engine-side deterministic check (no Linux needed): unit test or `--fixture` snapshot with a process record `{name:'ollama', exe:None, identity:Unknown}` plus a far socket during an active Ollama session; assert bytes are attributed to the runtime's session accounting. Deployment — Linux owner observation or bounded VM harness.

### 5. `engine/ai.rs/spawned-pids/pid-reuse-without-start-binding` — spawned-pid accounting has no start-time binding
- **Post-verification:** Mechanism confirmed (= AUDIT.md M4); deployment-conditional. Medium if reachable.
- **Trace:** `src/engine/ai.rs:501` (bare-pid spawned match) → `src/engine/ai.rs:507` → `src/engine/ai.rs:619`.
- **Blocker:** whether a PID is actually reused during an active inference session is a runtime/platform fact (pid allocator wrap + process churn) not settleable from source; the engine-side misattribution is deterministically testable with the World harness but no harness was run.
- **Boundary:** spawned-pid accounting → far-field traffic misattribution to inference sessions → verdict escalation.
- **Resolution:** local — World-harness test with a deterministic schedule: start an Ollama runtime session, add spawned child pid P, next sample P reappears with same pid/new start/far socket; assert the stale Spawned entry keeps its old exe and the verdict escalates to Sending.

### 6. `engine/mod.rs/worst_identity/unsigned-member-not-downgraded` — worst_identity downgrades only Invalid
- **Post-verification:** **Execution-confirmed** via service-hint co-grouping (X6); bundle route refuted (grouping splits). Promote to confirmed Medium (= AUDIT.md M1).
- **Trace:** `src/engine/mod.rs:508` (identity selection) → `src/engine/mod.rs:642` (`worst_identity`) → `src/engine/rules.rs:58` (D3).
- **Blocker:** reachability of a mixed-identity service (signed member first in pid order plus an unsigned/ad-hoc non-works_for member) is a deployment fact about real app bundles; no local harness was run, so the absence of D3/N3 was not observed.
- **Boundary:** service identity selection → D3/N3 suppression for unsigned/ad-hoc members.
- **Resolution:** local — world-harness unit test: two ProcessRecords sharing one bundle GroupHint (pid 20 Signed, pid 30 Unsigned), tick with a far socket on pid 30; assert `svc.identity == Signed` and rules lack D3 today; after the fix expect D3. Deployment — locate a real app bundle with a signed main executable plus an unsigned helper.

### 7. `farfieldd-ebpf-dropin-capability-bounding-set-replacement` — opt-in eBPF drop-in replaces the capability bounding set
- **Post-verification:** **False lead — closed.** `systemd.exec(5)`: repeated `CapabilityBoundingSet` assignments are merged by OR (X14); the drop-in adds caps, it does not replace them.
- **Trace:** `contrib/systemd/farfieldd-ebpf.conf:14` → `contrib/systemd/farfieldd.service:23` → `src/collector/linux.rs:270` → `src/collector/linux.rs:696` → `src/doctor.rs:207`.
- **Blocker:** systemd's drop-in semantics for the scalar `CapabilityBoundingSet` assignment (drop-in value replaces the base value) is platform behavior; the kernel's gating of `/proc/<pid>/fd`/`fdinfo`/`exe` for a root caller without `CAP_SYS_PTRACE` against a different-uid process is platform behavior; actual runtime behavior under the installed drop-in is not observable here.
- **Boundary:** farfieldd systemd capability bounding → cross-user socket attribution (`all_users`).
- **Resolution:** local — on an isolated Linux host install the unit + drop-in, run `systemctl show farfieldd -p CapabilityBoundingSet` and read `CapEff`; start a dummy listener/UDP sender as a second non-root user, then observe attribution. Deployment — owner observes on a Linux host with the drop-in installed.

### 8. `farfieldd-requester-pid-namespace-identity` — requester identity via SO_PEERCRED pid without pid-namespace handling
- **Post-verification:** Stays NV.
- **Trace:** `src/daemon.rs:205` (SO_PEERCRED) → `src/enforce/linux.rs:161` (`read_proc`) → `src/daemon.rs:255` (gate).
- **Blocker:** SO_PEERCRED pid-namespace semantics (whether `ucred.pid` is the peer's own-namespace pid or translated) are a kernel/platform fact not settleable from source; deployment requires the socket reachable by a peer in a different pid namespace with farfield-group membership.
- **Boundary:** farfieldd requester identity → rule-chain evaluation for the wrong process.
- **Resolution:** local — on an isolated test Linux host run `farfieldd --ebpf` in the host pid namespace; from a process in a child pid namespace sharing the socket, probe SO_PEERCRED, set a silence matching the peer's true service, send a release op, observe whether the gate refuses (correct) or accepts (confused).

### 9. `paths-farfieldd-socket-unscoped-demo-connect` — demo/fixture sessions connect to and operate the real farfieldd
- **Post-verification:** Mechanism confirmed (= AUDIT.md M13); impact capped by advertised caps — Medium only with the eBPF daemon.
- **Trace:** `src/tui/mod.rs:903` (demo) → `src/app.rs:172` (`App::load`) → `src/paths.rs:70` (`farfieldd_socket`) → `src/helper.rs:480` (`try_connect`) → `src/tui/mod.rs:497` → `src/app.rs:476` (`drive_airlock`) → `src/daemon.rs:237`.
- **Blocker:** source-first policy forbids executing target code, so no bounded harness observed a demo session connecting to a live farfieldd; whether farfieldd is running and the demo user can reach its socket is a deployment/runtime fact; machine-wide impact of specific ops depends on the daemon's current rule set.
- **Boundary:** demo/fixture session → real `farfieldd` socket → machine-wide zone/silence/airlock ops (Linux only; macOS `shield_socket` is home-scoped).
- **Resolution:** local — on a Linux test machine with farfieldd enabled, run a fake farfieldd listener at `FARFIELDD_SOCKET` (temp socket, `Auth::Uid`) and run `farfield --demo`; observe the TUI header reporting WatchFarfieldd and the fake daemon logging the Zones op, then press `b` on a demo row to observe a BlockDest op reaching the fake daemon.

### 10. `release-scripts/notarytool-password-argv-exposure` — notary app-specific password exposed in the process table
- **Post-verification:** Stays NV (cross-user `ps` argv visibility not observed).
- **Trace:** `scripts/release-macos.sh:51` (keychain → variable) → `scripts/shield-macos.sh:48` → `scripts/release-macos.sh:53` (argv submission with `--wait`).
- **Blocker:** whether process argv is visible to other local users (`ps -axww`) is macOS platform behavior; source-only policy forbids observing it; whether release Macs host other local user accounts able to read the process table is a host fact.
- **Boundary:** macOS release submission → notary app-specific password in the process table.
- **Resolution:** local — isolated macOS VM, two user sessions: start a stand-in long-running process carrying a secret-looking argv from session A; from session B run `ps -axww -o user,pid,command | grep DUMMY`; if the dummy appears, cross-user argv exposure is confirmed. No real credential, no network submission. Deployment — owner observes `ps -axww | grep notarytool` from a separate session.

### 11. `shield-airlock-ppid-ancestry-escape` — airlock spawned scope misses descendants reparented to launchd
- **Post-verification:** Stays NV.
- **Trace:** `shield/Filter/FilterDataProvider.swift:179` → `shield/Filter/IdentityResolver.swift:86` (ppid walk) → `shield/Sources/ShieldCore/Rules.swift:85` (airlock decision).
- **Blocker:** end-to-end confirmation requires running code under an airlocked service on a signed, notarised install with human NE approval; the reparenting-to-launchd → empty-ancestors → allow chain is a libproc/launchd runtime fact; reachability of the attacker-controlled descendant path is deployment behavior.
- **Boundary:** macOS Shield airlock → spawned-descendant scope → rule-change refusal gate.
- **Resolution:** local — ShieldCore tests pin that `decide(service:X, ancestors:[], remote:far)` allows under an airlock on another service; a bounded owner-run harness with a small launched process (direct child vs double-fork) printing the `ancestors(from:)` result. Deployment — owner observation on a test Mac with a signed install.

### 12. `shield-bridge-approval-stale-maychange` — console-user verdict not re-checked after the approval prompt
- **Post-verification:** Stays NV.
- **Trace:** `shield/Sources/farfield-shield-bridge/main.swift:268` (`mayChange` captured) → `:271` → `:273` (stale mayChange sent) → `shield/Sources/ShieldCore/ShieldService.swift:111`.
- **Blocker:** whether the console user can change during the `Approval.ask` window (fast user switching/logout) while the original user's "Allow" is still accepted; whether a CFUserNotification remains answerable by a user whose session is no longer the console session during the 120 s window.
- **Boundary:** macOS Shield bridge → extension rule-change authority (mayChange/approved).
- **Resolution:** local — two-user test Mac/VM with dummy rules: from user U start a loosening rule change so the bridge shows the approval prompt; while the prompt is up, fast-switch to user V; if U's session still accepts "Allow" within 120 s, check `farfield rules` and the unified log to see whether the change applied while U was not the console user.

### 13. `shield-f3-peek-window-1mib` — F-ACT-3 mid-stream cut throttled by a 1 MiB peek window
- **Post-verification:** Stays NV.
- **Trace:** `shield/Filter/FilterDataProvider.swift:99` → `:118` (`peekBytes: peekWindow`) → `SPEC.md:806` (zero-peek design).
- **Blocker:** exact macOS NE data-callback timing under a nonzero peek window is platform behavior; execution policy forbids running/building the target and the promotion allowlist is empty, so no bounded local check of cut latency can be performed.
- **Boundary:** macOS Shield F-ACT-3 mid-stream cut → bytes passing before the cut.
- **Resolution:** local — ShieldCore unit tests cannot settle NE callback timing; a bounded owner-run harness on a test Mac: signed build, start a large download, silence it mid-download, measure bytes that pass before the cut; repeat with `peekWindow = 0`; push a sub-window transfer on a silenced flow. Deployment — owner observation on an installed signed build.

### 14. `shield-hostname-remote-skip-block-cut` — hostname/unparseable remote endpoints skip block_dest matching and mid-stream cut
- **Post-verification:** Stays NV (endpoint-class platform fact).
- **Trace:** `shield/Filter/FilterDataProvider.swift:157` → `:160` → `:183` (nil-remote far flows return `.pass`).
- **Blocker:** whether macOS reports attacker-chosen connections as `.name`/nil remote endpoints — and how often (hostname vs literal-IP; macOS 13/14 legacy vs macOS 15) — is NE platform behavior; whether block_dest then misses a hostname-reached blocked destination requires the same observation.
- **Boundary:** macOS Shield NE flow evaluation → block_dest matching / mid-stream cut / event visibility.
- **Resolution:** local — none available without an NE runtime (ShieldCore tests pin `decide()`'s nil-remote behavior but not endpoint-class extraction). Deployment — owner observation on a test Mac: log the endpoint class in `handleNewFlow`; connect a test app to (a) a literal IP inside a blocked CIDR, (b) a hostname resolving to it; observe whether block/cut fires.

### 15. `shield-nonsocket-traffic-unfiltered` — non-socket traffic outside the filter's verdicts
- **Post-verification:** Stays NV.
- **Trace:** `shield/App/ShieldApp.swift:142` (`filterPackets=false`) → `shield/Filter/FilterDataProvider.swift:154` (fail-open guard) → `:93`.
- **Blocker:** whether macOS delivers non-socket flows (ICMP, raw IP) to NEFilterDataProvider under either configuration — i.e. whether this gap is a code choice or an inherent platform limit — is platform behavior.
- **Boundary:** macOS Shield NE filter → non-socket traffic (ICMP tunnels, raw IP).
- **Resolution:** local — none available (NE flow delivery is platform behavior). Deployment — owner observation on a test Mac: airlock/silence a test runtime; exfiltrate via ICMP echo payloads; observe whether anything is dropped/counted/shown; separately build a `filterPackets = true` variant and log the flow classes `handleNewFlow` receives.

### 16. `shield-reported-liveness-vs-enforcement` — reported Shield liveness does not observe enforcement
- **Post-verification:** Mechanism confirmed (= AUDIT.md H1); fail-open consequence platform-only.
- **Trace:** `shield/App/ShieldApp.swift:86` → `shield/Filter/FilterDataProvider.swift:46` (activate before apply) → `shield/Filter/XPCServer.swift:81` → `shield/App/ShieldApp.swift:90` (`on` from preferences only).
- **Blocker:** the mapping from macOS runtime provider state (toggle, approval revocation, startFilter/apply failure, extension crash) to `NEFilterManager.isEnabled`/`providerConfiguration` and `SMAppService.status` is platform behavior; observation requires a signed, notarised install with human NE approval, which this source-only run forbids.
- **Boundary:** macOS Shield app/bridge/CLI liveness reporting vs actual enforcement.
- **Resolution:** local — none available (app state lines depend on NE/SMAppService runtime state no unit test can produce). Deployment — owner observation on a test Mac with the signed Shield on: turn the filter on, then deactivate/revoke/kill the extension in turn; after each, open the app and run `farfield doctor`/`farfield status`, recording whether any surface still reports enforcement.

### 17. `shield-xpc-approved-assertion-clause-only-requirement` — rule-change authority rests on bridge-asserted mayChange/approved
- **Post-verification:** Stays NV (AUDIT.md L-S10 frames the same boundary as Low).
- **Trace:** `shield/Filter/XPCServer.swift:63` (requirement string) → `:73` → `:91` (assertions forwarded) → `shield/Sources/ShieldCore/ShieldService.swift:103`.
- **Blocker:** whether macOS XPC code-sign requirement evaluation rejects a client whose signature was invalidated after signing, or evaluates only the requirement clauses; whether the installed app bundle is writable by a principal below the console user is packaging/deployment behavior.
- **Boundary:** macOS Shield root extension → rule-change authority (mayChange/approved bridge assertions).
- **Resolution:** local — on a signed test Mac/VM with dummy rules: modify the bridge binary in an app copy so it asserts `approved=true` for a loosening request, run it as a non-console user, observe via the unified log whether the XPC connection is accepted and whether the change applies without the consent prompt.

### 18. `shield/flow-id-restart-collision` — flow ids restart at 1 on extension restart and collide with lingering flows
- **Post-verification:** Mechanism confirmed (= AUDIT.md M15). Low.
- **Trace:** `shield/Filter/FilterDataProvider.swift:185` (`next: UInt64 = 1`) → `shield/Sources/ShieldCore/Events.swift:16` → `shield/Sources/farfield-shield-bridge/main.swift:288` → `src/collector/events.rs:138` (merge by bare flow id) → `:231`.
- **Blocker:** whether macOS relaunches the filter extension (resetting `FlowTable.next`) on crash or off/on toggle while a farfield TUI/CLI keeps its subscription is device-lifecycle behavior; source-only run with an empty promotion allowlist means the deterministic merger collision was not executed.
- **Boundary:** macOS Shield flow ids → Rust event merger flow attribution.
- **Resolution:** local — deterministic harness using the EventMerger test pattern (`Source::Channel`): send `Event::Flow{flow:1, pid:A, remote:X}`, then `Event::Flow{flow:1, pid:B, remote:Y}`, then sample against a fixture snapshot seeing neither socket; observe the merged record keeps pid A/remote X with max-mixed counters while B's flow is unattributed.

### 19. `shield/rules-no-cardinality-cap` — Shield RuleSet enforces no rule-count cap
- **Post-verification:** Mechanism confirmed (= AUDIT.md L-S1). Low.
- **Trace:** `shield/Sources/farfield-shield-bridge/main.swift:253` → `shield/Sources/ShieldCore/Protocol.swift:49` → `shield/Sources/ShieldCore/ShieldService.swift:111` → `shield/Sources/ShieldCore/Rules.swift:51` → `:70`.
- **Blocker:** source-only run with an empty promotion allowlist: the missing caps and the Rust asymmetry are settled by source, but the exhaustion effect (unbounded memory in the root extension) was not observed.
- **Boundary:** macOS Shield RuleSet → root-extension memory / per-flow `isBlocked` cost.
- **Resolution:** local — bounded ShieldCore Swift test in the ServiceTests.call pattern: feed N distinct block_dest/silence/airlock lines (N ≤ 10k) through `ShieldService.handle` with a temp store; assert no error past Rust's 4096 cap, RuleSet grows unbounded, `isBlocked`/`decide` cost grows linearly; compare against farfieldd's `limits` test.

### 20. `shield/rules-persist-tmp-exposure` — rules temp file world-readable during persist; stale temp files not cleaned
- **Post-verification:** Stays NV (Foundation tmp-mode platform fact).
- **Trace:** `shield/Sources/ShieldCore/ShieldService.swift:114` → `:188` (createDirectory 0755) → `:190` (atomic write before chmod) → `:191` (chmod 0600 after).
- **Blocker:** the temp file's permissions between the atomic write and the chmod are Foundation platform behavior (atomic write typically leaves 0644 under root's umask 022); the rules directory's effective permissions depend on which component created it first; source-only run with empty promotion allowlist means the window and stale-temp leak were not observed.
- **Boundary:** macOS Shield rules persist → local unprivileged read of silenced-service list during a rule change.
- **Resolution:** local — bounded Foundation harness mirroring `ShieldService.persist` in a temp directory; stat the temp file's mode between write and chmod; repeat with the writer killed between write and rename to observe a stale `.rules.*.tmp` left behind and never cleaned.

### 21. `src/collector/nettop.rs:parse_sample-structural-trust-of-names` — nettop CSV structure steerable by attacker-chosen process names
- **Post-verification:** **Refuted as framed; new variant confirmed** (X13): no impersonation — the parser drops the row — but a comma in the ≤16-char comm makes the process invisible to the sampler (AUDIT-VERIFICATION NEW-11).
- **Trace:** `src/collector/macos/mod.rs:401` → `src/collector/nettop.rs:143` → `:42` → `:117`.
- **Blocker:** whether `/usr/bin/nettop` emits executable names containing `,`, ` `, `<`, `>` verbatim and unquoted into the CSV, and whether its displayed name is the attacker-controlled value, is platform behavior; observing the misattribution requires running nettop against a specially named process.
- **Boundary:** macOS nettop CSV parsing → flow-row attribution to the wrong pid.
- **Resolution:** local — parent-side sandbox: create executables named `tcp6 2001:db8::1.53<->2001:db8::2.443` and `,state,bytes_in,bytes_out,x`, run them, capture `nettop -x -n -J state,bytes_in,bytes_out -L 1`, feed into a harness calling `collector::nettop::parse_sample`; observe whether a flow row is attributed to the pid of the process listed immediately before it.

### 22. `src/enforce/linux.rs:sockdiag-skip-fail-open` — sock_diag dump failure silently degrades existing-connection enforcement
- **Post-verification:** Mechanism confirmed (= AUDIT.md M8); threshold is 10,000 recv iterations, not sockets. Low.
- **Trace:** `src/daemon.rs:255` → `src/enforce/linux.rs:117` → `:349` (silent per-family skip) → `:510` (stale cookie removal) → `src/collector/ebpf.rs:333`.
- **Blocker:** no execution is permitted (source-first policy, empty promotion allowlist) and this host is macOS arm64 with no Linux eBPF runtime, so the enforcement gap was not observed locally; the runtime frequency of dump failures is not source-settleable; kernel netlink behavior after an aborted dump (unread datagrams queued on the shared fd, `parse_diag`/`parse_ack` ignore `nlmsg_seq`) is not settleable; whether deployed hosts run with tcp_diag/udp_diag unavailable or an LSM/seccomp policy denying NETLINK_SOCK_DIAG is a deployment fact.
- **Boundary:** Linux `farfieldd` sock_diag dump → guard socket map → existing-connection packet enforcement.
- **Resolution:** local — on a Linux ≥5.7 VM with cgroup v2 and the eBPF drop-in: start `farfieldd --ebpf`; establish an existing far-field TCP connection from a path-identity service; silence that service and observe whether the established connection survives multiple 1s ticks while a fresh `connect()` fails with EPERM; then force a dump failure. Deployment — owner observes on a Linux host.

### 23. `src/enforce/plan.rs:dest-match-cost-unbounded` — unbounded dest-table matching cost per enforcement sync
- **Post-verification:** **Magnitude execution-confirmed** (X10: 1.39 s per call at 4,366 entries). Medium (= AUDIT.md M9).
- **Trace:** `src/daemon.rs:288` (tick) → `src/enforce/linux.rs:230` → `src/enforce/plan.rs:101` (quadratic `dest_table`) → `:386` (per-socket lookup) → `src/enforce/linux.rs:141`.
- **Blocker:** this audit host is macOS arm64 (the farfieldd/eBPF path cannot run here), so no end-to-end observation is possible; source-first policy with an empty promotion allowlist forbids bounded local execution; wall-clock cost per sync is a runtime constant (source establishes only asymptotic bounds O(K²·128) and O(S·K·128), recomputed every second under the enforcer mutex); whether a deployed host combines a large rule set with high socket cardinality is a deployment observation.
- **Boundary:** Linux `farfieldd` enforcement sync → dest-table matching cost (DoS under adversarial rule/cardinality growth).
- **Resolution:** local — step 1 (no kernel): in the approved sandbox build farfield read-only and run a harness calling the pure plan functions directly (`plan::dest_table`, `plan::plan_sockets`) at growth points K∈{512,2048,4096} × S∈{10³,10⁴,10⁵}, recording wall time to confirm the ~K² and ~S·K curves; step 2 (bounded, reversible) on a Linux ≥5.7 VM. Deployment — owner observes on a Linux host with a large rule set.

---

_These leads remain unresolved pending the deployment/runtime facts above. They are not confirmed vulnerabilities and carry no severity. The prior external `AUDIT.md` is not a carried ledger; no carried same-source confirmations or changed-source revalidations exist in this run._