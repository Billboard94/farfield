# hunter-shield2 scratch notes (source-only run)

Three units hunted; all three produced needs_validation candidates (no execution allowed, empty promotion allowlist).

1. shield-rule-persistence → `shield/rules-persist-tmp-exposure`
   - persist: ShieldService.swift:184-197. write(.atomic):190 → chmod:191 → rename:192. Dir created 0755:188.
   - No stale `.rules.*.tmp` cleanup anywhere (forgetAll unlinks only store:176; grep-verified).
   - Intended invariant: docs/shield.md:58 "(root, 0600)".
   - Platform fact unobservable: Foundation atomic-write file mode during window / after crash.

2. shield-rule-caps → `shield/rules-no-cardinality-cap`
   - Swift Rules.swift apply:40-62 / decode:143-159: no caps. Rust: enforce/mod.rs:22-24 (4096/4096), caps at 52-53,66-68,80-81,172,178.
   - Shield wire caps: only maxLine + maxNearNetworks=256 (Protocol.swift:16-19,107).
   - Bridge serve loop: no rate/count limit (bridge main.swift:267; maxClients=16 concurrency only).
   - Tightening ops (block_dest, new silence, airlock-on) need no approval (Rules.swift:104-116).
   - Per-flow O(N): isBlocked linear scan (Rules.swift:71) called for every flow (FilterDataProvider.swift:160) and every data callback (195); lan check O(S) (161).
   - Persist per op under verdict lock (ShieldService.swift:111-114) → O(N²) flood.
   - decode uncapped → bloated rules.json survives restart/reboot.

3. shield-flow-id-restart → `shield/flow-id-restart-collision`
   - FlowTable.next=1 per instance (FilterDataProvider.swift:222); bare id in event (Events.swift:16); no epoch in Rust Event::Flow (helper.rs:194-215).
   - EventMerger keys by bare id (events.rs:116,138); never clears on reconnect (events.rs:85-110); TUI/CLI hold one merger (tui/mod.rs:921, cli.rs:240).
   - Pre-restart flows never close (FilterDataProvider.swift:206 update nil) → linger; STALE_MS comment admits restart (events.rs:40) but colliding entries keep refreshing.
   - EventLog handles seq restart (Events.swift:100-101; ServiceTests.swift:137) but flow ids don't.
   - Device-lifecycle fact (extension relaunch) not observable from source → needs_validation.

Hardening extras: reloadIfChanged read-failure wipes rules (ShieldService.swift:155-169); decode ignores `v`; bootID "unknown" fallback (Rules.swift:163-169); persist failure still acks ok; Wire.rules uncapped vs client MAX_LINE 4MiB (helper.rs:23).