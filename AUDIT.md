# Farfield security & correctness audit

- **Repo:** `/Users/valmirganiu/Documents/Coding/farfield` — HEAD `22eca10` (v0.1.3), clean tree.
- **Scope:** Rust ~21.7k LOC (`src/`, `tests/`, `xtask/`, `fuzz/`), Swift `shield/` (~2.7k LOC), `scripts/` (4), `.github/workflows/` (3), `contrib/` (debian/systemd/rpm/homebrew), `data/ai_runtimes.toml`, `deny.toml`.
- **Date:** 2026-12-16. **Toolchain:** Rust 1.97.1.
- **Nature:** read-only audit. No source was modified. Every `file:line` cited was read in this audit session (or a prior session of the same audit); none are invented.

> **Post-verification status (2026-12-18).** This audit was independently re-verified
> against the same tree; results are in `AUDIT-VERIFICATION.md` and summarized in §11.
> Each High/Medium below carries a **Post-verification** line. Adjudicated: 1 High,
> 6 Medium (M1, M3*, M4*, M9, M12, M13* — *deployment-conditional), 8 demoted to Low
> (M2, M5, M6, M8, M10, M14, M15, M16), M7 hardening-only, **M11 retracted**. Original
> text is kept as written; corrected citations are marked inline.

## 1. Methodology

Four review passes over disjoint slices, then parent verification of every Medium-or-higher and every corrected finding:

1. **Baseline tooling** — clippy (default + strict lint set), full test suite, cargo-deny config, fuzz-target soundness.
2. **Slice reviewers** (subagents) — *engine/model/labels/policy*, *collectors*, *enforcement/eBPF/daemon/helper*, *TUI*, *plumbing*, *shield (Swift)*. Each returned findings with file:line citations and a verified-clean list.
3. **Fresh-eyes cross-check** — a low-reasoning scout independently re-reviewed the TUI/app slice (`ScoutTui`); its findings were parent-verified against source. (`ScoutPlumbing`/`ScoutShield` were still running/queued at delivery; those slices are covered by the primary self-review.)
4. **Parent verification** — every Medium and every corrected finding was re-read against source before inclusion. Verification status is marked per finding.

Perspectives applied per slice: correctness/logic & boundary, security (source-to-sink, authN/authZ, fail-open vs fail-closed), performance/resources (DoS, leaks, unbounded growth), architecture/design (parity between the Rust engine and the Swift Shield, protocol versioning).

## 2. Baseline tooling results

| Check | Result |
|---|---|
| `cargo clippy --all-targets` (default lints) | **0 warnings** |
| `cargo test` | **210 passed** (202 unit + 8 CLI), 0 failed, 2 ignored (intentional: `src/collector/macos/mod.rs:528`, `src/tui/tests.rs:183`) |
| `cargo clippy` (strict extra lints) | 650 `arithmetic_side_effects`, 479 unwrap/expect sites, 298 index/slice-panic candidates, 16 `panic!` (incl. `src/helper.rs:655,665,700,701`; `src/collector/linux_parse.rs:535`; `src/collector/macos/codesign.rs:244`), 11 undocumented `unsafe` blocks (`codesign.rs:85-90,156-160`; `daemon.rs:456`; `tui/view.rs:475`) |
| `cargo-deny` | configured (`deny.toml`), run in CI; bans network/TLS/DNS/pcap/telemetry crates, transitive |
| fuzz | 5 targets (`nettop`, `linux_proc`, `sock_diag`, `helper_request`, `asn_table`), CI runs 60 s each |

**Post-verification:** the strict-lint row is not reproducible — no lint set or command is recorded — and every cited `panic!` site is in test code. Grep counts are the right order of magnitude (455 `.unwrap()/.expect(` in `src/`, 15 `panic!` sites).

The strict-lint counts are **density observations, not confirmed defects**: the codebase recovers mutex poisoning via `into_inner`, and parsers do not `unwrap` on untrusted input. They are listed for completeness, not as findings.

## 3. Severity summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 1 (H1 — Shield silencing fail-open / misleading state) |
| Medium | 16 (all parent-verified; M13–M16 surfaced by fresh-eyes cross-check) |
| Low | 52 (51 findings + 1 informational; §5 also has one unnumbered dead-code note, not counted) |
| Unverified candidate | 0 (the prior candidate was investigated and resolved — see §8) |

No Critical findings; one High (H1 — macOS Shield silencing fails open while every surface claims it is on). Mediums cluster around **pid-reuse misattribution**, **fail-open enforcement paths**, **whole-address-space rule bypass**, **unbounded work under adversarial input**, **misleading enforcement state**, and **privacy-gate under-claims**.

---

## 4. High and Medium findings

### H1 — Silencing fails open whenever the extension is not running, while every surface claims it is on *(cross-check-confirmed; fail-open = [INFERENCE])*
- **Component:** `shield/App/ShieldApp.swift:89-98` (`refresh`), `shield/Filter/FilterDataProvider.swift:46, 64` (`startFilter`), `shield/Filter/XPCServer.swift:81-83`, `src/cli.rs:277-279` (mode/`helper_problem`), `src/collector/events.rs` (soft warning)
- **Flaw:** Enforcement exists only while the extension process lives with its settings applied. `ShieldApp.refresh` reports `filterState = "On"` purely from preferences — `let on = mgr.isEnabled && mgr.providerConfiguration != nil` (`:89`) — with **no runtime liveness probe** of the filter provider. Farfield keeps the `watch+shield` mode label for the session: `helper_problem` is recomputed only when `st.mode == WatchOnly` (`src/cli.rs:279`), so a dead extension in shield mode is never re-probed. The only signal is a soft "event stream is not connected" warning. Secondary: `startFilter` activates XPC (`:46`) *before* `apply(settings)` succeeds (`:64`), so requests are served as "active" in the window where settings application failed (self-heals when NE stops the provider).
- **Failure scenario:** the user silenced an updater yesterday; the extension crashes and cannot restart (e.g., a signing/approval problem after an update). NE content-filter providers are not guaranteed to remain in the data path, so the persisted rules stop being enforced — the updater's traffic flows freely while the app window says "On" and the TUI says watch+shield. **[INFERENCE]** the fail-open consequence is macOS NE platform behavior, not executed here; the misleading-state mechanism (no liveness probe in UI/TUI/CI) is verified from source. Even without the fail-open, the verified misleading state alone is a Medium; the fail-open makes it a High.
- **Fix:** (a) have `refresh()` also probe the bridge socket (connect + `hello`) and show "On (not enforced)" when it fails; (b) move `XPCServer.shared.activate` after `apply` succeeds; (c) Rust side: demote the mode to watch-only when a helper call fails mid-session.
- **Verification:** parent-verified this session (ScoutShield #1). Misleading-state mechanism verified; fail-open consequence is platform behavior (marked).
- **Post-verification:** **Retained High.** Mechanism confirmed (`ShieldApp.swift:89-90` prefs-only; XPC activated `FilterDataProvider.swift:46` before `apply` :64). Citation: the session mode freeze is `src/app.rs:188-192,265`; `cli.rs:277-279` is the one-shot CLI path. Fail-open half remains platform inference. (see `AUDIT-VERIFICATION.md` §2)

### M1 — Engine: `worst_identity` never downgrades `Unsigned`
- **Component:** `src/engine/mod.rs:642-644, 510-515`
- **Flaw:** The doc comment claims the identity downgrade covers "invalid or unsigned", but the code downgrades only `CodeIdentity::Invalid`, never `Unsigned`. Service identity is the first non-`Unknown` identity in pid order, so a mixed Signed+Unsigned group yields a **pid-order-dependent** D3 verdict.
- **Failure scenario:** A service group contains one Signed process (protected bundle) and one Unsigned process in a user-writable path. Whichever wins the identity slot depends on pid order; an unsigned binary in a user-writable bundle can escape the D3 ("unsigned in writable location") verdict, or the verdict flips across ticks as pid order changes.
- **Fix:** Make the downgrade order-independent: `Invalid > Unsigned`, so the weakest identity in the group always decides.
- **Verification:** parent-verified.
- **Post-verification:** **Medium, execution-confirmed** (X6). Live route is service-hint / systemd-unit co-grouping (Linux farfieldd); macOS bundle grouping splits Signed (`mac:`) from Unsigned (`path:`) into separate services, so that route is refuted. (see `AUDIT-VERIFICATION.md` §2)

### M2 — Engine: AppTranslocation exclusion is path-agnostic
- **Component:** `src/engine/rules.rs:14-21`
- **Flaw:** The D1 AppTranslocation exclusion is `s.contains("/AppTranslocation/")`, checked **before** the TEMP prefixes. Any path containing that substring suppresses D1 — including a world-writable `/tmp/AppTranslocation/...`.
- **Failure scenario:** Malware stages a binary under `/tmp/AppTranslocation/evil`. D1 (the strongest malware-location signal: running from a translocated/temp location) is suppressed because the path merely contains the substring.
- **Fix:** Require the real AppTranslocation location — a `/private/var/folders/` or `/var/folders/` prefix — not a bare substring match.
- **Verification:** parent-verified.
- **Post-verification:** **Demoted to Low.** Only D1 / exit code 2 is suppressed; D3/N3 still fire. (see `AUDIT-VERIFICATION.md` §2)

### M3 — Engine: catalog-match nondeterminism  *(CORRECTED — see §7)*
- **Component:** `src/engine/ai.rs:226-235` (slot logic), `src/engine/ai.rs:200` (`classify` returns `Option<Option<&Entry>>`)
- **Flaw (corrected mechanism):** A service whose processes match **different** catalog entries resolves to the **first HashMap-iterated** entry → nondeterministic runtime identity → nondeterministic D8/verdicts across ticks. (The originally-reported "first-wins for generic-vs-catalog" direction is **false**: `classify` returns `Option<Option<&Entry>>` and the slot logic lets a catalog entry always overwrite a generic slot regardless of iteration order.)
- **Failure scenario:** A service group contains processes matching two different AI-runtime catalog entries. HashMap iteration order picks one nondeterministically; the runtime identity — and therefore the D8 ("unknown AI runtime reaching the far field") verdict and the receipt — flips between ticks.
- **Fix:** Deterministic tie-break among matching catalog entries (e.g., most-specific match, or sorted order), not HashMap iteration order.
- **Verification:** parent-verified; mechanism corrected (see §7).
- **Post-verification:** **Medium (deployment-conditional).** Mechanism confirmed in source; reachability (two catalogue entries in one service) not executed. (see `AUDIT-VERIFICATION.md` §2)

### M4 — Engine: `spawned_pids` stores no start time; pid reuse + unbounded growth
- **Component:** `src/engine/ai.rs:84, 497-521` (the guarded usage path is `ai.rs:572` [corrected: :342; :572 stores start])
- **Flaw:** `spawned_pids: HashSet<Pid>` stores no process start time, so pid reuse attributes an unrelated process's traffic into the session. The set also grows unbounded (`far_flows` is capped at 64; this is not).
- **Failure scenario:** A spawned pid exits and is reused by an unrelated process; the session credits the new process's traffic → false "Sending" / D8. Over a long run the set grows without bound.
- **Fix:** Store `(Pid, start)`, skip entries whose start no longer matches, and cap the set.
- **Verification:** parent-verified.
- **Post-verification:** **Medium (deployment-conditional).** Requires pid reuse within a session. Citation: the guarded usage path is `ai.rs:342`; `:572` is where start is stored. (see `AUDIT-VERIFICATION.md` §2)

### M5 — Collectors: nettop stream errors reuse `last_net` indefinitely
- **Component:** `src/collector/macos/mod.rs:104-117, 337-353`
- **Flaw:** On a nettop stream error the collector reuses `last_net` while stamping a fresh `last_at`; the bare-pid join then misattributes bytes/identity on pid reuse.
- **Failure scenario:** nettop fails (permissions, crash). The collector keeps reporting the last known network data with fresh timestamps; stale bytes are attributed to whatever pid now owns that pid.
- **Fix:** Cap staleness (~30 s); on expiry emit an empty sample plus a warning instead of recycling stale data.
- **Verification:** parent-verified.
- **Post-verification:** **Demoted to Low.** A warning is emitted per stale sample (`src/collector/macos/mod.rs:113`); display staleness only. (see `AUDIT-VERIFICATION.md` §2)

### M6 — Collectors: EventMerger trusts Shield-supplied pids
- **Component:** `src/collector/events.rs:133-159, 223, 233-241`
- **Flaw:** EventMerger trusts Shield-supplied pids with no lifetime check (every other pid path guards reuse). Late or reconnected flow events after pid reuse credit the wrong app.
- **Failure scenario:** A Shield flow event arrives after the original pid exited and was reused; the merger credits the traffic to the wrong application.
- **Fix:** Validate pid lifetime (start time) before crediting, as the other pid paths do.
- **Verification:** parent-verified.
- **Post-verification:** **Demoted to Low.** Needs late delivery plus pid reuse; display attribution only. (see `AUDIT-VERIFICATION.md` §2)

### M7 — Enforce: group auth trusts a stale pid (supplementary-group check)
- **Component:** `src/daemon.rs:64-68, 75-81` (auth), `src/daemon.rs:325-337` (serve), `src/daemon.rs:344`
- **Flaw:** `Auth::Group` allows when `supplementary_groups(peer.pid)` contains the group. `peer.pid` comes from `SO_PEERCRED` (recorded at **connect**), but `/proc/<pid>/status` is read at **check** time. A forked child inherits the fd after the parent exits; if the parent's pid is reused by a farfield-group process before the daemon's `/proc` read, the check reads the victim's `Groups:` and admits the child. The supplementary path is load-bearing: `usermod -aG farfield` adds farfield only as a *supplementary* group, so `peer.gid == g` never matches for the documented membership flow.
- **Failure scenario:** Non-member user A connects, forks child B, exits; B keeps the socket. If A's pid is reused by a farfield-group process (plausible on busy systems / small `pid_max` via wraparound), B is admitted with **full authority**: every user's socket attribution, silencing arbitrary services (system-wide DoS), `ReleaseAll`. The window is widenable by delaying the daemon's accept (busy daemon / connection backlog).
- **Fix:** In `supplementary_groups`, also read `/proc/<pid>/stat` field 22 (start_ticks) and refuse when the process started after the connection was accepted (record boot-relative time at accept). A reused pid always starts after accept.
- **Verification:** parent-verified this session.
- **Post-verification:** **Not sustained as written — hardening only.** The socket is 0660 group-gated (`daemon.rs:449`), so a non-member cannot `connect()`; auth runs once at serve entry (`daemon.rs:337`). Recording start time remains reasonable hardening. (see `AUDIT-VERIFICATION.md` §2)

### M8 — Enforce: sock_diag dump cap wipes the guard's socket map (fail-open)
- **Component:** `src/collector/linux.rs:859-879` (`Diag::dump`), `src/enforce/linux.rs:345-371` (`Inner::sockets`)
- **Flaw:** The sock_diag dump is capped at 10,000 `recv`/msg per family. On a host with ≥10k sockets in one family, `dump` returns `Err("sock_diag dump did not finish")`; `sockets()` silently skips that family (`if let Ok(entries)`), producing an empty cookie set; `write_map` then **removes all stale cookie entries** — the guard's socket map is wiped.
- **Failure scenario:** A busy server silences service S; S's **already-open** far-field connections keep flowing indefinitely (new connects are still refused by the tgid/cgroup hooks, and `destroy_all` gets an empty list, so existing flows are never cut). Packet-level silencing fails open for the daemon's lifetime. Attribution snapshots degrade the same way.
- **Fix:** On dump error, keep the prior entries for that family (skip the cookie rewrite) and log — or make `sync` fail so the mismatch is surfaced. Raising the cap alone leaves the same cliff higher.
- **Verification:** parent-verified this session.
- **Post-verification:** **Demoted to Low.** Threshold misstated: the cap is 10,000 `recv` iterations of 64 KiB buffers (`src/collector/linux.rs:864-878`), not 10,000 sockets; the wipe is per-family and the cgroup-connect fallback still drops. (see `AUDIT-VERIFICATION.md` §2)

### M9 — Enforce: `dest_table` is O(n²·prefix) per sync (repeatable DoS)
- **Component:** `src/enforce/plan.rs:73-105`
- **Flaw:** `dest_table` is rebuilt on **every** 1 s sync while rules are active. Each output entry scans all entries (`own.iter().filter(...)`) and runs `in_prefix` over each candidate → O(n²·prefix). Confirmed caps: `MAX_BLOCKED = 4096` (`src/enforce/mod.rs:24`), `MAX_NEAR_NETWORKS = 256` (`src/helper.rs:73`).
- **Failure scenario:** A group member blocks ~4096 destinations + 256 near networks (~4.4k entries): ~4.4k × ~2k candidates × ~24–120 bit iterations ≈ hundreds of millions of ops per tick, held under the `rules` mutex (`src/daemon.rs:271-295`) → all clients and the event thread stall. Repeatable DoS by a member; self-healing only when rules are removed.
- **Fix:** Compute flags in one pass over keys sorted by (domain, prefix, addr), OR-ing ancestors' flags into each entry (or build the trie directly); alternatively cap near+blocked well below 4096.
- **Verification:** parent-verified this session (code read).
- **Post-verification:** **Medium, measured** (X10): 4,366 entries → 1.39 s (adversarial) / 1.11 s (benign) per call in a release build, every 1 s tick under the `rules` mutex. (see `AUDIT-VERIFICATION.md` §2)

### M10 — Enforce: whole-address-space check bypassable with two /1 rules
- **Component:** `src/helper.rs:104-116` (`Request::validate`), `src/enforce/mod.rs:67-92` (`apply`); mirrored in `shield/Sources/ShieldCore/Protocol.swift:100, 109`
- **Flaw:** The "refusing to block the whole address space" / "a near network cannot cover the whole address space" checks only reject `prefix() == 0`. Two /1 rules cover everything. Any prefix ≤ 12 tiles a family within `MAX_BLOCKED = 2¹²`.
- **Failure scenario:** A farfield-group member sends `block_dest 0.0.0.0/1` + `block_dest 128.0.0.0/1` (or `::/1` + `8000::/1`): every far-field destination is BLOCKED for every owner — system-wide traffic DoS, defeating the stated invariant. Same for `zones`: `near: ["::/1","8000::/1"]` declares the whole internet near, making every silence a no-op (exactly what the check exists to prevent). **Applies to both** the Rust daemon and the Swift Shield protocol (both only check `prefix == 0`).
- **Fix:** Reject CIDRs with prefix ≤ 12 on `BlockDest`/`Zones` (forbids legitimate /8 blocks — trade-off), or on apply check the blocked set's actual coverage (merge sorted ranges; refuse if the union covers `0.0.0.0/0` or `::/0`).
- **Verification:** parent-verified this session.
- **Post-verification:** **Demoted to Low.** A group member already holds machine-wide silence/block/zones authority (`enforce/mod.rs:51-91`); two /1 rules add no new authority class. The prefix-0 check is an accident guard. (see `AUDIT-VERIFICATION.md` §2)

### M11 — TUI/runner: collector thread killed silently on UI stall *(RETRACTED — see Post-verification)*
- **Component:** `src/runner.rs:38-56`
- **Flaw:** The collector thread uses a `bounded(4)` channel and does `if !p.load() && tx.send(ev).is_err() { return; }`. A UI stall longer than 4× the interval makes `send` fail and **kills the collector thread silently** — no error event is emitted, and `tui.error` is reset to `None` per sample in `src/tui/mod.rs` ingest.
- **Failure scenario:** (a) A blocking `osascript` admin prompt in `release_all` → `clear_shield_rules_file` (`src/app.rs:66-75`) runs on the UI thread — macOS auth dialogs routinely exceed 4 s. (b) Slow `ingest` (see L-E5, D6 blocklist scan) with big blocklists. The collector dies and monitoring silently stops while the UI keeps rendering.
- **Fix:** Use `send_timeout` respecting the stop flag, or drop-oldest instead of aborting the thread.
- **Verification:** parent-verified.
- **Post-verification:** **RETRACTED — wrong mechanism.** Crossbeam bounded `send` blocks when full and errors only when the receiver is dropped (`src/runner.rs:51-53`). The `osascript` scenario is CLI `release --all`-only (`cli.rs:161`), where no collector thread exists. Do not implement the fix. (see `AUDIT-VERIFICATION.md` §2)

### M12 — TUI/app: `release()` / `unblock_dest()` report success without enforcement
- **Component:** `src/app.rs:390-403` (`release`), `src/app.rs:405-420` [corrected: 441-454] (`unblock_dest`); contrast `src/app.rs:421-434` [corrected: 407-429] (`release_all`)
- **Flaw:** `release()` removes `session_silences[id]` **before** `h.release(id)?`. With no helper connected (bridge down), `helper_for` fails → `in_session` is true → the "not silenced" bail is skipped → the function returns **"Released" success** while the Shield's rules file still enforces. `release_all` differs: it falls back to `clear_shield_rules_file` (deletes the rules file with an auth prompt), actually releasing. Additionally (ScoutTui #8): even with a helper connected, if `h.release` fails the session entry is already gone → momentarily inconsistent.
- **Failure scenario:** macOS, bridge down, user releases a single silence → told "Released" but traffic stays blocked (Shield rules file intact) until `release_all` or a later change. Misleading success; traffic stays blocked.
- **Fix:** Call `h.release` first (or restore the entry on the error path); add the `clear_shield_rules_file` fallback to `release()`/`unblock_dest()` like `release_all`.
- **Verification:** parent-verified (code read) + ScoutTui #8.
- **Post-verification:** **Medium, execution-confirmed** (X12). Citations corrected: `unblock_dest` is `src/app.rs:441-454`, `release_all` is `:407-429`. (see `AUDIT-VERIFICATION.md` §2)

### M13 — TUI/demo: demo mode connects to the real `farfieldd` on Linux  *(cross-check-confirmed)*
- **Component:** `src/paths.rs:70-73` (`farfieldd_socket` ignores `for_root`), `src/app.rs:162, 172, 180-187` (`load` → `try_connect` → `zones`), `src/app.rs:476-520` (`drive_airlock`), `src/tui/mod.rs:900-908` (demo → `App::load`), `src/helper.rs:480-487` (`try_connect`)
- **Flaw:** `farfieldd_socket()` returns the absolute `/run/farfield/farfieldd.sock`, ignoring `for_root` — unlike `shield_socket()`, which is home-scoped (`src/paths.rs:63-68`). `App::load` → `helper::try_connect` runs even in demo mode. On Linux with `farfieldd` running, `farfield --demo` connects to the **real** daemon: `h.zones(cfg.lan, …)` mutates the real daemon's zone config; mode mislabels as `WatchFarfieldd`; `drive_airlock` reconciles against the real daemon's seals and can send `airlock off` for any seal whose id matches a demo runtime id; pressing `s` sends silences with fake demo ServiceIds to the real enforcing daemon. **macOS is unaffected** (`shield_socket` is home-scoped → demo tempdir → no socket → `helper = None`).
- **Failure scenario:** Linux, `farfieldd` active, user runs `--demo` → the real daemon's zones are rewritten; worst case a demo-triggered airlock-off/silence against the real enforcement path.
- **Fix:** Skip `helper::try_connect` when `demo || cli.fixture.is_some()`, or make `farfieldd_socket()` root-scoped under `for_root`, mirroring `shield_socket`.
- **Verification:** parent-verified this session (ScoutTui #1, confirmed by me). **This corrects an earlier "demo is clean" assessment**, which only covered macOS isolation and state-write suppression, not the Linux farfieldd socket scoping.
- **Post-verification:** **Medium only with the eBPF drop-in daemon; Low otherwise.** Silence/airlock/zones paths gate on `Cap::Silence`/`Cap::Airlock`, which watch-only farfieldd does not advertise (`daemon.rs:215-220`); with the packaged default unit the impact is a mode mislabel. (see `AUDIT-VERIFICATION.md` §2)

### M14 — doctor self-check only detects far-field connections *(cross-check-confirmed)*
- **Component:** `src/doctor.rs:70-85` (esp. line 78); gates that assert it: `.github/workflows/ci.yml` ("doctor self-check"), `contrib/homebrew/farfield.rb` (`"far": 0`), `scripts/farfieldd-integration.sh`
- **Flaw:** The P1 self-check computes `far = mine.iter().filter(|s| s.remote.is_some_and(|r| zones.classify(r.ip()) == Zone::Far)).count()` and sets `ok: far == 0`. It therefore fails only on **far-field** connections. A self-owned **LAN-only** connection, a **listener** (`remote: None`), or an **unconnected** socket would pass — while the stated invariant is *zero network connections* (`present.rs` `SELF_ROW`: "farfield makes no network connections. This row proves it."). All three enforcement gates (runtime doctor, CI, Homebrew test) assert only `far == 0`, so none catches a near-field regression.
- **Failure scenario:** a future change opens a local debug listener or a LAN socket; `doctor` prints ✓, CI stays green, and the Homebrew test passes — the privacy invariant is silently violated while every gate reports clean. **No live vulnerability:** the current tree is verified clean (no `AF_INET` socket creation in `src/`; farfield opens only `AF_UNIX`/`AF_NETLINK`, which never appear in the sampled tcp/udp tables).
- **Fix:** fail on *any* self-owned connection — count `mine.iter().filter(|s| s.remote.is_some()).count()` and require 0 (keep the far count for the message); ideally also treat `mine.len() > 0` as suspicious, since farfield should hold zero sockets in the sampled tables on both platforms.
- **Verification:** parent-verified this session (ScoutPlumbing, confirmed by me). A control/invariant over-claim, not a live defect.
- **Post-verification:** **Demoted to Low.** Confirmed (`doctor.rs:78-80`, `ok: far == 0`); no live violation. (see `AUDIT-VERIFICATION.md` §2)

### M15 — Flow ids restart at 1 on every extension launch; farfield keys tracked flows on the bare id *(cross-check-confirmed)*
- **Component:** `shield/Filter/FilterDataProvider.swift:222` (`FlowTable.next` per-process) · `src/collector/events.rs:138, 40, 93`
- **Flaw:** `FlowTable.next` restarts at 1 in each extension process, so after a Shield restart new flows reuse ids 1..N. Farfield's tracker merges by `self.flows.entry(flow).or_insert_with` (`events.rs:138`) and is never cleared when the subscription drops (only `sub.take()` at `:93`); open entries survive up to `STALE_MS` = 15 min (`:40`). The protocol carries no restart/generation discriminator for flow ids (the EventLog handles restart via `since >= next`, `Events.swift:73` [corrected: :102], but flow ids don't).
- **Failure scenario:** Shield restarts (update/crash) while farfield runs; a new flow's bytes max-merge into an old open entry and display under the *old* flow's service/remote/pid; short-lived new flows can be dropped early. Attribution — the tool's core output — is corrupted for the stale window.
- **Fix:** clear `self.flows` when the subscription dies/reconnects (`events.rs:93` area), or seed `FlowTable.next` with a boot epoch in the Shield.
- **Verification:** parent-verified this session (ScoutShield #2, confirmed by me). Attribution/display correctness, not enforcement.
- **Post-verification:** **Demoted to Low.** Citation: `since >= next` handling is `Events.swift:102`, not :73. (see `AUDIT-VERIFICATION.md` §2)

### M16 — Privacy invariant is not enforced against the Shield binaries *(cross-check-confirmed)*
- **Component:** `scripts/privacy-check.sh:30, 35` [corrected: 30, 32]; `deny.toml` (cargo-only)
- **Flaw:** The source grep covers only `find src -name '*.rs'` (`:30`); the symbol check covers only the given binary (`bin="${1:-target/release/farfield}"`, `:35`); `deny.toml` is cargo-only. The three Shield binaries (bridge, `.systemextension`, app) are exempt from every privacy gate; CI runs `privacy-check.sh` on `farfield` and `farfieldd` only.
- **Failure scenario:** a future `URLSession`/`NWConnection` in the bridge or extension passes CI silently, violating the "farfield makes no network connections" invariant on the very components that are network-adjacent (a content filter). **No live violation:** all Shield sources verified clean (only AF_UNIX; zero outbound connections).
- **Fix:** extend the grep to `shield/Sources`, `shield/Filter`, `shield/App` for `URLSession|NWConnection|getaddrinfo|CFStreamCreatePairWithSocket|socket(AF_INET`, and run `nm` over the built `.systemextension`/bridge/app binaries.
- **Verification:** parent-verified this session (ScoutShield #3; `privacy-check.sh` re-read). A gate-coverage gap, consistent with M14.
- **Post-verification:** **Demoted to Low.** Citation: `bin=` is `privacy-check.sh:32`, not :35. No live violation. (see `AUDIT-VERIFICATION.md` §2)

---

## 5. Low findings

### Engine / model / labels / policy
- **L-E1** — `src/engine/rules.rs:96-98`: N3 ignores `silenced`; the text claims a service "reached the far field" when its attempts were in fact blocked.
- **L-E2** — `src/config.rs:131-153`: `validate()` omits `sending_bytes`, `download_bytes`, `noise_floor_b`, `exfil_bytes`, `linger_s`. Zero values invert rule semantics (`sending_bytes = 0` → every session SENDING → constant D8). **Concrete consequence (ScoutTui #7, ScoutPlumbing):** `linger_s` is the only numeric field escaping range checks, and is multiplied by 1000 in **five** places (`src/cli.rs:233, 272`; `src/engine/mod.rs:550`; `src/tui/mod.rs:276, 953`). `linger_s = u64::MAX` in config.toml → `linger_s * 1000` overflows: panic in debug on every status/list/tui tick; in release (`panic="abort"`, overflow checks off) wraps to a small value → `visible(linger_ms)` hides or keeps services arbitrarily wrong. `interval_ms`/`window_s` *are* range-validated (config.rs:132-137); the module doc claims "values are range-checked on load." Fix: bound `linger_s` in `validate()` (e.g. `5..=86_400`) or `saturating_mul`.
- **L-E3** — `src/engine/mod.rs:646-650`, `src/engine/ai.rs:403-406`: clock regression (NTP step) makes eviction predicates never hold → windows/ring grow unbounded; AI signals silently stop.
- **L-E4** — `src/labels/asn.rs:151-161`: `discover` returns on the first existing candidate; a corrupt table shadows valid later ones (empty table + warning instead of trying the next).
- **L-E5** — `src/policy.rs:113-115`: D6 blocklist is a linear scan per flow per tick (~10⁷ `Cidr::contains`/s with 100k entries); chains into T1 (slow ingest → collector death, see M11).
- **L-E6** — `src/engine/grouping.rs:116-132`: engine-built ServiceIds embed raw exe paths/names, bypassing the SEC-3 validation `ServiceId::parse` enforces; the ids flow into `trust.toml`/`status.json`/history/views.

### Collectors
- **L-C1** — `src/collector/linux.rs:505-519, 768-773`: suspend skews closed-flow open-time (wall-clock `at` mixed with `CLOCK_MONOTONIC`) → the reuse guard is weakened.
- **L-C2** — `src/collector/macos/mod.rs:48, 281, 309, 360` + `src/collector/linux.rs:48, 595, 622, 677`: `prev_gpu` is keyed by bare `Pid` (`prev_cpu` correctly uses `(pid, start)`); display-only impact.
- **L-C3** — `src/collector/macos/mod.rs:401-424`: `run_once` swallows nettop failure (exit status unchecked, `let _ =` reads, `unwrap_or_default()` join) → an empty "successful" sample is indistinguishable from a quiet machine.
- **L-C4** — `src/collector/mod.rs:110, 120, 129`: `FixtureCollector` does unchecked u64 subtractions and `frames[0]` on an empty vec. **Upgraded (ScoutTui #2):** `.live()` **is** applied to user-supplied `--fixture` files (`src/tui/mod.rs:918`), so a JSONL fixture with decreasing `at` (crafted or buggy export) panics in debug / wraps in release. (The earlier "not reachable from `load()`" caveat is wrong for the `--fixture` path — that path is untrusted input.) Fix: `saturating_sub` in both spots.
- **L-C5** — `src/collector/nettop.rs:187-211`: dead `SampleSplitter` (only its own test uses it); silently drops lines past 16 MiB.
- **L-C6** — `src/collector/macos/mod.rs:349`: dead condition `infos.contains_key(&s.pid) ||` (only the `exists()` arm fires).
- **L-C7** — `src/collector/events.rs:195-203`: quadratic merge per tick (full socket scan per tracked flow; `MAX_FLOWS = 50_000` worst case hundreds of ms/tick).
- **L-C8** — `src/collector/macos/mod.rs:338, 344`: linear socket→process matching per sample (~1M+ comparisons/s on a busy Mac).
- **L-C9** — `src/collector/macos/codesign.rs:175-191`: `IdentityCache` is never pruned/capped (BundleCache 4096, InodeHashCache 8192); permanent misses for deleted exes.
- **L-C10** — `src/collector/probe.rs:134, 143-155`: first-scan hashing of up to 512 MiB blocks the sample path; no EINTR retry.

### Enforcement / daemon / helper
- **L-F1** — `src/enforce/linux.rs:288-296, 426-445`: fork events insert `Known { start: 0 }`; `remembered` cannot distinguish "start unknown" from "pid reused" → the wrong process is tagged/blocked when an Exit event is lost and the pid is reused.
- **L-F2** — `src/daemon.rs:271-295` (`tick`): `expire()` saves **before** the sync; if that sync fails and the expired rule was the last one, `active == expired || has_identity_rules || !blocked.is_empty()` is false on later ticks → it never re-syncs → the kernel keeps enforcing an expired silence indefinitely while the UI says released. Recovery: any later change triggers a sync.
- **L-F3** — `src/enforce/linux.rs:496-516` (`write_map`): stale-key removal is unchecked (`map.remove(&key(&k)); have.remove(&k);`) → a failed delete is never retried → the destination stays blocked forever (fail-closed against the user's intent). The doc comment's invariant ("`have` is kept equal to what the map holds, even when a write fails") holds for `set` but **not** for `remove`.
- **L-F4** — `src/daemon.rs:392-396`: `me.clients.fetch_sub(1)` runs only on normal return; a panic in `serve`/`reply` leaks the client slot permanently. `MAX_CLIENTS = 32` (`src/daemon.rs:32`) leaked slots refuse all clients until restart. Latent — no reachable panic path was found (mutex poisoning is recovered via `into_inner`).
- **L-F5** — `src/enforce/plan.rs:57-66` + `src/enforce/mod.rs:67-72, 160-166`: IPv4-mapped IPv6 CIDRs (prefix ≥ 96 inside `::ffff:0:0/96`) pass validation and are acked `ok:true`, but `entry()` returns `None` → they are silently dropped from the destination trie → acked but never enforced. Reachable via dual-stack flows (a remote reported as `::ffff:x`). Fix: normalize mapped CIDRs to their V4 equivalent, or reject prefix ≥ 96 in the mapped space at validation.
- **L-F6** — `src/enforce/linux.rs:592-640` (`events`): only `POLLIN` is handled; a fd reporting `POLLERR`/`POLLHUP` makes `poll` return immediately every iteration → a busy loop pinning a core; the loop has no exit.
- **L-F7** — `src/enforce/plan.rs:257-279` (`Slots`): `slot()` never removes ids → slow leak with admin rule churn (each entry a cloned ≤1 KiB string), bounded only by distinct-services-ever-tagged.
- **L-F8** — `src/enforce/linux.rs:373-395` (`destroy_all`): up to `MAX_DESTROY_PER_SYNC = 256` blocking netlink round-trips (1 s `SO_RCVTIMEO` each) while holding the `rules`+`inner` locks.

### TUI / app / format / state
- **L-T1** — `src/tui/mod.rs:365-370` (`rule_items`): `store.load_rules().unwrap_or_default()` re-reads `rules.toml` from disk per call (per ingest, per key, per frame); errors are silently dropped; inconsistent with the cached 2 s policy reload.
- **L-T2** — `src/tui/mod.rs:283-326`: `rows()` is recomputed per call (multiple times per frame); `passes` lowercases the search per service per call; `sorted` clones ServiceIds. Minor per-frame allocation.
- **L-T3** — `src/runner.rs` Drop: the collector thread is abandoned after a 3 s wait (thread leak until exit; holds fds).
- **L-T4** *(ScoutTui #3)* — `src/tui/mod.rs:747`: overlay scroll `(scroll as i32 + d).max(0) as u16` — after ~65535+10 PageDowns the `as u16` wraps to a small value → scroll jumps back near the top instead of sticking at the bottom. Fix: clamp to `u16::MAX`.
- **L-T5** *(ScoutTui #4)* — `src/tui/mod.rs:340-346, 397-410, 850-854`: position-based `ai_sel`/`rule_sel` over reordering lists. `runtimes()` sorts Inferring-first; `ai_sel` is a raw index clamped only to range, so when a runtime starts/stops inferring the order flips and `ai_sel` silently points at a different runtime. Worse, the AI-panel mouse handler (`Focus::Ai`) never maps the clicked row to `ai_sel`, so a double-click on runtime row *n* activates the context of whatever runtime sits at the stale `ai_sel` — contradicting the documented "double-click to open". Rules selection has the same drift. Services does this correctly by storing the `Row` (id), not an index.
- **L-T6** *(ScoutTui #5)* — `src/runner.rs:49-51`, `src/app.rs:278-283`, `src/tui/mod.rs:201-211`: pause leaves silent history gaps. The collector keeps sampling but drops events, so `ingest` never runs: engine state freezes, `Recorder::observe` never fires → the history JSONL gets a hole for the paused span (the 24h sparkline shows missing hours), and `status.json` goes stale (mitigated: `read_fresh` rejects after `interval*3`, `src/statefile.rs:136-142`). The collector's CPU keeps burning during "pause" (deliberate per the comment), but the history gap is not surfaced.
- **L-T7** *(ScoutTui #6)* — `src/tui/mod.rs:397-400, 359-362, 951-955`, `src/statefile.rs:58-96`: per-sample disk reads (`load_rules` re-read) **and** `Status::from_state` clones all ≤1000 inference sessions (each with flows/spawned/callers) plus every runtime, then atomically writes the whole JSON with `fsync` per sample. Extends L-T1.
- **L-T8** *(ScoutTui #9)* — `src/statefile.rs:3-4, 96` vs `src/report.rs:60-66, 75-86`: `status.json` embeds unmasked session endpoints (exact remote IPs), while the receipt deliberately masks them so a shared receipt "does not publish exact endpoints". Exposure is local-only (0600, user-owned runtime dir) — a posture inconsistency rather than a leak.
- **L-T9** *(ScoutTui #10)* — `src/format.rs:180-189` (`truncate`) used at `src/cli.rs:357, 573`, and `src/report.rs:180` (`pad`): counts chars, not display width → a CJK name (2 terminal columns/char) overflows the intended column width; the verdict column shifts for CJK runtime names. Cosmetic — the TUI grid itself is safe (`view.rs` uses ratatui's unicode-width-aware sizing).

### Plumbing (scripts / CI / packaging)
- **L-P1** — `scripts/release-macos.sh:51-53`, `scripts/shield-macos.sh:48-50`: the notary app-specific password is pulled from the keychain into a variable and passed as `--password "$password"` on the `xcrun notarytool` command line; `--wait` can run for minutes, during which the secret is visible in the process table (`ps`) to any local user. Fix: `notarytool store-credentials` once, then submit with `--keychain-profile <name>` and no password argument.
- **L-P2** — `.github/workflows/release.yml` (asn job): the iptoasn TSV is downloaded via `curl -fsSL … | gunzip` with **no checksum/integrity pinning** → supply-chain gap for the ASN table. Release-time only; a corrupted dump yields wrong labels, not a security hole; the table is user-rebuildable via `xtask`.
- **L-P3** — privacy/dependency gates have coverage gaps. `scripts/privacy-check.sh`'s source-grep pattern (line 11) covers std high-level APIs and a few libc names but **misses raw `libc::socket(AF_INET,…)`/`connect()`** in source, and the `nm` gate only catches resolver/pcap *imports*, not a hardcoded-IP `connect()` from an unlisted crate. `deny.toml` blocks ~40 [corrected: 31] named crates but not `quinn`, `socket2`, `postgres`, `redis`, `aws-config`, etc., and cargo-deny never sees the separate `fuzz/` workspace (own `[workspace]` at `fuzz/Cargo.toml:17`, not a root member — root `Cargo.toml:2` is `members = [".", "xtask"]`). Current tree is clean (verified: no network-capable crate in Cargo.lock, no `AF_INET` socket creation in `src/`); this is a gate-coverage gap, not a live violation.
- **L-P4** — `contrib/systemd/farfieldd.service`: `RuntimeDirectoryMode=0755` makes the socket directory world-listable; `0710` would be tighter (the socket itself is group-permissioned). Minor hardening.
- **L-P5** — `src/statefile.rs:108-133`: two gaps. (a) `read()` checks `symlink_metadata` ("never follow a symlink") but then does a separate `std::fs::read(path)` (line 128), which *does* follow symlinks — a same-user attacker can swap the path for a symlink between check and read (TOCTOU). (b) `remove()` deletes the file unconditionally when `read()` returns `None` (lines 108-116) — the "only if it is ours" pid check applies only on the parse-success path, so a corrupted/planted file gets deleted anyway. Threat is same-user only (runtime dir is user-owned 0700). Fix: open once with `O_NOFOLLOW` + `fstat` the fd; in `remove()`, delete only when `read()` confirmed our pid.
- **L-P6** — `src/app.rs:405-431` (`release_all`): the rules file is cleared and saved *before* the helper result is honored — `helper_result` is computed, then `r.silence.clear(); r.block_dest.clear(); save_rules(...)`, then `Ok(Err(e)) => Err(e)`. If the helper exists but refuses `release_all` (e.g., the Shield's loosen-rule confirmation prompt times out / is cancelled — `helper.rs` `RULE_CHANGE_TIMEOUT` = 150 s), the command errors, rules.toml is empty, and the helper still enforces everything; `sync_rules` (app.rs:96-113) only ever *adds*, so the divergence persists. Fix: clear the file only in the `Ok(Ok(()))` branch, or restore it on error. (Distinct from M12, which is `release()` reporting *success*.)
- **L-P7** — `scripts/shield-macos.sh:39`: the get-task-allow entitlement gate fails open. `! codesign -d --entitlements - --xml "$c" 2>/dev/null | grep -q get-task-allow || { …; exit 1; }` — if `codesign` itself fails to dump, `grep` gets no input and exits nonzero, `!` flips it to true, the `||` branch is skipped, and the check passes without verifying anything. Fix: capture the dump first (under `set -e`), then grep it, so a dump failure aborts.
- **L-P8** — `src/app.rs:289-297` (`enable_history`) with `src/tui/mod.rs:910`: no single-instance coordination. The doc comment acknowledges "two recorders would count the same bytes twice" but only the CLI path is guarded; two concurrent TUIs each call `enable_history()` unconditionally and both observe the same system-wide flows → history totals double-count, and the second TUI silently overwrites `status.json`. Fix: refuse a second TUI when `read_fresh` shows a live instance, or take a runtime-dir lock.
- **L-P9** — `contrib/debian/postrm`, `contrib/rpm/pre_uninstall.sh`: on purge/erase only the service is disabled/stopped; the `farfield` group and `StateDirectory=/var/lib/farfield` (rules.json) are never removed — purge leaves user data behind. Minor and conventional. (`contrib/rpm/post_install.sh` also lacks `set -e`, but each command is individually guarded.)

### Shield (Swift)
- **L-S1** — `shield/Sources/ShieldCore/Rules.swift:40-62` (`apply`): no cap on the number of `silences`/`blocked`/`airlocked` entries, whereas Rust enforces `MAX_RULES = 4096` (`src/enforce/mod.rs:22`, `src/helper.rs`). A console-user process via the bridge could add unlimited rules → unbounded memory growth in the root extension. Bounded in practice by the distinct ServiceIDs/CIDRs a caller can enumerate. Fix: cap like Rust.
- **L-S2** *(informational)* — `shield/Filter/IdentityResolver.swift:83-95`: ancestors are identified by pid (no audit token) within the 16-level walk → pid reuse could misattribute ancestry. Documented as acceptable for airlock's "descends from the runtime" scope.
- **L-S3** *(ScoutShield #4)* — `shield/Sources/ShieldCore/ShieldService.swift:188-192` (`persist`): the rules directory is created 0755, the tmp is written via `.atomic` (default ~0644), *then* `chmod 0600`, then `rename`. Between write and chmod the file is group/other-readable inside a world-readable directory — a local unprivileged user polling during a rule change can read which services are silenced. Fix: directory 0700; create the tmp with `O_CREAT|0600` before writing content. (Brief, local, race-required.)
- **L-S4** *(ScoutShield #5)* — `shield/Filter/FilterDataProvider.swift:154-190`: `lan` silences never cut **existing** near-zone connections. Near flows are `.allow()`ed at open with no data callbacks (the `:161` shortcut; `evaluate` returns `.pass` for near via `guard zone == .far … else return .pass` at `:183`), so F-ACT-3's mid-flow cut covers far flows only. A `lan: true` silence set after a LAN connection exists leaves it running; only new flows drop. Fix: when any `lan` silence is active, give near flows `filterData` instead of `.pass` — or state the limitation in UI/docs.
- **L-S5** *(ScoutShield #6)* — `shield/Sources/ShieldCore/Rules.swift:146, 165, 167`: `currentBootID()` returns `"unknown"` on sysctl failure; `sameBoot` then compares `"unknown" == "unknown"` → "until restart" silences persist across reboots, violating F-ACT-1. Fix: `let sameBoot = bootID != "unknown" && (d["boot"] as? String) == bootID`, and don't persist `until_restart` entries when bootID is `"unknown"`.
- **L-S6** *(ScoutShield #7)* — `shield/Support/Filter.entitlements:9-12`: the filter carries `com.apple.security.application-groups`, used nowhere in `shield/` (verified: no `UserDefaults(suiteName:)`, no `containerURL`; rules live at an absolute root path, XPC via mach services), and the app doesn't hold the group. Entitlement-minimization violation. Fix: remove the key and the App Groups capability from the filter profile.
- **L-S7** *(ScoutShield #8)* — `shield/Sources/ShieldCore/Timings.swift:48`: past 10k samples per stage per 10s drain, only count/max survive, so p50/p95 describe the *first* 10k samples (arrival order) — on >1k new flows/s the tail is systematically missed. `TimingsTests.testCapKeepsCountAndMax` pins this behavior, so tests are correct against the implementation. Optional: reservoir sampling, or document the skew.
- **L-S8** *(ScoutShield #9)* — `shield/Sources/farfield-shield-bridge/main.swift:190-192` + `Support/com.nearfield.farfield.shield.bridge.plist`: deliberate `exit(0)` on "another bridge is serving" plus `KeepAlive: true` → launchd respawns ~every second in a loop (log spam/CPU churn) until the other bridge leaves. Fix: `KeepAlive: {SuccessfulExit: false}`.
- **L-S9** *(ScoutShield #10)* — `shield/Sources/ShieldCore/Protocol.swift:128`: `Wire.needsApproval` hardcodes `"v": 1` while every other encoder uses `protocolVersion`. Harmless today (the bridge consumes the reply internally; farfield parses it as an `Ack` without checking `v`), but it lies about the version on a bump. Fix: use `protocolVersion`.
- **L-S10** *(ScoutShield #11, trust boundary)* — `shield/Filter/XPCServer.swift` (`request` forwards `mayChange`/`approved` verbatim to `ShieldService.handle`): both flags that authorize rule changes are **bridge assertions**, yet `docs/shield.md` says "the bridge is not trusted." A compromised/buggy bridge can set `approved: true` and apply *loosening* changes with no user prompt (tightening needs no prompt anyway). Requester identity comes from the audit token (good — same-user attackers still get the prompt), but nothing extension-side re-derives `mayChange`. Fix: derive `mayChange` extension-side from the requester's euid + console user; `approved` stays bridge-side (the prompt lives there) — note the residual trust in docs.
- *Dead code (architecture):* `RuleSet.isEmpty` (`Rules.swift:120`) is production-unused; its comment ("the filter can stay out of the data path entirely") describes an optimization nothing implements — filter settings are fixed at `startFilter` and every flow is filtered even with zero rules.

---

## 6. Verified-clean notes (per slice)

These focus areas were examined and found sound; cited so the audit's coverage is explicit.

**Enforcement / daemon / helper (subagent + parent):**
- eBPF bytecode context offsets match kernel uapi — `bpf_sock_addr` (user_ip4@4, user_ip6@8, user_port@24, protocol@36), `bpf_sock` (type@8, protocol@12), `__sk_buff` (len@0, family@88, remote_ip4@92, remote_ip6@100), `bpf_sock_ops` (op@0, family@20, remote_ip4@24, remote_ip6@32, remote_port@64, local_port@68); helper ids and `bpf_attr` layouts correct. CI attaches and tests silencing on a real kernel (connect refused EPERM, loopback allowed, raw sockets refused, open flow cut, block/unblock).
- Rule-file TOCTOU: `rules.json` read once at startup (`src/daemon.rs:161-190`), saved atomically (`NamedTempFile`+`persist`, `src/daemon.rs:126-137`), state dir 0700 root — no unprivileged write, no re-read race.
- Rule sync ordering/rollback: dests before owners; first-error rollback re-syncs the old set (`src/daemon.rs:255-262`); fail-closed on sync failure.
- Requester restrictions: silenced/airlocked processes and descendants cannot change rules (`src/daemon.rs:251-252`); unknown requesters may tighten but not loosen.
- Crash/shutdown: BPF links close on exit → no rule outlives `farfieldd` (CI-tested); restart reapplies saved rules; startup sync failure aborts rather than serving unenforced.
- Privacy: `farfieldd` opens only `AF_NETLINK`/`AF_UNIX`; CI `privacy-check.sh` covers the binary. No root-refusal violation (farfieldd is the root helper by design).
- Map/fd lifecycle: all maps/links/fds are `OwnedFd`; event thread and sync share one mutex with consistent lock order (rules→inner, no inversion); `Memory` bounded (fails closed when saturated).

**Collectors (subagent):** security verified clean, including the netlink ABI and libproc FFI.

**TUI / app / format / report / demo (ScoutTui, parent-verified):**
- Bounds guarded everywhere probed (empty lists, 0×0/tiny terminals, overlay indices, base64, logo frame indexing); `MIN_W=80`/`MIN_H=24` guard bounds all panel u16 subtractions.
- Exit-code mapping exactly 0/1/2 (Private/Noisy/Danger) with `STATUS_ERROR = 3` for root-refusal and status errors — no off-by-one.
- Root-refusal correct (`geteuid` + `--i-know`); no networking reachable from this slice (privacy invariant intact).
- Demo is deterministic and fully state-rooted **on macOS** (tempdir root, history/status writes skipped, dir removed on exit). The Linux isolation gap is M13.
- `statefile::read` rejects symlinks/oversized/foreign-uid files; 0600 verified; `remove()` pid-matches-ours; `read_fresh` max_age + `kill(0)`/EPERM.
- `snapshot.rs` sanitization is thorough (terminal-escape injection via process names neutralized; `is_clean` checks all fields).
- `format.rs` clean except L-E2/L-T9: `bytes` boundaries verified, `parse_duration` overflow-checked, `parse_utc_date` round-trip rejects invalid dates, `is_unsafe` comprehensive.
- `report.rs` clean: session-overlap filter and masked destinations behave as tested.
- Base64 encoder correct (OSC 52); `clear_shield_rules_file` uses a fixed command with `env_clear`, guarded by `system_shield`.

**Shield (Swift, self-review):**
- XPC is code-sign gated (`anchor apple generic` + team OU + bridge identifier) and **fail-closed** without a requirement (`shield/Filter/XPCServer.swift:60-78`).
- Bridge auth: same-uid (`getpeereid`) + console-user (`SCDynamicStoreCopyConsoleUser`) + audit-token requester (`LOCAL_PEERTOKEN`, pid-reuse immune) + explicit approval prompt ("Don't Allow" default, per-connection approval, 30 s refusal cooldown). Socket 0600 in a 0700 dir.
- Rule-change gating mirrors `daemon.rs`: `mayChange` → `refusal()` (silenced/airlocked or descendants refused; unknown requesters can only tighten) → `approved` for loosening.
- NE provider is **fail-closed**: unknown identity with identity rules in force → `.drop`; unknown remote → far; `.name` endpoint → nil → far; non-socket flows pass (cannot attribute). `FlowTable` bounded at 100k with oldest-eviction.
- `ZoneMap`/`CIDR`/`IPAddress` parity with Rust `net.rs`: IPv4-mapped IPv6 normalized to V4 (`Net.swift:29-30`), same always-near set, v4/v6 separation in `contains` — the Shield and farfield agree on what "far field" means.
- Protocol mirrors `helper.rs` strictly (version check, `isBool` CFBoolean-vs-NSNumber, unknown/missing-field rejection, bounded timestamps). Note: it shares the M10 `prefix == 0`-only gap.
- `persist` is atomic (tmp + `rename`, 0600); `forgetAll` on `.configurationRemoved` wipes rules and file (clean reinstall); 1 s `reloadIfChanged` picks up outside file changes (the fail-safe direction for `release --all` while the bridge is down).
- `IdentityResolver` caches per `(pid, pidversion)` (pid-reuse safe) and validates the audit token against the *running* code (`SecCodeCopyGuestWithAttributes`), returning nil rather than lending a reused pid's identity.

**Plumbing (self-review):**
- `deny.toml` is solid: bans network/TLS/DNS/pcap/telemetry crates (transitively caught), yanked crates denied, one justified ignore (`paste`), unknown registry/git denied.
- Fuzz targets feed untrusted data to the real parsers (`parse_diag`/`parse_proc_events`/`parse_inotify`/`parse_ack`, `AsnTable::from_bytes`+`lookup`, `Request`+`validate`, the `/proc` parsers, `parse_sample`+`SampleSplitter`) — sound, panic-oriented.
- systemd base unit is strongly hardened (root with minimal `CAP_SYS_PTRACE`+`CAP_DAC_READ_SEARCH`, `NoNewPrivileges`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `IPAddressDeny=any`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, syscall filtering, `SystemCallErrorNumber=EPERM`). The eBPF drop-in's `CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN` **merges by OR** with the base set (`systemd.exec(5)`), so it adds rather than replaces — the base `CAP_SYS_PTRACE`/`CAP_DAC_READ_SEARCH` survive (this resolves candidate U1, §8).
- debian/rpm maintainer scripts and the Homebrew formula are clean (group creation via sysusers with fallback; disable on remove/erase; formula self-check asserts `"far": 0`).
- `xtask` ASN builder is clean (skips AS 0, validates rows, warns over the 8 MB target).
- `tests/cli.rs` is solid: isolated env (temp dirs, nonexistent sockets), exit-code coverage (0/1/2/3), garbage fixture → error not panic, trust persistence, no rule written without enforcement, opt-in history.
- `seal.yml` is strong: dispatched-from-main check, tag/version regex, draft-only, exact-asset-set enforcement, per-asset build-provenance verification, macOS/Shield signature+notarization+staple checks, keyless Sigstore checksum signing, Homebrew formula fill with placeholder assertion, `release` environment reviewer gate.
- `ci.yml` is thorough: fmt + clippy `-D warnings` + test + release build + privacy-check (both binaries) + doctor self-check + farfieldd integration (Linux) + package content assertions + Swift tests + unsigned Shield build + MSRV 1.88 + cargo-deny + 60 s fuzz per target.

---

## 7. Corrected findings

- **M3 (Engine catalog nondeterminism):** The slice reviewer originally reported "first-wins over HashMap iteration for generic-vs-catalog classification." **That direction is false.** `classify` returns `Option<Option<&Entry>>` (`src/engine/ai.rs:200`), and the slot logic (`ai.rs:226-235`) lets a catalog entry always overwrite a generic slot regardless of iteration order. The **real** exposure (kept, with the corrected mechanism) is: a service whose processes match *different catalog entries* → the first HashMap-iterated entry wins → nondeterministic runtime identity → nondeterministic D8/verdicts across ticks. See M3.

---

## 8. Unverified candidate

- **U1 — systemd eBPF drop-in capabilities** (`contrib/systemd/farfieldd-ebpf.conf`): **investigated and resolved as a false positive.** The concern was that the drop-in's `CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN` might *replace* the base unit's `CAP_SYS_PTRACE` + `CAP_DAC_READ_SEARCH`, dropping the capabilities that `src/enforce/linux.rs:359-367` (`sockets()`) needs to walk other users' `/proc/{tgid}/fd`. Checked against `systemd.exec(5)`: `CapabilityBoundingSet` "may appear more than once, in which case the bounding sets are **merged by OR**" (example: `CAP_A CAP_B` + `CAP_B CAP_C` → all three set). The drop-in therefore *adds* `CAP_BPF`/`CAP_NET_ADMIN` without dropping the base caps — no attribution regression in eBPF mode, and no capability-driven cross-user silencing gap. (A cross-user silencing integration test would still be a reasonable hardening, but the capability concern itself is void.)

---

## 9. Not verified in this audit

- **Swift tests** (`shield/Tests/ShieldCoreTests/*`) were not run on this machine (no Swift toolchain invocation in this session); CI runs them (`swift test`).
- **eBPF runtime paths** were not executed — this is a macOS workstation; the Linux enforcement path is CI-tested on a real kernel but was not run here.
- **Fuzz targets** were not run here (CI runs 60 s each); only their soundness was reviewed.
- **Release / privacy / signing scripts** (`release-macos.sh`, `shield-macos.sh`, `privacy-check.sh`, `farfieldd-integration.sh`) were not executed here; only their logic was reviewed.
- **ScoutPlumbing** and **ScoutShield** both completed and their findings were parent-verified this session: ScoutPlumbing surfaced M14 and the statefile/`release_all`/purge gaps and resolved the systemd candidate U1 as a false positive; ScoutShield surfaced H1, M15, M16 and the Shield Lows, and verified wire-protocol parity field-by-field against the Rust side (clean). H1's fail-open consequence is macOS NE platform behavior not executed here (marked [INFERENCE]); its misleading-state mechanism is verified from source.

---

## 10. Cross-check status

| Slice | Primary review | Cross-check | Medium+ verified |
|---|---|---|---|
| Engine/model/labels/policy | subagent | parent | yes (M3 corrected) |
| Collectors | subagent | parent | yes (M5, M6) |
| Enforcement/daemon/helper | subagent | parent (this session) | yes (M7–M10) |
| TUI/app/format/demo | self + ScoutTui | parent (this session) | yes (M11, M12, M13) |
| Plumbing | self + ScoutPlumbing | parent (this session) | yes (M14); U1 resolved as false positive |
| Shield (Swift) | self + ScoutShield | parent (this session) | yes (H1, M15, M16; protocol parity verified clean) |

**Bottom line:** 1 High, 16 Medium, 52 Low findings; no Critical. The High (H1) is a macOS Shield silencing fail-open / misleading-state issue. Mediums cluster around pid-reuse misattribution (M4–M6), fail-open enforcement (M8), rule-validation bypass (M10), unbounded work under adversarial input (M9), misleading enforcement state (M12, M13), privacy-gate under-claims (M14, M16), and flow-id misattribution after a Shield restart (M15). All are parent-verified against source except H1's fail-open consequence, which is macOS NE platform behavior marked [INFERENCE] (its misleading-state mechanism is verified). The prior unverified candidate (systemd eBPF drop-in) was resolved as a false positive (§8).

---

## 11. Post-verification summary (2026-12-18)

Independent re-verification (`AUDIT-VERIFICATION.md`, executed experiments X1–X14) adjudicates this audit as follows.

| ID | Original | Adjudicated |
|---|---|---|
| H1 | High | High (retained) |
| M1 | Medium | Medium (execution-confirmed; hint/unit grouping route) |
| M3, M4 | Medium | Medium, deployment-conditional |
| M9 | Medium | Medium (measured) |
| M12 | Medium | Medium (execution-confirmed; citations corrected) |
| M13 | Medium | Medium with eBPF daemon only; Low otherwise |
| M2, M5, M6, M8, M10, M14, M15, M16 | Medium | Low |
| M7 | Medium | Hardening only (attack chain unreachable) |
| M11 | Medium | **Retracted** (wrong channel semantics) |

Other corrections: the §2 strict-lint row is not reproducible as documented; L-E2's trigger value is `i64::MAX` (TOML rejects `u64::MAX`), mechanism correct (X8); L-P3 deny list is 31 crates. Spot-checked Lows were otherwise accurate; individual Low line citations carry small drift risk.

Not in this audit and added by the verification pass: NEW-1 (`execve` cache staleness, Medium) and NEW-2…NEW-21 (Low/Info) — see `AUDIT-VERIFICATION.md` §4. The deep run's `audit/` artifacts also missed M12 and M14.
