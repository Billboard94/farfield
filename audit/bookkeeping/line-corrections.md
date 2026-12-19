# Non-material line corrections (Phase-5 verifier-noted)

> **Post-verification (2026-12-18):** these corrections were not applied in the original
> run (29/30 records were identical to `findings.pre-phase6.json`). Each entry was then
> re-checked against source: entries marked **[APPLIED]** are now in `findings.json`;
> **[WRONG]** entries would have introduced an error and were not applied; unmarked
> entries are wording notes, refer to text the record does not contain, or were not
> applied because the record's citation is already accurate.

All corrections below are NON-MATERIAL: they change only cited line numbers /
anchor precision, NOT verdict, severity, root cause, trace logic, observed
result, or impact. Apply directly to findings.json in the final batch (no
fresh verifier needed). Source of truth: the verifier transcripts delivered in
Phase 5. Fingerprint -> corrections.

## engine/rules.rs/in_temp_location/apptranslocation-substring-bypass (NervousTapir)
- None. All anchors verified exact.

## release.yml/iptoasn-unpinned-dataset (EthicalMagpie)
- None. All anchors verified exact.

## release-scripts/notarytool-password-argv-exposure (DeliciousKite)
- None. All anchors verified exact.

## shield-bridge-approval-stale-maychange (DistinguishedLeech)
- None noted (verifier returned bare verified verdict).

## shield-f3-peek-window-1mib (LiableFly)
- None. All line numbers verified exact.

## cli.rs/fixture-mode-actions-write-real-state (FaintTiglon)
- paths.rs socket override is at :28 (record cites 29-31). **[APPLIED]** **[LABEL]** :28 is the `FARFIELD_CONFIG_DIR` override, not a socket; the location is right.
- Transient first-sample line is view.rs:1178 (record cites 1179). **[WRONG]** the line is :1179; the record is right.
- macOS helper socket is `FARFIELD_SHIELD_SOCKET` (paths.rs:65); `FARFIELDD_SOCKET` is Linux-only.
- Remediation demo-isolation clause must also cover `tui::run` (main.rs dispatches cmd=None to tui::run).

## collector-events-delegation-pid-recount (SufficientNarwhal)
- "late or reordered event" comment is events.rs:154 (record cites 138-140). **[APPLIED]**
- `counters_never_go_backwards` at :432 (cited :415). **[APPLIED]**
- `synthetic_flows_stay_synthetic` at :395 (cited :393). **[APPLIED]**
- `short_lived` fn at :357 (cited :356). **[APPLIED]**
- D5 rule starts rules.rs:70 (cited 78-91). **[WRONG]** the D5 exfil condition is at :69.
- Harness payload omits `inbound`/`opened` fields of `Event::Flow` (helper.rs:195-208).

## collector-linux-blocked-service-id-unvalidated (AttractiveShark)
- cli.rs default-list filter is :339 (record cites :338 = observe_status); println! block is :355-363 (cites :352-360). **[APPLIED]**
- rules.rs N1 gate is :83-90 (cites :78-83). **[APPLIED]**
- linux.rs `attempts` is :144-158 (cites :144-159). **[APPLIED]**
- >=5.7/cgroup v2/CAP_BPF requirement documented at src/collector/ebpf.rs:38-39 / src/daemon.rs:40 (record cites farfieldd.rs:65-68, which shows only the Linux-only bail).

## collector-macos-signing-ident-unsanitized (DefeatedBaboon)
- Exhaustiveness claim that cli.rs:385-387 resolve-ambiguity error is the ONLY CLI path emitting a raw ServiceId is overstated: `farfield list --json` serializes ServiceSummary.id (statefile.rs:37-39, cli.rs:344, serde_json escapes control chars) and `farfield rules` prints stored silence ids (cli.rs:451,458). Core claim (no CLI command emits CodeIdentity::describe(); sole caller tui/view.rs:739) holds.

## engine/ai.rs/by_service-slot/hashmap-order-nondeterminism (SocialOwl)
- `session_reason` None return at ai.rs:639 (cited 638).
- `verdict()` Shared return at ai.rs:622 (cited 620-621). **[WRONG]** `return Verdict::Shared` is at :621; the record is right.
- `Catalogue::lookup` at catalogue.rs:102-108; `load`/`merge` at 79-100 (cited :97 and :76-94).
- "service_pids is a BTreeSet" is really `HashMap<ServiceId, BTreeSet<Pid>>` (mod.rs:488-491).
- "table-testable" documented at engine/mod.rs:5 (not ai.rs:1-5).

## engine/ai.rs/classify/comm-fallback-forged-exe-name (CircularChimpanzee)
- Evidence entry citing `Err(_) => (None, false)` at linux.rs:334 is actually at :337 (readlink block spans 329-338; entrypoint anchor :329 correct).

## engine/ai.rs/spawned-pids/pid-reuse-without-start-binding (DivineQuokka)
- `Verdict::Sending` return at ai.rs:623-624 (record cites 622-624). **[APPLIED]**

## engine/mod.rs/worst_identity/unsigned-member-not-downgraded (ArchitecturalSwordfish)
- `static_identity` body is ~61-97 rather than cited 62-99.

## farfieldd-ebpf-dropin-capability-bounding-set-replacement (QuintessentialPiranha)
- docs/farfieldd.md hardening sentence spans 195-197 (record cites 196-198; anchor :196 still lands inside the quoted claim).
- scripts/farfieldd-integration.sh all_users assertion at :173 (for-loop naming it at :172); :168-182 is the caps/UDP-bytes block, not pid attribution (pid assertions :223-261).

## farfieldd-requester-pid-namespace-identity (EasyMollusk)
- Description parenthetical cites loosens arm at daemon.rs:251, but :251 is the restricts arm; loosens arm is :252. **[APPLIED]**
- Hook enumeration at ebpf.rs:13-14 (cited :14-17); :21-23 exact.

## paths-farfieldd-socket-unscoped-demo-connect (InquisitiveTurtle)
- shield_socket home default at paths.rs:67 (not :66).
- demo ollama pair at demo.rs:41-42 (not :42-43). **[APPLIED]**
- config lan/near defaults at config.rs:99-100, NotFound->default at :120 (record cites :100-101/:119-122). **[APPLIED]**
- cli.rs demo docs at :31-33 (evidence :31 exact).
- systemd RuntimeDirectory at :29-30.
- tests/cli.rs FARFIELD_SHIELD_SOCKET at :34.
- main.swift NSHomeDirectory default at :156.
- Trace "--fixture shares this path" means it shares tui::run's ungated App::load (fixture uses from_env() paths, which still resolve the real socket - claim holds, wording loose).

## shield-airlock-ppid-ancestry-escape (SecureTermite)
- docs/shield.md approval-quote spans 29-31 (record cites 31-33).
- IdentityResolver cache citation "(lines 27, 54-62)"/"(58-62)" covers TTL (:27) and lookup (:57-61) but not the cache write (~:77); both claims remain substantively true.

## shield-hostname-remote-skip-block-cut (RealisticDolphin)
- non-hostPort guard at FilterDataProvider.swift:274 (record says 275). **[APPLIED]**
- `.pass`->`.allow()` mapping sits at handleNewFlow lines 96-97 (record anchors to lines 9-10/137-138, which document the same contract).
- `RulesTests.swift` lives at `shield/Tests/ShieldCoreTests/RulesTests.swift` (record cites by basename only); lines 37-46 = `testUnknownRemoteFailsClosed` exact.

## shield-nonsocket-traffic-unfiltered (DisastrousBobolink)
- Evidence item `src/app.rs:387` should be :388 (the quoted silence sentence "It keeps running, it just can't reach the far field" is on :388; :387 is `self.reload_policy(now)?;`). All other anchors verified. **[WRONG]** the silence sentence is on :387 (`reload_policy` is :386); the record is right.

## shield-reported-liveness-vs-enforcement (MathematicalOx)
- doctor.rs liveness lines are :63-65 (not :62-64; caps is :65). **[WRONG]** `running` is :62, `caps` is :64; the record's 62-64 is right.
- Trace item 2: main.swift:55 default ack surfaces when the bridge cannot reach the extension's Mach service (proxy error returns it immediately); the 3s non-answer produces the distinct :65 "did not answer in time" ack. Both lines cited are real and support the liveness claim.

## shield-xpc-approved-assertion-clause-only-requirement (ElatedPrawn)
- Description cites main.swift:259/262-270 for mayChange/approved — actual is main.swift:268 (`consoleUID() == uid`) and :264-273 (approved set true at :272 after Approval.ask; CFUserNotificationDisplayAlert at :130-133).
- Description cites ShieldService.swift:154-163 for audit-token re-resolution/silenced-service refusal — actual is XPCServer.swift:86 (resolve) and ShieldService.swift:141-150 (refusal); :154-163 is `reloadIfChanged`.
- The `guard mayChange` console-user gate is ShieldService.swift:93-96, not ":100-102" (description/evidence/claimed_root_cause).

## shield/flow-id-restart-collision (SimilarBear)
- `next += 1` is at FilterDataProvider.swift:231 (record cites :229). **[APPLIED]**
- TUI collector construction at src/tui/mod.rs:922 (:921 is the `else` branch); CLI `observe()` path is sample-bounded rather than full CLI lifetime — wording, not substance.

## shield/rules-no-cardinality-cap (PrincipalLobster)
- `maxLine` is at Protocol.swift:16, not :17 as cited in three places (value 4 MiB and semantics unaffected). **[APPLIED]**

## shield/rules-persist-tmp-exposure (PlasticSpider)
- ServiceTests evidence says ":39-40" but the 0600 assertion is line 39 (line 40 constructs the reload instance); the cited anchor line 39 is correct.

## src/collector/nettop.rs:parse_sample-structural-trust-of-names (AlertLouse)
- "output format is undocumented" quote at nettop.rs:3 (record cites :1).
- Structured-garbage fuzz test at :297 (cited :283).
- `current`-is-Some check at :85 (cited :75).
- parse_process doc comment at :154 (cited :155).

## src/enforce/plan.rs:dest-match-cost-unbounded (ScaredCondor)
- MAX_OWNERS/MAX_DESTS constants at src/collector/ebpf.rs:69-70 (record cites 70-72). **[APPLIED]**
- farfieldd non-Linux gate is `#[cfg(not(target_os = "linux"))]` at src/bin/farfieldd.rs:65, bail at :68 (record cites 67-70). **[WRONG]** the bail is at :67; not applied.

## src/snapshot.rs:is_clean-sanitize-omits-blocked-and-identity (ScaryMarlin)
- Default `list` filter at src/cli.rs:339 (record cites :338). **[APPLIED]**
- is_clean doc comment starts at src/snapshot.rs:164 (record cites :165-166). **[APPLIED]**
- `ServiceId::parse` is also invoked for Shield events/enforce rules (not only service_hint/helper).
