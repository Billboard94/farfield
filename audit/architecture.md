# Farfield — architecture and trust boundaries (run-1, deep)

Source ref: `22eca10` (v0.1.3), worktree clean except untracked `AUDIT.md` (prior external evidence, not a skill ledger). Synthesized from reconnaissance agents 1a/1b and parent source reads; 1c/1d pending integration.

## 1. Product, principals, authority, protected resources

Farfield is a local privacy/network-monitoring tool: one Rust binary (TUI + scriptable CLI) showing which processes send data to the "far field" (internet) vs "near field" (LAN/localhost), with per-service silence, block destinations, airlock, and an "inference watch" for local AI runtimes. It claims to open **no network connections itself** (P1) and proves it with a self-row (`src/doctor.rs:60-80`, `README.md:204`). Enforcement is delegated: on Linux a root daemon `farfieldd` using eBPF/netlink; on macOS a Network Extension content filter ("Shield") with a user-level XPC bridge.

Principals (lower → higher trust):
- **Observed/remote processes** — any process on the machine; their traffic is attributed and may be dropped. Identified by audit token / `/proc`, never by editable disk facts (`shield/Filter/IdentityResolver.swift:51-83`).
- **CLI/TUI user** — unprivileged, refuses root unless `--i-know` (`src/main.rs:8-11`); writes only user config/state (`src/paths.rs:39-56`).
- **`farfield` group members + root** — may connect to farfieldd's socket and change **machine-wide** rules; no per-service ownership (`src/daemon.rs:49-70,237-268`).
- **Console user (macOS)** — the only principal whose Shield rule changes are accepted (`shield/Sources/farfield-shield-bridge/main.swift:268`, `ShieldService.swift:93-96`).
- **Shield filter extension** — root, holds/persists rules (`ShieldService.swift:26`).
- **Root daemon farfieldd** — root, sandboxed (`contrib/systemd/farfieldd.service:22-60`).

Protected resources: the rule set (which services are silenced/blocked/airlocked — machine-wide enforcement state), the zone definition (what counts as "far"), the privacy invariant (farfield opens no sockets), user config/trust/history, and release artifacts.

## 2. Comparable baseline

Source-grounded prior art (`SPEC.md:53-80`): Little Snitch (reference), LuLu (same NE mechanism; `lulu-cli`), OpenSnitch (+ ostui), CLI Snitch (Go/pf), rustnet, bandwhich, picosnitch. These accept the same core trade-off: a local observer with a privileged enforcement backend. LuLu's backend-fallback comparison is at `SPEC.md:800-832`. Use only to calibrate effort/severity, never to dismiss a demonstrated finding.

## 3. Tech stack, deployment paths, offline limits

Rust edition 2021, MSRV 1.88 (`Cargo.toml:10`); no async runtime (thread model, `SPEC.md:585-587`). Swift 5.10 / macOS 13+ (`shield/Package.swift`). Deps: clap, ratatui, serde/toml, libc, sha2, tempfile, crossbeam; macOS-only core-foundation/plist (`Cargo.toml:29-50`). cargo-deny bans HTTP/TLS/DNS/pcap/telemetry crates transitively (`deny.toml:34-78`). Release `panic="abort"`, thin LTO (`Cargo.toml:54-58`).

Deployment modes (repo-selected deterministically): unprivileged Homebrew binary; Linux `.deb`/`.rpm` with `farfieldd` installed-but-not-enabled (`contrib/debian/postinst:3-4`); macOS signed+notarised Shield app; tag-driven release pipeline (`release.yml` → `release-macos.sh` → `seal.yml`).

Offline limits on this host: Linux eBPF/daemon path cannot execute (macOS arm64; `farfieldd` bails non-Linux `src/bin/farfieldd.rs:66-68`; needs Linux ≥5.7, cgroup v2, CAP_BPF). Swift/Xcode toolchain not confirmed present; signed Shield needs Developer ID + notary + human NE approval (`docs/shield.md:143-146`). Fuzzing needs nightly cargo-fuzz. Parent verified: `sandbox-exec` + `env -i` + ulimit + offline cargo build works (~32s, source read-only). Platform/race facts that cannot be settled in-sandbox are recorded `needs_validation`.

## 4. Entry surfaces and important source-to-sink paths

- **farfieldd Unix socket (Linux)**: `SO_PEERCRED`→`Peer{pid,uid,gid}` (`src/daemon.rs:83-104`); `Auth::Group` allows uid 0 / primary gid / supplementary groups from `/proc/<pid>/status` (`:49-70,75-80`); request line ≤64 KiB, ≤32 clients (`:28-32`); ops parsed by `src/helper.rs` (`deny_unknown_fields`, version, bounded timestamps). Sink: `RuleSet::apply` (`src/enforce/mod.rs:49-95`) → eBPF map sync (`src/enforce/linux.rs`, `plan.rs`).
- **helper wire protocol**: newline-JSON `Request`/`Ack`, `PROTOCOL_VERSION=1`, `MAX_LINE=4 MiB`, `MAX_SNAPSHOT_LINE=64 MiB` (`src/helper.rs:1-29`); `Request::validate` (`:88-130`) rejects `prefix()==0` whole-address-space block/near (`:105-115`).
- **Shield bridge socket (macOS)**: `0600` in `0700` dir, `getpeereid` uid==getuid, audit token at connect, `mayChange = consoleUID()==uid` (`main.swift:93-98,108-112,179-207,257-277`); approval prompt "Don't Allow" default (`:118-131`).
- **XPC bridge→extension (root)**: code-sign requirement `anchor apple generic … identifier "…bridge"`, fail-closed without team id (`shield/Filter/XPCServer.swift:60-78`); extension re-validates every request (`Protocol.swift:44-120`).
- **NE content filter**: `handleNewFlow`/`evaluate` verdicts (`shield/Filter/FilterDataProvider.swift:81,154-190`); zone classification + rules (`ShieldCore/Rules.swift`, `Net.swift`).
- **Untrusted parsed bytes**: nettop CSV (`src/collector/nettop.rs`), `/proc` + sock_diag netlink (`src/collector/linux_parse.rs`, `linux.rs`), macOS libproc/codesign/IORegistry FFI (`src/collector/macos/*`), systemd-resolved varlink (`src/collector/resolved.rs`), eBPF flow records (`src/collector/ebpf.rs`), `--fixture` JSONL (`src/collector/mod.rs:65-131`), ASN table binary (`xtask`), config/trust/rules TOML + blocklists (`src/config.rs`, `src/policy.rs`, `src/paths.rs`).
- **State files**: `status.json`, history JSONL, `trust.toml`, `rules.json`/`rules.toml` (`src/statefile.rs`, `src/history.rs`, `src/app.rs:63-79`).

## 5. Trust boundaries and strongest source-visible control

| Boundary | Strongest source-visible control |
|---|---|
| farfieldd socket peer | `SO_PEERCRED` + `Auth::Group` re-check (`src/daemon.rs:64-104`) |
| Linux rule authority | requester restrict/loosen gate (`src/daemon.rs:247-251`; `src/enforce/mod.rs:111-127`) |
| Shield bridge peer | `getpeereid` uid gate + console-user + audit token + approval prompt (`main.swift:257-277`) |
| XPC client | code-sign requirement, fail-closed (`XPCServer.swift:60-78`) |
| Rule validation | `Request::validate` prefix-0 refusal (`src/helper.rs:105-115`); `Protocol.swift:100-110` |
| Enforcement sync | enforce-before-ack + rollback, fail-closed (`src/daemon.rs:252-259,152-176`) |
| Privacy invariant | doctor self-check + privacy-check.sh grep/`nm` (`src/doctor.rs:60-80`; `scripts/privacy-check.sh`) |
| Root daemon sandbox | systemd caps/addr/syscall filters (`farfieldd.service:22-60`) |

Deployment facts NOT in source (need `needs_validation` if decisive): Developer ID/notary keychain, `seal.yml` reviewer requirement, macOS NE/login-item approval, group membership + `systemctl enable`, eBPF drop-in install, env-var socket overrides (`FARFIELD_SHIELD_SOCKET`/`FARFIELDD_SOCKET` — same-user substitution boundary), Gatekeeper ticket validity.

## 6. Starting paths

`src/main.rs`, `src/cli.rs`, `src/app.rs`, `src/daemon.rs`, `src/helper.rs`, `src/bin/farfieldd.rs`, `src/collector/*`, `src/engine/*`, `src/enforce/*`, `src/statefile.rs`, `src/config.rs`, `src/policy.rs`, `src/paths.rs`, `src/doctor.rs`, `shield/Filter/*`, `shield/Sources/ShieldCore/*`, `shield/Sources/farfield-shield-bridge/*`, `shield/App/*`, `scripts/*`, `.github/workflows/*`, `contrib/*`, `data/ai_runtimes.toml`, `deny.toml`.

## 7. Prior coverage

No prior skill-format `coverage-ledger.json`/`findings.json` exists for this repo. `AUDIT.md` is prior **external** evidence (1 High, 16 Medium, 52 Low, same commit) used only to prioritize seeding and ensure the deep run re-covers the same subsystems with fresh eyes; its specific findings are NOT fed to hunters as exemplars. Alignment/divergence is noted in the final report.

## 8. Companion selection

Selected because reconnaissance found the described trust-sensitive boundaries:
- **DESKTOP-MOBILE-AND-LOCAL-IPC.md** — local daemon, Unix sockets, XPC bridge, privileged helper, console-user authority.
- **MEMORY-SAFETY-AND-BINARY.md** — Rust `unsafe` FFI (libproc/codesign/netlink), eBPF bytecode, untrusted parsers, concurrent thread model.
- **RESOURCE-EXHAUSTION-AND-AVAILABILITY.md** — adversarial input driving CPU/memory (parsers, rule sync), daemon availability, unbounded accumulation.
- **PROTOCOLS-RPC-AND-MESSAGING.md** — custom newline-JSON helper protocol, event/flow messages, version/canonicalization, reply correlation.
- **SUPPLY-CHAIN-AND-RELEASE.md** — CI workflows, release signing/notarization, packaging, dependency policy, ASN table download.

Excluded: WEB-PROTOCOL-AND-AUTH (no HTTP/auth surface), CLIENT-SIDE (no browser/webview), AI-AND-LLM (AI catalog is process detection, not an LLM/agent target), CLOUD-AND-DEPLOYMENT (no cloud/IAM; systemd/packaging covered above), DATA-ISOLATION-AND-LIFECYCLE (single-user local tool; file lifecycle covered under resource/file handling + desktop).