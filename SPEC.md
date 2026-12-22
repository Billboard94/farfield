# farfield — Technical Specification

**Document type:** Product and engineering specification
**Status:** Draft v0.2, implementation baseline. Decisions recorded 2026-12-13 (§19).
**Brand:** Nearfield (`../brand-nearfield`)
**Form:** Terminal UI (TUI) plus a scriptable CLI, in one binary
**Platforms:** macOS 13+ (primary: watch, inference watch, silence, airlock; 13/14 use the legacy NetworkExtension endpoints). Linux with systemd and cgroup v2 (secondary: watch and inference watch; silence and airlock through farfieldd's eBPF mode, §10.3). Windows is out of scope.
**Drafted:** 2026-12-13

---

## 1. Name and positioning

### 1.1 Why "farfield"

In field physics the **near field** is the region close to the source; the **far
field** is where the radiation has left and keeps going. Nearfield, the brand, is
about keeping computation in the near field, on the user's device. **farfield** is
the tool that watches the other side of that line: every process on your machine
that is reaching out to, or being reached from, the far field (the internet).

The name pairs with the brand, needs no explanation for anyone who has seen
the brand, and makes a short, typeable command: `farfield`.

| Term in the app | Meaning |
|---|---|
| **near field** | This machine, plus (by default) the local network |
| **far field** | Every address outside the near field: the internet |
| **talker** | A service with far-field traffic in the current window |
| **silence** | Cut a service's far-field traffic while it keeps running |

Collision check (2026-12-13): no CLI, app, or GitHub project of note named
"farfield". The term exists in physics and antenna engineering only. Check the
Homebrew formula name, crates.io and the `nearfield-hq.de/farfield` path before
the first public release.

Written as **farfield**, all lowercase, in the product, in the command, and in
prose, the way CLI tools usually are. Do not write "FarField" or "Far Field".

### 1.2 One-line pitch

> **farfield shows you which services on your computer talk to the internet, and lets you silence them.**

Tagline, shown in the TUI header and on the website: **"keep it near."** (approved, §19).

### 1.3 What the user gets

1. A live list of every service on the machine that sends or receives internet traffic.
2. A field gauge at the top that says whether the system is **PRIVATE**, **NOISY**, or in **DANGER**, and *why*.
3. One key (`s`) to silence any listed service, and one key (`u`) to undo.
4. An **AI line** that lights up while a local model is inferring, and says whether anything involved in that work reached the far field (§9).

### 1.4 Prior art and positioning

Researched 2026-12-13. Recheck before launch.

| Tool | Platform | Form | Blocks per app? | Relevance |
|---|---|---|---|---|
| [Little Snitch](https://obdev.at/products/littlesnitch-linux/download.html) | macOS (paid); **Linux (free since April 2026, v1.1.1)** | GUI | Yes. The vendor calls the Linux version a privacy tool rather than a security tool, because its rules can be bypassed. | The reference product. Its Linux version downloads blocklists and checks for updates. |
| [LuLu](https://objective-see.org/products/lulu.html) (Objective-See) | macOS, free, open source | GUI | Yes (Network Extension) | Same mechanism as Farfield Shield. A community `lulu-cli` edits its rules from the terminal (§10.4). |
| [OpenSnitch](https://github.com/evilsocket/opensnitch) | Linux, open source | Qt GUI; community terminal UIs [ostui](https://awesome.ecosyste.ms/projects/github.com%2Fxlfe%2Fostui) and [opensnitch-tui](https://relatedrepos.com/gh/amalbansode/opensnitch-tui) | Yes | The closest existing match to farfield on Linux. |
| [CLI Snitch](https://dev.to/nickciolpan/i-built-a-terminal-native-little-snitch-alternative-for-macos-4807) | macOS, Go, MIT | Prompt-based CLI | Per host and port, via pf. Its author notes pf has no notion of which process owns traffic. | The closest terminal competitor on macOS. Polls `lsof`, does reverse DNS lookups, shows no traffic volumes. The author calls it a learning project. |
| [rustnet](https://raw.githubusercontent.com/domcyrus/rustnet/main/README.md) | Cross-platform | TUI | No | Strong per-process attribution and packet inspection. Technically close to farfield's watch mode. |
| bandwhich, [net-use](https://docs.rs/crate/net-use/0.1.3/source/README.md), [picosnitch](https://elesiuta.github.io/picosnitch) | Various | TUI / CLI / web | No | Watch only. |
| Local AI traffic | n/a | n/a | n/a | No dedicated tool. Current advice is to run `lsof` or Wireshark yourself while the model works. [Splunk's Ollama add-on](https://www.splunk.com/en_us/blog/artificial-intelligence/splunk-technology-add-on-for-ollama.html) is enterprise log monitoring. |

**Where farfield is different.** No existing tool combines these:

1. **macOS, in the terminal, with real per-app silencing.** CLI Snitch blocks by host, not by process. LuLu and Little Snitch are GUI apps.
2. **One status gauge for the whole system** (PRIVATE / NOISY / DANGER) that states its reason (§7). The tools above list connections and leave the judgement to the user.
3. **Provably no network use of its own**, including no reverse DNS lookups (P1, P2, and the self row).
4. **Inference watch** (§9): a verdict on what left the machine while a local AI model was working.

**What follows from this:**

- Linux per-app blocking is already covered by Little Snitch for Linux and OpenSnitch. On Linux, farfield leads with watch mode and inference watch. It also silences, so that the same keys, airlock and BLOCKED verdicts work on both platforms, but it does not compete as a Linux firewall (§10.3).
- On macOS, Farfield Shield remains the plan. A **LuLu backend** is kept as a fallback if the Network Extension entitlement or M2 stalls (§10.4).
- farfield does not compete as a general GUI firewall. It is a terminal tool for watching the far field, with silencing as the action that follows.

---

## 2. Privacy principles (the app's own behaviour)

A network monitor for a privacy-first brand has to be stricter with itself than
the software it watches. These rules are requirements, not preferences, and each
one can be checked.

| # | Principle | How it is enforced and checked |
|---|---|---|
| P1 | **farfield makes no network connections.** No telemetry, crash reports, update checks, analytics, license checks, or remote lookups. | The dependency tree contains no HTTP, TLS, or DNS client crate. `cargo-deny` bans them in CI (§14.1). The binary links no networking beyond the local Unix-socket IPC. |
| P2 | **No reverse DNS lookups.** Resolving an IP to a hostname is itself a query that leaves the machine. | Hostnames come only from passive local sources (§6.4). There is no resolver call in the code, and a CI grep guards against one being added. |
| P3 | **Metadata only, never payloads.** farfield reads socket tables and byte counters. It never captures or inspects packet contents. For local AI it notes which model files are open; it never reads prompts, responses, or weights. | No pcap or BPF capture in the codebase. The macOS filter returns verdicts without reading payload bytes (§10.4). |
| P4 | **Local state is minimal and readable.** Config and rules are plain TOML under the user's config directory. History is off by default. | §11. `farfield doctor` prints every path farfield writes to. |
| P5 | **farfield audits itself.** Its own process is a pinned row in the list, showing its measured lifetime traffic: `0 B`. | Measured by the same collector as every other row, not hard-coded. A non-zero value is a P1 bug and the row turns DANGER. |
| P6 | **Honest copy.** farfield never claims a system is "100% private" or that "nothing leaves your device". It reports what it can observe and says what it cannot (§6.6). | Copy review against §18 before each release. |
| P7 | **Least privilege.** The TUI runs as the user. Only the small rule-applying component is privileged, and it accepts a fixed, narrow command set. | §10.2 and §12. |
| P8 | **Open source**, licensed `MIT OR Apache-2.0`, and free: users should not have to trust a closed-source binary that watches their network. | `LICENSE-MIT` and `LICENSE-APACHE` in the repo root. No paid tier, so there are no license checks of any kind. |

---

## 3. Scope

### 3.1 In scope (v1)

- Live discovery of processes with internet sockets, grouped into **services** (§5).
- Traffic in both directions: outbound connections, and inbound connections to listening sockets.
- Per-service byte rates, totals, connection counts, and destination organisations.
- A system-wide field status (PRIVATE / NOISY / DANGER) with a stated reason.
- Per-service **silence** (block far-field traffic) and **trust** (approve its traffic).
- **Inference watch:** detect local AI runtimes, show when they are inferring, and give every inference session a verdict on whether anything reached the far field, plus an optional **airlock** that blocks the far field while a model works (§9).
- A scriptable CLI: `status`, `list --json`, `silence`, `release`, `doctor`.
- macOS: everything above. Linux: everything above. Silence and airlock need farfieldd in eBPF mode (§10.3), and arrive in M5.

### 3.2 Out of scope (v1)

- Packet capture, deep packet inspection, TLS interception.
- Antivirus or malware detection beyond the transparent heuristics in §7.
- Network-wide monitoring (other devices on the LAN, router-level traffic).
- Windows.
- A GUI or menu-bar app. The TUI is the product. The macOS system extension has a host app only because Apple requires one (§10.4).
- Cloud sync, accounts, remote management (they would break P1).

---

## 4. Users and core scenarios

**Primary user:** a developer or privacy-minded power user who lives in the
terminal, already uses the Nearfield terminal pack, and wants to know what their
machine is doing on the network without installing a heavy GUI firewall.

| ID | Scenario | Expected outcome |
|---|---|---|
| S1 | "What's talking to the internet right now?" | `farfield` opens; talkers are sorted by traffic within 2 s of launch. |
| S2 | "Why is my status NOISY?" | The reason line names the services and the rule that fired. `enter` on a service shows its destinations. |
| S3 | "Make this updater shut up." | Select the row, press `s`, pick a duration, confirm. The row shows `silenced`, and its blocked attempts start counting. |
| S4 | "I trust Mail. Stop flagging it." | `t` marks it trusted. It no longer raises the status to NOISY, but DANGER rules still apply. |
| S5 | "Something odd is uploading." | DANGER, with the reason "Unsigned binary in /tmp sent 40 MB to an untrusted destination in 60 s". One keystroke silences it. |
| S6 | "Show it in my prompt." | `farfield status --short` prints `private`, `noisy`, or `danger` in under 50 ms, for oh-my-posh or similar. |
| S7 | "Undo everything." | `farfield release --all` removes every rule, even when the TUI is not running. |
| S8 | "Is my local model really local?" | While Ollama answers a prompt, the AI line shows `◆ inferring … far field 0 B · SILENT`. If the runtime, or a process it or its caller spawns, sends data out, the verdict changes live and the field status shows why. |
| S9 | "Prove it." | `farfield ai report` prints a silence receipt for the day's inference sessions, stating the capture mode and limits. |
| S10 | "Never let it talk while it works." | `A` on the runtime turns on airlock. Far-field attempts during inference are blocked and counted. |

---

## 5. Concepts and data model

### 5.1 Service

A **service** is the unit the user sees and silences. It groups processes that
belong together:

| Platform | Grouping rule (first match wins) |
|---|---|
| macOS | 1. Outermost `.app` bundle that contains the executable (all of Chrome's helpers become "Google Chrome"). An OS XPC service that works for an app joins that app (§6.5). 2. launchd daemon or agent label, for executables outside bundles. 3. Executable path. |
| Linux | 1. Flatpak or Snap app ID, read from the cgroup path. 2. systemd unit (`foo.service`, or `app-gnome-firefox-1234.scope` normalised to `firefox`). 3. Executable path. |

Each service has a **stable identity** that persists across restarts and PID changes:

| Platform | Identity, in order of preference |
|---|---|
| macOS | Code-signing identifier + Team ID (e.g. `com.spotify.client` / `2FNC3A47ZF`). Apple platform binaries get a `platform:` prefix. Unsigned, ad-hoc and invalid code falls back to the canonical executable path (`path:`); the cdhash is only a drift fingerprint (D2/D4), not part of the identity. |
| Linux | systemd unit name, or Flatpak/Snap ID, or canonical executable path + SHA-256 of the executable. |

```text
Service {
  id:            ServiceId           // stable identity, above
  display_name:  String              // "Google Chrome", "systemd-resolved"
  kind:          App | Daemon | Agent | Cli | System | Self
  pids:          Set<Pid>
  exe_paths:     Set<PathBuf>
  code_identity: Signed{team, ident, platform: bool} | AdHoc | Unsigned | Unknown
  trust:         Unknown | Trusted | Silenced{until: Option<Time>}
  flows:         Vec<Flow>
  stats:         Window{up_bps, down_bps, up_bytes, down_bytes, attempts_blocked}
  lifetime:      {up_bytes, down_bytes, first_seen}
  level:         Private | Noisy | Danger
  reasons:       Vec<Reason>         // the rules that set `level`
  ai:            Option<AiState>     // runtime state, model, current session (§9)
}

Flow {
  proto:      Tcp | Udp | Quic(udp)
  direction:  Outbound | Inbound
  local:      SocketAddr
  remote:     SocketAddr
  zone:       Near | Far
  org:        Option<String>         // "Cloudflare", from offline ASN data
  hostname:   Option<String>         // passive sources only (§6.4)
  state:      TCP state | Active(UDP)
  bytes:      {up, down}
}
```

### 5.2 Near and far

A remote address is in the **near field** if it falls in any of these ranges.
Otherwise it is in the **far field**.

| Range | Near by default | Note |
|---|---|---|
| Loopback `127.0.0.0/8`, `::1` | always | not configurable |
| Link-local `169.254.0.0/16`, `fe80::/10` | always | not configurable |
| Multicast, broadcast | always | |
| Private `10/8`, `172.16/12`, `192.168/16`, ULA `fc00::/7` | yes | `lan = "far"` switches this off (e.g. on café Wi-Fi) |
| CGNAT `100.64.0.0/10` | no | Used by both ISPs and Tailscale. Users add their tailnet in `near_networks`. |
| User-defined `near_networks` | yes | e.g. a home-lab VPN range |

Only far-field flows count towards talkers, status, and rates. Near-field flows
are listed in the detail view, but greyed out.

### 5.3 Listening exposure

A listening socket bound to a non-loopback address is an **exposure**. It
becomes **inbound far-field traffic** as soon as it accepts a connection from a
far-field address.

---

## 6. Functional requirements: observing

### 6.1 Discovery

- **F-OBS-1** Sample all sockets every 1 s (configurable: 0.5–10 s).
- **F-OBS-2** Attribute each socket to a PID, then the PID to a service (§5.1).
- **F-OBS-3** Track per-flow byte counters and compute per-service rates over a sliding window (default **W = 60 s**).
- **F-OBS-4** Keep services in the list for 5 minutes after their last far-field activity (configurable), dimmed, so short-lived talkers are not missed.
- **F-OBS-5** Count short-lived connections that open and close between samples where the platform allows it (the macOS filter sees every flow; on Linux this needs the M4 eBPF backend). Without such a backend, show "sampling, short flows may be missed" in `doctor`.

### 6.2 Platform collectors

Everything sits behind one trait, so collectors can be swapped and faked in tests:

```rust
trait Collector {
    fn sample(&mut self) -> Result<Snapshot>;   // sockets + per-socket counters + pid
    fn capabilities(&self) -> Capabilities;     // attribution, bytes, udp, short_flows
}
```

| Platform | v1 collector | Privilege | Notes |
|---|---|---|---|
| macOS | `libproc` (`proc_listpids`, `proc_pidinfo` with `PROC_PIDFDSOCKETINFO`) for socket → PID; `nettop -L 1 -x -n -J state,bytes_in,bytes_out` run once per interval, as CSV, for per-flow bytes (a long-running `nettop -L 0` spins at ~140 % CPU on macOS 26; one sample costs ~10 ms) | none for own processes; the helper sees root-owned ones | `nettop` output parsing is a known brittleness. It is isolated in one module and covered by fixtures. Once the Shield extension (§10.4) is installed it also reports per-flow events, which fills the short-flow gap. |
| Linux | netlink `sock_diag` (`INET_DIAG` with `tcp_info` → `bytes_acked`, `bytes_received`) for TCP; `/proc/net/udp{,6}` for UDP; `/proc/<pid>/fd` inode mapping for attribution | unprivileged: own processes only; `farfieldd` (§10.3) for all | UDP has no per-socket byte counters in v1: UDP rows show flows without rates. M4 adds an optional eBPF backend (cgroup skb counters) for exact UDP and QUIC bytes. |

### 6.3 Code identity

- **macOS:** Security.framework (`SecCodeCopyGuestWithAttributes` by PID → `SecCodeCopySigningInformation`) for Team ID, signing identifier, platform-binary flag, and validity. Shelling out to `codesign` is a fallback only.
- **Linux:** executable path, owner, writability of the containing directory, `(deleted)` marker on `/proc/<pid>/exe`, and package-manager ownership (checked lazily and cached, because `dpkg -S` and `rpm -qf` are slow).

### 6.4 Labelling destinations (no network, per P1/P2)

- **Organisation:** an offline IP-to-ASN table (the iptoasn.com dataset, PDDL-licensed) ships with each release in a compact binary form (target < 8 MB). It is looked up with a sorted range search. The data only updates when farfield itself is updated through the package manager: farfield never fetches it.
- **Hostname, best effort, passive only:**
  - Linux: subscribe to `resolvectl monitor` (systemd-resolved ≥ 252) and build an IP → name cache from answers the system already received.
  - macOS: when the Shield extension is installed, use `NEFilterSocketFlow.remoteHostname` where the system supplies it.
  - Otherwise show the organisation and the IP. Never perform a lookup.

### 6.5 Delegated traffic

Some system processes make requests on behalf of apps.

- **OS helpers started for one app.** Safari's network traffic is made by
  `com.apple.WebKit.Networking`, an XPC service in WebKit.framework that macOS
  starts for each app using WebKit. It sits outside the app's bundle, so rule 1
  of §5.1 does not catch it. farfield asks macOS which process is responsible
  for it (`responsibility_get_pid_responsible_for_pid`, the call Activity
  Monitor relies on) and the helper joins that app's service. This applies
  only when the helper is Apple platform code in an XPC bundle on the sealed
  system volume or an OS cryptex, outside any `.app`, and the responsible
  process is an app that was already running when the helper started. A shell
  is "responsible" to its terminal too, which is why the rule is this narrow.
  The service's identity (trust, D4) comes from the app's own processes,
  never the helper's. No privileges are needed.
- **Shared daemons** (macOS `nsurlsessiond` for background downloads, for
  example) serve many apps at once. With the Shield extension installed,
  farfield reads `sourceAppAuditToken` and attributes the flow to the
  originating app, shown as `Photos (via nsurlsessiond)`. Without it, the
  daemon is shown as the talker. `doctor` explains this.

### 6.6 Stated limitations (shown in `doctor` and `?` help)

farfield cannot see:

- traffic from other devices on the network;
- traffic inside a VPN or proxy process: it shows the VPN client as the talker, plus the inner flows where the OS exposes them per app;
- kernel-originated traffic (some NFS, IPsec, kernel-level WireGuard);
- short-lived flows between samples, when no event-based backend is active (§6.1).

On Linux, silencing has one stated gap: a new process of a silenced service can
open a flow before farfieldd tags it, and that flow is cut once it is tagged (§10.3).

---

## 7. Field status: PRIVATE / NOISY / DANGER

### 7.1 Meaning

| Level | Plain-language meaning (shown in the UI) |
|---|---|
| **PRIVATE** | "Everything reaching the far field is something you've approved." |
| **NOISY** | "Services you haven't approved are talking to the far field." |
| **DANGER** | "Something is reaching the far field in a way that deserves a look now." |

### 7.2 Rules

Rules are evaluated per service over window W. A service's level is the highest
rule that fires. The system level is the highest service level. Every fired rule
creates a `Reason` with its rule ID and a sentence, so the UI can always answer
"why?".

**DANGER rules** (they apply to trusted services as well):

| ID | Rule |
|---|---|
| D1 | The executable is in a world-writable or temporary location (`/tmp`, `/var/tmp`, `/dev/shm`, `~/Downloads`; macOS AppTranslocation paths are excluded, since Gatekeeper puts quarantined apps there), **and** the service has far-field traffic. |
| D2 | The executable was deleted or replaced on disk while the process runs (Linux `(deleted)`; macOS cdhash of the running code ≠ cdhash on disk), **and** the service has far-field traffic. |
| D3 | macOS: the code signature is invalid, or the binary is unsigned (ad-hoc signatures count as NOISY signal N3, not DANGER, because developer builds are ad-hoc), **and** the service has far-field traffic. |
| D4 | A trusted service's identity changed: different Team ID, or a different executable hash for path-identified services. Trust is suspended until the user re-confirms. |
| D5 | Possible exfiltration: an untrusted service uploaded ≥ 25 MB in W **and** its upload:download ratio is ≥ 4:1. Both thresholds are configurable. |
| D6 | The remote address is on a user-supplied local blocklist (`blocklists/*.txt`, CIDRs or IPs). farfield ships no blocklist and downloads none (P1). |
| D7 | farfield's own process has any far-field traffic (P5). |
| D8 | A local AI runtime, or a process spawned during its session, uploaded ≥ 64 KB to the far field during an inference session: the SENDING verdict (§9.5). Does not fire with `expect_remote`. |

**NOISY rules:**

| ID | Rule |
|---|---|
| N1 | An untrusted, non-silenced service has more far-field traffic in W than the noise floor (default 1 KB in either direction, or any new connection). |
| N2 | An untrusted service has a listening exposure on a non-loopback interface (§5.3), even with no traffic yet. |
| N3 | An ad-hoc-signed service has far-field traffic. |
| N4 | A local AI runtime's session has the CHATTER or BLOCKED verdict, or a `hybrid` runtime left the device (§9.5). Fires for trusted runtimes too. |

**PRIVATE:** no D or N rule fires.

### 7.3 System services

Every machine has OS daemons that talk all the time: time sync, certificate
checks, push, updates. Counting them as NOISY by default would leave the gauge
permanently amber, and a gauge that never changes stops being read.

- **Default (`system = "quiet"`):** OS platform binaries (Apple platform binaries on macOS; root-owned, package-managed binaries in system units on Linux) are listed under a collapsible **System** group. They do not trigger N1 or N2. DANGER rules still apply.
- **Strict (`system = "count"`):** they are treated like any other service.
- **First run:** `quiet` is the default. A one-screen explanation says what it means and how to switch to `count`. The choice is saved.

### 7.4 Stability

- **Hysteresis:** the level rises immediately. It falls only after the higher condition has been clear for W, so the gauge does not flicker.
- **DANGER latches:** it stays until the user acknowledges it (`a`), or until 10 minutes pass with the condition clear. Acknowledging does not trust or silence anything.
- **Silenced services** do not trigger N1. Their blocked attempts are counted and shown. D1–D3 still fire while a silenced service keeps trying to reach the far field: a silenced binary in `/tmp` that keeps calling out is still worth knowing about.

---

## 8. Functional requirements: acting

### 8.1 Silence

**Meaning:** a silenced service keeps running, but all of its far-field traffic,
in both directions, is blocked. Near-field traffic is unaffected, unless
`silence_lan = true` is set for that service.

- **F-ACT-1** `s` on any row opens the silence dialog: duration **15 min / 1 h / until restart / always**, with **always** as the default.
- **F-ACT-2** The rule targets the service **identity** (§5.1), not PIDs, so it also applies to new processes of that service.
- **F-ACT-3** The rule takes effect for new flows within 1 s, and on Linux existing far-field flows are cut too (packets dropped at once, sockets destroyed with `SOCK_DESTROY` where the kernel allows, §10.3). On macOS they run until they close (§10.4).
- **F-ACT-4** Blocked attempts are counted per service and shown: `silenced · 14 attempts blocked`.
- **F-ACT-5** `u` releases a silenced service. `farfield release --all` releases everything (S7).
- **F-ACT-6** **Guarded services** need a second confirmation that states the consequence:

  | Service | Consequence shown |
  |---|---|
  | macOS `mDNSResponder`, Linux `systemd-resolved` / `dnsmasq` | "Every app will stop resolving names." |
  | `trustd`, `ocspd` | "Certificate checks will fail; some sites and apps may refuse to load." |
  | `softwareupdated`, `apt`/`dnf`/`packagekitd` | "You will stop receiving security updates." |
  | `nsurlsessiond` | "Background downloads for many apps will stop." |
  | NetworkManager, `systemd-networkd`, DHCP client, time sync | "Network setup or the clock may break." |
  | The process carrying the current SSH session (`SSH_CONNECTION` set) | **Refused** without `--force`: "This would cut the connection you're using right now." |
  | A VPN client | "Traffic will fall back outside the VPN or stop, depending on the VPN's kill switch." |

- **F-ACT-7** If the privileged component is not installed, `s` explains what is missing and how to install it (§10). There is no silent failure, and nothing claims a service was silenced when it was not.
- **F-ACT-8** Silence rules persist in `rules.toml` (except "until restart") and are re-applied when the helper starts.

### 8.2 Trust

- `t` toggles trust. Trusted services do not trigger N1–N3. D-rules still apply.
- Trust is bound to the identity. If the identity changes, D4 fires.
- The list can filter to `untrusted` only (`f` cycles filters).

### 8.3 Block a destination (secondary action)

Sometimes the user wants to block one destination for every service rather than
one service everywhere. `b` in the detail view blocks the selected remote
IP/CIDR for all services. It is kept separate from silence on purpose: the two
verbs never mix in the UI.

---

## 9. Inference watch: local AI

### 9.1 Why

Local AI is sold as private because the model runs on the device. But the
software around the model can still reach the far field: the server, the chat
app, its updater, plugins, an agent's tools, or a "hybrid" fallback to a cloud
model. Nothing on screen tells the user when it does. Public audits of Ollama,
LM Studio and llama.cpp have found contact at startup, model fetches through a
vendor's servers, and uploads made by a *different* process than the model
server. Today, checking for this means running `lsof` or Wireshark yourself
while the model works.

Inference watch answers one question with evidence: **while the local model
was working, did anything involved in that work send data to the far field?**

### 9.2 Detecting AI runtimes

A process is an **AI runtime** if any of these signals holds:

| Signal | macOS | Linux |
|---|---|---|
| **Catalogue match** (§9.7) | bundle ID / executable | executable / systemd unit |
| **Model file open or memory-mapped:** `.gguf`, `.safetensors`, `.mlmodelc`, `.mlpackage`, `.onnx`, MLX weight files, and `.bin`/`.pt` inside a known model directory | `proc_pidinfo` region walk (`PROC_PIDREGIONPATHINFO`) and open-file vnode paths | `/proc/<pid>/maps`, `/proc/<pid>/fd` |
| **Accelerator client open** | IORegistry `AGXDeviceUserClient` (GPU) and Neural Engine user clients, whose `IOUserClientCreator` names the PID | DRM fdinfo (`/proc/<pid>/fdinfo`, `drm-client-id`) for the GPU; `/dev/accel/*` for NPUs |

Catalogue matches are certain. The generic signals catch unknown runtimes, such
as a Python script running MLX or a custom llama.cpp build. A process that only
holds a GPU client, with no model file and no catalogue match, is not an AI
runtime: games and browsers use the GPU too.

**Model names** come from file paths (`qwen2.5-coder-14b-q4_k_m.gguf`) and from
on-disk metadata where a runtime stores weights under hashes (for example,
Ollama's manifest files map model names to blob digests). farfield never asks a
runtime's local API: even a loopback request is a connection, and P1 rules that
out. It never reads model weights, prompts, or responses (P3).

### 9.3 Detecting "inferring"

Each runtime moves through `absent → loaded → inferring → loaded`.

- **loaded:** a catalogue runtime is running, or a model file is mapped.
- **inferring:** at least one of these holds for ≥ 1 s:
  - **GPU busy, by process.** macOS: the delta of `accumulatedGPUTime` in the process's `AGXDeviceUserClient` `AppUsage` entries. This is reportedly world-readable without root; the M0 spike confirms it on current macOS (§17). Linux: the deltas of DRM fdinfo `drm-engine-*` counters (Intel, AMD, and other DRM drivers), or NVML per-process utilisation when the NVIDIA library is present.
  - **Neural Engine busy.** The process holds a Neural Engine client **and** the system-wide ANE power reading (IOReport, the source tools like `macmon` read) is above idle. macOS exposes no per-process ANE counter, so this is a correlation, and the UI marks it `ANE?`.
  - **CPU inference.** The process uses ≥ 1 core-equivalent while a model is mapped.
  - **Local API in use.** An established loopback connection to the runtime is moving bytes. This also identifies the **caller** (§9.4).
- Back to **loaded** after 3 s with no signal. Sessions closer than 10 s apart merge into one.
- **Pre-roll:** detection lags by up to ~1 s, so far-field traffic in the 2 s before a session starts counts towards that session.

### 9.4 What a session covers

| Scope | Processes | Counts towards the verdict |
|---|---|---|
| **Runtime** | The runtime and all its descendants (Ollama's runner, a Python worker pool) | yes |
| **Spawned** | Processes started *during* the session by the runtime or a caller: an agent's tool calls, such as `curl`, `git`, or a shell | **yes**: this is how data can leave through a process the user never thought of as "the AI" |
| **Callers** | Processes with a loopback connection to the runtime's API during the session (an editor, a chat UI, a script) | no. Shown separately, because general-purpose apps talk to the internet for reasons unrelated to the prompt. |

If the runtime is a **shared process**, such as a browser running WebGPU
inference or a browser's built-in model, farfield cannot separate inference
traffic from browsing traffic. The session is marked `shared`, and gets no
SILENT verdict.

```text
InferenceSession {
  runtime:          ServiceId
  model:            Option<String>
  accelerators:     {gpu, ane_or_npu, cpu}
  started, ended:   Time
  far_up, far_down: Bytes                // runtime + spawned scopes
  far_flows:        Vec<FlowSummary>     // remote, org, bytes, which process
  attempts_blocked: u32
  spawned:          Vec<{pid, exe, far_up, far_down}>
  callers:          Vec<{service, far_up, far_down}>   // informational
  capture:          Sampled{interval_ms} | EventBased  // §6.1
  verdict:          Silent | Chatter | Sending | Blocked | Shared
}
```

### 9.5 Session verdicts

| Verdict | Condition (runtime + spawned scopes, session ± pre-roll) | Effect on field status |
|---|---|---|
| **SILENT** | 0 B far-field in both directions, and no far-field connection attempts | none |
| **CHATTER** | Far-field traffic, with upload < 64 KB (update checks, telemetry pings, licence checks) | N4 → NOISY |
| **SENDING** | Far-field upload ≥ 64 KB | D8 → DANGER |
| **BLOCKED** | The runtime is silenced or under airlock (§9.6) and tried to reach the far field | N4 → NOISY, with the attempt count. It tried. |
| **SHARED** | The runtime is a shared process (§9.4) | none; shown as "can't tell" |

- N4 and D8 fire **for trusted runtimes too**. Trust covers a service's everyday traffic, not traffic while it is working on the user's data.
- **Expected remote.** `expect_remote = true` on a runtime, for tools the user deliberately points at a cloud model, or hybrid modes, turns SENDING into a NOISY "expected remote" label instead of DANGER.
- **Model downloads** (down ≥ 50 MB and down:up ≥ 50:1) *outside* a session are labelled "model download" and are not counted against inference watch. A download *inside* a session is still reported.
- **Hybrid by design.** Some on-device AI hands larger requests to a cloud service by design; Apple Intelligence's Private Cloud Compute is the main example. Catalogue entries can mark these processes `hybrid`. Their far-field sessions read "left the device (Private Cloud Compute)", stated as fact without alarm, and set NOISY, not DANGER. Which processes carry this traffic is identified in the M0 spike.
- **Honesty about capture.** A SILENT verdict from the sampling collector means *nothing was seen at 1 s sampling*, so it is shown as `SILENT*` with a footnote. Plain `SILENT` requires event-based capture (Shield on macOS, the eBPF backend on Linux), where every flow is seen.

Thresholds are configurable (`[ai]` in `config.toml`).

### 9.6 Airlock (needs Shield or farfieldd)

**Airlock** is silence that follows inference. Toggled per runtime with `A`,
it blocks the far field for the runtime and spawned scopes **while a session is
active**. Outside sessions, model downloads and updates still work. An
**always** mode blocks the runtime permanently, like ordinary silence.

Blocked attempts during a session produce the BLOCKED verdict, which is itself
evidence. Limitation (stated in the UI): in session-only mode, a new flow in the
first ~1 s of a session can open before detection engages airlock. **always**
mode has no such gap.

### 9.7 Runtime catalogue

A data file shipped with each release, `ai_runtimes.toml`, extendable by the
user in `~/.config/farfield/ai_runtimes.toml`. It is updated only through
farfield releases (P1). Initial entries, each to be verified during
implementation: Ollama, LM Studio (`lms`), llama.cpp (`llama-server`,
`llama-cli`), MLX / `mlx-lm`, Jan, GPT4All, KoboldCpp, LocalAI, vLLM,
text-generation-webui, ComfyUI, whisper.cpp, Draw Things, Msty, AnythingLLM,
Open WebUI (as a caller), and Apple Intelligence (`hybrid`).

```toml
[[runtime]]
name        = "Ollama"
match.exe   = ["ollama"]
ports       = [11434]                    # hint for caller detection only
model_names = { ollama_manifests = "~/.ollama/models/manifests" }
hybrid      = false
```

Ports are hints only. Identity always comes from the process (§5.1), because
any process can listen on 11434.

### 9.8 Silence receipt

`farfield ai report` prints a plain-text or JSON summary of inference sessions:
per runtime and model, the session count, time spent inferring, far-field
bytes, verdicts, spawned processes that reached out, the capture mode, the
farfield version, and the limitations from §6.6.

```text
farfield silence receipt · 2026-12-13 09:00 → 18:00 · capture: event-based (Shield)

Ollama · llama3.1:8b-instruct-q4_K_M
  14 sessions · 2h 13m inferring · far field 0 B ↑ · 0 B ↓ · 0 attempts       SILENT
LM Studio · qwen2.5-coder-14b
   3 sessions · 21m inferring · far field 4.1 KB ↑ · 12.0 KB ↓ · 2 flows      CHATTER
   └ Cloudflare 104.18.x.x · 2 flows · LM Studio (main process)

Observed, not guaranteed. farfield sees this machine's sockets only; see `farfield doctor`.
```

Sessions live in memory and are written to disk only with `history = true`
(P4). The receipt is local text: farfield never uploads or publishes it. It
records what was observed during those sessions. It is not a certificate that
a piece of software is private (§18).

### 9.9 UI

- **AI line.** A third header line appears whenever a runtime is loaded:
  ```text
   AI ◆ inferring  Ollama · llama3.1:8b · GPU · 00:42 · far field 0 B · SILENT*
  ```
  It shows `◇ loaded` when the runtime is idle and is hidden when no runtime is
  present. The verdict updates live during the session: if the runtime starts
  sending, it changes mid-session, not afterwards.
- **Badge.** AI runtimes carry `◆` before their name in the main table.
- **AI panel (`i`).** Two tables:
  - runtimes: state, model, accelerators, callers, airlock, last verdict;
  - recent sessions: time, duration, model, far-field bytes, verdict.

  `enter` on a session shows its far-field flows, spawned processes, and callers.

---

## 10. Architecture

### 10.1 Components

```text
┌───────────────────────── user ─────────────────────────┐
│  farfield  (Rust, single binary, unprivileged)          │
│   ├─ tui        ratatui + crossterm                     │
│   ├─ cli        clap: status | list | silence | ...     │
│   ├─ engine     grouping, zones, rates, rules (pure)    │
│   ├─ labels     offline ASN table, passive DNS cache    │
│   └─ collector  macOS: libproc + nettop │ Linux: diag   │
└───────────────┬─────────────────────────────────────────┘
                │ Unix socket, JSON-lines, peer-cred auth
┌───────────────▼──────────── privileged ─────────────────┐
│ Linux: farfieldd (Rust, systemd service)                │
│   attribution for all users · cgroup eBPF silencing     │
│ macOS: Farfield Shield.app → system extension (Swift)   │
│   NEFilterDataProvider · flow events · verdicts         │
└─────────────────────────────────────────────────────────┘
```

- **Engine is pure.** `engine::evaluate(prev_state, snapshot, config, now) -> State`, with no I/O, so rules and rates can be unit-tested with table tests.
- **Threads:** one collector thread, one helper-IPC thread, and the UI thread, connected by `crossbeam` channels. No async runtime is needed.
- **Without a helper**, farfield runs in **watch-only** mode: it shows what it can attribute, and says so in the header.

### 10.2 Helper protocol (both platforms)

Newline-delimited JSON over a Unix domain socket. The protocol is versioned, and
the command set is fixed: the helper never accepts free-form rules, paths to
execute, or shell fragments.

```text
→ {"v":1,"op":"hello"}                         ← {"v":1,"caps":[...],"version":"..."}
→ {"v":1,"op":"snapshot"}                      ← {"v":1,"sockets":[...]}        (Linux only)
→ {"v":1,"op":"subscribe"}                     ← stream of flow/attempt events  (macOS only)
→ {"v":1,"op":"silence","id":<ServiceId>,"until":<ts|null>,"lan":false}
→ {"v":1,"op":"release","id":<ServiceId>}  |  {"op":"release_all"}
→ {"v":1,"op":"block_dest","cidr":"203.0.113.0/24"} | {"op":"unblock_dest",...}
→ {"v":1,"op":"airlock","id":<ServiceId>,"on":true}
→ {"v":1,"op":"zones","lan":"near","near":["100.101.0.0/16"]}   (sent after hello)
→ {"v":1,"op":"rules"}                         ← current rule set
```

Authorisation: the helper checks the peer's credentials (`SO_PEERCRED` on Linux,
`getpeereid` and audit token on macOS). Only members of the `farfield` group
(Linux) or the console user (macOS) may change rules. Every rule change is
logged locally by the helper (journald / unified log).

### 10.3 Linux: `farfieldd`

farfieldd is the Linux helper. It has two roles:

- **Attribution** (M3): it reads every user's sockets and processes, for full
  Linux watch and inference watch.
- **Silencing** (M5): it blocks far-field traffic per service, using the
  cgroup eBPF hooks it already attaches for event-based capture (§6.2, M4).

Little Snitch for Linux and OpenSnitch already block per app on Linux (§1.4).
farfield silences on Linux anyway so that `s`, `u`, `b`, airlock,
blocked-attempt counts and the BLOCKED verdict work the same on both
platforms. It does not try to be a general firewall: there are no prompts and
no per-destination allow rules.

Two other designs were considered and rejected (§19, #10):

- **nftables + cgroup moves.** Plain executables would have been moved into
  `farfieldd.service/silenced/<id>`. systemd kills every process in a
  service's cgroup when the service stops, so restarting farfieldd would have
  killed the user's silenced programs. The table would also outlive a crash
  and need a recovery unit.
- **OpenSnitch backend.** OpenSnitch reports events only to its one UI
  client, so farfield could not count blocked attempts without displacing
  the user's UI. That rules out the BLOCKED verdict and a real airlock.

#### Process and privileges

- Runs as a systemd service, as root with a bounded capability set.
  Attribution alone needs `CAP_SYS_PTRACE` (to read other users'
  `/proc/<pid>/fd`) and `CAP_DAC_READ_SEARCH`. eBPF mode (`--ebpf`, an opt-in
  drop-in) adds `CAP_BPF`, `CAP_NET_ADMIN` and the `bpf()` syscall. Silencing
  needs eBPF mode and nothing more. The unit is hardened with
  `ProtectSystem=strict`, `PrivateTmp`, `NoNewPrivileges`,
  `RestrictAddressFamilies=AF_UNIX AF_NETLINK` and `IPAddressDeny=any`.
  farfieldd needs no `AF_INET` socket at all (P1).
- Needs Linux 5.7 or newer and cgroup v2, like eBPF mode already does.
  `hello` advertises `silence`, `block_dest` and `airlock` only while the
  programs are attached. Without them, `s` says what is missing and how to
  turn it on (F-ACT-7).

#### Silence mechanism

Enforcement lives entirely in farfieldd's own BPF programs and maps, attached
to the root cgroup as BPF links. There is no nftables table and no iptables
rule, and no process is moved to another cgroup.

- **Hooks.**
  - `connect` (IPv4, IPv6) and UDP `sendmsg` refuse a far-field destination
    for a silenced owner. The call fails with `EPERM` and nothing is sent.
  - cgroup-skb ingress and egress drop packets between a silenced socket and
    a far-field peer. This cuts flows that were open before the silence. It
    also stops inbound connections to a silenced listener, because their
    first packet is delivered to the listener's socket.
  - `sock_create` refuses a process with a rule any inet socket other than
    TCP and UDP (raw, ICMP "ping", SCTP, MPTCP), near field included. The
    packet programs can't tell the peer of such a socket, so they could not
    decide on it.
  - Only the decision is new. The programs still read packet lengths, socket
    cookies and the addresses of the call, never a byte of payload (P3).
- **Matching the service (F-ACT-2).** The kernel knows cgroups, processes and
  sockets, not services. farfieldd translates each silenced identity into map
  entries and keeps them up to date:

  | Identity (§5.1) | Matched by | Kept up to date by |
  |---|---|---|
  | systemd unit, user scope (`app-gnome-firefox-1234.scope` → `firefox`), Flatpak or Snap app | the id of every cgroup that belongs to the service | watching cgroupfs for new cgroups (a unit that restarts, a new scope for each launch) |
  | executable path | the process (tgid), and the sockets it already holds | the proc connector's fork and exec events: farfieldd groups each new process as farfield does (§5.1) and tags it if its service is silenced |

  - A path identity matches the canonical path. A new executable hash at that
    path keeps the service silenced; D4 fires as usual (§7.2).
  - A process that execs a different program is grouped again, as a new
    service. Silencing a service does not silence the programs it starts,
    unless they stay in its cgroup. Airlock covers spawned scopes (§9.6).
  - Leaving does not escape. A process that moves out of a silenced
    service's cgroup keeps that service's rule. A unit, scope or sandboxed
    app's rule also survives exec. farfieldd also remembers each process's
    lineage: the services it and its ancestors had while farfieldd watched.
    Airlock and the check on who may change rules use it, so a process that
    loses its parent (a double fork) is still known as started by it.
- **Destinations.**
  - The near ranges live in an LPM-trie map, set by the `zones` op (§10.2)
    as for the Shield. With several `farfield` group members, the latest
    `zones` op wins and is logged to the journal.
  - Loopback is never blocked. A silence with `lan = true` also blocks
    near-field destinations.
  - `b` (§8.3) adds a CIDR to a blocked-destination map that applies to
    every owner.
- **Timing (F-ACT-3).**
  - A silence updates the maps at once. From then on, new calls are refused
    and packets of open flows are dropped, well within 1 s.
  - farfieldd then destroys the matching sockets with `SOCK_DESTROY` (as
    `ss -K` does), so apps notice immediately instead of timing out.
  - On kernels built without `CONFIG_INET_DIAG_DESTROY`, open flows are
    still cut, but apps only notice when they time out. `doctor` says which
    case applies.
- **Blocked attempts (F-ACT-4).**
  - Each refusal counts against its rule. It is also recorded (owner,
    destination, port, protocol, time) in a bounded map that each sample
    consumes, like the flow records.
  - Dropped packets of an open flow are not counted: that would count once
    per packet. The flow's socket is destroyed instead (Timing, above).
  - The records reach farfield in the snapshot. They give the
    `14 attempts blocked` count, the BLOCKED verdict and airlock's evidence.
- **Airlock (§9.6).** Airlock uses the same map entries. farfield's airlock
  driver sets and lifts them as on macOS, and fails closed the same way.
  farfieldd never lifts a seal by itself.

**Known gap (shown in `doctor` and `?` help, §6.6).** The kernel cannot name
the service of a new process or cgroup. farfieldd tags it only once the fork,
exec or cgroup event arrives. Until then, a new process of a silenced service
can open a flow; that flow is cut as soon as the process is tagged. If events
are lost (for example, the proc connector's buffer overruns), farfieldd
rescans `/proc` and cgroupfs and logs the loss to the journal. The Shield
asks about every flow, so macOS has no such gap.

Smaller gaps, stated in `docs/farfieldd.md`:

- A connection that a silenced program accepts can carry data until the next
  sync, within a second. This applies to programs matched by path. Units are
  matched in the packet programs by cgroup, where the kernel allows it.
- Datagrams that arrive at an unconnected UDP socket are delivered.
- A raw or ICMP socket opened before the silence keeps working until it is
  closed.

**Not a sandbox.** Silencing stops ordinary programs, including ones that
try to leave their cgroup, exec or double-fork. It does not stop root:
a root process with `CAP_NET_RAW` can send through packet sockets, and one
with `CAP_BPF` or `CAP_SYS_ADMIN` can detach the programs. The Shield is
harder to get around on macOS. The two platforms match on what `s`, `u`,
`b`, airlock and the verdicts mean, not on how strictly they enforce.

#### Rules, users and restarts

- **Rule set (F-ACT-8).** farfieldd keeps its rule set in its state
  directory (`/var/lib/farfield`) and applies it again when it starts.
  "Until restart" rules carry the boot ID and are dropped after a reboot.
  Each client also re-applies its own `rules.toml` when it starts (§11), so
  the helper holds the union of its members' rules.
- **Who may change rules.** Any member of the `farfield` group may add or
  remove rules (§10.2). On Linux, rules apply system-wide: a member can
  silence any service on the machine, including other users' services.
  Every change is logged to the journal with the member's uid.
- **Fail-safe.**
  - The links are not pinned. If farfieldd stops or crashes, the kernel
    detaches every program and traffic flows normally. Nothing can be left
    behind, so no recovery unit is needed (S7).
  - The cost is that nothing is silenced while farfieldd is down. systemd
    restarts it within seconds, and it applies its rules again. Meanwhile,
    farfield shows that silences are not enforced. It never claims that a
    service is silenced when it is not (F-ACT-7).
  - Pinning was rejected. Nothing updates the tgid entries while farfieldd
    is down, so they go stale, and a reused PID could then silence an
    unrelated process.
- `release --all` empties the maps. If farfieldd is not running, nothing is
  enforced and there is nothing to release.

#### To settle while building

Each answer is pinned by a test.

1. Which helpers each program type has on the oldest supported kernel. In
   particular, whether cgroup-skb can read the socket's cgroup
   (`bpf_skb_cgroup_id`). If it cannot, matching there is by socket cookie
   only.
2. Whether Debian, Ubuntu, Fedora and Arch kernels enable
   `CONFIG_INET_DIAG_DESTROY`.
3. Whether the proc connector works under the hardened unit. It needs
   `CAP_NET_ADMIN` and a netlink socket, which eBPF mode already grants.
4. How farfieldd's programs interact with systemd's own per-unit BPF
   programs (`IPAddressDeny=` and others). Both should run, and a packet
   should pass only if every program allows it.

Unit tests pin, for every program: it denies only after a hit in a rule map
and only for a far-field or blocked destination, never for loopback, and it
reads no packet bytes.

### 10.4 macOS: Farfield Shield

pf cannot match traffic by process on macOS, so per-service silencing needs a
**Network Extension content filter** (the mechanism LuLu and Little Snitch use).

- **Packaging:** `Farfield Shield.app` (Swift) installed in `/Applications`. It contains a system extension (`NEFilterDataProvider`). The app's only UI is an activation screen and a status line. It installs a LaunchAgent bridge that exposes the §10.2 Unix socket at `~/Library/Application Support/farfield/shield.sock` and relays to the extension over XPC (`NEMachServiceName`).
- **Requirements:** a Developer ID with the `content-filter-provider-systemextension` entitlement, hardened runtime, and notarisation. The user approves the extension once in System Settings → General → Login Items & Extensions → Network Extensions.
- **Verdicts:**
  - Near-field flows: `.allow()` immediately, with no further callbacks (low overhead).
  - Far-field flows from silenced identities: `.drop()`, and an attempt event goes to subscribers.
  - Other far-field flows: `.allow()`, with byte counts and the close taken from the system's filter reports. A flow is judged once, when it opens, and its data is never requested (P3).
  - **New flows only.** A flow already open when its service is silenced, airlocked or its destination blocked runs until it closes (F-ACT-3); the confirmation and `doctor` say so. Up to 0.1.4 the filter kept a peek verdict (`filterDataVerdict`) on every far-field flow so it could cut it later. That makes the kernel hold each packet until the extension answers, the likely cause of FaceTime calls losing their outgoing audio and video while the Shield was on. Do not bring it back for flows no rule applies to.
  - No waiting without a reason: the owner's identity is resolved before the verdict only while a rule could match the flow, otherwise after it.
  - Attribution: `sourceAppAuditToken` and `sourceProcessAuditToken` → code identity (§6.3, §6.5).
- **Fail-safe:** releasing all rules, or deactivating the extension in System Settings, restores normal networking. `farfield release --all` works with the Shield app closed: the bridge runs as an agent, and if it is gone the extension's rules file is cleared by the CLI with an authorisation prompt.
- **Watch-only without Shield:** the full observation layer (§6.2) works without the extension. Only silence and blocked-attempt counts need it.

#### Fallback: LuLu backend

If the Network Extension entitlement is refused, or M2 stalls, farfield can
use [LuLu](https://objective-see.org/products/lulu.html) as the enforcement
layer instead of its own extension. LuLu is free, open source, and uses the
same Network Extension mechanism. farfield would write LuLu block rules for a
service and ask LuLu to reload, the way the community `lulu-cli` does by
editing LuLu's rules file under `/Library/Objective-See/LuLu`.

| | Farfield Shield (plan) | LuLu backend (fallback) |
|---|---|---|
| Own signed extension and entitlement | needed | not needed |
| Per-app silence | yes | yes, through LuLu rules |
| Blocked-attempt counts, BLOCKED verdict | yes | unlikely: there is no known LuLu event feed |
| Event-based (unstarred) SILENT | yes | no: sampling only |
| Airlock | yes | crude: rules toggled at session start, with a delay |
| Stability | under our control | depends on an **unofficial** rules format that any LuLu update can break, and needs `sudo` |
| User experience | one tool | two tools, and LuLu's own prompts stay active |

Before building it, ask Objective-See whether a supported interface exists. A
LuLu backend is detected and labelled in `doctor` (`watch+lulu`), and farfield
never edits LuLu rules it did not create.

### 10.5 Technology choices

| Concern | Choice | Reason |
|---|---|---|
| Language | Rust (stable, MSRV pinned) | One static binary, memory safety in code that parses kernel data, good TUI ecosystem |
| TUI | `ratatui` + `crossterm` | Mature, truecolor, testable with `TestBackend` |
| CLI | `clap` (derive) | |
| macOS FFI | `libproc` crate, `security-framework` / direct FFI for `SecCode*` | |
| Linux | `netlink-packet-sock-diag`, `procfs`, cgroup eBPF programs assembled in Rust (no BPF toolchain, no `libbpf`) | Enforcement and capture share one set of BPF links (§10.3) |
| Config | `serde` + `toml` | Human-editable (P4) |
| macOS extension | Swift, NetworkExtension, SystemExtensions | Required by Apple |
| Banned crates | `reqwest`, `hyper`, `ureq`, `curl`, `rustls`, `native-tls`, `trust-dns`/`hickory-*`, any analytics or update SDK | P1, P2 |

---

## 11. Files and configuration

| Path (macOS / Linux) | Content |
|---|---|
| `~/.config/farfield/config.toml` | Preferences (below) |
| `~/.config/farfield/trust.toml` | Trusted identities + the identity snapshot used for D4 |
| `~/.config/farfield/rules.toml` | Persistent silence and destination rules. The source of truth, pushed to the helper on start. |
| `~/.config/farfield/blocklists/*.txt` | Optional, user-supplied (D6) |
| `~/.local/state/farfield/history.db` | **Only if `history = true`** (off by default): per-service hourly totals, retention 30 days |

The same XDG paths are used on macOS on purpose: they match the terminal pack's
`~/.config/nearfield/`.

```toml
# config.toml
interval_ms     = 1000
window_s        = 60
lan             = "near"        # "near" | "far"
near_networks   = ["100.101.0.0/16"]
system          = "quiet"       # "quiet" | "count"
noise_floor_b   = 1024
exfil_bytes     = 26_214_400    # D5
exfil_ratio     = 4.0
linger_s        = 300
history         = false
color           = "auto"        # "auto" | "truecolor" | "256" | "none"   (NO_COLOR respected)
tagline         = true

[ai]                            # inference watch (§9)
enabled         = true
sending_bytes   = 65_536        # SENDING / D8 threshold
preroll_s       = 2
grace_s         = 3
merge_gap_s     = 10
cpu_cores       = 1.0           # CPU-inference threshold
expect_remote   = []            # runtime names allowed to use a cloud model
airlock         = {}            # e.g. { "Ollama" = "session" } or "always"
```

---

## 12. Security requirements

- **SEC-1** The TUI and CLI never run as root. If `farfield` is started with euid 0 it refuses and points to the helper, unless `--i-know` is passed (diagnostics only).
- **SEC-2** The helper socket is mode `0660`, owned by `root:farfield` (Linux) or the console user (macOS). Peer credentials are checked on every connection.
- **SEC-3** The helper validates every input against strict schemas: ServiceId format, CIDR parsing, and timestamp bounds. It never builds shell commands from input. On Linux, BPF programs are fixed at build time; input only becomes typed map entries (cgroup ids, tgids, CIDRs), never program code.
- **SEC-4** All rules are namespaced (farfieldd's own BPF maps and links / Shield rule set) and removable in one operation (S7). On Linux they also disappear when farfieldd exits.
- **SEC-5** Parsing of kernel and `nettop` output is fuzzed (`cargo-fuzz`), with no panics on malformed input.
- **SEC-6** Release artifacts are signed: notarised on macOS, with Sigstore/minisign checksums on Linux, and the build is reproducible where the toolchain allows.

---

## 13. Terminal UI

### 13.1 Layout (100 × 30 reference, minimum 80 × 24)

```text
 farfield                                            ))) NOISY        keep it near.
 near field 214 processes · far field 4 talkers · ↑ 18.4 KB/s ↓ 212.0 KB/s · watch+shield
 AI ◆ inferring  Ollama · llama3.1:8b · GPU · 00:42 · far field 0 B · SILENT
────────────────────────────────────────────────────────────────────────────────────────────
  LEVEL   SERVICE                 KIND    DIR   ↑/s        ↓/s       CONN  REACHES
› ◐ noisy Google Chrome           app     ⇅     12.1 KB    190.4 KB   38  Google, Cloudflare +6
  ◐ noisy Spotify                 app     ↓      0.2 KB     21.0 KB    4  Fastly, Google
  ● DANGER node  /tmp/x/node      cli     ↑      6.0 KB      0.4 KB    1  DigitalOcean
  ○ trust  Mail                   app     ⇅      0.1 KB      0.3 KB    2  Apple
  ✕ silent Microsoft AutoUpdate   daemon  ·      blocked · 14 attempts    Microsoft
  ▸ System (9 services, quiet)                    1.2 KB      3.4 KB   17
  ○ self   farfield               tui     ·      0 B lifetime          0
────────────────────────────────────────────────────────────────────────────────────────────
 DANGER  node: unsigned binary in /tmp sent data to the far field (D1, D3)        a acknowledge
 ↑↓/jk move  ⏎ detail  s silence  u release  t trust  f filter  / search  ? help  q quit
```

- **Header, line 1:** app name, the **field gauge**, and the tagline (it can be turned off).
- **Header, line 2:** counts, total far-field rates, and the active mode (`watch-only` / `watch+shield` / `watch+farfieldd`).
- **Table:** sorted by level, then by total rate. `o` cycles the sort column.
- **Reason bar:** the highest-priority reason, with rule IDs. `r` opens all reasons.
- **Key bar:** always visible.

### 13.2 Field gauge

Three arcs radiating from the source, as in the brand mark. The number of lit
arcs encodes the level, so the level reads without colour too:

| Level | Glyph | Word | Colour |
|---|---|---|---|
| PRIVATE | `)` (1 lit, 2 in Line colour) | `PRIVATE` | Far `#4C89AE` |
| NOISY | `))` | `NOISY` | Amber `#FFB03A` |
| DANGER | `)))` | `DANGER` | **Flare** `#FF5A4E` (brand token, danger only) |

There is no blinking or flashing. A level change shows a one-line toast for 3 s
(`NOISY → PRIVATE · Spotify went quiet`).

### 13.3 Detail view (`enter`)

Identity (name, Team ID or hash, code-identity status), paths, PIDs, trust and
silence state, lifetime totals, a 60 s sparkline for ↑ and ↓ (Amber up, Far down),
and a flow table: proto, direction, remote, org, hostname (passive), zone, state,
bytes. Near-field flows are dimmed. Actions here: `s`, `u`, `t`, `b`
(block destination), `c` (copy identity to the clipboard via OSC 52, with no
external process).

### 13.4 Colour and type

Nearfield tokens on a dark terminal: background Ground `#0D1117` (only when
drawing panels; otherwise the user's own background), Panel `#161C24` for the
selected row, Line `#232C36` for rules, Steel `#8695A4` for secondary text and
dimmed rows, Ivory `#EEF2F6` for primary text. The falloff ramp
(`#FFC96E → #FFAE38 → #C98F52 → #4C89AE`) colours the rate columns by magnitude:
hot for high rates, cool for low ones, so "hot near, cool far" keeps its
meaning. Colour falls back to the nearest 256-colour values, and to none with
`NO_COLOR`. Every state also has a glyph and a word (§13.2, the LEVEL column).

### 13.5 Microcopy

| Situation | Copy |
|---|---|
| Empty, all private | "Nothing untrusted is reaching the far field. Your near field is quiet." |
| Silence confirm | "Silence Spotify? It keeps running, it just can't reach the far field. `u` undoes it." |
| Helper missing | "Watching only. Silencing on macOS needs Farfield Shield, which is not running. Open Farfield Shield to turn it on, or see docs/shield.md to build and install it." |
| Self row tooltip | "farfield makes no network connections. This row proves it." |
| DANGER acknowledged | "Acknowledged. Nothing was trusted or silenced." |
| AI session silent | "Ollama worked for 42 s. Nothing reached the far field." |
| AI session sending | "LM Studio sent 1.2 MB to the far field while it was inferring. `enter` shows where." |
| AI session shared | "This model runs inside Chrome. farfield can't separate its traffic from your browsing." |
| Sampled verdict footnote | "* Seen at 1 s sampling. Install Shield to see every flow." |

### 13.6 Keys

`↑↓`/`jk` move · `PgUp/PgDn` · `g/G` top/bottom · `enter` detail · `esc` back ·
`s` silence · `u` release · `t` trust · `b` block destination (detail) ·
`a` acknowledge DANGER · `f` filter (all / talkers / untrusted / silenced) ·
`/` search · `o` sort · `r` reasons · `p` pause sampling · `i` AI panel ·
`A` airlock (AI panel) · `?` help · `q` quit.
Mouse: click to select, scroll wheel. Every key is listed in `?`.

---

## 14. CLI

```text
farfield                         # TUI
farfield status [--short|--json] # level + reasons; --short prints one word, exit code 0/1/2
farfield list [--json] [--all]   # talkers (or every service with --all)
farfield silence <service> [--for 1h|--until-restart] [--lan] [--force]
farfield release <service> | --all
farfield trust <service> | --revoke <service>
farfield rules                   # current silence/destination rules
farfield doctor                  # capabilities, helper state, paths, limitations, P1 self-check
farfield ai [--json]             # AI runtimes, state, model, current session
farfield ai report [--since 24h] [--json]   # silence receipt (§9.8)
farfield airlock <runtime> [--always] | --off <runtime>
```

- `<service>` accepts an exact ServiceId, or a unique case-insensitive name prefix. If the prefix is ambiguous, the command lists the candidates and exits non-zero.
- `status` exit codes are 0 for PRIVATE, 1 for NOISY, and 2 for DANGER, so scripts and prompts can use them.
- `status --short` must finish in < 50 ms: it reads a state file the running TUI or helper keeps up to date, and falls back to one quick sample.
- **Terminal-pack integration:** ship an oh-my-posh segment snippet (`command` segment running `farfield status --short`) coloured with the §13.2 tokens, for `brand-nearfield/terminal/`.

### 14.1 Build and CI checks

- `cargo-deny` with the banned-crate list from §10.5 (P1). CI fails if one enters the tree, including transitively.
- CI grep: no `getaddrinfo`, `gethostbyaddr`, `TcpStream::connect`, `UdpSocket::bind` outside `#[cfg(test)]`.
- **Runtime self-test** (`farfield doctor`): runs the collector against its own PID and asserts zero far-field sockets.

---

## 15. Performance budgets

| Metric | Budget |
|---|---|
| Startup to first populated frame | ≤ 2 s |
| CPU while running, 1 s interval, ~500 sockets | ≤ 2 % of one core (M-series / modern x86) |
| Resident memory | ≤ 40 MB including the ASN table |
| `status --short` | ≤ 50 ms |
| Silence → new flows blocked | ≤ 1 s |
| macOS Shield added latency per new far-field flow | ≤ 1 ms p99 |
| Inference start → AI line shows `inferring` | ≤ 1.5 s |
| Model-file scan (memory-region walk) | on process start and every 10 s, not every tick; ≤ 0.5 % of a core extra |

---

## 16. Testing strategy

1. **Engine (pure):** table-driven tests for zone classification (every range in §5.2, IPv4 and IPv6), grouping rules, rate maths, each rule D1–D8 and N1–N4, hysteresis, and DANGER latching. Property tests (`proptest`) for the invariants: the system level equals the maximum service level, and a silenced service never fires N1.
2. **Collectors:** recorded fixtures (`nettop` CSV, `sock_diag` dumps, `/proc` trees) replayed through a `FixtureCollector`. Fuzz the parsers (SEC-5).
3. **TUI:** snapshot tests with ratatui `TestBackend` at 80×24 and 120×40, for empty, noisy, danger, detail, dialogs, and `NO_COLOR`.
4. **Linux integration:** a network namespace with a fake "far" peer (a veth pair, plus a test-only `near_networks` override). Start `farfieldd` and assert full attribution across users. In eBPF mode: silence a unit, a scope and a plain executable; assert refused connects, dropped packets of an open flow, blocked-attempt records and `SOCK_DESTROY` where available; check `release --all`, and that killing farfieldd leaves no program attached. Runs in CI on a privileged runner or VM.
5. **macOS integration:** manual and scripted checklist on a test Mac or VM with the signed Shield: activation, silence/release, delegated attribution, uninstall cleanup. It cannot fully run in hosted CI because system extensions need user approval.
6. **Inference watch:** fixtures from recorded IORegistry dumps, DRM fdinfo, and `/proc/<pid>/maps`; table tests for the session state machine (pre-roll, merge, grace) and every verdict. Linux integration: run `llama-server` with a tiny GGUF model in the test namespace, assert a session and a SILENT verdict, then make a test agent spawn `curl` to the fake far peer mid-session and assert SENDING. macOS: the same, by hand, with Ollama and LM Studio.
7. **Privacy checks:** P1 (banned crates, grep, self-test), P2 (no resolver symbols in the binary: `nm` check in CI), P3 (no capture APIs).

---

## 17. Milestones

| Milestone | Deliverable | Exit criteria |
|---|---|---|
| **M0 · Skeleton** | Repo, CI with privacy checks, `Collector` trait, `FixtureCollector`, engine with zones and rules, TUI shell running on fixtures. Enable the Network Extension (content filter) capability on the existing Developer ID and produce a signed, notarised test extension, so the entitlement risk is settled first. **Spike:** confirm on current macOS (a) per-process GPU time from IORegistry without root, (b) Neural Engine client attribution and system-wide ANE power, (c) which processes carry Apple Intelligence / Private Cloud Compute traffic. | Engine and TUI snapshot tests pass, and `cargo-deny` is green. A spike note records what works without root. |
| **M1 · Watch** (v0.1) | macOS and Linux collectors, grouping, code identity, offline ASN labels, field status, trust, `status`/`list`/`doctor`, the self row, **inference watch** (detection, sessions, verdicts, AI line and panel, `ai`, `ai report`) | S1, S2, S4, S6, S8, S9 work unprivileged on both platforms; budgets in §15 met |
| **M2 · Shield** (v0.2, macOS) | Farfield Shield app + system extension + bridge, silence/release, blocked-attempt counts, delegated attribution, guarded-service confirmations, airlock, event-based (unstarred) SILENT | S3, S5, S7, S10 on macOS; uninstall leaves no rules behind |
| **M3 · farfieldd** (v0.3, Linux) | Helper with full attribution for watch and inference watch. Watch-only. | S1, S2, S8 with full attribution on Linux |
| **M4 · Polish** (v1.0) | Passive DNS on Linux, optional history and sparklines, eBPF UDP/QUIC bytes on Linux, oh-my-posh segment, Homebrew tap, `.deb`/`.rpm`, `nearfield-hq.de/farfield` page | Copy review (§18) done; signed releases published |
| **M5 · Linux silencing** (Linux) | farfieldd eBPF enforcement (§10.3): silence/release, `block_dest`, airlock, blocked-attempt records, guarded-service confirmations, rule persistence | S3, S5, S7, S10 on Linux; namespace integration tests (§16, item 4) green; a crash or stop of farfieldd leaves no program attached |

M2 comes before M3 because macOS is the primary platform. It also carries the
biggest risk (the entitlement and system-extension approval flow), and it is
better to surface that early. If that risk is still open by the end of M1,
swap M2 and M3. If the entitlement is refused, M2 ships the LuLu backend
(§10.4) instead and states its limits in `doctor`.

---

## 18. Copy rules (product, README, website, social)

- **Say:** "farfield shows what reaches the far field." "Silence any service with one key." "farfield itself makes no network connections, and shows you its own row to prove it."
- **Do not say:** "100% private", "nothing leaves your device", "blocks all tracking", "protects you from malware". farfield observes and blocks; it does not guarantee. This follows the same rule as the brand README's correction about Meditor.
- **Local AI.** Say: "During these sessions, farfield saw 0 B leave from Ollama (event-based capture)." Do not say: "Ollama is private", "verified offline", "certified". A verdict describes what was observed during specific sessions, not a property of the software. Never name a vendor as leaking on the strength of one CHATTER verdict.
- **DANGER** is described as "worth a look now", not "you are hacked". The heuristics are transparent, and the copy should be just as measured.

---

## 19. Decisions

Recorded 2026-12-13.

| # | Decision | Outcome |
|---|---|---|
| 1 | Name | **farfield**, all lowercase. Alternatives considered: `fieldline`, `faraday` (crowded by the Faraday Ruby HTTP library). |
| 2 | Tagline | **"keep it near."** |
| 3 | Danger colour | New brand token **Flare `#FF5A4E`**, for danger and error states only. Added to `brand-nearfield/README.md`. |
| 4 | License | **`MIT OR Apache-2.0`** (P8). |
| 5 | Default `system` mode | **`quiet`**. `count` is one setting away (§7.3). |
| 6 | Pricing | **Free.** farfield is a showcase for the Nearfield approach. With no paid tier there are no license checks, which keeps P1 simple. |
| 7 | Inference watch thresholds | **SENDING at ≥ 64 KB uploaded; CHATTER raises NOISY** (§9.5). Re-tune on real Ollama, LM Studio, and llama.cpp sessions in M1. |
| 8 | Feature names | **inference watch**, **airlock**, **silence receipt**. |
| 9 | Shield distribution | **Developer ID**, signed and notarised: a direct download and a Homebrew cask. No Mac App Store build. Uses the existing Apple Developer account. Enabling the Network Extension capability is the first M0 task. |
| 10 | Linux silencing | **farfieldd silences through its cgroup eBPF hooks** (§10.3), as M5. Revised 2026-12-14: the earlier outcome was watch-only for v1.0. An nftables + cgroup-move design and an OpenSnitch backend were rejected (§10.3). |
| 11 | LuLu backend | **Fallback only** (§10.4). Not planned work. It is used only if the entitlement is refused, after asking Objective-See about a supported interface. |

### 19.1 Still open

- Exact catalogue entries and process names for the AI runtimes, and the processes behind Apple Intelligence / Private Cloud Compute (M0 spike).
- Homebrew formula name and crates.io name availability (check before the first public release, §1.1).
- Which release carries M5 (Linux silencing), and whether eBPF mode becomes farfieldd's default instead of an opt-in drop-in.
- The four Linux kernel questions in §10.3 ("To settle while building").
