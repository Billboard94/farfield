# farfield

**keep it near.**

farfield shows what reaches the far field: which services on your computer talk
to the internet, how much, and where. It also lets you silence any service with
one key.

It is one Rust binary. It is both a full-screen terminal UI and a scriptable CLI.
farfield itself makes no network connections, and shows you its own row to
prove it.

```text
╭ farfield ──────────────────────────────────╮╭[0] Google Chrome ─────────────────────── ⏎ or 0 focuses ╮
│  ▄█▀▀██▄   ▄█▄  •)) NOISY                  ││ ◐ NOISY  N1 Google Chrome moved 214 KB to the far field   │
│ █▀ ▄████▀  ███  keep it near.              ││                                                           │
│ █ █▀ ██▀█▀ ███                             ││ identity   mac:com.google.Chrome                          │
│ █ █▄ ██ ▀▀▀▀██  6 talkers · 214 procs      ││            EQHXZ8M8AV · signed by EQHXZ8M8AV              │
│ █▄ ▀███   ▀███  ↑ 20.2 KB  ↓ 226.9 KB      ││ ↑ ▁▂▂▃▅▃▂▁▁▂▃▄▃▂                               12.1 KB/s  │
│  ▀█▄▄██    ▀█▀  watch-only · 1 s · W 60 s  ││ ↓ ▃▅▆▇█▆▅▄▃▄▅▆▅▄                              190.4 KB/s  │
╰────────────────────────────────────────────╯│                                                           │
╭[1] ◆ Inference watch ──────────── 1 loaded ╮│ PROTO DIR REMOTE                  ORG              ↑    ↓  │
│ ◆ INFERRING Ollama                   00:42 ││ tcp   ↗   142.250.185.78:443      Google      8.1 KB 1.2 MB│
│ llama3.1:8b · GPU · Zed                    ││ quic  ↗   104.16.132.229:443      Cloudflare  1.0 KB 88 KB │
│ far field 0 B ↑ 0 B ↓ · spawned 0          ││ …                                                         │
│  SILENT*  0 B seen leaving so far          ││                                                           │
╰────────────────────────────────────────────╯│ ─ actions ─────────────────────────────────────────────── │
╭[2] Services ────────────────────── talkers ╮│ s  silence Google Chrome                                  │
│› ◐ Google Chrome                  214.5 KB ││ t  trust it                                               │
│  ◐ Spotify                         21.2 KB ││ ⏎  pick a flow (then b blocks its destination)            │
│  ○ Mail                             0.4 KB ││ c  copy identity                                          │
│  ▸ System (9, quiet)                3.4 KB ││                                                           │
│  ○ farfield                       0 B ever ││ ─ why this level ──────────────────────────────────────── │
╰────────────────────────────────────────────╯│ N1 fires when an untrusted service moves more than the    │
 NOISY  Google Chrome moved 214 KB to the far field (N1)                          r all reasons
 1-3 panels  0 context  ↑↓ move  ⏎ open  s silence  u release  t trust  a ack  i AI  ? help  q quit
```

Try it without touching your machine's data: `farfield --demo` plays a
two-minute synthetic scenario.

## The field gauge

| | Level | Meaning |
|---|---|---|
| `•)` | **PRIVATE** | everything reaching the far field is something you approved |
| `•))` | **NOISY** | services you haven't approved are talking to the far field |
| `•)))` | **DANGER** | something is worth a look now: an unsigned binary in `/tmp` reaching out, a trusted app whose identity changed, an upload shaped like exfiltration |

Every level has a glyph and a word, so it reads without colour (`NO_COLOR` is
respected). The reason bar always says which rule fired (D1–D8, N1–N4) and
why. The rules are transparent; press `r` for all of them.

## Inference watch

When a local AI runtime (Ollama, LM Studio, llama.cpp, MLX, and more: see
`data/ai_runtimes.toml`) works, farfield opens a **session**. Each session
covers the runtime, everything it spawns, and its callers. When the session
ends, it gets a verdict:

| Verdict | Meaning |
|---|---|
| `SILENT` | farfield saw 0 B from the runtime or its children reach the far field |
| `CHATTER` | some far-field traffic, below the sending threshold |
| `SENDING` | 64 KB or more went to the far field while it was inferring |
| `BLOCKED` | it tried, and silence stopped it |
| `SHARED` | the model runs inside a process that also does other things (a browser) |
| `REMOTE` | the runtime is configured to use a cloud model, or is hybrid by design |

A verdict describes what was observed during specific sessions. It is not a
property of the software. With watch-only sampling, verdicts carry a `*`:
flows shorter than the 1 s interval can be missed. `farfield ai report` prints
a **silence receipt** for the sessions so far.

## Install and build

```sh
brew trust billboard94/tap                # macOS: Homebrew asks you to trust the tap first
brew install billboard94/tap/farfield
brew install --cask billboard94/tap/farfield-shield   # optional: Farfield Shield, for silencing
sudo apt install ./farfield_0.1.5-1_amd64.deb   # Linux; .rpm and tarballs too
```

Downloads are on the [releases page](https://github.com/Billboard94/farfield/releases),
with signed checksums. From source (Rust 1.88 or newer):

```sh
cargo build --release
./target/release/farfield
```

Platforms:

- **macOS** (primary): `nettop`, libproc, csops and IORegistry. No root
  needed to watch. Silencing needs **Farfield Shield**, a Network Extension
  in `shield/`. See [docs/shield.md](docs/shield.md) for how it works and
  what a signed build needs.
- **Linux**: sock_diag netlink and `/proc`. As an ordinary user you see
  your own processes in full and others' sockets without bytes. The
  `farfieldd` helper gives full attribution for every user and hostnames
  from systemd-resolved. In its eBPF mode it also gives exact UDP/QUIC bytes
  and every short-lived connection, and it silences: cgroup eBPF hooks
  refuse a silenced service's far-field connections, airlock runtimes and
  block destinations. See [docs/farfieldd.md](docs/farfieldd.md).

farfield refuses to run as root (`--i-know` overrides, for diagnostics only).

### Packages

A release is a draft until a person checks and publishes it. Four steps:

1. Pushing a version tag runs `.github/workflows/release.yml`. It builds the
   offline ASN table (from iptoasn), then Linux tarballs, `.deb` and `.rpm`
   (x86_64, aarch64) with farfieldd, its systemd unit and the `farfield`
   group (the unit is installed but not enabled), and opens the draft.
2. On the maintainer's Mac, `APPLE_ID=… scripts/release-macos.sh vX.Y.Z`
   builds the universal macOS binary, signs it with the Developer ID,
   notarises it and adds it to the draft. The signing key never leaves
   that keychain.
3. `gh workflow run seal.yml -f tag=vX.Y.Z` first checks the draft: exactly
   the expected assets, build provenance from `release.yml` for every
   Linux one, and a notarised macOS binary signed by the Developer ID team.
   Then it writes `SHA256SUMS`, signs it keyless with Sigstore (SEC-6), and
   adds the Homebrew formula (`contrib/homebrew/farfield.rb`) and the
   release notes, which give the `cosign verify-blob` command.
4. A person checks the draft and publishes it, then updates
   [Billboard94/homebrew-tap](https://github.com/Billboard94/homebrew-tap):
   the release's `farfield.rb` goes to `Formula/farfield.rb`, and in
   `Casks/farfield-shield.rb` the `version` and `sha256` are set to the new
   release and the `FarfieldShield-X.Y.Z.zip` line of `SHA256SUMS`.

### Organisation labels (optional)

To show "Google" instead of `142.250.185.78`, build an offline ASN table from
the public-domain [iptoasn](https://iptoasn.com) dump. farfield never
downloads it itself:

```sh
cargo run -p xtask --release -- asn ip2asn-combined.tsv ~/.local/share/farfield/asn.bin
```

## CLI

```text
farfield                         # TUI (--demo for the synthetic scenario)
farfield status [--short|--json] # exit code 0 PRIVATE, 1 NOISY, 2 DANGER, 3 error
farfield list [--json] [--all]
farfield silence <service> [--for 1h|--until-restart] [--lan] [--force]
farfield release <service> | --all
farfield trust <service> | --revoke <service>
farfield rules
farfield doctor [--json]         # capabilities, helper, paths, limitations, P1 self-check
farfield ai [--json]
farfield ai report [--since 24h] [--json]
farfield airlock <runtime> [--always] | --off <runtime>
farfield history [--since 7d] [--json]   # needs history = true
```

`<service>` is an exact service id (`mac:com.spotify.client`) or a unique,
case-insensitive name prefix.

`status --short` reads the status file a running farfield keeps up to date, and
otherwise takes one quick sample (≈ 20 ms on an M4). For a prompt segment, see
`contrib/oh-my-posh/farfield.omp.json`.

## Keys

`1`/`i` inference watch · `2` services · `3` rules · `0`/`⏎` context ·
`esc` back · `tab` cycles · `↑↓`/`jk` · `PgUp`/`PgDn` · `g`/`G` ·
`s` silence · `u` release · `t` trust · `b` block a destination (from a flow) ·
`c` copy identity (OSC 52) · `a` acknowledge DANGER · `f` filter · `o` sort ·
`/` search · `r` reasons · `R` silence receipt · `A` airlock · `p` pause ·
`m` logo motion · `?` help · `q` quit.
The mouse works too: click to focus or select, double-click to open, and use
the wheel to scroll.

## Files

| Path | Content |
|---|---|
| `~/.config/farfield/config.toml` | preferences (all optional) |
| `~/.config/farfield/trust.toml` | trusted identities |
| `~/.config/farfield/rules.toml` | silence and destination rules |
| `~/.config/farfield/blocklists/*.txt` | your own blocklists, for D6 (none are shipped or downloaded) |
| `$TMPDIR/farfield/status.json` | the running instance's status, mode 0600 (removed on exit) |
| `~/.local/state/farfield/history/YYYY-MM-DD.jsonl` | **only with `history = true`** (off by default): hourly far-field totals per service and finished inference sessions, 30 days, mode 0600 |

All of these are plain text you can read and edit.

### History

History is off by default (P4). With `history = true` in `config.toml`, the
TUI keeps hourly far-field totals per service and every finished inference
session for 30 days. `farfield history` lists the totals, `farfield ai report`
works without a running farfield, and the service detail shows a 24-hour
sparkline. Only the TUI records; `status`, `list` and the other commands
never write history.

## What farfield cannot see

- traffic from other devices on the network
- traffic inside a VPN or proxy process (the VPN client is shown as the talker)
- kernel-originated traffic (some NFS, IPsec, kernel-level WireGuard)
- short-lived flows between samples, unless an event-based backend is active

## Privacy

- **No network connections.** CI fails if a networking, TLS, DNS, or telemetry
  crate enters the dependency tree (`deny.toml`). It also fails if the source
  calls a resolver or opens an outbound socket, or if the binary imports
  resolver symbols (`scripts/privacy-check.sh`). `farfield doctor` checks its
  own sockets at run time.
- **No reverse DNS.** Addresses are labelled from an offline table. On Linux
  with farfieldd, hostnames come from the answers systemd-resolved already
  gave, never from a query.
- **Metadata only.** Byte counts and endpoints, never contents.
- **Minimal state.** Sessions and history live in memory. Only your
  preferences, trust and rules are written to disk.

## Status

| Milestone | State |
|---|---|
| M0 skeleton, CI, privacy checks, spike (`docs/spike-m0.md`) | done, except the signed Network Extension test build (needs the Developer ID) |
| M1 watch: collectors, grouping, identity, labels, rules, TUI, CLI, inference watch | done |
| M2 Farfield Shield (macOS): app, filter extension, bridge, rules sync, `release --all` fallback, uninstall cleanup | code done and tested (`swift test`); signed and notarised build (`scripts/shield-macos.sh`) installs and runs, and `farfield doctor` sees it with every cap. The integration checklist in [docs/shield.md](docs/shield.md) is still open |
| M3 farfieldd (Linux): root helper, group-gated socket, full attribution, systemd unit | done. Tested end to end in CI on Ubuntu (`scripts/farfieldd-integration.sh`) |
| M4 polish: history and 24 h sparklines, packaging and the release workflow | in progress. Done: history; on Linux with farfieldd, passive DNS and eBPF capture (UDP/QUIC bytes, short flows, event-based verdicts); `.deb`/`.rpm`/Homebrew packaging; releases (v0.1.0) with a Homebrew tap; copy review; the website page at [nearfield-hq.de/farfield](https://nearfield-hq.de/farfield) (its source is in the website repo; `site/farfield/` is the original draft) |

Differences from the spec (draft v0.2):

- History is a folder of daily JSON-lines files, not a `history.db`, so it
  stays readable with any text tool (P4). Without `history = true`, inference
  sessions live only in the running farfield's memory, and `ai report` needs
  it running.
- `farfield history` is an addition: the spec keeps history but names no
  command to read it.
- The status file is how `status --short` meets its 50 ms budget while the TUI
  runs.
- Copy review (§18): two §13.5 lines said what was not seen as fact. They
  now say what was seen: "0 B seen reaching the far field" and "Nothing
  untrusted seen reaching the far field". On Linux, the sampling footnote
  no longer points to Shield, which is macOS only.
- The "helper missing" line (§13.5) no longer sends you to `farfield doctor`,
  which reports the Shield but cannot install it. It says the Shield is not
  running, and to open it or build it (the release packages don't include it
  yet). When a Shield answers but refuses, farfield shows its reason instead.

## Licence

MIT OR Apache-2.0, at your option.
