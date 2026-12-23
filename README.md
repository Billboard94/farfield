<div align="center">

<img src="shield/Support/AppIcon.svg" alt="farfield logo: a geometric F fading from amber to steel blue" width="180">

# farfield: keep it near

**See which apps on your computer talk to the internet. Silence any of them with one key.**

farfield shows what reaches the far field: which services, how much, and where.<br />
It also watches your local AI models, and tells you whether anything left while they worked.

[![Latest release](https://img.shields.io/github/v/release/Billboard94/farfield?style=flat-square&color=FFB03A)](https://github.com/Billboard94/farfield/releases/latest)
[![MIT or Apache-2.0 license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-4C89AE?style=flat-square)](#license)

<a href="#get-started"><img alt="Get started" src="https://img.shields.io/badge/Get%20started-FFB03A?style=for-the-badge" height="40"></a> <a href="https://github.com/Billboard94/farfield/releases/latest"><img alt="Download" src="https://img.shields.io/badge/Download-161C24?style=for-the-badge&logo=github&logoColor=white" height="40"></a> <a href="https://nearfield-hq.de/farfield"><img alt="Website" src="https://img.shields.io/badge/Website-4C89AE?style=for-the-badge" height="40"></a>

<br />

<img src="docs/assets/readme/hero.png" alt="The farfield terminal UI. The field gauge reads NOISY, Ollama is inferring with a SILENT verdict, and Google Chrome is selected, with its traffic graph and the remote addresses it talks to." width="1000" />

<sub>farfield playing its built-in demo. Run <code>farfield --demo</code> to see it without touching your machine's data.</sub>

</div>

## What farfield does

farfield is one Rust binary: a full-screen terminal UI and a scriptable CLI. It
groups network traffic by the app or service behind it, says plainly how
worried to be, and always shows the rule that led to that answer.

farfield itself makes no network connections, and shows you its own row to
prove it.

## Get started

On macOS, with [Homebrew](https://brew.sh):

```sh
brew trust billboard94/tap            # Homebrew asks you to trust the tap first
brew install billboard94/tap/farfield
farfield
```

Watching needs no root and no setup. To silence services on macOS, also install
**Farfield Shield**, then open it once and approve its extension:

```sh
brew install --cask billboard94/tap/farfield-shield
```

<details>
<summary><b>Upgrade fails with "It seems the App source is not there"</b></summary>

<br />

`FarfieldShield.app` was removed without Homebrew, which still has the old
version on record. Clear the record and install again:

```sh
brew uninstall --cask --force farfield-shield
brew install --cask billboard94/tap/farfield-shield
```

Then open Farfield Shield and approve its extension again if macOS asks.

</details>

On Linux, download the `.deb`, `.rpm` or tarball for your machine from the
[releases page](https://github.com/Billboard94/farfield/releases/latest), then:

```sh
sudo apt install ./farfield_*.deb     # or: sudo dnf install ./farfield-*.rpm
```

To see every user's traffic, or to silence services, set up the
[farfieldd helper](docs/farfieldd.md). `farfield doctor` shows what is set up
and what is missing on either system.

<details>
<summary><b>Build from source</b></summary>

<br />

You need Rust 1.88 or newer:

```sh
git clone https://github.com/Billboard94/farfield
cd farfield
cargo build --release
./target/release/farfield
```

</details>

## What it looks like

### Something in `/tmp` is calling out

<img src="docs/assets/readme/danger.png" alt="The field gauge reads DANGER. A service called node, running from a temporary folder, is selected, and farfield explains which rules fired." width="800" />

An unsigned binary starts from a temporary folder and reaches the internet.
The gauge turns to DANGER, the service moves to the top of the list, and
farfield names the rules that fired. Press `s` to silence it.

### Did my local model stay local?

<img src="docs/assets/readme/receipt.png" alt="A silence receipt for the demo's Ollama session, listing the model, how long it ran and how much traffic was seen leaving." width="800" />

When Ollama, LM Studio, llama.cpp, MLX or another
[known runtime](data/ai_runtimes.toml) works, farfield follows the runtime,
everything it spawns, and the app that called it. Press `R` for a **silence
receipt**.

## How to read it

### The field gauge

| | Level | Meaning |
|---|---|---|
| `•)` | **PRIVATE** | everything reaching the far field is something you approved |
| `•))` | **NOISY** | services you haven't approved are talking to the far field |
| `•)))` | **DANGER** | something is worth a look now: an unsigned binary in `/tmp` reaching out, a trusted app whose identity changed, an upload shaped like exfiltration |

Every level has a glyph and a word, so it reads without colour (`NO_COLOR` is
respected). Press `r` to see every rule that fired, and why.

### Inference verdicts

| Verdict | Meaning |
|---|---|
| `SILENT` | farfield saw 0 B from the runtime or its children reach the far field |
| `CHATTER` | some far-field traffic, below the sending threshold |
| `SENDING` | 64 KB or more went to the far field while it was inferring |
| `BLOCKED` | it tried, and silence stopped it |
| `SHARED` | the model runs inside a process that also does other things (a browser) |
| `REMOTE` | the runtime is configured to use a cloud model, or is hybrid by design |

A verdict describes what was observed during specific sessions. It is not a
property of the software. A `*` means farfield was sampling once a second, so
it can have missed flows shorter than that.

## What works where

| | macOS 13+ | Linux |
|---|---|---|
| Watch your own services | yes, no root | yes, no root |
| Watch every user's services | yes, no root | with [farfieldd](docs/farfieldd.md) |
| Silence, block a destination, airlock an AI runtime | with [Farfield Shield](docs/shield.md) | with [farfieldd in eBPF mode](docs/farfieldd.md#silencing) |
| Catch flows shorter than a second | with Farfield Shield | with farfieldd in eBPF mode |

Silencing applies to new connections. On macOS, one that is already open runs
until it closes; restart the app to end it sooner.

farfield cannot see:

- traffic from other devices on the network
- traffic inside a VPN or proxy process (the VPN client is shown as the talker)
- kernel-originated traffic (some NFS, IPsec, kernel-level WireGuard)

## Also in the box

- **A command-line tool.** `farfield status` exits with 0 for PRIVATE, 1 for
  NOISY and 2 for DANGER, and most commands take `--json`. See the
  [CLI reference](docs/reference.md#cli).
- **A prompt segment.** Show the field level in your shell with the
  [Oh My Posh example](contrib/oh-my-posh/farfield.omp.json).
- **History, if you want it.** Off by default. Turn it on to keep hourly totals
  for 30 days, as plain text on your disk. See [history](docs/reference.md#history).

## Privacy

- **No network connections.** CI fails if a networking, TLS, DNS or telemetry
  crate enters the dependency tree, if the source opens an outbound socket, or
  if the binary imports resolver symbols. `farfield doctor` checks its own
  sockets at run time.
- **No reverse DNS.** Addresses are labelled from an offline table. On Linux
  with farfieldd, hostnames come from the answers systemd-resolved already
  gave, never from a query.
- **Metadata only.** Byte counts and endpoints, never contents.
- **Minimal state.** Sessions live in memory. Only your preferences, trust and
  rules are written to disk, unless you turn on history.

## Documentation

- [Reference](docs/reference.md): commands, keys, files, history and organisation labels.
- [Farfield Shield](docs/shield.md): silencing on macOS, how it works and what it costs.
- [farfieldd](docs/farfieldd.md): full attribution, eBPF capture and silencing on Linux.
- [Releasing](docs/releasing.md): how a release is built, checked and signed.
- [Security audit](AUDIT-VERIFICATION.md): what was reviewed, and what was found.

## Contributing

[Open an issue](https://github.com/Billboard94/farfield/issues) to report a bug
or suggest a feature, or [send a pull request](https://github.com/Billboard94/farfield/pulls).
`cargo test` runs the test suite, and `scripts/privacy-check.sh` checks that
farfield still can't reach the network.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
