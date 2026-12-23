# Reference

Commands, keys, files and history. Start with the [README](../README.md) if
you are new here.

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
[`contrib/oh-my-posh/farfield.omp.json`](../contrib/oh-my-posh/farfield.omp.json).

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

History is off by default. With `history = true` in `config.toml`, the
TUI keeps hourly far-field totals per service and every finished inference
session for 30 days. `farfield history` lists the totals, `farfield ai report`
works without a running farfield, and the service detail shows a 24-hour
sparkline. Only the TUI records; `status`, `list` and the other commands
never write history.

## Organisation labels (optional)

To show "Google" instead of `142.250.185.78`, build an offline ASN table from
the public-domain [iptoasn](https://iptoasn.com) dump. farfield never
downloads it itself:

```sh
cargo run -p xtask --release -- asn ip2asn-combined.tsv ~/.local/share/farfield/asn.bin
```
