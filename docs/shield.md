# Farfield Shield

Farfield Shield lets farfield silence services, block destinations and
airlock local AI runtimes on macOS (§10.4). It has three parts, all in
`shield/`:

| Part | Runs as | Does |
|---|---|---|
| **Farfield Shield.app** (`App/`) | you, when opened | Installs and switches on the filter and the bridge. Has an Uninstall button. Makes no rules. |
| **Filter** (`Filter/`), a Network Extension system extension | root | Sees every TCP and UDP flow as it opens, and allows or drops it then. Drops far-field flows from silenced, airlocked or blocked services and counts them as attempts. Gets byte *counts* from the system, never sees content. |
| **Bridge** (`Sources/farfield-shield-bridge`), a LaunchAgent | you | Serves the §10.2 socket at `~/Library/Application Support/farfield/shield.sock` (mode 0600) and relays to the filter over XPC. |

`ShieldCore` (`Sources/ShieldCore`) holds everything that can be tested
without a signed extension: the protocol parser, service identity, zones,
rules and their persistence, and the event log. Its tests mirror the Rust
engine's, and both sides test against `Tests/ShieldCoreTests/Golden/events.jsonl`,
so the wire format can't drift.

## Security

- Only your own user can connect to the socket (`getpeereid`). Only the
  console user can change rules; anyone else gets read-only answers.
- **Loosening needs you.** Releasing a silence, lifting an airlock,
  unblocking a destination or widening the near field makes the bridge ask
  you in a system prompt naming the program that asks. "Don't Allow" is the
  default, and other programs can't click the prompt without Accessibility
  access. An approval lasts for that program's connection, so a farfield
  session asks at most once. Silencing, blocking and airlocking never ask.
- The bridge passes the connecting process's audit token to the filter. A
  process that is silenced or airlocked, or was started by one, can't change
  rules even with approval. A caller the filter can't identify (exited, or
  replaced by `exec` since it connected) may only tighten rules.
- The filter re-parses and validates every request itself (SEC-3). The bridge
  is not trusted.
- The filter accepts XPC only from code signed by the same Team ID with the
  bridge's identifier. Without a Team ID in its Info.plist it accepts nobody.
- Identities come from the running code (`SecCode` from the flow's audit
  token), cached per pid *and* pid version, so a reused pid cannot inherit a
  silence or a trust decision.
- A bundle id is used only when the bundle's own signature binds it and the
  same signer (Team ID, or Apple) signed the running code. An Info.plist edited
  after signing, or an id copied into someone else's bundle, is ignored, and
  the signing identifier is used instead. farfield's engine applies the same
  rule, so both name every service the same way.
- Every doubt resolves towards the rules. Blocked destinations are checked
  before identity. A flow with an unknown remote counts as far field. A
  process that can't be identified is dropped while any silence or airlock is
  in force.
- Rule changes are logged to the unified log
  (`log show --predicate 'subsystem == "com.nearfield.farfield.shield"'`).
- No network connections, no DNS (P1, P2). Hostnames in flow endpoints are
  ignored, never resolved.

## Rules

The filter keeps its rules in
`/Library/Application Support/Farfield Shield/rules.json` (root, 0600).
`rules.toml` in farfield's config stays the source of truth: farfield
re-applies any rule the Shield is missing whenever it connects.

- "Until restart" silences carry the boot session id and are dropped after a
  reboot.
- `farfield release --all` works with the app closed. If the bridge is gone,
  farfield deletes the rules file through the standard administrator prompt;
  the filter notices within a second and stops enforcing.
- Uninstalling (the app's Uninstall button, or deleting the app) removes the
  filter configuration, and the filter deletes its rules file. A reinstall
  starts clean.

## Switching on, and what it costs

Switching the filter on or off makes macOS reinstall its network policies,
which resets open connections for a moment: a FaceTime call in progress
drops. The app says so. "Turn on" changes only what is off: it leaves a
filter that is already on (and an extension of the same version) alone, and
only registers the bridge.

The filter judges a flow once, when it opens, and never touches its data. So a
connection that is already open when you silence its service, airlock it or
block its destination **runs until it closes**; restart the app to end it
sooner. (Up to 0.1.4 the filter kept every far-field flow under data filtering
to be able to cut it. The kernel then holds each packet until the filter
answers. It is the likely cause of FaceTime calls losing their outgoing audio
and video while the Shield was on.)

With no rule that could match, a new flow is allowed at once and its owner is
looked up afterwards. While a silence or airlock is in force, each new
far-field flow waits in `handleNewFlow` for its verdict.
The first flow of a process the filter hasn't seen yet pays for the code
signature checks of the process and its parent chain; later ones hit the
cache (5 minutes per process). The filter logs where its time goes, as
durations only (no endpoints):

```sh
/usr/bin/log stream --predicate 'subsystem == "com.nearfield.farfield.shield" AND category == "timing"'
```

- Every 10 s while flows arrive: `verdict`, `identity` (cache misses) and
  `ancestors` (parent-chain walk), each with count, p50, p95 and max, plus identity cache hits and misses.
- At once, any verdict that took 20 ms or more, with the service it was for.

The `verdict` interval is also an `os_signpost`, for Instruments. In zsh,
`log` is a shell builtin: call `/usr/bin/log`.

## Build

```sh
cd shield
swift test                      # ShieldCore tests, no signing needed
xcodegen generate               # FarfieldShield.xcodeproj from project.yml
xcodebuild -project FarfieldShield.xcodeproj -scheme FarfieldShield \
  -configuration Release CODE_SIGNING_ALLOWED=NO build
```

The unsigned build checks that everything compiles and the bundle is laid out
right. It cannot be installed.

## Signed build

System extensions only load when signed, notarised and installed in
`/Applications`. `project.yml` signs with team `2363CD2MP7` and two
Developer ID provisioning profiles, made in the developer portal for App IDs
with the **Network Extensions** capability (and **System Extension** for the
app); no request to Apple is needed:

| Target | App ID | Profile |
|---|---|---|
| app | `com.nearfield.farfield.shield` | Farfield Shield DevID |
| filter | `com.nearfield.farfield.shield.filter` | Farfield Shield Filter DevID |

The team also names the XPC Mach service
(`<TEAM>.com.nearfield.farfield.shield.filter`) and the code-signing
requirement the filter checks the bridge against. The bridge needs no profile.

```sh
APPLE_ID=<your Apple ID> scripts/shield-macos.sh
```

builds, checks the signatures, notarises, staples, and writes
`shield/build/FarfieldShield-<version>.zip`. Without the Shield, farfield
stays in watch-only mode, which `farfield doctor` reports.

Releases run it from `scripts/release-macos.sh` and attach the zip to the
GitHub release, where `seal.yml` checks its signature, notarisation and
staple and puts it in `SHA256SUMS`. `MARKETING_VERSION` in `project.yml`
must match the release tag, and `CURRENT_PROJECT_VERSION` should go up with
it.

## Integration checklist (signed build, test Mac or VM)

Hosted CI can't run this, because system extensions need a person to
approve them (§14.5):

- [ ] Turn on: approve the extension and the login item; `farfield doctor`
      shows the Shield with caps silence, block_dest, airlock, events,
      delegation.
- [ ] S3: silence an updater; new connections are dropped and its attempts
      count in the TUI.
- [ ] Silencing a service mid-download: the open connection finishes, its next
      one is dropped, and the confirmation said so.
- [ ] FaceTime, Shield on with no rules, then with an unrelated service
      silenced: call for 5 minutes, hang up, call again at once. The other side
      sees and hears you throughout. After each call this prints 0 (thousands
      means outgoing media was stuck in this Mac):
      `/usr/bin/log show --last 10m --predicate 'process == "avconferenced" AND eventMessage CONTAINS "direct write failed"' | grep -c error_number`
- [ ] Delegated attribution: a Safari download through `nsurlsessiond` shows
      under Safari.
- [ ] S10: airlock a runtime; a far-field request from it and from a child
      `curl` is dropped; loopback callers still get answers.
- [ ] S7: quit the bridge (`launchctl bootout gui/$UID/com.nearfield.farfield.shield.bridge`),
      run `farfield release --all`, approve the prompt; every rule is gone.
- [ ] Reboot: "always" silences survive, "until restart" ones don't.
- [ ] Uninstall, then reinstall: no rules come back.
