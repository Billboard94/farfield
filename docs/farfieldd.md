# farfieldd

farfieldd is farfield's Linux helper (§10.3). On its own, farfield on Linux
attributes only your own processes, because other users' `/proc/<pid>/fd`
tables are closed to you. farfieldd runs as root and serves the full picture:
every socket with its process, unit and code fingerprint, for watch and
inference watch.

**It silences in eBPF mode.** With the `farfieldd-ebpf.conf` drop-in,
farfieldd enforces `s` (silence), `b` (block a destination) and airlock for
every member of the `farfield` group (see [Silencing](#silencing)). Without
it, farfieldd only watches and refuses every rule operation, saying what is
missing.

## Install

```sh
cargo build --release
sudo install -m 0755 target/release/farfieldd /usr/bin/farfieldd
sudo install -m 0644 contrib/systemd/farfieldd.service /etc/systemd/system/
sudo install -m 0644 contrib/systemd/farfield.sysusers /usr/lib/sysusers.d/farfield.conf
sudo systemd-sysusers
sudo usermod -aG farfield "$USER"      # then log out and in again
sudo systemctl enable --now farfieldd
farfield doctor                         # mode: watch+farfieldd
```

## Who can see what

- The socket is `/run/farfield/farfieldd.sock`, mode `0660`, group
  `farfield`. Only root and members of that group can connect. farfieldd
  checks the peer's credentials (`SO_PEERCRED`, and the groups of the peer
  process itself) again on every connection (SEC-2).
- A member sees what `farfield` shows: every user's processes that hold
  sockets, their remote addresses, executable paths and code hashes, and the
  hostnames of those remote addresses (below). Add only people who may see
  that.
- **Passive hostnames.** Where systemd-resolved (252 or newer) runs,
  farfieldd subscribes to its monitor interface
  (`/run/systemd/resolve/io.systemd.Resolve.Monitor`, root only) and keeps
  the names in the answers the resolver already gave, at most 8192, in
  memory. It never sends a query (P2). A snapshot carries names only for the
  remote addresses in that snapshot, so members learn the names of
  connections they can see, not every name anyone on the machine looked up.
  A hostname is a hint: the latest name the resolver returned for that
  address. Many names share an address, and whoever controls a domain can
  point it at any address. Rules, blocklists and blocks match addresses
  only.
  Without systemd-resolved, `farfield doctor` shows "passive hostnames" as
  unavailable and the journal says why.
- **eBPF (optional): UDP and QUIC bytes, and short flows.** Without it,
  UDP rows show flows without rates (Linux keeps no per-socket UDP byte
  counters), and a connection that opens and closes between two samples
  is missed, so inference verdicts carry a `*`. The drop-in
  `farfieldd-ebpf.conf` (in `/usr/share/doc/farfield/` from the packages,
  `contrib/systemd/` in the source) adds `--ebpf`. farfieldd then attaches
  small eBPF programs to the root cgroup, as BPF links that go away when
  farfieldd stops, even if it crashes:
  - cgroup-skb counters add each packet's length to a counter per socket;
  - `connect` (IPv4, IPv6) and UDP `sendmsg` hooks record, per socket and
    destination, who (pid, uid, command name, cgroup), where to, and when;
    a sock_ops hook records TCP connections a local server accepts, owned
    by the process listening on that port.

  Each sample reads the records, before the socket tables, and consumes
  them, so the record map only ever holds about one interval's new flows.
  A socket in the records but not in the tables closed in between: it is
  reported once, one row per destination, with its bytes and owner, even
  if the process has already exited. If its pid now names another
  process, the flow gets a stand-in owner built from the record instead.
  An open unconnected UDP socket, which the tables show without a peer,
  is shown with the destinations it sent to (up to 64).

  Bytes aren't split by peer. They go to the socket's first destination
  with a public address (else its first), which only moves once, from a
  near destination to the first public one. So far traffic always counts
  as far, though with several far destinations it may be labelled with
  the wrong one. The programs count their inserts; if records were lost
  because too many flows started at once, that sample says so and its
  verdicts get their `*` back. Datagrams a UDP server only *receives*
  aren't recorded: remote senders could otherwise fill the map.

  The programs read packet lengths, socket cookies and the addresses of
  the call, never a byte of a packet (P3). Unit tests pin the context
  fields and helpers each one may use. They allow every packet and call
  unless a rule says otherwise (below). Counts are IP packet sizes since
  attachment. With it, Linux
  capture is event-based and verdicts need no `*`. Some kernels refuse
  command names in these hooks; farfieldd logs that at start, and an
  exited owner is then shown by pid and cgroup. Needs Linux 5.7 or newer,
  cgroup v2, and CAP_BPF plus CAP_NET_ADMIN, which only the drop-in
  grants.
- farfieldd keeps no history. It keeps the rule set (below), and logs rule
  changes, refusals and errors to the journal.

## Silencing

In eBPF mode the same programs also enforce rules (§10.3). Nothing else is
involved: no nftables or iptables rules, and no process is moved to another
cgroup.

- **What is refused.** For a silenced service, `connect` and UDP `sendmsg`
  to a far-field address fail with `EPERM`, and packets between its sockets
  and far-field peers are dropped, which cuts flows that were already open.
  A silence with "LAN too" also refuses near-field addresses. Loopback is
  never refused. A blocked destination (`b`) is refused for every process.
  Airlock refuses the far field for the runtime and every process it
  starts. A process with a rule can't create inet sockets other than TCP
  and UDP (raw, ICMP "ping", SCTP, MPTCP), near field included, because
  the packet programs can't tell their peer.
- **How a service is matched.** farfieldd groups processes as farfield
  does (§5.1). The guard holds:
  - the process ids of every process whose service has a rule;
  - the cgroup ids of silenced units, user scopes, Flatpak and Snap apps
    (`app-gnome-firefox-1234.scope` counts as `firefox`);
  - the socket cookies of their open sockets.

  It follows new processes through the proc connector (fork and exec) and
  new cgroups through inotify on `/sys/fs/cgroup`. It also reads `/proc`
  and cgroupfs again every second while a rule exists, and in full every
  10 s.

  Leaving doesn't escape. A process that moves out of a silenced
  service's cgroup keeps the rule. So does one that execs, if the rule is
  on a unit, scope or sandboxed app. A rule on a program's path follows
  that program, as on macOS: what it execs is grouped again. farfieldd
  also remembers which services a process and its ancestors had. Airlock
  and the check on who may change rules use that, so a double fork
  doesn't shake them off. The memory is bounded. Past 16 services, it
  keeps the rest as hashes, which are still checked against every rule,
  including rules added later. Past a few hundred it matches every rule
  (it fails closed), and the process may no longer loosen rules.
- **Open connections.** A silence takes effect at once. farfieldd then
  closes the silenced sockets with `SOCK_DESTROY`, as `ss -K` does, so
  programs notice at once instead of timing out. Kernels built without
  `CONFIG_INET_DIAG_DESTROY` can't do that: the flows are still cut, but
  programs notice only when they time out. The `collector` line of
  `farfield doctor` says so.
- **Blocked attempts.** Each refused call is recorded (process, destination,
  protocol) and reported in the next snapshot. That gives the
  "attempts blocked" count, the BLOCKED verdict and airlock's evidence.
  Dropped packets of an already open flow are not counted.
- **Known gaps.**
  - A new process or cgroup is tagged once its event has been read, which
    takes well under a second. Until then, a new process of a silenced
    service that isn't in its unit's cgroup can open a flow. It is cut
    once the process is tagged. If events are lost, farfieldd reads
    everything again and logs it.
  - A connection that a silenced program accepts can carry data until the
    next sync, within a second. This applies to programs matched by path;
    units are matched by cgroup where the kernel allows it.
  - Datagrams that arrive at a silenced service's unconnected UDP socket
    are still delivered.
  - A raw or ICMP socket opened before the silence keeps working until it
    is closed.
- **Not a sandbox.** Silencing stops ordinary programs, including ones that
  leave their cgroup, exec or double-fork. It doesn't stop root: a root
  process with `CAP_NET_RAW` can send through packet sockets, and one with
  `CAP_BPF` or `CAP_SYS_ADMIN` can detach the programs. On macOS the Shield
  decides on every flow and is harder to get around. The platforms match on
  what silencing means, not on how strictly it is enforced.
- **Rules.** The rule set lives in `/var/lib/farfield/rules.json` (the
  Shield's format). farfieldd applies it before serving its first client,
  and exits rather than serve without it. Rules for "until restart" end at
  reboot. Every change is logged with the member's uid. Rules apply to the
  whole machine: any member can silence any service, including other
  users' services.
- **Who may change rules.** A request from a silenced or airlocked service,
  or from a process one of them started (even after a double fork, an exec
  or a cgroup move), can't change rules. If farfieldd
  can't tell which process is asking, it may tighten rules but not loosen
  them.
- **When farfieldd stops.** The programs are BPF links that aren't pinned,
  so if farfieldd stops or crashes, the kernel detaches them and traffic
  flows normally. Nothing is left behind. While it is down, nothing is
  silenced, and farfield says so. systemd restarts farfieldd within
  seconds, and it applies its rules again.

## Protocol

The §10.2 protocol:

| Op | Reply |
|---|---|
| `hello` | `{"v":1,"caps":["attribution", …],"version":"…"}`, with `silence`, `block_dest` and `airlock` in eBPF mode |
| `snapshot` | the whole sample: `sockets`, `processes`, `process_count`, `blocked`, plus `capabilities` and `collector` |
| `rules` | the rule set farfieldd enforces |
| `silence`, `release`, `release_all`, `block_dest`, `unblock_dest`, `airlock`, `zones` | an ack once the kernel enforces the change. Without eBPF mode, a refusal that says what is missing (`zones` is acknowledged) |

Requests are limited to 64 KiB, and replies to 64 MiB. Samples are shared
between clients for 0.9 s and only taken while someone asks.

## Hardening

The unit (`contrib/systemd/farfieldd.service`) runs farfieldd as root with
only `CAP_SYS_PTRACE` (reading other users' fd tables and `/proc/<pid>/exe`)
and `CAP_DAC_READ_SEARCH`. It also sets:

- `RestrictAddressFamilies=AF_UNIX AF_NETLINK` and `IPAddressDeny=any`, so it
  can't open a network connection at all (P1);
- `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`,
  `NoNewPrivileges`, `MemoryDenyWriteExecute`, and a `@system-service`
  syscall filter.

Executables are hashed through `/proc/<pid>/exe`, so binaries in a private
`/tmp`, in containers or already deleted are still fingerprinted. Hashes
are cached by inode, never by path.

## Limits

- Without eBPF mode, UDP rows show flows without rates (Linux keeps no
  per-socket UDP byte counters, §6.2), and nothing can be silenced.
- AI runtimes come from the shipped catalogue and `/etc/farfield/ai_runtimes.toml`.
  A user's own `~/.config/farfield/ai_runtimes.toml` isn't read by the helper.
- If farfieldd stops, farfield carries on with your own processes and says
  so in its warnings, then reconnects by itself.

## Tests

`scripts/farfieldd-integration.sh` runs in CI on Ubuntu. It starts the root
helper and checks the socket's mode and group, that a non-member is refused,
that a member gets full attribution, that rules are refused, that farfieldd
holds no inet socket, and that the unit file verifies. In eBPF mode it also
silences: a far-field address on `lo` stands in for the internet, and it
checks that connections of a silenced program and of a silenced unit are
refused while loopback still works, that the attempts reach the snapshot,
that release restores them, and that killing farfieldd leaves nothing
enforced.

The guard programs are hand-assembled. Unit tests run them in a small BPF
interpreter (`src/collector/ebpf/tests.rs`) and compare every decision with
a reference function. The destination table is property-tested against
farfield's own zone classification. The kernel's verifier sees them only in
CI.
