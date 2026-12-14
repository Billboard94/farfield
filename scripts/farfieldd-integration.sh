#!/usr/bin/env bash
# farfieldd end to end on a Linux machine with sudo (CI's Ubuntu runner, or a
# test VM): root helper, group-gated socket, full attribution for a member,
# refusal for everyone else, and the systemd unit's syntax.
set -euo pipefail

bin=${1:-target/release}
dir=$(mktemp -d)
sock="$dir/run/farfieldd.sock"
log="$dir/farfieldd.log"
cleanup() {
  sudo pkill -f "farfieldd --socket $sock" 2>/dev/null || true
  if [ -f /run/systemd/system/farfieldd.service ]; then
    sudo systemctl stop farfieldd 2>/dev/null || true
    sudo rm -rf /run/systemd/system/farfieldd.service /run/systemd/system/farfieldd.service.d
    sudo systemctl daemon-reload || true
  fi
  sudo rm -rf "$dir"
}
trap cleanup EXIT

getent group farfield >/dev/null || sudo groupadd --system farfield
sudo install -d -m 0755 "$dir/run"
sudo "$bin/farfieldd" --socket "$sock" --group farfield >"$log" 2>&1 &
for _ in $(seq 50); do [ -S "$sock" ] && break; sleep 0.1; done
[ -S "$sock" ] || { cat "$log"; echo "farfieldd did not start"; exit 1; }

mode=$(stat -c '%a %U %G' "$sock")
[ "$mode" = "660 root farfield" ] || { echo "socket is $mode, want 660 root farfield"; exit 1; }

# Not a member: the kernel refuses the connection (socket mode).
out=$(FARFIELDD_SOCKET="$sock" "$bin/farfield" doctor --json)
echo "$out" | python3 -c 'import json,sys; h=json.load(sys.stdin)["helper"]; assert not h["running"], h; print("non-member: refused")'

# A member: full attribution, root's processes included.
sudo usermod -aG farfield "$USER"
sg farfield -c "FARFIELDD_SOCKET='$sock' '$bin/farfield' doctor --json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["helper"]["running"], d["helper"]
assert "attribution" in d["helper"]["caps"], d["helper"]
assert d["capabilities"]["all_users"], d["capabilities"]
assert d["collector"].startswith("farfieldd"), d["collector"]
assert d["self_check"]["far"] == 0, d["self_check"]
print("member: attribution from", d["collector"])'

# Rules are refused: Linux is watch-only.
if sg farfield -c "FARFIELDD_SOCKET='$sock' '$bin/farfield' silence unit:example.service -y" 2>"$dir/err"; then
  echo "silence should fail on Linux"; exit 1
fi
grep -q "watches only" "$dir/err" || { cat "$dir/err"; exit 1; }
echo "silence: refused (watch-only)"

# The daemon never opened an inet socket (P1).
pid=$(pgrep -f "farfieldd --socket $sock" | head -1)
if sudo ls -l "/proc/$pid/fd" | grep -q socket; then
  inodes=$(sudo ls -l "/proc/$pid/fd" | sed -n 's/.*socket:\[\([0-9]*\)\].*/\1/p')
  for i in $inodes; do
    if grep -qs " $i " /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; then
      echo "farfieldd holds an inet socket ($i)"; exit 1
    fi
  done
fi
echo "P1: no inet sockets"

if command -v systemd-analyze >/dev/null; then
  tmpunit="$dir/farfieldd.service"
  sed "s|/usr/bin/farfieldd|$(realpath "$bin/farfieldd")|" contrib/systemd/farfieldd.service >"$tmpunit"
  systemd-analyze verify "$tmpunit"
  echo "unit: verified"
fi

# Passive hostnames (§6.4), where systemd-resolved runs: farfieldd hears
# the answer to a lookup this script makes (the runner's own query: farfield
# and farfieldd never look anything up) and names the held connection, and
# only that one.
if systemctl is-active --quiet systemd-resolved; then
  sudo timeout 10 resolvectl monitor --json=short >"$dir/monitor.jsonl" 2>&1 &
  mon=$!
  sleep 1
  python3 - "$dir/held" <<'PY' &
import socket, sys, time
s = socket.create_connection(("example.com", 443), timeout=10)
open(sys.argv[1], "w").write(s.getpeername()[0])
time.sleep(8)
PY
  held=$!
  for _ in $(seq 50); do [ -s "$dir/held" ] && break; sleep 0.1; done
  ip=$(cat "$dir/held")
  sleep 1.5 # past farfieldd's sample cache
  sg farfield -c "python3 - '$sock' '$ip'" <<'PY'
import json, socket, sys
sock, ip = sys.argv[1], sys.argv[2]
c = socket.socket(socket.AF_UNIX); c.connect(sock); c.settimeout(10)
c.sendall(b'{"v":1,"op":"snapshot"}\n')
f = c.makefile("rb")
d = json.loads(f.readline())
assert d["capabilities"]["passive_dns"], d["capabilities"]
names = {h[0]: h[1] for h in d["hostnames"]}
assert names.get(ip) == "example.com", (ip, names)
remotes = {s["remote"].rsplit(":", 1)[0].strip("[]") for s in d["sockets"] if s.get("remote")}
assert set(names) <= remotes, ("names beyond this snapshot's remotes", set(names) - remotes)
print(f"passive DNS: {ip} = example.com ({len(names)} names, all for current remotes)")
PY
  wait "$held" || true
  wait "$mon" || true
  echo "--- resolvectl monitor --json=short, for the parser's fixtures ($(resolvectl --version | head -1)):"
  head -c 2000 "$dir/monitor.jsonl" || true
  echo
  echo "--- end"
else
  echo "passive DNS: skipped (no systemd-resolved)"
fi

# The packaged unit itself, with the eBPF drop-in, under systemd: the
# sandbox must still allow sock_diag (modules), the resolver monitor, the
# eBPF programs and the group-gated socket.
if [ -d /run/systemd/system ]; then
  sudo pkill -f "farfieldd --socket $sock" || true
  real=$(realpath "$bin/farfieldd")
  sudo install -d /run/systemd/system/farfieldd.service.d
  sed "s|/usr/bin/farfieldd|$real|" contrib/systemd/farfieldd.service | sudo tee /run/systemd/system/farfieldd.service >/dev/null
  sed "s|/usr/bin/farfieldd|$real|" contrib/systemd/farfieldd-ebpf.conf | sudo tee /run/systemd/system/farfieldd.service.d/ebpf.conf >/dev/null
  sudo systemctl daemon-reload
  sudo systemctl start farfieldd
  usock=/run/farfield/farfieldd.sock
  for _ in $(seq 50); do [ -S "$usock" ] && break; sleep 0.1; done
  sudo journalctl -u farfieldd --no-pager -o cat | tail -5
  [ -S "$usock" ] || { echo "the unit did not start"; exit 1; }

  # A member's view: one snapshot, as JSON, into a file.
  cat >"$dir/snap.py" <<'PY'
import json, socket, sys
c = socket.socket(socket.AF_UNIX); c.connect(sys.argv[1]); c.settimeout(10)
c.sendall(b'{"v":1,"op":"snapshot"}\n')
open(sys.argv[2], "w").write(c.makefile("rb").readline().decode())
PY
  snap() { sleep 1.2; sg farfield -c "python3 '$dir/snap.py' '$usock' '$1'"; }

  # UDP bytes: 64 datagrams of 1000 B to the discard port on loopback.
  # Unconnected: on a connected socket the discard port's ICMP "port
  # unreachable" fails every other send() before it transmits.
  python3 - "$dir/udp" <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
for _ in range(64):
    s.sendto(b"x" * 1000, ("127.0.0.1", 9))
s.sendto(b"z", ("127.0.0.1", 13))
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
time.sleep(6)
PY
  sender=$!
  for _ in $(seq 50); do [ -s "$dir/udp" ] && break; sleep 0.1; done
  snap "$dir/s1.json"
  python3 - "$dir/s1.json" "$(cat "$dir/udp")" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); port = sys.argv[2]
caps = d["capabilities"]
for k in ("all_users", "tcp_bytes", "udp_bytes", "short_flows", "passive_dns"):
    assert caps[k], (k, caps, d.get("collector"), d.get("warnings"))
assert d.get("every_flow"), ("every_flow", d.get("warnings"))
mine = sorted((s for s in d["sockets"] if s["local"].endswith(":" + port) and s["proto"] in ("udp", "quic")), key=lambda s: s["remote"])
# An open unconnected socket shows the peers it sent to: its bytes on the
# first (the carrier), the others as flows of their own.
assert [s["remote"] for s in mine] == ["127.0.0.1:13", "127.0.0.1:9"], mine
# 64 datagrams of 1000 B payload, and one of 1 B, + 8 B UDP + 20 B IPv4.
assert mine[1]["bytes_out"] == 64 * 1028 + 29 and mine[0]["bytes_out"] == 0, mine
print(f"unit: {d['collector']}; UDP socket :{port} sent exactly {mine[1]['bytes_out']} B, to 2 peers")
PY
  wait "$sender" || true

  # Short flows: between two samples, a process connects, sends 5000 B,
  # closes and exits; the listener's side of that connection closes too
  # (an accepted, inbound flow); and a process sends unconnected UDP to two
  # peers and exits. Each must appear once, with its owner.
  python3 - "$dir/lport" "$dir/done" <<'PY' &
import os, socket, sys, time
l = socket.socket(); l.bind(("127.0.0.1", 0)); l.listen(1)
open(sys.argv[1], "w").write(str(l.getsockname()[1]))
c, _ = l.accept()
while c.recv(65536): pass
c.close()
# Stay alive (the listener owns the accepted flow) until the samples are in.
for _ in range(200):
    if os.path.exists(sys.argv[2]): break
    time.sleep(0.1)
PY
  listener=$!
  for _ in $(seq 50); do [ -s "$dir/lport" ] && break; sleep 0.1; done
  lport=$(cat "$dir/lport")
  snap "$dir/s2.json"   # a sample before the flows
  python3 -c "import socket; s = socket.create_connection(('127.0.0.1', $lport)); s.sendall(b'y' * 5000); s.close()" &
  short=$!
  python3 -c "
import socket
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.sendto(b'a' * 3000, ('127.0.0.1', 9))
u.sendto(b'b' * 500, ('127.0.0.1', 10))
u.close()" &
  udpshort=$!
  wait "$short"
  wait "$udpshort"
  sleep 0.3
  snap "$dir/s3.json"
  snap "$dir/s4.json"
  touch "$dir/done"
  wait "$listener" || true
  sudo journalctl -u farfieldd --no-pager -o cat | grep "eBPF" || true
  sudo journalctl -u farfieldd --no-pager -o cat | grep -q "without command names" && touch "$dir/nocomm"
  python3 - "$dir/s2.json" "$dir/s3.json" "$dir/s4.json" "$lport" "$short" "$listener" "$udpshort" "$dir/nocomm" <<'PY'
import json, os, sys
before, after, later = (json.load(open(p)) for p in sys.argv[1:4])
# Kernels that refuse bpf_get_current_comm in connect hooks: an exited
# owner is named by its pid.
comm = not os.path.exists(sys.argv[8])
def exited_name(n, p): return n.startswith("python") if comm else n == f"pid {p}"
lport = sys.argv[4]; pid, lpid, upid = (int(x) for x in sys.argv[5:8])
def name(d, p): return next((x["name"] for x in d["processes"] if x["pid"] == p), None)

def outbound(d): return [s for s in d["sockets"] if (s.get("remote") or "").endswith(":" + lport) and s["pid"] == pid]
assert not outbound(before), outbound(before)
got = outbound(after)
assert len(got) == 1, got
f = got[0]
assert f["state_text"] == "closed" and f["proto"] == "tcp", f
assert f["bytes_out"] >= 5000, f
assert exited_name(name(after, pid) or "", pid), (name(after, pid), pid)
assert not outbound(later), ("reported twice", outbound(later))
print(f"short flow: pid {pid} ({name(after, pid)}, exited) → 127.0.0.1:{lport}, {f['bytes_out']} B out, reported once")

def inbound(d): return [s for s in d["sockets"] if s["pid"] == lpid and s["local"].endswith(":" + lport) and s["state_text"] == "closed"]
got = inbound(after)
assert len(got) == 1, (got, [s for s in after["sockets"] if s["pid"] == lpid])
f = got[0]
assert f["bytes_in"] >= 5000, f
assert not inbound(later), ("reported twice", inbound(later))
print(f"accepted flow: owned by the listener, pid {lpid}, {f['remote']} → :{lport}, {f['bytes_in']} B in")

def udp(d): return sorted((s for s in d["sockets"] if s["pid"] == upid and s["state_text"] == "closed"), key=lambda s: s["remote"])
got = udp(after)
assert [s["remote"] for s in got] == ["127.0.0.1:10", "127.0.0.1:9"], got
# Neither peer is public, so the socket's bytes go to its first peer:
# 3000 + 500 B of payload, + 28 B of headers each.
assert got[1]["bytes_out"] == 3028 + 528 and got[0]["bytes_out"] == 0, got
assert exited_name(name(after, upid) or "", upid), (name(after, upid), upid)
assert not udp(later), ("reported twice", udp(later))
print(f"short UDP: pid {upid} ({name(after, upid)}, exited) → 2 peers, {got[1]['bytes_out']} B out, reported once")
PY
  sudo systemctl stop farfieldd
  echo "unit with eBPF: ok"
else
  echo "unit run: skipped (no systemd)"
fi

echo "farfieldd integration: ok"
