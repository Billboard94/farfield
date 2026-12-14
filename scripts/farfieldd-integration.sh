#!/usr/bin/env bash
# farfieldd end to end on a Linux machine with sudo (CI's Ubuntu runner, or a
# test VM): root helper, group-gated socket, full attribution for a member,
# refusal for everyone else, the systemd unit's syntax, and in eBPF mode,
# silencing (§10.3).
set -euo pipefail

bin=${1:-target/release}
dir=$(mktemp -d)
sock="$dir/run/farfieldd.sock"
log="$dir/farfieldd.log"
far=198.51.100.7   # TEST-NET-2: a far-field address, on lo for the test
fcurl=/usr/local/bin/ff-test-curl-$$
cleanup() {
  sudo pkill -f "farfieldd --socket $sock" 2>/dev/null || true
  sudo systemctl stop ff-test-silenced.service 2>/dev/null || true
  sudo ip addr del "$far/32" dev lo 2>/dev/null || true
  sudo rm -f "$fcurl"
  [ -n "${echo_pid:-}" ] && kill "$echo_pid" 2>/dev/null || true
  if [ -f /run/systemd/system/farfieldd.service ]; then
    sudo systemctl stop farfieldd 2>/dev/null || true
    sudo rm -rf /run/systemd/system/farfieldd.service /run/systemd/system/farfieldd.service.d
    sudo systemctl daemon-reload || true
  fi
  sudo rm -rf "$dir"
}
trap cleanup EXIT

getent group farfield >/dev/null || sudo groupadd --system farfield
# A command as a member of farfield, without logging in again: sg where it
# exists (Debian, Ubuntu), else sudo with the group (Arch has no sg).
member() {
  if command -v sg >/dev/null; then sg farfield -c "$1"; else sudo -u "$USER" -g farfield bash -c "$1"; fi
}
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
member "FARFIELDD_SOCKET='$sock' '$bin/farfield' doctor --json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["helper"]["running"], d["helper"]
assert "attribution" in d["helper"]["caps"], d["helper"]
assert d["capabilities"]["all_users"], d["capabilities"]
assert d["collector"].startswith("farfieldd"), d["collector"]
assert d["self_check"]["far"] == 0, d["self_check"]
print("member: attribution from", d["collector"])'

# Without eBPF, rules are refused with what is missing.
if member "FARFIELDD_SOCKET='$sock' '$bin/farfield' silence unit:example.service -y" 2>"$dir/err"; then
  echo "silence should fail without eBPF"; exit 1
fi
grep -q "eBPF mode" "$dir/err" || { cat "$dir/err"; exit 1; }
echo "silence: refused without eBPF"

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
  member "python3 - '$sock' '$ip'" <<'PY'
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
  snap() { sleep 1.2; member "python3 '$dir/snap.py' '$usock' '$1'"; }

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

  # ---- Silencing (§10.3, M5). A far-field address on lo stands in for the
  # internet; an echo server listens on it and on loopback.
  sudo ip addr add "$far/32" dev lo
  python3 - "$dir/eport" <<'PY' &
import socket, sys, threading
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(("0.0.0.0", 0)); l.listen(16)
open(sys.argv[1], "w").write(str(l.getsockname()[1]))
def echo(c):
    try:
        while (b := c.recv(4096)): c.sendall(b)
    except OSError: pass
while True:
    c, _ = l.accept(); threading.Thread(target=echo, args=(c,), daemon=True).start()
PY
  echo_pid=$!
  for _ in $(seq 50); do [ -s "$dir/eport" ] && break; sleep 0.1; done
  eport=$(cat "$dir/eport")
  # One protocol op, as a member; prints the reply.
  cat >"$dir/op.py" <<'PY'
import socket, sys
c = socket.socket(socket.AF_UNIX); c.connect(sys.argv[1]); c.settimeout(10)
c.sendall(sys.argv[2].encode() + b"\n")
print(c.makefile("rb").readline().decode().strip())
PY
  op() { member "python3 '$dir/op.py' '$usock' '$1'"; }
  ack() { r=$(op "$1"); echo "$r" | grep -q '"ok":true' || { echo "op $1 → $r"; exit 1; }; }
  # A connection attempt by a program of its own (a copy of curl, so its
  # service is its own path). curl exits 7 when it cannot connect, and
  # reports its last transfer. A loopback transfer goes first: a new
  # process is tagged once farfieldd reads its exec event (the known gap,
  # §10.3), and this test checks enforcement, not that race. It runs in a
  # transient scope: in the CI runner's own unit it would be grouped as
  # that unit, not by its path (and the runner must never be silenced).
  sudo install -m 0755 "$(command -v curl)" "$fcurl"
  try() { set +e; sudo systemd-run --quiet --scope "$fcurl" -s -m 2 "http://127.0.0.1:$eport/" "http://$1:$eport/" >/dev/null 2>"$dir/curl.err"; echo $?; set -e; }

  op '{"v":1,"op":"hello"}' | grep -q '"silence"' || { echo "no silence cap in eBPF mode"; exit 1; }
  [ "$(try "$far")" != 7 ] || { cat "$dir/curl.err"; echo "far address unreachable before any rule"; exit 1; }
  ack "{\"v\":1,\"op\":\"silence\",\"id\":\"path:$fcurl\",\"until\":null}"
  [ "$(try "$far")" = 7 ] || { echo "a silenced program reached the far field"; exit 1; }
  [ "$(try 127.0.0.1)" != 7 ] || { echo "loopback was refused"; exit 1; }
  snap "$dir/s5.json"
  python3 - "$dir/s5.json" "$fcurl" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
mine = [b for b in d.get("blocked", []) if sys.argv[2] in json.dumps(b["service"])]
assert mine and sum(b["count"] for b in mine) >= 1, d.get("blocked")
print(f"silence (path): refused, loopback allowed, {sum(b['count'] for b in mine)} attempt(s) in the snapshot")
PY
  ack "{\"v\":1,\"op\":\"release\",\"id\":\"path:$fcurl\"}"
  [ "$(try "$far")" != 7 ] || { echo "release did not restore"; exit 1; }
  echo "release (path): restored"

  # A unit with an open far-field connection: silencing it cuts the flow,
  # then refuses new connections.
  cat >"$dir/unit.py" <<'PY'
import socket, sys, time
far, port, out = sys.argv[1], int(sys.argv[2]), open(sys.argv[3], "a", buffering=1)
s = socket.create_connection((far, port), timeout=5); out.write("connected\n")
while True:
    try:
        s.settimeout(2); s.sendall(b"x"); assert s.recv(1) == b"x"
    except Exception as e:
        out.write(f"cut {type(e).__name__}\n"); break
    time.sleep(0.2)
for _ in range(50):
    try:
        socket.create_connection((far, port), timeout=2).close(); out.write("connect ok\n")
    except PermissionError:
        out.write("refused\n"); break
    except OSError as e:
        out.write(f"other {e!r}\n")
    time.sleep(0.2)
# Raw sockets would get past the packet programs, even one that names TCP:
# refused (EPERM). The unit runs as root, so only the guard can refuse them.
for proto in (socket.IPPROTO_ICMP, socket.IPPROTO_TCP):
    try:
        socket.socket(socket.AF_INET, socket.SOCK_RAW, proto).close(); out.write(f"raw {proto} ok\n")
    except OSError as e:
        out.write(f"raw {proto} errno {e.errno}\n")
time.sleep(60)
PY
  sudo systemd-run --quiet --unit ff-test-silenced --property=Type=simple python3 "$dir/unit.py" "$far" "$eport" "$dir/unit.log"
  for _ in $(seq 50); do grep -q connected "$dir/unit.log" 2>/dev/null && break; sleep 0.1; done
  grep -q connected "$dir/unit.log" || { sudo journalctl -u ff-test-silenced --no-pager; exit 1; }
  ack '{"v":1,"op":"silence","id":"unit:ff-test-silenced.service","until":null}'
  for _ in $(seq 100); do grep -q '^raw 6 ' "$dir/unit.log" && break; sleep 0.1; done
  cat "$dir/unit.log"
  grep -q '^cut ' "$dir/unit.log" && grep -q refused "$dir/unit.log" || { echo "the silenced unit was not cut and refused"; exit 1; }
  ! grep -q "connect ok" "$dir/unit.log" || { echo "the silenced unit connected"; exit 1; }
  [ "$(grep -c '^raw [0-9]* errno 1$' "$dir/unit.log")" = 2 ] || { echo "the silenced unit could open a raw socket"; sudo journalctl -u farfieldd --no-pager -o cat | tail -5; exit 1; }
  sudo journalctl -u farfieldd --no-pager -o cat | grep -E "uid [0-9]+: |silencing|close sockets" || true
  echo "silence (unit): open flow cut ($(grep '^cut' "$dir/unit.log")), new connections refused"
  sudo systemctl stop ff-test-silenced.service

  # A blocked destination applies to every program.
  ack "{\"v\":1,\"op\":\"block_dest\",\"cidr\":\"$far/32\"}"
  [ "$(try "$far")" = 7 ] || { echo "a blocked destination was reached"; exit 1; }
  ack "{\"v\":1,\"op\":\"unblock_dest\",\"cidr\":\"$far/32\"}"
  [ "$(try "$far")" != 7 ] || { echo "unblock did not restore"; exit 1; }
  echo "block destination: refused, then restored"

  # Fail-safe: killing farfieldd leaves nothing enforced; its restart
  # applies the saved rules again.
  ack "{\"v\":1,\"op\":\"silence\",\"id\":\"path:$fcurl\",\"until\":null}"
  sudo systemctl kill -s KILL farfieldd
  sleep 0.3
  [ "$(try "$far")" != 7 ] || { echo "a rule outlived farfieldd"; exit 1; }
  for _ in $(seq 100); do systemctl is-active --quiet farfieldd && op '{"v":1,"op":"hello"}' >/dev/null 2>&1 && break; sleep 0.1; done
  [ "$(try "$far")" = 7 ] || { echo "the saved rule was not applied after a restart"; exit 1; }
  ack '{"v":1,"op":"release_all"}'
  [ "$(try "$far")" != 7 ] || { echo "release_all did not restore"; exit 1; }
  echo "fail-safe: nothing enforced while down; saved rules back after the restart"

  sudo systemctl stop farfieldd
  echo "unit with eBPF: ok"
else
  echo "unit run: skipped (no systemd)"
fi

echo "farfieldd integration: ok"
