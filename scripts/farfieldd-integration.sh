#!/usr/bin/env bash
# farfieldd end to end on a Linux machine with sudo (CI's Ubuntu runner, or a
# test VM): root helper, group-gated socket, full attribution for a member,
# refusal for everyone else, and the systemd unit's syntax.
set -euo pipefail

bin=${1:-target/release}
dir=$(mktemp -d)
sock="$dir/run/farfieldd.sock"
log="$dir/farfieldd.log"
cleanup() { sudo pkill -f "farfieldd --socket $sock" 2>/dev/null || true; sudo rm -rf "$dir"; }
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

echo "farfieldd integration: ok"
