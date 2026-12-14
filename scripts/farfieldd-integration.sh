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

# Diagnostic, not a check: what `resolvectl monitor` prints on this system,
# for the passive-DNS parser's fixtures. (The query is the runner's own;
# farfield and farfieldd never look anything up.)
if command -v resolvectl >/dev/null; then
  ( sudo timeout 6 resolvectl monitor --json=short >"$dir/monitor.jsonl" 2>"$dir/monitor.err" || true ) &
  sleep 2
  resolvectl query example.com >/dev/null 2>&1 || true
  wait
  echo "--- resolvectl monitor sample ($(resolvectl --version | head -1)):"
  head -c 3000 "$dir/monitor.jsonl" || true
  head -c 500 "$dir/monitor.err" || true
  echo "--- end sample"
fi
echo "farfieldd integration: ok"
