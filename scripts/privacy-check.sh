#!/usr/bin/env bash
# Privacy checks from §14.1 and §16.7.
#   1. Source grep: no resolver or outbound-socket calls outside tests (P1, P2).
#   2. Binary check: every built binary imports no resolver symbols (P2) and no
#      capture APIs (P3) — including the Shield executables (M16).
# Usage: scripts/privacy-check.sh [path/to/binary ...]
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
pattern='getaddrinfo|gethostbyaddr|gethostbyname|getnameinfo|TcpStream::connect|UdpSocket::bind|ToSocketAddrs|to_socket_addrs'

# Strip `#[cfg(test)] mod … { … }` blocks and comments, then grep what's left.
# Swift sources are covered too: the Shield is part of the product (M16).
while IFS= read -r f; do
  hits=$(awk '
    /^[[:space:]]*#\[cfg\(test\)\]/ { skip_next = 1; next }
    skip_next && /\{[[:space:]]*$/ { depth = 1; skip_next = 0; next }
    skip_next { skip_next = 0 }
    depth > 0 {
      n = gsub(/\{/, "{"); m = gsub(/\}/, "}"); depth += n - m; next
    }
    /^[[:space:]]*\/\// { next }
    { print FILENAME ":" NR ": " $0 }
  ' "$f" | grep -E "$pattern" || true)
  if [[ -n "$hits" ]]; then
    echo "privacy: forbidden network call outside tests:"
    echo "$hits"
    fail=1
  fi
done < <(find src shield/Sources shield/Filter shield/App -type f \( -name '*.rs' -o -name '*.swift' \) -not -path 'shield/Tests/*' -not -name 'tests.rs' 2>/dev/null)

# NEW-17: fail closed — an unverifiable symbol gate must not pass as "ok".
check_bin() {
  local bin="$1"
  if [[ ! -x "$bin" ]]; then
    echo "privacy: $bin is not built or not executable; the symbol gate cannot run"
    fail=1
  elif ! command -v nm >/dev/null; then
    echo "privacy: nm is unavailable; the symbol gate cannot run"
    fail=1
  else
    local syms bad
    # A stripped ELF has no .symtab: `nm -u` prints nothing yet exits 0, so
    # fall back to the dynamic table whenever the first read comes back empty.
    syms=$(nm -u "$bin" 2>/dev/null || true)
    if [[ -z "$syms" ]]; then
      syms=$(nm -D --undefined-only "$bin" 2>/dev/null || true)
    fi
    if [[ -z "$syms" ]]; then
      echo "privacy: nm returned no undefined symbols for $bin; the symbol gate cannot run"
      fail=1
    else
      # Allow a @version suffix so GNU nm's versioned ELF symbols match too.
      bad=$(echo "$syms" | grep -E '(^|[ _])(getaddrinfo|gethostbyname2?|gethostbyaddr|getnameinfo|res_n?query|res_n?search|res_ninit|DNSServiceQueryRecord|DNSServiceGetAddrInfo|CFHostStartInfoResolution|pcap_[a-z_]+)(@[^[:space:]]+)?$' || true)
      if [[ -n "$bad" ]]; then
        echo "privacy: $bin imports resolver or capture symbols:"
        echo "$bad"
        fail=1
      fi
    fi
  fi
}

if [[ $# -eq 0 ]]; then
  check_bin target/release/farfield
else
  for bin in "$@"; do
    check_bin "$bin"
  done
fi

if [[ $fail -eq 0 ]]; then
  echo "privacy: ok"
fi
exit $fail
