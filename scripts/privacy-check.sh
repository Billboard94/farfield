#!/usr/bin/env bash
# Privacy checks from §14.1 and §16.7.
#   1. Source grep: no resolver or outbound-socket calls outside tests (P1, P2).
#   2. Binary check: the built binary imports no resolver symbols (P2) and no
#      capture APIs (P3).
# Usage: scripts/privacy-check.sh [path/to/farfield]
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
pattern='getaddrinfo|gethostbyaddr|gethostbyname|getnameinfo|TcpStream::connect|UdpSocket::bind|ToSocketAddrs|to_socket_addrs'

# Strip `#[cfg(test)] mod … { … }` blocks and comments, then grep what's left.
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
done < <(find src -name '*.rs' -not -name 'tests.rs')

bin="${1:-target/release/farfield}"
if [[ -x "$bin" ]]; then
  if command -v nm >/dev/null; then
    syms=$(nm -u "$bin" 2>/dev/null || nm -D --undefined-only "$bin" 2>/dev/null || true)
    bad=$(echo "$syms" | grep -E '(^|[ _])(getaddrinfo|gethostbyname2?|gethostbyaddr|getnameinfo|res_n?query|res_n?search|res_ninit|DNSServiceQueryRecord|DNSServiceGetAddrInfo|CFHostStartInfoResolution|pcap_[a-z_]+)$' || true)
    if [[ -n "$bad" ]]; then
      echo "privacy: the binary imports resolver or capture symbols:"
      echo "$bad"
      fail=1
    fi
  fi
else
  echo "privacy: $bin not built; skipping the symbol check"
fi

if [[ $fail -eq 0 ]]; then
  echo "privacy: ok"
fi
exit $fail
