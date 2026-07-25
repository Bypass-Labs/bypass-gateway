#!/bin/sh
# Bind package lifecycle code to receipt operations exposed by the real macOS
# pkgutil shipped on the qualification host.  pkgutil has no --verify command.
set -eu
PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export PATH

[ "$(uname -s)" = Darwin ] || {
  echo "test-pkgutil-receipt-contract: macOS is required" >&2
  exit 1
}
[ -x /usr/sbin/pkgutil ] || {
  echo "test-pkgutil-receipt-contract: /usr/sbin/pkgutil is unavailable" >&2
  exit 1
}

help="$(/usr/sbin/pkgutil --help 2>&1)" || {
  echo "test-pkgutil-receipt-contract: pkgutil help is unavailable" >&2
  exit 1
}
[ "$(printf '%s\n' "$help" | wc -c | tr -d ' ')" -le 65536 ] || {
  echo "test-pkgutil-receipt-contract: pkgutil help is oversized" >&2
  exit 1
}
for supported in --pkg-info-plist --files --lsbom; do
  printf '%s\n' "$help" | grep -Eq "^[[:space:]]*$supported([ =]|$)" || {
    echo "test-pkgutil-receipt-contract: host pkgutil omits $supported" >&2
    exit 1
  }
done
! printf '%s\n' "$help" | grep -Eq '^[[:space:]]*--verify([ =]|$)' || {
  echo "test-pkgutil-receipt-contract: unsupported --verify unexpectedly entered the host contract" >&2
  exit 1
}

echo "test-pkgutil-receipt-contract: PASS"
