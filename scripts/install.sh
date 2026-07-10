#!/bin/sh
# WCF Client installer for Linux; unsigned macOS evaluation is explicit.
# Usage from a source checkout: ./scripts/install.sh
set -eu

die() {
  echo "wcf-client install: $*" >&2
  exit 1
}

command -v curl >/dev/null 2>&1 || die "curl is required"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) die "unsupported architecture: $ARCH" ;;
esac

case "$OS" in
  linux) ARTIFACT="wcf-client-linux-${ARCH}" ;;
  darwin)
    [ "${WCF_ALLOW_UNSIGNED_MACOS:-}" = "1" ] ||
      die "macOS artifact is not signed/notarized; set WCF_ALLOW_UNSIGNED_MACOS=1 only for evaluation"
    ARTIFACT="wcf-client-macos-universal"
    ;;
  *) die "unsupported operating system: $OS" ;;
esac

VERSION="${WCF_VERSION:-latest}"
if [ "$VERSION" != "latest" ] && ! printf '%s\n' "$VERSION" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
  die "WCF_VERSION must be 'latest' or a tag such as v1.2.3"
fi

BASE_URL="${WCF_BASE_URL:-https://pub-c67920f619f145ac98ef05889207899d.r2.dev}"
BASE_URL="${BASE_URL%/}"
case "$BASE_URL" in
  https://*) ;;
  *) die "WCF_BASE_URL must use HTTPS" ;;
esac
case "${BASE_URL#https://}" in
  *@*) die "WCF_BASE_URL must not contain credentials" ;;
esac
case "$BASE_URL" in
  *\?*|*\#*) die "WCF_BASE_URL must not contain a query or fragment" ;;
esac

DEST="${WCF_DEST:-/usr/local/bin/wcf-client}"
case "$DEST" in
  /*) ;;
  *) die "WCF_DEST must be an absolute path" ;;
esac
DEST_DIR="$(dirname "$DEST")"
[ -d "$DEST_DIR" ] || die "destination directory does not exist: $DEST_DIR"

DOWNLOAD_DIR="${BASE_URL}/${VERSION}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/wcf-client-install.XXXXXX")"
NEW_DEST="${DEST}.new.$$"
cleanup() {
  rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM

curl --fail --silent --show-error --location \
  --proto '=https' --proto-redir '=https' --tlsv1.2 \
  "${DOWNLOAD_DIR}/${ARTIFACT}" -o "$TMP/$ARTIFACT"
curl --fail --silent --show-error --location \
  --proto '=https' --proto-redir '=https' --tlsv1.2 \
  "${DOWNLOAD_DIR}/checksums.txt" -o "$TMP/checksums.txt"

EXPECTED="$(awk -v name="$ARTIFACT" '$2 == name || $2 == "*" name { print $1 }' "$TMP/checksums.txt")"
printf '%s\n' "$EXPECTED" | grep -Eq '^[0-9a-fA-F]{64}$' || die "release checksum is missing or ambiguous"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMP/$ARTIFACT" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMP/$ARTIFACT" | awk '{ print $1 }')"
else
  die "sha256sum or shasum is required"
fi
[ "$ACTUAL" = "$EXPECTED" ] || die "checksum verification failed"

chmod 0755 "$TMP/$ARTIFACT"
REPORTED_VERSION="$("$TMP/$ARTIFACT" --version 2>/dev/null)" || die "downloaded binary failed its version check"
case "$REPORTED_VERSION" in
  "wcf-client "*) ;;
  *) die "downloaded file is not a WCF Client binary" ;;
esac
if [ "$VERSION" != "latest" ] && [ "$REPORTED_VERSION" != "wcf-client ${VERSION#v}" ]; then
  die "binary version does not match requested release"
fi

echo "Installing verified ${ARTIFACT} to ${DEST}"
if [ -w "$DEST_DIR" ]; then
  install -m 0755 "$TMP/$ARTIFACT" "$NEW_DEST"
  mv -f "$NEW_DEST" "$DEST"
else
  command -v sudo >/dev/null 2>&1 || die "destination requires write access and sudo is unavailable"
  sudo install -m 0755 "$TMP/$ARTIFACT" "$NEW_DEST"
  sudo mv -f "$NEW_DEST" "$DEST"
fi

echo "Installed: $DEST"
echo "Run wcf-client to open the local setup dashboard."
