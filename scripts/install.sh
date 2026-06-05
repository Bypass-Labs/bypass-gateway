#!/bin/sh
# WebCook AI-Firewall — single-line installer
# Usage: curl -fsSL https://get.wcf.sh | sh
set -e

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

VERSION="${WCF_VERSION:-latest}"
BASE_URL="${WCF_BASE_URL:-https://releases.wcf.sh}"
BINARY_URL="${BASE_URL}/${VERSION}/wcf-${OS}-${ARCH}"
DEST="${WCF_DEST:-/usr/local/bin/wcf}"

echo "WebCook AI-Firewall Installer"
echo "  OS:      ${OS}/${ARCH}"
echo "  Version: ${VERSION}"
echo "  Binary:  ${DEST}"
echo ""

# Download
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

if command -v curl >/dev/null 2>&1; then
  curl -fsSL --progress-bar "$BINARY_URL" -o "$TMP"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMP" "$BINARY_URL"
else
  echo "error: curl or wget required" >&2
  exit 1
fi

chmod +x "$TMP"

# Install
if [ -w "$(dirname "$DEST")" ]; then
  mv "$TMP" "$DEST"
else
  echo "Installing to $DEST (may require password)..."
  sudo mv "$TMP" "$DEST"
fi

echo "✓ wcf installed to $DEST"
echo ""
echo "Run: wcf install"
echo "  — to set up the gateway and register it as a system service."
