#!/bin/bash
# Build the WCF Client MSI installer.
# Usage: ./build-msi.sh [VERSION]
# Prerequisites: brew install msitools osslsigncode
set -euo pipefail

VERSION="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
# MSI requires X.Y.Z format — strip v prefix and pre-release suffix.
MSI_VERSION=$(echo "$VERSION" | sed 's/^v//;s/-.*//' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' || echo "1.0.0")

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BIN_DIR="$ROOT_DIR/bin"
CERT_DIR="$SCRIPT_DIR/certs"

# Build the Windows executable (GUI subsystem — no console window).
echo "Building wcf-client.exe (version: $VERSION)..."
cd "$ROOT_DIR"
GOOS=windows GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -H windowsgui -X main.version=$VERSION" \
  -o "$BIN_DIR/wcf-client.exe" ./cmd/wcf-client

# Sign the executable if cert exists.
if [ -f "$CERT_DIR/wcf-sign.crt" ] && [ -f "$CERT_DIR/wcf-sign.key" ] && command -v osslsigncode &>/dev/null; then
  echo "Signing wcf-client.exe..."
  osslsigncode sign \
    -certs "$CERT_DIR/wcf-sign.crt" \
    -key "$CERT_DIR/wcf-sign.key" \
    -n "WebCook Firewall Client" \
    -i "https://webcook-firewall.com" \
    -t http://timestamp.digicert.com \
    -in "$BIN_DIR/wcf-client.exe" \
    -out "$BIN_DIR/wcf-client-signed.exe"
  mv "$BIN_DIR/wcf-client-signed.exe" "$BIN_DIR/wcf-client.exe"
  echo "Signed successfully."
else
  echo "Warning: signing skipped (certs or osslsigncode not found)"
fi

# Build the MSI.
echo "Building wcf-client.msi (MSI version: $MSI_VERSION)..."
wixl -D Version="$MSI_VERSION" -o "$BIN_DIR/wcf-client.msi" "$SCRIPT_DIR/wcf-client.wxs"

echo "Done: $BIN_DIR/wcf-client.msi"
ls -lh "$BIN_DIR/wcf-client.msi"
