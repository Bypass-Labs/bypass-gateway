#!/bin/bash
# Build the WCF Client MSI installer.
# Usage: ./build-msi.sh [VERSION]
# Prerequisites: Go and WiX Toolset v3 (`candle.exe`, `light.exe`) on Windows.
# Optional local signing: `osslsigncode` plus certs/wcf-sign.crt + .key.
set -euo pipefail

if [ "$#" -gt 0 ]; then
  VERSION="$1"
elif VERSION_TAG=$(git describe --tags --exact-match 2>/dev/null); then
  VERSION="$VERSION_TAG"
else
  VERSION="1.0.$(git rev-list --count HEAD)"
fi
# MSI requires three numeric components and imposes 255.255.65535 limits.
MSI_VERSION="${VERSION#v}"
if [[ ! "$MSI_VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "error: version must be vMAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH" >&2
  exit 2
fi
IFS=. read -r MAJOR MINOR PATCH <<< "$MSI_VERSION"
if (( 10#$MAJOR > 255 || 10#$MINOR > 255 || 10#$PATCH > 65535 )); then
  echo "error: MSI version exceeds 255.255.65535: $MSI_VERSION" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BIN_DIR="$ROOT_DIR/bin"
CERT_DIR="$SCRIPT_DIR/certs"
BUILD_ID="$(git -C "$ROOT_DIR" rev-parse --verify HEAD 2>/dev/null || printf dev)"
mkdir -p "$BIN_DIR"

for tool in go candle.exe light.exe; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: $tool is required (WiX Toolset v3 builds run on Windows)" >&2
    exit 1
  }
done

# Build the Windows executable (GUI subsystem — no console window).
echo "Building wcf-client.exe (version: $VERSION)..."
cd "$ROOT_DIR"
GOOS=windows GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -H windowsgui -X main.version=$VERSION -X main.buildID=$BUILD_ID" \
  -o "$BIN_DIR/wcf-client.exe" ./cmd/wcf-client

sign_local() {
  input="$1"
  output="${input}.signed"
  osslsigncode sign \
    -certs "$CERT_DIR/wcf-sign.crt" \
    -key "$CERT_DIR/wcf-sign.key" \
    -h sha256 \
    -n "WebCook Firewall Client" \
    -i "https://webcook-firewall.com" \
    -ts http://timestamp.digicert.com \
    -in "$input" \
    -out "$output"
  mv -f "$output" "$input"
  osslsigncode verify "$input" >/dev/null
}

SIGN_LOCAL=0
if [ -f "$CERT_DIR/wcf-sign.crt" ] && [ -f "$CERT_DIR/wcf-sign.key" ] && command -v osslsigncode >/dev/null 2>&1; then
  echo "Signing wcf-client.exe before packaging..."
  sign_local "$BIN_DIR/wcf-client.exe"
  SIGN_LOCAL=1
else
  echo "Warning: local signing skipped; do not publish these artifacts"
fi

# Build the MSI.
echo "Building wcf-client.msi (MSI version: $MSI_VERSION)..."
candle.exe -wx -dVersion="$MSI_VERSION" \
  -ext WixUIExtension -ext WixUtilExtension \
  -out "$BIN_DIR/wcf-client.wixobj" "$SCRIPT_DIR/wcf-client.wxs"
light.exe -wx -b "$SCRIPT_DIR" \
  -ext WixUIExtension -ext WixUtilExtension \
  -out "$BIN_DIR/wcf-client.msi" "$BIN_DIR/wcf-client.wixobj"

if [ "$SIGN_LOCAL" -eq 1 ]; then
  echo "Signing wcf-client.msi..."
  sign_local "$BIN_DIR/wcf-client.msi"
fi

echo "Done: $BIN_DIR/wcf-client.msi"
ls -lh "$BIN_DIR/wcf-client.msi"
