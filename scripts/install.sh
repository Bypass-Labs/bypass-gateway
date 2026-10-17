#!/bin/sh
# WCF Client installer for Linux and signed/notarized macOS packages.
# Usage from a source checkout: ./scripts/install.sh
set -eu
umask 077
PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export PATH

die() {
  echo "wcf-client install: $*" >&2
  exit 1
}

macos_process_text_paths() {
  /usr/sbin/lsof -a -p "$1" -d txt -Fn 2>/dev/null | \
    /usr/bin/sed -n 's/^n//p' | /usr/bin/sed '\|^/usr/lib/dyld$|d'
}

[ -x /usr/bin/curl ] || die "curl is required"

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
    ARTIFACT="wcf-client-macos-universal.pkg"
    ;;
  *) die "unsupported operating system: $OS" ;;
esac
if [ "$OS" = "darwin" ]; then
  EXPECTED_APPLE_TEAM_ID="${WCF_APPLE_TEAM_ID:-}"
  printf '%s\n' "$EXPECTED_APPLE_TEAM_ID" | grep -Eq '^[A-Z0-9]{10}$' || \
    die "WCF_APPLE_TEAM_ID must identify the trusted 10-character Apple signing team"
fi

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

if [ "$OS" = "darwin" ]; then
  DEST="${WCF_DEST:-/Library/Application Support/WebCook/WCF Client/bin/wcf-client}"
else
  DEST="${WCF_DEST:-/usr/local/bin/wcf-client}"
fi
DEST_DIR="$(dirname "$DEST")"
if [ "$OS" = "darwin" ] && \
   [ "$DEST" != "/Library/Application Support/WebCook/WCF Client/bin/wcf-client" ]; then
  die "WCF_DEST is not supported for the fixed-path macOS package"
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/wcf-client-install.XXXXXX")"
ROOT_STAGE=""
INSTALL_REQUEST=""
NEW_DEST="${DEST}.new.$$"
cleanup() {
  if [ -n "${ROOT_STAGE:-}" ]; then
    case "$ROOT_STAGE" in
      /private/var/tmp/wcf-client-install.*)
        /usr/bin/sudo -n /bin/rm -rf -- "$ROOT_STAGE" >/dev/null 2>&1 || true
        ;;
    esac
  fi
  if [ -n "${INSTALL_REQUEST:-}" ]; then
    case "$INSTALL_REQUEST" in
      /private/var/db/ai.webcook.wcf-client.install-request/[0-9a-f]*.request)
        /usr/bin/sudo -n /bin/rm -f -- "$INSTALL_REQUEST" >/dev/null 2>&1 || true
        /usr/bin/sudo -n /bin/rmdir /private/var/db/ai.webcook.wcf-client.install-request \
          >/dev/null 2>&1 || true
        ;;
    esac
  fi
  /bin/rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM

download_release_file() {
  source_url="$1"
  destination_path="$2"
  /usr/bin/curl --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    "$source_url" -o "$destination_path"
}

sha256_file() {
  digest_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$digest_path" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$digest_path" | awk '{ print $1 }'
  else
    die "sha256sum or shasum is required"
  fi
}

LATEST_POINTER=""
RESOLVED_TAG="$VERSION"
if [ "$VERSION" = "latest" ]; then
  LATEST_POINTER="$TMP/latest-version.json"
  download_release_file "${BASE_URL}/latest/version.json" "$LATEST_POINTER" || \
    die "latest release marker is unavailable"
  POINTER_SIZE="$(wc -c <"$LATEST_POINTER" | tr -d ' ')"
  case "$POINTER_SIZE" in ''|*[!0-9]*) die "latest release marker size is invalid" ;; esac
  [ "$POINTER_SIZE" -gt 0 ] && [ "$POINTER_SIZE" -le 1048576 ] || \
    die "latest release marker is empty or oversized"
  PYTHON3="$(command -v python3 2>/dev/null || true)"
  [ -n "$PYTHON3" ] && [ -x "$PYTHON3" ] || \
    die "python3 is required to validate the latest release marker"
  RESOLVED_TAG="$("$PYTHON3" - "$LATEST_POINTER" <<'PY'
import json
import pathlib
import re
import sys

class DuplicateField(ValueError):
    pass

def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateField(f"duplicate field: {key}")
        result[key] = value
    return result

try:
    marker = json.loads(
        pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"),
        object_pairs_hook=strict_object,
    )
except (OSError, UnicodeError, json.JSONDecodeError, DuplicateField) as error:
    raise SystemExit(f"latest release marker is invalid: {error}")
if not isinstance(marker, dict):
    raise SystemExit("latest release marker must be an object")
version = marker.get("version")
tag = marker.get("tag")
strict_version = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
if not isinstance(version, str) or re.fullmatch(strict_version, version) is None:
    raise SystemExit("latest release marker version is not strict MAJOR.MINOR.PATCH")
if not isinstance(tag, str) or tag != "v" + version:
    raise SystemExit("latest release marker tag does not match its version")
print(tag)
PY
  )" || die "latest release marker validation failed"
  printf '%s\n' "$RESOLVED_TAG" | \
    grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || \
    die "latest release marker resolved an invalid tag"
  DOWNLOAD_DIR="${BASE_URL}/${RESOLVED_TAG}"
  download_release_file "${DOWNLOAD_DIR}/version.json" "$TMP/version.json" || \
    die "immutable release marker is unavailable"
  cmp -s "$LATEST_POINTER" "$TMP/version.json" || \
    die "latest release marker differs from its immutable tag copy"
else
  DOWNLOAD_DIR="${BASE_URL}/${VERSION}"
fi

if [ "$OS" = "darwin" ]; then
  [ -d /Applications ] && [ ! -L /Applications ] || \
    die "system Applications directory is unsafe"
  APPLICATIONS_METADATA_BEFORE="$(stat -f '%u:%g:%Lp' /Applications 2>/dev/null || true)"
  case "$APPLICATIONS_METADATA_BEFORE" in
    0:80:775|0:0:755) ;;
    *) die "system Applications directory ownership or mode is unsafe" ;;
  esac
  INSTALL_USER="$(id -un 2>/dev/null || true)"
  INSTALL_UID="$(id -u 2>/dev/null || true)"
  case "$INSTALL_USER" in ""|root|loginwindow|*[!A-Za-z0-9._-]*) die "run as the signed-in macOS user, not root" ;; esac
  case "$INSTALL_UID" in ""|0|*[!0-9]*) die "current macOS user identity is invalid" ;; esac
  [ "$(stat -f '%Su' /dev/console 2>/dev/null || true)" = "$INSTALL_USER" ] || \
    die "the invoking user must be the active macOS console user"
  INSTALL_IDENTITY="$TMP/install-user-identity.txt"
  /usr/bin/dscl . -read "/Users/$INSTALL_USER" GeneratedUID NFSHomeDirectory RecordName UniqueID \
    >"$INSTALL_IDENTITY" 2>/dev/null || die "active macOS console identity is unavailable"
  [ "$(stat -f '%z' "$INSTALL_IDENTITY" 2>/dev/null || echo 4097)" -le 4096 ] || \
    die "active macOS console identity is too large"
  INSTALL_GENERATED_UID="$(sed -n 's/^GeneratedUID: //p' "$INSTALL_IDENTITY")"
  INSTALL_HOME="$(sed -n 's/^NFSHomeDirectory: //p' "$INSTALL_IDENTITY")"
  INSTALL_RECORD_NAME="$(sed -n 's/^RecordName: //p' "$INSTALL_IDENTITY")"
  INSTALL_RECORD_UID="$(sed -n 's/^UniqueID: //p' "$INSTALL_IDENTITY")"
  [ "$(grep -Ec '^(GeneratedUID|NFSHomeDirectory|RecordName|UniqueID): ' "$INSTALL_IDENTITY")" = "4" ] && \
    [ "$(wc -l <"$INSTALL_IDENTITY" | tr -d ' ')" = "4" ] && \
    [ "$INSTALL_RECORD_NAME" = "$INSTALL_USER" ] && [ "$INSTALL_RECORD_UID" = "$INSTALL_UID" ] || \
    die "active macOS console directory record is not canonical"
  printf '%s\n' "$INSTALL_GENERATED_UID" | \
    grep -Eq '^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$' || \
    die "active macOS console stable identity is invalid"
  case "$INSTALL_HOME" in /*) ;; *) die "active macOS console home is not absolute" ;; esac
  [ -d "$INSTALL_HOME" ] && [ ! -L "$INSTALL_HOME" ] && \
    [ "$(CDPATH= cd -- "$INSTALL_HOME" 2>/dev/null && pwd -P)" = "$INSTALL_HOME" ] && \
    [ "$(stat -f '%u' "$INSTALL_HOME" 2>/dev/null || true)" = "$INSTALL_UID" ] || \
    die "active macOS console home is unsafe"
  macos_install_identity_is_current() {
    [ "$(id -un 2>/dev/null || true)" = "$INSTALL_USER" ] && \
      [ "$(id -u 2>/dev/null || true)" = "$INSTALL_UID" ] && \
      [ "$(stat -f '%Su' /dev/console 2>/dev/null || true)" = "$INSTALL_USER" ] || return 1
    identity_check="$TMP/install-user-identity-current.txt"
    /usr/bin/dscl . -read "/Users/$INSTALL_USER" GeneratedUID NFSHomeDirectory RecordName UniqueID \
      >"$identity_check" 2>/dev/null || return 1
    [ "$(stat -f '%z' "$identity_check" 2>/dev/null || echo 4097)" -le 4096 ] && \
      [ "$(grep -Ec '^(GeneratedUID|NFSHomeDirectory|RecordName|UniqueID): ' "$identity_check")" = "4" ] && \
      [ "$(wc -l <"$identity_check" | tr -d ' ')" = "4" ] && \
      [ "$(sed -n 's/^GeneratedUID: //p' "$identity_check")" = "$INSTALL_GENERATED_UID" ] && \
      [ "$(sed -n 's/^NFSHomeDirectory: //p' "$identity_check")" = "$INSTALL_HOME" ] && \
      [ "$(sed -n 's/^RecordName: //p' "$identity_check")" = "$INSTALL_USER" ] && \
      [ "$(sed -n 's/^UniqueID: //p' "$identity_check")" = "$INSTALL_UID" ] && \
      [ -d "$INSTALL_HOME" ] && [ ! -L "$INSTALL_HOME" ] && \
      [ "$(CDPATH= cd -- "$INSTALL_HOME" 2>/dev/null && pwd -P)" = "$INSTALL_HOME" ] && \
      [ "$(stat -f '%u' "$INSTALL_HOME" 2>/dev/null || true)" = "$INSTALL_UID" ]
  }
fi

if ! download_release_file "${DOWNLOAD_DIR}/${ARTIFACT}" "$TMP/$ARTIFACT"; then
  if [ "$OS" = "darwin" ] && [ "${WCF_ALLOW_UNSIGNED_MACOS:-}" = "1" ]; then
    ARTIFACT="wcf-client-macos-universal"
    download_release_file "${DOWNLOAD_DIR}/${ARTIFACT}" "$TMP/$ARTIFACT"
  else
    die "release artifact is unavailable: $ARTIFACT"
  fi
fi
download_release_file "${DOWNLOAD_DIR}/checksums.txt" "$TMP/checksums.txt"

if [ -n "$LATEST_POINTER" ]; then
  EXPECTED_MANIFEST="$(awk -v name="version.json" '$2 == name || $2 == "*" name { print $1 }' "$TMP/checksums.txt")"
  printf '%s\n' "$EXPECTED_MANIFEST" | grep -Eq '^[0-9a-fA-F]{64}$' || \
    die "immutable release checksum set has no unambiguous version.json digest"
  ACTUAL_MANIFEST="$(sha256_file "$TMP/version.json")"
  [ "$ACTUAL_MANIFEST" = "$EXPECTED_MANIFEST" ] || \
    die "immutable release marker does not match its checksum set"
fi

EXPECTED="$(awk -v name="$ARTIFACT" '$2 == name || $2 == "*" name { print $1 }' "$TMP/checksums.txt")"
printf '%s\n' "$EXPECTED" | grep -Eq '^[0-9a-fA-F]{64}$' || die "release checksum is missing or ambiguous"

ACTUAL="$(sha256_file "$TMP/$ARTIFACT")"
[ "$ACTUAL" = "$EXPECTED" ] || die "checksum verification failed"

if [ -n "$LATEST_POINTER" ]; then
  download_release_file "${BASE_URL}/latest/version.json" "$TMP/latest-version-after.json" || \
    die "latest release marker could not be revalidated"
  cmp -s "$LATEST_POINTER" "$TMP/latest-version-after.json" || \
    die "latest release marker changed during download; retry the installation"
fi

if [ "$OS" = "darwin" ] && [ "$ARTIFACT" = "wcf-client-macos-universal.pkg" ]; then
  [ -x /usr/sbin/pkgutil ] || die "pkgutil is required"
  [ -x /usr/sbin/spctl ] || die "spctl is required"
  [ -x /usr/bin/xcrun ] || die "Xcode command-line tools are required"
  [ -x /usr/bin/codesign ] || die "codesign is required"
  command -v plutil >/dev/null 2>&1 || die "plutil is required"
  [ -x /usr/bin/python3 ] || die "python3 is required"
  PACKAGE_SIGNATURE="$TMP/package-signature.txt"
  /usr/sbin/pkgutil --check-signature "$TMP/$ARTIFACT" >"$PACKAGE_SIGNATURE" 2>&1 ||
    die "package signature verification failed"
  grep -Eq "^[[:space:]]*1\.[[:space:]]+Developer ID Installer: .+ \(${EXPECTED_APPLE_TEAM_ID}\)[[:space:]]*$" \
    "$PACKAGE_SIGNATURE" ||
    die "package is not signed by the trusted Developer ID Installer team"
  /usr/sbin/spctl --assess --type install --verbose=2 "$TMP/$ARTIFACT" >/dev/null 2>&1 ||
    die "Gatekeeper rejected the package"
  /usr/bin/xcrun stapler validate "$TMP/$ARTIFACT" >/dev/null 2>&1 ||
    die "package does not contain a valid notarization ticket"
  INSTALLED="/Library/Application Support/WebCook/WCF Client/wcf-client"
  UNINSTALLER="/Library/Application Support/WebCook/WCF Client/uninstall.sh"
  MUTATOR="/Library/Application Support/WebCook/WCF Client/wcf-routing-mutator"
  OWNER_FILE="/Library/Application Support/WebCook/WCF Client/installation-owner"
  BROKER_LABEL="ai.webcook.wcf-client.routing-broker"
  BROKER_PLIST="/Library/LaunchDaemons/$BROKER_LABEL.plist"
  BROKER_TARGET="system/$BROKER_LABEL"
  BROKER_RUNTIME="/Library/Application Support/WebCook/WCF Client/Run"
  BROKER_STATE="/Library/Application Support/WebCook/WCF Client/Routing Broker"
  BROKER_SOCKET="$BROKER_RUNTIME/routing.sock"
  BROKER_JOURNAL="$BROKER_STATE/pac-transaction.json"
  INSTALLED_LINK="/Library/Application Support/WebCook/WCF Client/bin/wcf-client"
  UNINSTALLER_LINK="/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall"
  LAUNCHER_APP="/Applications/WebCook Firewall.app"
  LAUNCHER_EXECUTABLE="$LAUNCHER_APP/Contents/MacOS/WebCook Firewall"
  LAUNCHER_INFO="$LAUNCHER_APP/Contents/Info.plist"
  LAUNCHER_RESOURCES="$LAUNCHER_APP/Contents/_CodeSignature/CodeResources"

  # Validate the complete signed payload while it is still confined to the
  # caller-owned private temporary directory. No package content crosses the
  # root installer boundary until its exact shape, executable identity, and
  # requested version have all been proven.
  EXPANDED="$TMP/expanded-package"
  /usr/sbin/pkgutil --expand-full "$TMP/$ARTIFACT" "$EXPANDED" >/dev/null 2>&1 ||
    die "package payload expansion failed"
  PAYLOAD_ROOT="$EXPANDED/wcf-client-component.pkg/Payload"
  PAYLOAD_CLIENT="$PAYLOAD_ROOT$INSTALLED"
  PAYLOAD_UNINSTALLER="$PAYLOAD_ROOT$UNINSTALLER"
  emit_macos_package_validator() {
    /bin/cat <<'PY'
import os
import pathlib
import plistlib
import re
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET

expanded = pathlib.Path(sys.argv[1])
requested = sys.argv[2]
component = expanded / "wcf-client-component.pkg"
payload = component / "Payload"
scripts = component / "Scripts"
package_info = component / "PackageInfo"
distribution = expanded / "Distribution"
resources = expanded / "Resources"

def fail(message):
    raise SystemExit(message)

def regular(path, maximum):
    try:
        info = path.lstat()
    except OSError:
        fail(f"missing package object: {path.name}")
    if not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_nlink != 1:
        fail(f"unsafe package object: {path.name}")
    if info.st_size <= 0 or info.st_size > maximum:
        fail(f"invalid package object size: {path.name}")
    return info

if not expanded.is_dir() or expanded.is_symlink():
    fail("expanded package root is unsafe")
if {entry.name for entry in expanded.iterdir()} != {
        "Distribution", "Resources", "wcf-client-component.pkg"}:
    fail("package contains unexpected product objects")
regular(distribution, 64 * 1024)
if not resources.is_dir() or resources.is_symlink():
    fail("Installer resources directory is unsafe")
if {entry.name for entry in resources.iterdir()} != {"welcome.html", "conclusion.html"}:
    fail("Installer resources shape is unexpected")
for resource_name, maximum_size in (
    ("welcome.html", 64 * 1024),
    ("conclusion.html", 64 * 1024),
):
    resource_info = regular(resources / resource_name, maximum_size)
    if stat.S_IMODE(resource_info.st_mode) != 0o644:
        fail(f"Installer resource mode is invalid: {resource_name}")
for page_name in ("welcome.html", "conclusion.html"):
    page = (resources / page_name).read_text(encoding="utf-8")
    # Accept the exact previously published presentation during upgrades too.
    legacy_mark = page.count('<svg class="shield" viewBox="0 0 40 44"') == 1 and \
        "#12E993" in page and "#FF4D63" in page
    bypass_mark = page.count('<svg class="shield" viewBox="-8 -8 116 116"') == 1 and \
        "#E8391F" in page and "#161311" in page
    if not (legacy_mark or bypass_mark):
        fail(f"Installer page does not contain a known inline product mark: {page_name}")
    if re.search(r'<script|(?:src|href)="https?://', page, re.IGNORECASE):
        fail(f"Installer page contains executable or remote content: {page_name}")
if not component.is_dir() or component.is_symlink():
    fail("component package is unsafe")
if {entry.name for entry in component.iterdir()} != {"Bom", "PackageInfo", "Payload", "Scripts"}:
    fail("component package shape is unexpected")
regular(component / "Bom", 16 * 1024 * 1024)
regular(package_info, 64 * 1024)
bom_result = subprocess.run(
    ["/usr/bin/lsbom", "-p", "fMUG", str(component / "Bom")],
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
    text=True,
    check=False,
)
if bom_result.returncode != 0:
    fail("component BOM is unreadable")
bom_lines = bom_result.stdout.splitlines()
if bom_lines.count("./Applications\tdrwxrwxr-x \troot\tadmin") != 1:
    fail("component BOM does not preserve canonical Applications metadata")
for owned_launcher_bom in (
    "./Applications/WebCook Firewall.app\tdrwxr-xr-x \troot\twheel",
    "./Applications/WebCook Firewall.app/Contents/Info.plist\t-rw-r--r-- \troot\twheel",
    "./Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall\t-rwxr-xr-x \troot\twheel",
    "./Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources\t-rw-r--r-- \troot\twheel",
):
    if bom_lines.count(owned_launcher_bom) != 1:
        fail("component BOM launcher ownership is invalid")
for directory in (payload, scripts):
    if not directory.is_dir() or directory.is_symlink():
        fail(f"unsafe component directory: {directory.name}")

if {entry.name for entry in scripts.iterdir()} != {"preinstall", "postinstall", "postinstall-policy"}:
    fail("package scripts shape is unexpected")
for name in ("preinstall", "postinstall", "postinstall-policy"):
    script_path = scripts / name
    info = regular(script_path, 256 * 1024)
    if not info.st_mode & 0o111 or info.st_mode & 0o6000:
        fail(f"package script is not safely executable: {name}")
    checked = subprocess.run(
        ["/bin/sh", "-n", str(script_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if checked.returncode:
        fail(f"package script has invalid shell syntax: {name}")

expected_directories = {
    "Applications",
    "Applications/WebCook Firewall.app",
    "Applications/WebCook Firewall.app/Contents",
    "Applications/WebCook Firewall.app/Contents/MacOS",
    "Applications/WebCook Firewall.app/Contents/_CodeSignature",
    "Library",
    "Library/Application Support",
    "Library/Application Support/WebCook",
    "Library/Application Support/WebCook/WCF Client",
    "Library/Application Support/WebCook/WCF Client/bin",
    "Library/Application Support/WebCook/WCF Client/Routing Broker",
    "Library/Application Support/WebCook/WCF Client/Run",
    "Library/LaunchDaemons",
}
expected_files = {
    "Applications/WebCook Firewall.app/Contents/Info.plist",
    "Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall",
    "Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources",
    "Library/Application Support/WebCook/WCF Client/wcf-client",
    "Library/Application Support/WebCook/WCF Client/uninstall.sh",
    "Library/Application Support/WebCook/WCF Client/wcf-routing-mutator",
    "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist",
}
expected_links = {
    "Library/Application Support/WebCook/WCF Client/bin/wcf-client": "/Library/Application Support/WebCook/WCF Client/wcf-client",
    "Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall": "/Library/Application Support/WebCook/WCF Client/uninstall.sh",
}
actual_directories = set()
actual_files = set()
actual_links = {}

def inspect_tree(directory, prefix=""):
    for entry in os.scandir(directory):
        relative = f"{prefix}/{entry.name}" if prefix else entry.name
        if entry.is_symlink():
            actual_links[relative] = os.readlink(entry.path)
        elif entry.is_dir(follow_symlinks=False):
            actual_directories.add(relative)
            inspect_tree(entry.path, relative)
        elif entry.is_file(follow_symlinks=False):
            actual_files.add(relative)
        else:
            fail(f"payload contains an unsafe object: {relative}")

inspect_tree(payload)
if actual_directories != expected_directories:
    fail("package payload directory shape is unexpected")
if actual_files != expected_files:
    fail("package payload file shape is unexpected")
if actual_links != expected_links:
    fail("package stable command links are unexpected")

client = payload / "Library/Application Support/WebCook/WCF Client/wcf-client"
uninstaller = payload / "Library/Application Support/WebCook/WCF Client/uninstall.sh"
mutator = payload / "Library/Application Support/WebCook/WCF Client/wcf-routing-mutator"
broker_plist = payload / "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist"
launcher_app = payload / "Applications/WebCook Firewall.app"
launcher_executable = launcher_app / "Contents/MacOS/WebCook Firewall"
launcher_info = launcher_app / "Contents/Info.plist"
launcher_resources = launcher_app / "Contents/_CodeSignature/CodeResources"
for path in (client, uninstaller, mutator, launcher_executable):
    info = regular(path, 256 * 1024 * 1024)
    if not info.st_mode & 0o111 or info.st_mode & 0o6000:
        fail(f"payload executable is unsafe: {path.name}")
regular(launcher_info, 64 * 1024)
regular(launcher_resources, 16 * 1024 * 1024)
checked = subprocess.run(
    ["/bin/sh", "-n", str(uninstaller)],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    check=False,
)
if checked.returncode:
    fail("payload uninstaller has invalid shell syntax")

expected_modes = {
    client: 0o755,
    uninstaller: 0o755,
    mutator: 0o700,
    broker_plist: 0o644,
    payload / "Applications": 0o775,
    launcher_app: 0o755,
    launcher_app / "Contents": 0o755,
    launcher_app / "Contents/MacOS": 0o755,
    launcher_app / "Contents/_CodeSignature": 0o755,
    launcher_executable: 0o755,
    launcher_info: 0o644,
    launcher_resources: 0o644,
    payload / "Library/Application Support/WebCook/WCF Client/Run": 0o755,
    payload / "Library/Application Support/WebCook/WCF Client/Routing Broker": 0o700,
}
for path, expected_mode in expected_modes.items():
    if stat.S_IMODE(path.lstat().st_mode) != expected_mode:
        fail(f"payload object mode is invalid: {path.name}")
try:
    with broker_plist.open("rb") as stream:
        broker = plistlib.load(stream)
except (OSError, plistlib.InvalidFileException) as error:
    fail(f"routing broker LaunchDaemon is invalid: {type(error).__name__}")
if set(broker) != {"Label", "ProgramArguments", "RunAtLoad", "KeepAlive", "ProcessType", "UserName", "GroupName"}:
    fail("routing broker LaunchDaemon has unexpected keys")
if broker != {
    "Label": "ai.webcook.wcf-client.routing-broker",
    "ProgramArguments": [
        "/Library/Application Support/WebCook/WCF Client/wcf-client",
        "--darwin-routing-broker",
    ],
    "RunAtLoad": True,
    "KeepAlive": True,
    "ProcessType": "Background",
    "UserName": "root",
    "GroupName": "wheel",
}:
    fail("routing broker LaunchDaemon authority is invalid")
try:
    with launcher_info.open("rb") as stream:
        launcher = plistlib.load(stream)
except (OSError, plistlib.InvalidFileException) as error:
    fail(f"launcher Info.plist is invalid: {type(error).__name__}")
if set(launcher) != {
    "CFBundleDevelopmentRegion", "CFBundleDisplayName", "CFBundleExecutable",
    "CFBundleIdentifier", "CFBundleInfoDictionaryVersion", "CFBundleName",
    "CFBundlePackageType", "CFBundleShortVersionString", "CFBundleVersion",
    "LSMinimumSystemVersion", "LSUIElement", "NSHighResolutionCapable", "NSPrincipalClass",
}:
    fail("launcher Info.plist has unexpected keys")
if launcher["CFBundleIdentifier"] != "ai.webcook.wcf-client.launcher" or \
        launcher["CFBundleExecutable"] != "WebCook Firewall" or \
        launcher["CFBundlePackageType"] != "APPL" or \
        launcher["CFBundleShortVersionString"] != launcher["CFBundleVersion"] or \
        launcher["LSMinimumSystemVersion"] != "12.0" or launcher["LSUIElement"] is not True:
    fail("launcher Info.plist identity is invalid")

try:
    distribution_root = ET.parse(distribution).getroot()
except (ET.ParseError, OSError) as error:
    fail(f"Distribution metadata is invalid: {type(error).__name__}")
domains = distribution_root.findall("./domains")
if len(domains) != 1 or domains[0].attrib != {
    "enable_anywhere": "false",
    "enable_currentUserHome": "false",
    "enable_localSystem": "true",
}:
    fail("package installation domain is not exactly LocalSystem")
welcome = distribution_root.findall("./welcome")
if len(welcome) != 1 or welcome[0].attrib != {"file": "welcome.html"}:
    fail("package welcome page declaration is invalid")
conclusion = distribution_root.findall("./conclusion")
if len(conclusion) != 1 or conclusion[0].attrib != {"file": "conclusion.html"}:
    fail("package conclusion page declaration is invalid")
options = distribution_root.findall("./options")
if len(options) != 1 or set(options[0].attrib.get("hostArchitectures", "").split(",")) != {"arm64", "x86_64"}:
    fail("package host architecture restriction is invalid")
os_versions = distribution_root.findall(".//os-version")
if len(os_versions) != 1 or os_versions[0].attrib != {"min": "12.0.0"}:
    fail("package minimum macOS version is invalid")

try:
    metadata = ET.parse(package_info).getroot()
except (ET.ParseError, OSError) as error:
    fail(f"component metadata is invalid: {type(error).__name__}")
if metadata.tag != "pkg-info" or metadata.get("identifier") != "ai.webcook.wcf-client":
    fail("component package identity is invalid")
package_version = metadata.get("version", "")
if metadata.get("minimumSystemVersion") != "12.0":
    fail("component minimum macOS version is invalid")
if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", package_version):
    fail("component package version is not strict X.Y.Z")
if requested != "latest" and package_version != requested[1:]:
    fail("component package version does not match requested release")
if launcher["CFBundleVersion"] != package_version:
    fail("launcher and component versions do not match")
print(package_version)
PY
  }
  PACKAGE_PAYLOAD_VERSION="$(emit_macos_package_validator | \
    /usr/bin/python3 - "$EXPANDED" "$RESOLVED_TAG")" || \
    die "package payload structure verification failed"
  /usr/bin/codesign --verify --strict --verbose=2 "$PAYLOAD_CLIENT" >/dev/null 2>&1 ||
    die "package payload client code signature verification failed"
  PAYLOAD_SIGNATURE="$TMP/payload-signature.txt"
  /usr/bin/codesign --display --verbose=4 "$PAYLOAD_CLIENT" >"$PAYLOAD_SIGNATURE" 2>&1 ||
    die "package payload client code signature is unreadable"
  [ "$(grep -Ec '^Authority=Developer ID Application: .+' "$PAYLOAD_SIGNATURE")" = "1" ] ||
    die "package payload client is not Developer ID Application signed"
  grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$PAYLOAD_SIGNATURE" ||
    die "package payload client is not signed by the trusted Apple signing team"
  PAYLOAD_MUTATOR="$PAYLOAD_ROOT$MUTATOR"
  /usr/bin/codesign --verify --strict --verbose=2 "$PAYLOAD_MUTATOR" >/dev/null 2>&1 ||
    die "package payload routing mutator code signature verification failed"
  PAYLOAD_MUTATOR_SIGNATURE="$TMP/payload-mutator-signature.txt"
  /usr/bin/codesign --display --verbose=4 "$PAYLOAD_MUTATOR" >"$PAYLOAD_MUTATOR_SIGNATURE" 2>&1 ||
    die "package payload routing mutator code signature is unreadable"
  [ "$(grep -Ec '^Authority=Developer ID Application: .+' "$PAYLOAD_MUTATOR_SIGNATURE")" = "1" ] ||
    die "package payload routing mutator is not Developer ID Application signed"
  grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$PAYLOAD_MUTATOR_SIGNATURE" ||
    die "package payload routing mutator is not signed by the trusted Apple signing team"
  PAYLOAD_LAUNCHER_APP="$PAYLOAD_ROOT$LAUNCHER_APP"
  PAYLOAD_LAUNCHER_EXECUTABLE="$PAYLOAD_ROOT$LAUNCHER_EXECUTABLE"
  /usr/bin/codesign --verify --strict --verbose=2 "$PAYLOAD_LAUNCHER_APP" >/dev/null 2>&1 ||
    die "package payload launcher bundle code signature verification failed"
  PAYLOAD_LAUNCHER_SIGNATURE="$TMP/payload-launcher-signature.txt"
  /usr/bin/codesign --display --verbose=4 "$PAYLOAD_LAUNCHER_APP" >"$PAYLOAD_LAUNCHER_SIGNATURE" 2>&1 ||
    die "package payload launcher signature is unreadable"
  [ "$(grep -Ec '^Authority=Developer ID Application: .+' "$PAYLOAD_LAUNCHER_SIGNATURE")" = "1" ] ||
    die "package payload launcher is not Developer ID Application signed"
  grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$PAYLOAD_LAUNCHER_SIGNATURE" ||
    die "package payload launcher is not signed by the trusted Apple signing team"
  PAYLOAD_LAUNCHER_ARCHS="$(/usr/bin/lipo -archs "$PAYLOAD_LAUNCHER_EXECUTABLE" 2>/dev/null || true)"
  [ "$(printf '%s\n' "$PAYLOAD_LAUNCHER_ARCHS" | wc -w | tr -d ' ')" = "2" ] && \
    case " $PAYLOAD_LAUNCHER_ARCHS " in *' arm64 '*) true ;; *) false ;; esac && \
    case " $PAYLOAD_LAUNCHER_ARCHS " in *' x86_64 '*) true ;; *) false ;; esac || \
    die "package payload launcher is not exactly universal"
  PAYLOAD_LAUNCHER_BUILDS="$(/usr/bin/xcrun vtool -show-build "$PAYLOAD_LAUNCHER_EXECUTABLE" 2>/dev/null || true)"
  [ "$(printf '%s\n' "$PAYLOAD_LAUNCHER_BUILDS" | grep -c '^[[:space:]]*minos 12\.0$')" = "2" ] ||
    die "package payload launcher deployment targets are invalid"
  PAYLOAD_REPORTED_VERSION="$("$PAYLOAD_CLIENT" --version 2>/dev/null)" ||
    die "package payload client failed its version check"
  [ "$PAYLOAD_REPORTED_VERSION" = "wcf-client $PACKAGE_PAYLOAD_VERSION" ] ||
    die "package payload client and component versions do not match"
  if [ "$PAYLOAD_REPORTED_VERSION" != "wcf-client ${RESOLVED_TAG#v}" ]; then
    die "package payload client version does not match requested release"
  fi

  command -v sudo >/dev/null 2>&1 || die "sudo is required to install the macOS package"
  macos_install_identity_is_current || \
    die "active macOS console identity changed before privileged installation"
  /usr/bin/sudo -v
  ROOT_STAGE="$(/usr/bin/sudo -n /usr/bin/mktemp -d \
    /private/var/tmp/wcf-client-install.XXXXXX)" || \
    die "could not create private root package staging"
  case "$ROOT_STAGE" in /private/var/tmp/wcf-client-install.*) ;; *) die "root package staging path is unsafe" ;; esac
  ROOT_STAGE_LEAF="${ROOT_STAGE#/private/var/tmp/wcf-client-install.}"
  printf '%s\n' "$ROOT_STAGE_LEAF" | grep -Eq '^[A-Za-z0-9]{6,}$' || \
    die "root package staging name is unsafe"
  [ -d "$ROOT_STAGE" ] && [ ! -L "$ROOT_STAGE" ] && \
    [ "$(stat -f '%u:%Lp' "$ROOT_STAGE" 2>/dev/null || true)" = "0:700" ] || \
    die "root package staging directory is unsafe"
  ROOT_PACKAGE="$ROOT_STAGE/$ARTIFACT"
  /usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 0600 \
    "$TMP/$ARTIFACT" "$ROOT_PACKAGE" || die "could not stage the verified package as root"
  /usr/bin/sudo -n /bin/test -f "$ROOT_PACKAGE" && \
    /usr/bin/sudo -n /bin/test ! -L "$ROOT_PACKAGE" && \
    [ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%Lp:%l' "$ROOT_PACKAGE" 2>/dev/null || true)" = "0:600:1" ] || \
    die "root-staged package object is unsafe"
  ROOT_ACTUAL="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$ROOT_PACKAGE" | awk '{ print $1 }')" || \
    die "root-staged package checksum could not be computed"
  [ "$ROOT_ACTUAL" = "$EXPECTED" ] || die "root-staged package checksum verification failed"

  ROOT_PACKAGE_SIGNATURE="$TMP/root-package-signature.txt"
  /usr/bin/sudo -n /usr/sbin/pkgutil --check-signature "$ROOT_PACKAGE" \
    >"$ROOT_PACKAGE_SIGNATURE" 2>&1 || die "root-staged package signature verification failed"
  grep -Eq "^[[:space:]]*1\.[[:space:]]+Developer ID Installer: .+ \(${EXPECTED_APPLE_TEAM_ID}\)[[:space:]]*$" \
    "$ROOT_PACKAGE_SIGNATURE" || \
    die "root-staged package is not signed by the trusted Developer ID Installer team"
  /usr/bin/sudo -n /usr/sbin/spctl --assess --type install --verbose=2 \
    "$ROOT_PACKAGE" >/dev/null 2>&1 || die "Gatekeeper rejected the root-staged package"
  /usr/bin/sudo -n /usr/bin/xcrun stapler validate "$ROOT_PACKAGE" >/dev/null 2>&1 || \
    die "root-staged package does not contain a valid notarization ticket"

  ROOT_EXPANDED="$ROOT_STAGE/expanded-package"
  /usr/bin/sudo -n /usr/sbin/pkgutil --expand-full "$ROOT_PACKAGE" "$ROOT_EXPANDED" \
    >/dev/null 2>&1 || die "root-staged package payload expansion failed"
  ROOT_PACKAGE_PAYLOAD_VERSION="$(emit_macos_package_validator | \
    /usr/bin/sudo -n /usr/bin/python3 - "$ROOT_EXPANDED" "$RESOLVED_TAG")" || \
    die "root-staged package payload structure verification failed"
  [ "$ROOT_PACKAGE_PAYLOAD_VERSION" = "$PACKAGE_PAYLOAD_VERSION" ] || \
    die "root-staged package metadata changed after caller verification"
  ROOT_PAYLOAD_ROOT="$ROOT_EXPANDED/wcf-client-component.pkg/Payload"
  ROOT_PAYLOAD_CLIENT="$ROOT_PAYLOAD_ROOT$INSTALLED"
  ROOT_PAYLOAD_MUTATOR="$ROOT_PAYLOAD_ROOT$MUTATOR"
  /usr/bin/sudo -n /usr/bin/codesign --verify --strict --verbose=2 \
    "$ROOT_PAYLOAD_CLIENT" >/dev/null 2>&1 || \
    die "root-staged package client code signature verification failed"
  ROOT_PAYLOAD_SIGNATURE="$TMP/root-payload-signature.txt"
  /usr/bin/sudo -n /usr/bin/codesign --display --verbose=4 "$ROOT_PAYLOAD_CLIENT" \
    >"$ROOT_PAYLOAD_SIGNATURE" 2>&1 || \
    die "root-staged package client code signature is unreadable"
  [ "$(grep -Ec '^Authority=Developer ID Application: .+' "$ROOT_PAYLOAD_SIGNATURE")" = "1" ] && \
    grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$ROOT_PAYLOAD_SIGNATURE" || \
    die "root-staged package client is not signed by the trusted Apple signing team"
  /usr/bin/sudo -n /usr/bin/codesign --verify --strict --verbose=2 \
    "$ROOT_PAYLOAD_MUTATOR" >/dev/null 2>&1 || \
    die "root-staged routing mutator code signature verification failed"
  ROOT_PAYLOAD_MUTATOR_SIGNATURE="$TMP/root-payload-mutator-signature.txt"
  /usr/bin/sudo -n /usr/bin/codesign --display --verbose=4 "$ROOT_PAYLOAD_MUTATOR" \
    >"$ROOT_PAYLOAD_MUTATOR_SIGNATURE" 2>&1 || \
    die "root-staged routing mutator code signature is unreadable"
  [ "$(grep -Ec '^Authority=Developer ID Application: .+' "$ROOT_PAYLOAD_MUTATOR_SIGNATURE")" = "1" ] && \
    grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$ROOT_PAYLOAD_MUTATOR_SIGNATURE" || \
    die "root-staged routing mutator is not signed by the trusted Apple signing team"
  ROOT_PAYLOAD_LAUNCHER_APP="$ROOT_PAYLOAD_ROOT$LAUNCHER_APP"
  ROOT_PAYLOAD_LAUNCHER_EXECUTABLE="$ROOT_PAYLOAD_ROOT$LAUNCHER_EXECUTABLE"
  /usr/bin/sudo -n /usr/bin/codesign --verify --strict --verbose=2 \
    "$ROOT_PAYLOAD_LAUNCHER_APP" >/dev/null 2>&1 || \
    die "root-staged launcher bundle code signature verification failed"
  ROOT_PAYLOAD_LAUNCHER_SIGNATURE="$TMP/root-payload-launcher-signature.txt"
  /usr/bin/sudo -n /usr/bin/codesign --display --verbose=4 "$ROOT_PAYLOAD_LAUNCHER_APP" \
    >"$ROOT_PAYLOAD_LAUNCHER_SIGNATURE" 2>&1 || \
    die "root-staged launcher signature is unreadable"
  [ "$(grep -Ec '^Authority=Developer ID Application: .+' "$ROOT_PAYLOAD_LAUNCHER_SIGNATURE")" = "1" ] && \
    grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$ROOT_PAYLOAD_LAUNCHER_SIGNATURE" || \
    die "root-staged launcher is not signed by the trusted Apple signing team"
  ROOT_PAYLOAD_LAUNCHER_ARCHS="$(/usr/bin/sudo -n /usr/bin/lipo -archs \
    "$ROOT_PAYLOAD_LAUNCHER_EXECUTABLE" 2>/dev/null || true)"
  [ "$(printf '%s\n' "$ROOT_PAYLOAD_LAUNCHER_ARCHS" | wc -w | tr -d ' ')" = 2 ] && \
    case " $ROOT_PAYLOAD_LAUNCHER_ARCHS " in *' arm64 '*) true ;; *) false ;; esac && \
    case " $ROOT_PAYLOAD_LAUNCHER_ARCHS " in *' x86_64 '*) true ;; *) false ;; esac || \
    die "root-staged launcher is not exactly universal"
  ROOT_PAYLOAD_LAUNCHER_BUILDS="$(/usr/bin/sudo -n /usr/bin/xcrun vtool -show-build \
    "$ROOT_PAYLOAD_LAUNCHER_EXECUTABLE" 2>/dev/null || true)"
  [ "$(printf '%s\n' "$ROOT_PAYLOAD_LAUNCHER_BUILDS" | grep -c '^[[:space:]]*minos 12\.0$')" = 2 ] || \
    die "root-staged launcher deployment targets are invalid"
  ROOT_PAYLOAD_REPORTED_VERSION="$(/usr/bin/sudo -n "$ROOT_PAYLOAD_CLIENT" --version 2>/dev/null)" || \
    die "root-staged package client failed its version check"
  [ "$ROOT_PAYLOAD_REPORTED_VERSION" = "wcf-client $ROOT_PACKAGE_PAYLOAD_VERSION" ] || \
    die "root-staged package client and component versions do not match"

  ROOT_PAYLOAD_UNINSTALLER="$ROOT_PAYLOAD_ROOT$UNINSTALLER"
  ROOT_PAYLOAD_BROKER_PLIST="$ROOT_PAYLOAD_ROOT$BROKER_PLIST"
  ROOT_PAYLOAD_LAUNCHER_INFO="$ROOT_PAYLOAD_ROOT$LAUNCHER_INFO"
  ROOT_PAYLOAD_LAUNCHER_RESOURCES="$ROOT_PAYLOAD_ROOT$LAUNCHER_RESOURCES"
  ROOT_CANDIDATE_BINARY_SHA256="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$ROOT_PAYLOAD_CLIENT" | awk '{print $1}')"
  ROOT_CANDIDATE_UNINSTALLER_SHA256="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$ROOT_PAYLOAD_UNINSTALLER" | awk '{print $1}')"
  ROOT_CANDIDATE_MUTATOR_SHA256="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$ROOT_PAYLOAD_MUTATOR" | awk '{print $1}')"
  ROOT_CANDIDATE_BROKER_PLIST_SHA256="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$ROOT_PAYLOAD_BROKER_PLIST" | awk '{print $1}')"
  ROOT_CANDIDATE_LAUNCHER_SHA256="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$ROOT_PAYLOAD_LAUNCHER_EXECUTABLE" | awk '{print $1}')"
  ROOT_CANDIDATE_LAUNCHER_INFO_SHA256="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$ROOT_PAYLOAD_LAUNCHER_INFO" | awk '{print $1}')"
  ROOT_CANDIDATE_LAUNCHER_RESOURCES_SHA256="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$ROOT_PAYLOAD_LAUNCHER_RESOURCES" | awk '{print $1}')"
  for ROOT_CANDIDATE_HASH in "$ROOT_CANDIDATE_BINARY_SHA256" "$ROOT_CANDIDATE_UNINSTALLER_SHA256" \
    "$ROOT_CANDIDATE_MUTATOR_SHA256" "$ROOT_CANDIDATE_BROKER_PLIST_SHA256" \
    "$ROOT_CANDIDATE_LAUNCHER_SHA256" "$ROOT_CANDIDATE_LAUNCHER_INFO_SHA256" \
    "$ROOT_CANDIDATE_LAUNCHER_RESOURCES_SHA256"; do
    printf '%s\n' "$ROOT_CANDIDATE_HASH" | grep -Eq '^[0-9a-f]{64}$' || \
      die "root-staged candidate identity is invalid"
  done

  macos_install_identity_is_current || \
    die "active macOS console identity changed at the privileged installation boundary"
  INSTALL_NONCE="$(/usr/bin/uuidgen | tr -d '-' | tr '[:upper:]' '[:lower:]')"
  printf '%s\n' "$INSTALL_NONCE" | grep -Eq '^[0-9a-f]{32}$' || \
    die "could not create install owner request nonce"
  INSTALL_REQUEST="/private/var/db/ai.webcook.wcf-client.install-request/$INSTALL_NONCE.request"
  /usr/bin/sudo -n /bin/sh -s -- \
    "$ROOT_PACKAGE" "$EXPECTED" "$INSTALL_NONCE" \
    "$INSTALL_USER" "$INSTALL_UID" "$INSTALL_HOME" "$INSTALL_GENERATED_UID" \
    "$ROOT_PACKAGE_PAYLOAD_VERSION" "$ROOT_CANDIDATE_BINARY_SHA256" \
    "$ROOT_CANDIDATE_UNINSTALLER_SHA256" "$ROOT_CANDIDATE_MUTATOR_SHA256" \
    "$ROOT_CANDIDATE_BROKER_PLIST_SHA256" "$ROOT_CANDIDATE_LAUNCHER_SHA256" \
    "$ROOT_CANDIDATE_LAUNCHER_INFO_SHA256" "$ROOT_CANDIDATE_LAUNCHER_RESOURCES_SHA256" <<'ROOT_INSTALL'
set -eu
umask 077
PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
root_package="$1"
expected_hash="$2"
request_nonce="$3"
owner_user="$4"
owner_uid="$5"
owner_home="$6"
owner_guid="$7"
candidate_version="$8"
candidate_binary="$9"
shift 9
candidate_uninstaller="$1"
candidate_mutator="$2"
candidate_plist="$3"
candidate_launcher="$4"
candidate_launcher_info="$5"
candidate_launcher_resources="$6"
request_dir="/private/var/db/ai.webcook.wcf-client.install-request"
request_path="$request_dir/$request_nonce.request"

macos_process_text_paths() {
  /usr/sbin/lsof -a -p "$1" -d txt -Fn 2>/dev/null | \
    /usr/bin/sed -n 's/^n//p' | /usr/bin/sed '\|^/usr/lib/dyld$|d'
}

[ -f "$root_package" ] && [ ! -L "$root_package" ] && \
  [ "$(/usr/bin/stat -f '%u:%Lp:%l' "$root_package" 2>/dev/null || true)" = "0:600:1" ] || \
  { echo "wcf-client install: root-staged package changed at installer exec boundary" >&2; exit 1; }
[ "$(/usr/bin/shasum -a 256 "$root_package" | awk '{print $1}')" = "$expected_hash" ] || \
  { echo "wcf-client install: root-staged package hash changed at installer exec boundary" >&2; exit 1; }
if [ -e "$request_dir" ] || [ -L "$request_dir" ]; then
  [ -d "$request_dir" ] && [ ! -L "$request_dir" ] && \
    [ "$(/usr/bin/stat -f '%u:%Lp' "$request_dir" 2>/dev/null || true)" = "0:700" ] || \
    { echo "wcf-client install: protected install owner request directory is unsafe" >&2; exit 1; }
  stale_entries="$(/usr/bin/find "$request_dir" -mindepth 1 -maxdepth 1 -print 2>/dev/null || true)"
  [ "$(printf '%s\n' "$stale_entries" | /usr/bin/sed '/^$/d' | /usr/bin/wc -l | /usr/bin/tr -d ' ')" = 1 ] || \
    { echo "wcf-client install: protected install owner request directory is ambiguous" >&2; exit 1; }
  stale_request="$stale_entries"
  stale_name="${stale_request##*/}"
  printf '%s\n' "$stale_name" | /usr/bin/grep -Eq '^[0-9a-f]{32}\.request$' || \
    { echo "wcf-client install: protected install owner request filename is invalid" >&2; exit 1; }
  [ -f "$stale_request" ] && [ ! -L "$stale_request" ] && \
    [ "$(/usr/bin/stat -f '%u:%Lp:%l' "$stale_request" 2>/dev/null || true)" = "0:600:1" ] && \
    [ "$(/usr/bin/stat -f '%z' "$stale_request" 2>/dev/null || echo 4097)" -le 4096 ] || \
    { echo "wcf-client install: protected install owner request is unsafe" >&2; exit 1; }
  stale_snapshot="$(/usr/bin/mktemp /private/var/db/.ai.webcook.wcf-client.install-request.audit.XXXXXX)"
  cleanup_stale_snapshot() { /bin/rm -f "$stale_snapshot"; }
  trap cleanup_stale_snapshot EXIT HUP INT TERM
  /usr/bin/head -c 4097 "$stale_request" >"$stale_snapshot"
  /usr/bin/cmp "$stale_request" "$stale_snapshot" >/dev/null 2>&1 || \
    { echo "wcf-client install: protected install owner request changed while reading" >&2; exit 1; }
  [ "$(/usr/bin/wc -l <"$stale_snapshot" | /usr/bin/tr -d ' ')" = 17 ] && \
    [ "$(/usr/bin/sed -n '1p' "$stale_snapshot")" = schema=2 ] && \
    [ "$(/usr/bin/sed -n '17p' "$stale_snapshot")" = end=1 ] || \
    { echo "wcf-client install: protected install owner request schema is invalid" >&2; exit 1; }
  stale_pid_line="$(/usr/bin/sed -n '2p' "$stale_snapshot")"
  stale_boot_line="$(/usr/bin/sed -n '3p' "$stale_snapshot")"
  stale_nonce_line="$(/usr/bin/sed -n '4p' "$stale_snapshot")"
  stale_user_line="$(/usr/bin/sed -n '5p' "$stale_snapshot")"
  stale_uid_line="$(/usr/bin/sed -n '6p' "$stale_snapshot")"
  stale_home_line="$(/usr/bin/sed -n '7p' "$stale_snapshot")"
  stale_guid_line="$(/usr/bin/sed -n '8p' "$stale_snapshot")"
  stale_version_line="$(/usr/bin/sed -n '9p' "$stale_snapshot")"
  stale_pid="${stale_pid_line#installer_pid=}"
  stale_boot="${stale_boot_line#boot_id=}"
  stale_nonce="${stale_nonce_line#nonce=}"
  stale_user="${stale_user_line#owner_user=}"
  stale_uid="${stale_uid_line#owner_uid=}"
  stale_home="${stale_home_line#owner_home=}"
  stale_guid="${stale_guid_line#owner_generated_uid=}"
  stale_version="${stale_version_line#candidate_package_version=}"
  [ "$stale_pid_line" = "installer_pid=$stale_pid" ] && \
    [ "$stale_boot_line" = "boot_id=$stale_boot" ] && \
    [ "$stale_nonce_line" = "nonce=$stale_nonce" ] && \
    [ "$stale_user_line" = "owner_user=$stale_user" ] && \
    [ "$stale_uid_line" = "owner_uid=$stale_uid" ] && \
    [ "$stale_home_line" = "owner_home=$stale_home" ] && \
    [ "$stale_guid_line" = "owner_generated_uid=$stale_guid" ] && \
    [ "$stale_version_line" = "candidate_package_version=$stale_version" ] && \
    [ "$stale_name" = "$stale_nonce.request" ] || \
    { echo "wcf-client install: protected install owner request identity is invalid" >&2; exit 1; }
  case "$stale_pid" in ""|0|*[!0-9]*) echo "wcf-client install: protected install owner request PID is invalid" >&2; exit 1 ;; esac
  case "$stale_boot" in ""|*[!0-9]*) echo "wcf-client install: protected install owner request boot identity is invalid" >&2; exit 1 ;; esac
  case "$stale_user" in ""|root|loginwindow|*[!A-Za-z0-9._-]*) echo "wcf-client install: protected install owner request user is invalid" >&2; exit 1 ;; esac
  case "$stale_uid" in ""|0|*[!0-9]*) echo "wcf-client install: protected install owner request UID is invalid" >&2; exit 1 ;; esac
  case "$stale_home" in /*) ;; *) echo "wcf-client install: protected install owner request home is invalid" >&2; exit 1 ;; esac
  printf '%s\n' "$stale_guid" | /usr/bin/grep -Eq \
    '^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$' || \
    { echo "wcf-client install: protected install owner request stable identity is invalid" >&2; exit 1; }
  printf '%s\n' "$stale_version" | /usr/bin/grep -Eq \
    '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || \
    { echo "wcf-client install: protected install owner request version is invalid" >&2; exit 1; }
  stale_hash_line=10
  for stale_hash_key in candidate_binary_sha256 candidate_uninstaller_sha256 \
    candidate_mutator_sha256 candidate_broker_plist_sha256 candidate_launcher_sha256 \
    candidate_launcher_info_sha256 candidate_launcher_resources_sha256; do
    stale_hash_record="$(/usr/bin/sed -n "${stale_hash_line}p" "$stale_snapshot")"
    stale_hash="${stale_hash_record#"$stale_hash_key"=}"
    [ "$stale_hash_record" = "$stale_hash_key=$stale_hash" ] && \
      printf '%s\n' "$stale_hash" | /usr/bin/grep -Eq '^[0-9a-f]{64}$' || \
      { echo "wcf-client install: protected install owner request candidate identity is invalid" >&2; exit 1; }
    stale_hash_line=$((stale_hash_line + 1))
  done
  current_boot="$(/usr/sbin/sysctl -n kern.boottime 2>/dev/null | /usr/bin/sed -E 's/^.*sec = ([0-9]+),.*$/\1/')"
  case "$current_boot" in ""|*[!0-9]*) echo "wcf-client install: boot identity is unavailable" >&2; exit 1 ;; esac
  stale_live=0
  if [ "$stale_boot" = "$current_boot" ] && \
     [ "$(/bin/ps -p "$stale_pid" -o uid= 2>/dev/null | /usr/bin/tr -d ' ')" = 0 ] && \
     [ "$(macos_process_text_paths "$stale_pid")" = /usr/sbin/installer ]; then
    stale_live=1
  fi
  [ "$stale_live" = 0 ] || \
    { echo "wcf-client install: another protected install owner request is live" >&2; exit 1; }
  /usr/bin/cmp "$stale_request" "$stale_snapshot" >/dev/null 2>&1 || \
    { echo "wcf-client install: stale protected install owner request changed before reclamation" >&2; exit 1; }
  /bin/rm -f "$stale_request"
  /bin/rmdir "$request_dir" || \
    { echo "wcf-client install: stale protected install owner request directory changed" >&2; exit 1; }
  /bin/rm -f "$stale_snapshot"
  trap - EXIT HUP INT TERM
  /bin/sync
fi
/bin/mkdir -m 0700 "$request_dir"
/usr/sbin/chown 0:0 "$request_dir"
request_stage="$(/usr/bin/mktemp "/private/var/db/.ai.webcook.wcf-client.install-request.$request_nonce.XXXXXX")"
cleanup_request_stage() { /bin/rm -f "$request_stage"; }
trap cleanup_request_stage EXIT HUP INT TERM
boot_id="$(/usr/sbin/sysctl -n kern.boottime 2>/dev/null | /usr/bin/sed -E 's/^.*sec = ([0-9]+),.*$/\1/')"
case "$boot_id" in ""|*[!0-9]*) echo "wcf-client install: boot identity is unavailable" >&2; exit 1 ;; esac
/usr/bin/printf 'schema=2\ninstaller_pid=%s\nboot_id=%s\nnonce=%s\nowner_user=%s\nowner_uid=%s\nowner_home=%s\nowner_generated_uid=%s\ncandidate_package_version=%s\ncandidate_binary_sha256=%s\ncandidate_uninstaller_sha256=%s\ncandidate_mutator_sha256=%s\ncandidate_broker_plist_sha256=%s\ncandidate_launcher_sha256=%s\ncandidate_launcher_info_sha256=%s\ncandidate_launcher_resources_sha256=%s\nend=1\n' \
  "$$" "$boot_id" "$request_nonce" "$owner_user" "$owner_uid" "$owner_home" "$owner_guid" \
  "$candidate_version" "$candidate_binary" "$candidate_uninstaller" "$candidate_mutator" \
  "$candidate_plist" "$candidate_launcher" "$candidate_launcher_info" \
  "$candidate_launcher_resources" >"$request_stage"
/bin/chmod 0600 "$request_stage"
/bin/ln "$request_stage" "$request_path"
/bin/rm -f "$request_stage"
trap - EXIT HUP INT TERM
/bin/sync
exec /usr/sbin/installer -pkg "$root_package" -target /
ROOT_INSTALL
  TRANSACTION_ROOT="/private/var/db/ai.webcook.wcf-client.install-transaction"
  TRANSACTION_ACTIVE="$TRANSACTION_ROOT/active"
  TRANSACTION_DEADLINE=$(( $(date +%s) + 45 ))
  while /usr/bin/sudo -n /bin/test -e "$TRANSACTION_ACTIVE" || \
        /usr/bin/sudo -n /bin/test -L "$TRANSACTION_ACTIVE"; do
    [ "$(date +%s)" -lt "$TRANSACTION_DEADLINE" ] || \
      die "installed package receipt transaction was not reconciled by the routing broker"
    sleep 1
  done
  [ -d "$TRANSACTION_ROOT" ] && [ ! -L "$TRANSACTION_ROOT" ] && \
    [ "$(stat -f '%u:%Lp' "$TRANSACTION_ROOT" 2>/dev/null || true)" = "0:700" ] && \
    [ -z "$(/usr/bin/sudo -n /usr/bin/find "$TRANSACTION_ROOT" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)" ] || \
    die "installed package lifecycle transaction root is not pristine"
  [ -f "$INSTALLED" ] && [ ! -L "$INSTALLED" ] && [ -x "$INSTALLED" ] || \
    die "package did not install the expected client"
  [ -f "$UNINSTALLER" ] && [ ! -L "$UNINSTALLER" ] && [ -x "$UNINSTALLER" ] || \
    die "package did not install its uninstaller"
  [ -f "$MUTATOR" ] && [ ! -L "$MUTATOR" ] && [ "$(stat -f '%u:%Lp' "$MUTATOR")" = "0:700" ] || \
    die "package did not install its protected routing mutator"
  [ -f "$BROKER_PLIST" ] && [ ! -L "$BROKER_PLIST" ] && \
    [ "$(stat -f '%u:%Lp' "$BROKER_PLIST")" = "0:644" ] || \
    die "package did not install its protected routing broker LaunchDaemon"
  [ -d "$BROKER_RUNTIME" ] && [ ! -L "$BROKER_RUNTIME" ] && \
    [ "$(stat -f '%u:%Lp' "$BROKER_RUNTIME")" = "0:755" ] || \
    die "package did not install its protected routing runtime"
  [ -d "$BROKER_STATE" ] && [ ! -L "$BROKER_STATE" ] && \
    [ "$(stat -f '%u:%Lp' "$BROKER_STATE")" = "0:700" ] || \
    die "package did not install its protected routing state"
  [ -L "$INSTALLED_LINK" ] && [ "$(readlink "$INSTALLED_LINK")" = "$INSTALLED" ] || \
    die "package did not install the stable client command"
  [ -L "$UNINSTALLER_LINK" ] && [ "$(readlink "$UNINSTALLER_LINK")" = "$UNINSTALLER" ] || \
    die "package did not install the stable uninstall command"
  /usr/bin/codesign --verify --strict --verbose=2 "$INSTALLED" >/dev/null 2>&1 || \
    die "installed client code signature verification failed"
  INSTALLED_SIGNATURE="$TMP/installed-signature.txt"
  /usr/bin/codesign --display --verbose=4 "$INSTALLED" >"$INSTALLED_SIGNATURE" 2>&1 ||
    die "installed client code signature is unreadable"
  grep -Eq '^Authority=Developer ID Application: .+' "$INSTALLED_SIGNATURE" ||
    die "installed client is not Developer ID Application signed"
  grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$INSTALLED_SIGNATURE" ||
    die "installed client is not signed by the trusted Apple signing team"
  /usr/bin/sudo -n /usr/bin/codesign --verify --strict --verbose=2 "$MUTATOR" >/dev/null 2>&1 || \
    die "installed routing mutator code signature verification failed"
  INSTALLED_MUTATOR_SIGNATURE="$TMP/installed-mutator-signature.txt"
  /usr/bin/sudo -n /usr/bin/codesign --display --verbose=4 "$MUTATOR" >"$INSTALLED_MUTATOR_SIGNATURE" 2>&1 ||
    die "installed routing mutator code signature is unreadable"
  grep -Eq '^Authority=Developer ID Application: .+' "$INSTALLED_MUTATOR_SIGNATURE" ||
    die "installed routing mutator is not Developer ID Application signed"
  grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$INSTALLED_MUTATOR_SIGNATURE" ||
    die "installed routing mutator is not signed by the trusted Apple signing team"
  [ -d "$LAUNCHER_APP" ] && [ ! -L "$LAUNCHER_APP" ] || \
    die "installed application launcher is missing or unsafe"
  /usr/bin/codesign --verify --strict --verbose=2 "$LAUNCHER_APP" >/dev/null 2>&1 || \
    die "installed application launcher signature verification failed"
  INSTALLED_LAUNCHER_SIGNATURE="$TMP/installed-launcher-signature.txt"
  /usr/bin/codesign --display --verbose=4 "$LAUNCHER_APP" >"$INSTALLED_LAUNCHER_SIGNATURE" 2>&1 ||
    die "installed application launcher signature is unreadable"
  [ "$(grep -Ec '^Authority=Developer ID Application: .+' "$INSTALLED_LAUNCHER_SIGNATURE")" = "1" ] &&
    grep -Fqx "TeamIdentifier=$EXPECTED_APPLE_TEAM_ID" "$INSTALLED_LAUNCHER_SIGNATURE" ||
    die "installed application launcher is not signed by the trusted Apple signing team"

  RECEIPT_METADATA="$TMP/installed-receipt.plist"
  RECEIPT_FILES="$TMP/installed-receipt.files"
  RECEIPT_BOM="$TMP/installed-receipt.bom"
  /usr/sbin/pkgutil --pkg-info-plist ai.webcook.wcf-client >"$RECEIPT_METADATA" &&
    /usr/sbin/pkgutil --files ai.webcook.wcf-client >"$RECEIPT_FILES" &&
    /usr/sbin/pkgutil --lsbom ai.webcook.wcf-client >"$RECEIPT_BOM" ||
    die "installed package receipt metadata, paths, or BOM are unavailable"
  /usr/bin/python3 - "$RECEIPT_METADATA" "$RECEIPT_FILES" "$RECEIPT_BOM" \
    "$ROOT_PACKAGE_PAYLOAD_VERSION" <<'PY'
import os
import plistlib
import sys

metadata_path, files_path, bom_path, expected_version = sys.argv[1:]
for path in (metadata_path, files_path, bom_path):
    view = os.lstat(path)
    if not os.path.isfile(path) or os.path.islink(path) or view.st_size <= 0 or view.st_size > 65536:
        raise SystemExit("installed receipt evidence file is unsafe")
with open(metadata_path, "rb") as stream:
    metadata = plistlib.load(stream)
if metadata.get("pkgid") != "ai.webcook.wcf-client" or \
        metadata.get("pkg-version") != expected_version or \
        metadata.get("volume") != "/" or metadata.get("install-location") not in ("", "/"):
    raise SystemExit("installed package receipt metadata is invalid")

expected = {
    "Applications", "Applications/WebCook Firewall.app",
    "Applications/WebCook Firewall.app/Contents",
    "Applications/WebCook Firewall.app/Contents/Info.plist",
    "Applications/WebCook Firewall.app/Contents/MacOS",
    "Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall",
    "Applications/WebCook Firewall.app/Contents/_CodeSignature",
    "Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources",
    "Library", "Library/Application Support", "Library/Application Support/WebCook",
    "Library/Application Support/WebCook/WCF Client",
    "Library/Application Support/WebCook/WCF Client/Routing Broker",
    "Library/Application Support/WebCook/WCF Client/Run",
    "Library/Application Support/WebCook/WCF Client/bin",
    "Library/Application Support/WebCook/WCF Client/bin/wcf-client",
    "Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall",
    "Library/Application Support/WebCook/WCF Client/uninstall.sh",
    "Library/Application Support/WebCook/WCF Client/wcf-client",
    "Library/Application Support/WebCook/WCF Client/wcf-routing-mutator",
    "Library/LaunchDaemons", "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist",
}

def read_lines(path):
    payload = open(path, "rb").read()
    if not payload.endswith(b"\n") or b"\x00" in payload or b"\r" in payload:
        raise SystemExit("installed receipt inventory bytes are invalid")
    try:
        lines = payload[:-1].decode("utf-8").split("\n")
    except UnicodeDecodeError as error:
        raise SystemExit("installed receipt inventory is not UTF-8") from error
    if not lines or len(lines) != len(set(lines)):
        raise SystemExit("installed receipt inventory is empty or duplicated")
    return lines

files = read_lines(files_path)
if set(files) != expected or any(
        not path or path.startswith(("/", "./")) or
        any(part in {"", ".", ".."} for part in path.split("/")) for path in files):
    raise SystemExit("installed receipt path inventory is not exact")
bom_lines = read_lines(bom_path)
if bom_lines.count(".") != 1:
    raise SystemExit("installed receipt BOM root is invalid")
bom = []
for path in bom_lines:
    if path == ".":
        continue
    if not path.startswith("./"):
        raise SystemExit("installed receipt BOM path is not canonical")
    bom.append(path[2:])
if len(bom) != len(set(bom)) or set(bom) != expected or set(bom) != set(files):
    raise SystemExit("installed receipt path and BOM inventories differ")
PY

  [ "$(stat -f '%u:%Lp:%l' "$INSTALLED")" = '0:755:1' ] && \
    [ "$(/usr/bin/shasum -a 256 "$INSTALLED" | awk '{print $1}')" = "$ROOT_CANDIDATE_BINARY_SHA256" ] && \
    [ "$(stat -f '%u:%Lp:%l' "$UNINSTALLER")" = '0:755:1' ] && \
    [ "$(/usr/bin/shasum -a 256 "$UNINSTALLER" | awk '{print $1}')" = "$ROOT_CANDIDATE_UNINSTALLER_SHA256" ] && \
    [ "$(stat -f '%u:%Lp:%l' "$MUTATOR")" = '0:700:1' ] && \
    [ "$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$MUTATOR" | awk '{print $1}')" = "$ROOT_CANDIDATE_MUTATOR_SHA256" ] && \
    [ "$(stat -f '%u:%Lp:%l' "$BROKER_PLIST")" = '0:644:1' ] && \
    [ "$(/usr/bin/shasum -a 256 "$BROKER_PLIST" | awk '{print $1}')" = "$ROOT_CANDIDATE_BROKER_PLIST_SHA256" ] || \
    die "installed package core payload does not match the verified candidate"
  [ "$(stat -f '%u:%Lp:%l' "$LAUNCHER_EXECUTABLE")" = '0:755:1' ] && \
    [ "$(/usr/bin/shasum -a 256 "$LAUNCHER_EXECUTABLE" | awk '{print $1}')" = "$ROOT_CANDIDATE_LAUNCHER_SHA256" ] && \
    [ "$(stat -f '%u:%Lp:%l' "$LAUNCHER_INFO")" = '0:644:1' ] && \
    [ "$(/usr/bin/shasum -a 256 "$LAUNCHER_INFO" | awk '{print $1}')" = "$ROOT_CANDIDATE_LAUNCHER_INFO_SHA256" ] && \
    [ "$(stat -f '%u:%Lp:%l' "$LAUNCHER_RESOURCES")" = '0:644:1' ] && \
    [ "$(/usr/bin/shasum -a 256 "$LAUNCHER_RESOURCES" | awk '{print $1}')" = "$ROOT_CANDIDATE_LAUNCHER_RESOURCES_SHA256" ] || \
    die "installed application launcher does not match the verified candidate"
  for INSTALLED_LAUNCHER_DIRECTORY in "$LAUNCHER_APP" "$LAUNCHER_APP/Contents" \
    "$LAUNCHER_APP/Contents/MacOS" "$LAUNCHER_APP/Contents/_CodeSignature"; do
    [ -d "$INSTALLED_LAUNCHER_DIRECTORY" ] && [ ! -L "$INSTALLED_LAUNCHER_DIRECTORY" ] && \
      [ "$(stat -f '%u:%g:%Lp' "$INSTALLED_LAUNCHER_DIRECTORY")" = '0:0:755' ] || \
      die "installed application launcher directory is unsafe"
  done
  [ "$(find "$LAUNCHER_APP" -mindepth 1 -print | wc -l | tr -d ' ')" = 6 ] && \
    [ "$(stat -f '%u:%g:%Lp' /Applications)" = "$APPLICATIONS_METADATA_BEFORE" ] || \
    die "installed application launcher topology or Applications authority is invalid"
  /bin/sh -n "$UNINSTALLER" || die "installed package uninstaller is invalid"
  REPORTED_VERSION="$("$INSTALLED" --version 2>/dev/null)" || die "installed client failed its version check"
  case "$REPORTED_VERSION" in
    "wcf-client "*) ;;
    *) die "installed package does not contain WCF Client" ;;
  esac
  INSTALLED_VERSION="${REPORTED_VERSION#wcf-client }"
  printf '%s\n' "$INSTALLED_VERSION" | \
    grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || \
    die "installed client version is not strict X.Y.Z"
  RECEIPT_VERSION="$(/usr/sbin/pkgutil --pkg-info-plist ai.webcook.wcf-client | \
    plutil -extract pkg-version raw -o - -)" || die "installed package receipt is invalid"
  [ "$RECEIPT_VERSION" = "$INSTALLED_VERSION" ] || \
    die "installed client and package receipt versions do not match"
  if [ "$REPORTED_VERSION" != "wcf-client ${RESOLVED_TAG#v}" ]; then
    die "installed client version does not match requested release"
  fi
  [ -f "$OWNER_FILE" ] && [ ! -L "$OWNER_FILE" ] && \
    [ "$(stat -f '%u:%Lp' "$OWNER_FILE")" = "0:600" ] || \
    die "installed routing owner record is missing or unsafe"
  OWNER_IDENTITY="$TMP/installed-owner-identity.txt"
  OWNER_SNAPSHOT="$TMP/installed-owner-record.txt"
  /usr/bin/sudo -n /usr/bin/head -c 4097 "$OWNER_FILE" >"$OWNER_SNAPSHOT" || \
    die "installed routing owner record could not be read"
  [ "$(stat -f '%z' "$OWNER_SNAPSHOT" 2>/dev/null || echo 4097)" -le 4096 ] || \
    die "installed routing owner record is too large"
  /usr/bin/dscl . -read "/Users/$INSTALL_USER" GeneratedUID NFSHomeDirectory RecordName UniqueID \
    >"$OWNER_IDENTITY" 2>/dev/null || die "installed routing owner directory identity is unavailable"
  /usr/bin/python3 - "$OWNER_SNAPSHOT" "$OWNER_IDENTITY" "$INSTALL_USER" "$INSTALL_UID" \
    "$INSTALL_HOME" "$INSTALL_GENERATED_UID" <<'PY'
import pathlib
import re
import sys

(
    owner_path,
    identity_path,
    expected_user,
    expected_uid,
    expected_home,
    expected_generated_uid,
) = sys.argv[1:]
lines = pathlib.Path(owner_path).read_text(encoding="utf-8").splitlines()
if len(lines) != 6 or lines[0] != "schema=2" or lines[-1] != "end=1":
    raise SystemExit("installed routing owner schema is invalid")
owner = {}
for line in lines[1:-1]:
    key, separator, value = line.partition("=")
    if not separator or key in owner:
        raise SystemExit("installed routing owner record is not canonical")
    owner[key] = value
if set(owner) != {"user", "uid", "home", "generated_uid"}:
    raise SystemExit("installed routing owner fields are invalid")
identity = {}
for line in pathlib.Path(identity_path).read_text(encoding="utf-8").splitlines():
    key, separator, value = line.partition(": ")
    if not separator or key in identity:
        raise SystemExit("installed routing directory record is not canonical")
    identity[key] = value
if set(identity) != {"GeneratedUID", "NFSHomeDirectory", "RecordName", "UniqueID"}:
    raise SystemExit("installed routing directory record fields are invalid")
if owner != {
    "user": expected_user,
    "uid": expected_uid,
    "home": expected_home,
    "generated_uid": expected_generated_uid,
} or identity != {
    "GeneratedUID": expected_generated_uid,
    "NFSHomeDirectory": expected_home,
    "RecordName": expected_user,
    "UniqueID": expected_uid,
}:
    raise SystemExit("installed routing owner does not match the preflighted console account")
if not re.fullmatch(r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}", owner["generated_uid"]):
    raise SystemExit("installed routing owner GeneratedUID is invalid")
PY
  BROKER_LAUNCH_STATE="$TMP/installed-broker-launchctl.txt"
  launchctl print "$BROKER_TARGET" >"$BROKER_LAUNCH_STATE" 2>&1 || \
    die "installed routing broker is not loaded"
  [ "$(sed -n 's/^[[:space:]]*path = //p' "$BROKER_LAUNCH_STATE")" = "$BROKER_PLIST" ] && \
    [ "$(sed -n 's/^[[:space:]]*program = //p' "$BROKER_LAUNCH_STATE")" = "$INSTALLED" ] || \
    die "installed routing broker launch identity is invalid"
  BROKER_PID="$(sed -n 's/^[[:space:]]*pid = //p' "$BROKER_LAUNCH_STATE")"
  case "$BROKER_PID" in ''|*[!0-9]*) die "installed routing broker PID is invalid" ;; esac
  [ "$(ps -p "$BROKER_PID" -o uid= 2>/dev/null | tr -d ' ')" = "0" ] && \
    [ "$(macos_process_text_paths "$BROKER_PID")" = "$INSTALLED" ] || \
    die "installed routing broker process identity is invalid"
  [ -S "$BROKER_SOCKET" ] && [ "$(stat -f '%u:%Lp' "$BROKER_SOCKET")" = "$INSTALL_UID:600" ] || \
    die "installed routing broker socket authority is invalid"
  /usr/bin/sudo -n /bin/test ! -e "$BROKER_JOURNAL" && \
    /usr/bin/sudo -n /bin/test ! -L "$BROKER_JOURNAL" || \
    die "installed routing broker retained an unexpected recovery journal"
  "$INSTALLED" --darwin-routing-broker-probe >/dev/null 2>&1 || \
    die "installed routing broker did not pass authenticated readiness"
  echo "Installed: $INSTALLED"
  echo "Run wcf-client to enroll, then wcf-client --install to enable login startup."
  exit 0
fi

case "$DEST" in
  /*) ;;
  *) die "WCF_DEST must be an absolute path" ;;
esac
[ -d "$DEST_DIR" ] || die "destination directory does not exist: $DEST_DIR"

chmod 0755 "$TMP/$ARTIFACT"
REPORTED_VERSION="$("$TMP/$ARTIFACT" --version 2>/dev/null)" || die "downloaded binary failed its version check"
case "$REPORTED_VERSION" in
  "wcf-client "*) ;;
  *) die "downloaded file is not a WCF Client binary" ;;
esac
if [ "$REPORTED_VERSION" != "wcf-client ${RESOLVED_TAG#v}" ]; then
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
