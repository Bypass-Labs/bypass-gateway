#!/bin/sh
# Build the universal macOS WCF Client installer package.
#
# The input binary must already contain both Apple-silicon and Intel slices.
# Its staged, signed copy must report the requested version. Local qualification
# can use --adhoc, which signs the executable for integrity but intentionally
# leaves the package untrusted by Gatekeeper. Public releases must use
# --developer-id and then notarize and staple the exact package produced here.
set -eu
umask 022

usage() {
  cat <<'EOF'
Usage: build-package.sh --binary FILE --version X.Y.Z --output FILE [options]

Options:
  --adhoc                         Ad-hoc sign the installed executable (local QA)
  --developer-id                  Developer ID sign executable and package
  --application-identity NAME     Developer ID Application identity
  --installer-identity NAME       Developer ID Installer identity
  --team-id ID                    Expected 10-character Apple Developer Team ID
  --keychain FILE                 Restrict identity lookup to this keychain
EOF
}

die() {
  echo "macOS package: $*" >&2
  exit 1
}

binary=""
version=""
output=""
identifier="ai.webcook.wcf-client"
signing_mode=""
application_identity=""
installer_identity=""
expected_team_id=""
signing_keychain=""
script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
installer_ui_dir="$script_dir/installer-ui"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --binary) [ "$#" -ge 2 ] || die "--binary requires a value"; binary="$2"; shift 2 ;;
    --version) [ "$#" -ge 2 ] || die "--version requires a value"; version="$2"; shift 2 ;;
    --output) [ "$#" -ge 2 ] || die "--output requires a value"; output="$2"; shift 2 ;;
    --adhoc)
      [ -z "$signing_mode" ] || die "choose exactly one of --adhoc or --developer-id"
      signing_mode="adhoc"
      shift
      ;;
    --developer-id)
      [ -z "$signing_mode" ] || die "choose exactly one of --adhoc or --developer-id"
      signing_mode="developer-id"
      shift
      ;;
    --application-identity) [ "$#" -ge 2 ] || die "--application-identity requires a value"; application_identity="$2"; shift 2 ;;
    --installer-identity) [ "$#" -ge 2 ] || die "--installer-identity requires a value"; installer_identity="$2"; shift 2 ;;
    --team-id) [ "$#" -ge 2 ] || die "--team-id requires a value"; expected_team_id="$2"; shift 2 ;;
    --keychain) [ "$#" -ge 2 ] || die "--keychain requires a value"; signing_keychain="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(uname -s)" = "Darwin" ] || die "package builds require macOS"
[ -n "$binary" ] || die "--binary is required"
[ -f "$binary" ] || die "input binary is not a regular file: $binary"
[ ! -L "$binary" ] || die "input binary must not be a symlink: $binary"
[ -x "$binary" ] || die "input binary is not executable: $binary"
[ -n "$output" ] || die "--output is required"
printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || \
  die "--version must be strict X.Y.Z"
[ -d "$installer_ui_dir" ] && [ ! -L "$installer_ui_dir" ] || \
  die "installer UI source must be a regular non-symlink directory"
for installer_resource in "$installer_ui_dir/welcome.html" "$installer_ui_dir/conclusion.html"; do
  [ -f "$installer_resource" ] && [ ! -L "$installer_resource" ] || \
    die "installer UI resource must be a regular non-symlink file: $installer_resource"
done
for installer_page in "$installer_ui_dir/welcome.html" "$installer_ui_dir/conclusion.html"; do
  [ "$(grep -Fc '<svg class="shield" viewBox="-8 -8 116 116"' "$installer_page")" = "1" ] && \
    grep -Fq '#E8391F' "$installer_page" && grep -Fq '#161311' "$installer_page" || \
    die "installer UI page must contain the exact inline Bypass Gateway mark: $installer_page"
  ! grep -Eiq '<script|(src|href)="https?://' "$installer_page" || \
    die "installer UI page must not contain scripts or remote resources: $installer_page"
done
[ "$signing_mode" = "adhoc" ] || [ "$signing_mode" = "developer-id" ] || \
  die "choose exactly one of --adhoc or --developer-id"
if [ "$signing_mode" = "developer-id" ]; then
  [ -n "$application_identity" ] || die "Developer ID builds require --application-identity"
  [ -n "$installer_identity" ] || die "Developer ID builds require --installer-identity"
  printf '%s\n' "$expected_team_id" | grep -Eq '^[A-Z0-9]{10}$' || \
    die "Developer ID builds require a valid --team-id"
  [ -n "$signing_keychain" ] || die "Developer ID builds require --keychain"
  [ -f "$signing_keychain" ] && [ ! -L "$signing_keychain" ] || \
    die "Developer ID signing keychain must be a regular non-symlink file"
  printf '%s\n' "$application_identity" | \
    grep -Eq '^Developer ID Application: .+ \([A-Z0-9]{10}\)$' || \
    die "--application-identity must be a full Developer ID Application identity"
  printf '%s\n' "$installer_identity" | \
    grep -Eq '^Developer ID Installer: .+ \([A-Z0-9]{10}\)$' || \
    die "--installer-identity must be a full Developer ID Installer identity"
  application_team="$(printf '%s\n' "$application_identity" | sed -E 's/^.*\(([A-Z0-9]{10})\)$/\1/')"
  installer_team="$(printf '%s\n' "$installer_identity" | sed -E 's/^.*\(([A-Z0-9]{10})\)$/\1/')"
  [ "$application_team" = "$installer_team" ] || \
    die "Developer ID Application and Installer identities must use the same team"
  [ "$application_team" = "$expected_team_id" ] || \
    die "Developer ID identities do not match the pinned Apple team"
elif [ -n "$application_identity" ] || [ -n "$installer_identity" ] || \
    [ -n "$expected_team_id" ] || [ -n "$signing_keychain" ]; then
  die "Developer ID identities, team, and keychain are invalid with --adhoc"
fi

for command_name in clang cmp lipo codesign pkgbuild productbuild pkgutil plutil ditto xcrun lsbom mkbom installer install python3; do
  command -v "$command_name" >/dev/null 2>&1 || die "$command_name is required"
done

architectures="$(lipo -archs "$binary")" || die "could not inspect binary architectures"
case " $architectures " in *" arm64 "*) ;; *) die "input binary lacks arm64" ;; esac
case " $architectures " in *" x86_64 "*) ;; *) die "input binary lacks x86_64" ;; esac
[ "$(printf '%s\n' "$architectures" | wc -w | tr -d ' ')" = "2" ] || \
  die "input binary contains unexpected architectures: $architectures"
build_versions="$(xcrun vtool -show-build "$binary")" || die "could not inspect deployment targets"
[ "$(printf '%s\n' "$build_versions" | grep -c '^[[:space:]]*minos 12\.0$')" = "2" ] || \
  die "both slices must target the documented macOS 12.0 minimum"

output_dir="$(dirname "$output")"
[ -d "$output_dir" ] || die "output directory does not exist: $output_dir"
output="$(cd "$output_dir" && pwd -P)/$(basename "$output")"
binary_dir="$(dirname "$binary")"
binary="$(cd "$binary_dir" && pwd -P)/$(basename "$binary")"
[ "$output" != "$binary" ] || die "--output must not replace the input binary"

work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-client-macos-package.XXXXXX")"
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

payload="$work/payload"
install_dir="$payload/Library/Application Support/WebCook/WCF Client"
runtime_dir="$install_dir/Run"
state_dir="$install_dir/Routing Broker"
applications="$payload/Applications"
launcher_app="$applications/WebCook Firewall.app"
launcher_contents="$launcher_app/Contents"
launcher_macos="$launcher_contents/MacOS"
launcher_executable="$launcher_macos/WebCook Firewall"
launcher_info="$launcher_contents/Info.plist"
launch_daemons="$payload/Library/LaunchDaemons"
cli_dir="$install_dir/bin"
package_scripts="$work/scripts"
installer_resources="$work/installer-resources"
mkdir -m 0755 -p "$install_dir" "$runtime_dir" "$launcher_macos" "$launch_daemons" "$cli_dir" \
  "$package_scripts" "$installer_resources"
chmod 0775 "$applications"
mkdir -m 0700 "$state_dir"
ditto "$binary" "$install_dir/wcf-client"
chmod 0755 "$install_dir/wcf-client"
clang -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 -fobjc-arc \
  -Wall -Wextra -Werror -framework Foundation -framework SystemConfiguration \
  "$(dirname "$0")/wcf-routing-mutator.m" -o "$install_dir/wcf-routing-mutator"
chmod 0700 "$install_dir/wcf-routing-mutator"
install -m 0755 "$(dirname "$0")/uninstall.sh" "$install_dir/uninstall.sh"
install -m 0644 "$(dirname "$0")/ai.webcook.wcf-client.routing-broker.plist" \
  "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist"
clang -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 -fobjc-arc \
  -Wall -Wextra -Werror -framework AppKit -DWCF_LAUNCHER_PRODUCTION_BUILD=1 \
  "$(dirname "$0")/wcf-app-launcher.m" -o "$launcher_executable"
chmod 0755 "$launcher_executable"
[ "$(grep -o '__WCF_PACKAGE_VERSION__' "$(dirname "$0")/WebCook Firewall-Info.plist" | wc -l | tr -d ' ')" = "2" ] || \
  die "launcher Info.plist must contain exactly two package-version placeholders"
sed "s|__WCF_PACKAGE_VERSION__|$version|g" \
  "$(dirname "$0")/WebCook Firewall-Info.plist" >"$launcher_info"
chmod 0644 "$launcher_info"
ln -s "/Library/Application Support/WebCook/WCF Client/wcf-client" "$cli_dir/wcf-client"
ln -s "/Library/Application Support/WebCook/WCF Client/uninstall.sh" "$cli_dir/wcf-client-uninstall"
install -m 0755 "$script_dir/postinstall-policy" "$package_scripts/postinstall-policy"
install -m 0644 "$installer_ui_dir/welcome.html" "$installer_resources/welcome.html"
install -m 0644 "$installer_ui_dir/conclusion.html" "$installer_resources/conclusion.html"
install -m 0644 "$installer_ui_dir/license.html" "$installer_resources/license.html"

[ "$(stat -f '%Lp' "$install_dir/wcf-client")" = "755" ] || die "payload binary mode is not 0755"
[ "$(stat -f '%Lp' "$install_dir/uninstall.sh")" = "755" ] || die "payload uninstaller mode is not 0755"
[ "$(stat -f '%Lp' "$install_dir/wcf-routing-mutator")" = "700" ] || die "payload mutator mode is not 0700"
[ "$(stat -f '%Lp' "$launcher_executable")" = "755" ] || die "payload launcher mode is not 0755"
[ "$(stat -f '%Lp' "$launcher_info")" = "644" ] || die "payload launcher Info.plist mode is not 0644"
[ "$(stat -f '%Lp' "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist")" = "644" ] || \
  die "payload routing broker LaunchDaemon mode is not 0644"
for installer_resource in welcome.html conclusion.html; do
  [ "$(stat -f '%Lp' "$installer_resources/$installer_resource")" = "644" ] || \
    die "installer UI resource mode is not 0644: $installer_resource"
done
for payload_directory in "$payload/Library" "$payload/Library/Application Support" \
  "$payload/Library/Application Support/WebCook" "$install_dir" "$runtime_dir" "$launch_daemons" \
  "$cli_dir" "$launcher_app" "$launcher_contents" "$launcher_macos"; do
  [ -d "$payload_directory" ] && [ ! -L "$payload_directory" ] && \
    [ "$(stat -f '%Lp' "$payload_directory")" = "755" ] || \
    die "payload directory mode is not 0755: $payload_directory"
done
[ -d "$applications" ] && [ ! -L "$applications" ] && \
  [ "$(stat -f '%Lp' "$applications")" = "775" ] || \
  die "payload Applications directory mode is not canonical 0775"
[ -d "$state_dir" ] && [ ! -L "$state_dir" ] && [ "$(stat -f '%Lp' "$state_dir")" = "700" ] || \
  die "payload routing broker state directory mode is not 0700"

helper_architectures="$(lipo -archs "$install_dir/wcf-routing-mutator")" || die "could not inspect mutator architectures"
[ "$(printf '%s\n' "$helper_architectures" | wc -w | tr -d ' ')" = "2" ] && \
  case " $helper_architectures " in *" arm64 "*) true ;; *) false ;; esac && \
  case " $helper_architectures " in *" x86_64 "*) true ;; *) false ;; esac || \
  die "routing mutator is not exactly universal: $helper_architectures"
helper_build_versions="$(xcrun vtool -show-build "$install_dir/wcf-routing-mutator")" || \
  die "could not inspect routing mutator deployment targets"
[ "$(printf '%s\n' "$helper_build_versions" | grep -c '^[[:space:]]*minos 12\.0$')" = "2" ] || \
  die "both routing mutator slices must target macOS 12.0"

launcher_architectures="$(lipo -archs "$launcher_executable")" || die "could not inspect launcher architectures"
[ "$(printf '%s\n' "$launcher_architectures" | wc -w | tr -d ' ')" = "2" ] && \
  case " $launcher_architectures " in *" arm64 "*) true ;; *) false ;; esac && \
  case " $launcher_architectures " in *" x86_64 "*) true ;; *) false ;; esac || \
  die "launcher is not exactly universal: $launcher_architectures"
launcher_build_versions="$(xcrun vtool -show-build "$launcher_executable")" || \
  die "could not inspect launcher deployment targets"
[ "$(printf '%s\n' "$launcher_build_versions" | grep -c '^[[:space:]]*minos 12\.0$')" = "2" ] || \
  die "both launcher slices must target macOS 12.0"

plutil -lint "$launcher_info" >/dev/null || die "launcher Info.plist is invalid"
[ "$(grep -c '<key>' "$launcher_info" | tr -d ' ')" = "13" ] || \
  die "launcher Info.plist key set is not exact"
[ "$(plutil -extract CFBundleExecutable raw -o - "$launcher_info")" = "WebCook Firewall" ] && \
  [ "$(plutil -extract CFBundleDisplayName raw -o - "$launcher_info")" = "Bypass Gateway Client" ] && \
  [ "$(plutil -extract CFBundleName raw -o - "$launcher_info")" = "Bypass Gateway Client" ] && \
  [ "$(plutil -extract CFBundleIdentifier raw -o - "$launcher_info")" = "ai.webcook.wcf-client.launcher" ] && \
  [ "$(plutil -extract CFBundlePackageType raw -o - "$launcher_info")" = "APPL" ] && \
  [ "$(plutil -extract CFBundleShortVersionString raw -o - "$launcher_info")" = "$version" ] && \
  [ "$(plutil -extract CFBundleVersion raw -o - "$launcher_info")" = "$version" ] && \
  [ "$(plutil -extract LSMinimumSystemVersion raw -o - "$launcher_info")" = "12.0" ] && \
  [ "$(plutil -extract LSUIElement raw -o - "$launcher_info")" = "true" ] || \
  die "launcher Info.plist identity is invalid"

plutil -lint "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist" >/dev/null || \
  die "routing broker LaunchDaemon plist is invalid"
[ "$(plutil -extract Label raw -o - "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist")" = \
  "ai.webcook.wcf-client.routing-broker" ] || die "routing broker LaunchDaemon label is invalid"
[ "$(plutil -extract ProgramArguments.0 raw -o - "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist")" = \
  "/Library/Application Support/WebCook/WCF Client/wcf-client" ] || \
  die "routing broker LaunchDaemon executable is invalid"
[ "$(plutil -extract ProgramArguments.1 raw -o - "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist")" = \
  "--darwin-routing-broker" ] && \
  ! plutil -extract ProgramArguments.2 raw -o - "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist" >/dev/null 2>&1 || \
  die "routing broker LaunchDaemon arguments are invalid"
[ "$(plutil -extract UserName raw -o - "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist")" = "root" ] && \
  [ "$(plutil -extract GroupName raw -o - "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist")" = "wheel" ] && \
  [ "$(plutil -extract RunAtLoad raw -o - "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist")" = "true" ] && \
  [ "$(plutil -extract KeepAlive raw -o - "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist")" = "true" ] || \
  die "routing broker LaunchDaemon authority is invalid"

if [ "$signing_mode" = "developer-id" ]; then
  codesign --force --options runtime --timestamp --keychain "$signing_keychain" \
    --sign "$application_identity" \
    "$install_dir/wcf-client"
  codesign --force --options runtime --timestamp --keychain "$signing_keychain" \
    --sign "$application_identity" \
    "$install_dir/wcf-routing-mutator"
  codesign --force --options runtime --timestamp --keychain "$signing_keychain" \
    --sign "$application_identity" "$launcher_app"
else
  codesign --force --options runtime --sign - "$install_dir/wcf-client"
  codesign --force --options runtime --sign - "$install_dir/wcf-routing-mutator"
  codesign --force --options runtime --sign - "$launcher_app"
fi
codesign --verify --strict --verbose=2 "$install_dir/wcf-client"
codesign --verify --strict --verbose=2 "$install_dir/wcf-routing-mutator"
codesign --verify --strict --verbose=2 "$launcher_app"
# lipo invalidates the per-slice Go signatures. macOS 26 on Apple silicon will
# not execute that merged input until it is signed again, so validate the exact
# staged executable only after applying the package's requested signature.
reported_version="$("$install_dir/wcf-client" --version 2>/dev/null)" || \
  die "signed payload binary failed --version"
[ "$reported_version" = "wcf-client $version" ] || \
  die "signed payload binary reports '$reported_version', expected 'wcf-client $version'"
[ -d "$launcher_contents/_CodeSignature" ] && [ ! -L "$launcher_contents/_CodeSignature" ] && \
  [ "$(stat -f '%Lp' "$launcher_contents/_CodeSignature")" = "755" ] || \
  die "launcher signature directory is invalid"
[ -f "$launcher_contents/_CodeSignature/CodeResources" ] && \
  [ ! -L "$launcher_contents/_CodeSignature/CodeResources" ] && \
  [ "$(stat -f '%Lp' "$launcher_contents/_CodeSignature/CodeResources")" = "644" ] || \
  die "launcher CodeResources is invalid"
[ "$(find "$launcher_app" -mindepth 1 -print | wc -l | tr -d ' ')" = "6" ] || \
  die "launcher bundle topology is not exact"
if [ "$signing_mode" = "developer-id" ]; then
  signature_index=0
  for signed_executable in "$install_dir/wcf-client" "$install_dir/wcf-routing-mutator" "$launcher_app"; do
    signature_index=$((signature_index + 1))
    signature_file="$work/application-signature.$signature_index.txt"
    codesign --display --verbose=4 "$signed_executable" 2>"$signature_file"
    grep -Fqx "Authority=$application_identity" "$signature_file" || \
      die "signed executable does not use the requested Developer ID Application identity"
    grep -Fqx "TeamIdentifier=$expected_team_id" "$signature_file" || \
      die "signed executable does not use the requested Apple team"
    grep -Eq '^Timestamp=.+$' "$signature_file" || \
      die "signed executable does not contain a trusted timestamp"
  done
fi

candidate_binary_sha256="$(/usr/bin/shasum -a 256 "$install_dir/wcf-client" | awk '{print $1}')"
candidate_uninstaller_sha256="$(/usr/bin/shasum -a 256 "$install_dir/uninstall.sh" | awk '{print $1}')"
candidate_mutator_sha256="$(/usr/bin/shasum -a 256 "$install_dir/wcf-routing-mutator" | awk '{print $1}')"
candidate_broker_plist_sha256="$(/usr/bin/shasum -a 256 \
  "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist" | awk '{print $1}')"
candidate_launcher_sha256="$(/usr/bin/shasum -a 256 "$launcher_executable" | awk '{print $1}')"
candidate_launcher_info_sha256="$(/usr/bin/shasum -a 256 "$launcher_info" | awk '{print $1}')"
candidate_launcher_resources_sha256="$(/usr/bin/shasum -a 256 \
  "$launcher_contents/_CodeSignature/CodeResources" | awk '{print $1}')"
for lifecycle_source in preinstall postinstall; do
  sed \
    -e "s|__WCF_CANDIDATE_PACKAGE_VERSION__|$version|g" \
    -e "s|__WCF_CANDIDATE_BINARY_SHA256__|$candidate_binary_sha256|g" \
    -e "s|__WCF_CANDIDATE_UNINSTALLER_SHA256__|$candidate_uninstaller_sha256|g" \
    -e "s|__WCF_CANDIDATE_MUTATOR_SHA256__|$candidate_mutator_sha256|g" \
    -e "s|__WCF_CANDIDATE_BROKER_PLIST_SHA256__|$candidate_broker_plist_sha256|g" \
    -e "s|__WCF_CANDIDATE_LAUNCHER_SHA256__|$candidate_launcher_sha256|g" \
    -e "s|__WCF_CANDIDATE_LAUNCHER_INFO_SHA256__|$candidate_launcher_info_sha256|g" \
    -e "s|__WCF_CANDIDATE_LAUNCHER_RESOURCES_SHA256__|$candidate_launcher_resources_sha256|g" \
    "$(dirname "$0")/$lifecycle_source" >"$package_scripts/$lifecycle_source"
  chmod 0755 "$package_scripts/$lifecycle_source"
  ! grep -Fq '__WCF_CANDIDATE_' "$package_scripts/$lifecycle_source" || \
    die "could not bind candidate lifecycle identity into $lifecycle_source"
  sh -n "$package_scripts/$lifecycle_source" || die "generated $lifecycle_source is invalid"
done

component="$work/wcf-client-component.pkg"
unsigned_product="$work/wcf-client-unsigned.pkg"
synthesized_distribution="$work/Distribution.synthesized"
custom_distribution="$work/Distribution"
# The payload must be byte-exact regardless of which git created the checkout:
# newer toolchains stamp com.apple.provenance on written files, and pkgbuild
# would otherwise archive those xattrs as AppleDouble (._*) BOM entries.
# Symlinks are skipped: they carry no xattrs and xattr errors on their
# not-yet-existing absolute targets.
/usr/bin/find "$payload" "$package_scripts" -type f -exec /usr/bin/xattr -c {} +
pkgbuild --root "$payload" --scripts "$package_scripts" --ownership recommended \
  --identifier "$identifier" --version "$version" --install-location / \
  --min-os-version 12.0 "$component"
# pkgbuild's recommended ownership maps every payload group to wheel. The
# global /Applications directory is canonically root:admin 0775, so bind that
# one parent entry back to gid 80 in both the BOM and cpio header. This avoids
# changing host-wide directory semantics while every WCF-owned descendant
# remains root:wheel. The parser fails closed on any unexpected archive shape.
component_expanded="$work/component-expanded"
pkgutil --expand "$component" "$component_expanded"
lsbom "$component_expanded/Bom" >"$work/component-bom.txt"
/usr/bin/python3 - "$work/component-bom.txt" "$component_expanded/Payload" <<'PY'
import gzip
import pathlib
import sys

bom_path = pathlib.Path(sys.argv[1])
payload_path = pathlib.Path(sys.argv[2])
lines = bom_path.read_text(encoding="utf-8").splitlines()
# macOS stamps com.apple.provenance on new files asynchronously, after any
# eager xattr scrub has already run, so AppleDouble companions can appear
# regardless of pre-build hygiene. The exact package contains none of them:
# drop ._ entries from both the BOM and the payload archive here.
lines = [line for line in lines if not line.split("\t", 1)[0].rsplit("/", 1)[-1].startswith("._")]
old = "./Applications\t40775\t0/0"
new = "./Applications\t40775\t0/80"
if lines.count(old) != 1:
    raise SystemExit("component BOM lacks one canonical Applications entry")
bom_path.write_text("\n".join(new if line == old else line for line in lines) + "\n", encoding="utf-8")

source = gzip.decompress(payload_path.read_bytes())
archive = bytearray()
offset = 0
changed = 0
while offset + 76 <= len(source):
    if source[offset : offset + 6] != b"070707":
        raise SystemExit("component payload is not canonical odc cpio")
    namesize = int(source[offset + 59 : offset + 65], 8)
    filesize = int(source[offset + 65 : offset + 76], 8)
    name_start = offset + 76
    name_end = name_start + namesize
    if namesize < 1 or name_end > len(source) or source[name_end - 1] != 0:
        raise SystemExit("component payload has an invalid cpio pathname")
    name = bytes(source[name_start : name_end - 1]).decode("utf-8")
    record = bytearray(source[offset : name_end + filesize])
    offset = name_end + filesize
    if name.rsplit("/", 1)[-1].startswith("._"):
        continue
    if name == "./Applications":
        if record[18:24] != b"040775" or record[24:30] != b"000000" or record[30:36] != b"000000":
            raise SystemExit("component payload Applications metadata is unexpected")
        record[30:36] = b"000120"
        changed += 1
    archive += record
    if name == "TRAILER!!!":
        break
if changed != 1:
    raise SystemExit("component payload lacks one Applications entry")
payload_path.write_bytes(gzip.compress(bytes(archive), compresslevel=9, mtime=0))
PY
if ! /usr/bin/mkbom -i "$work/component-bom.txt" "$component_expanded/Bom.patched"; then
  echo "mkbom rejected the patched component BOM; dumping the text form:" >&2
  /usr/bin/od -c "$work/component-bom.txt" | /usr/bin/head -40 >&2
  die "mkbom could not rebuild the patched component BOM"
fi
mv "$component_expanded/Bom.patched" "$component_expanded/Bom"
patched_component="$work/wcf-client-component-patched.pkg"
pkgutil --flatten "$component_expanded" "$patched_component"
mv "$patched_component" "$component"
productbuild --synthesize --package "$component" "$synthesized_distribution"
awk '
  /^[[:space:]]*<installer-gui-script[[:space:]][^>]*>$/ {
    print
    print "    <domains enable_anywhere=\"false\" enable_currentUserHome=\"false\" enable_localSystem=\"true\"/>"
    print "    <welcome file=\"welcome.html\"/>"
    print "    <license file=\"license.html\"/>"
    print "    <conclusion file=\"conclusion.html\"/>"
    inserted++
    next
  }
  { print }
  END { if (inserted != 1) exit 1 }
' "$synthesized_distribution" >"$custom_distribution" || \
  die "could not create the branded local-system-only Distribution"
productbuild --distribution "$custom_distribution" --package-path "$work" \
  --resources "$installer_resources" "$unsigned_product"

rm -f "$output"
if [ "$signing_mode" = "developer-id" ]; then
  command -v productsign >/dev/null 2>&1 || die "productsign is required"
  productsign --timestamp --keychain "$signing_keychain" --sign "$installer_identity" \
    "$unsigned_product" "$output"
  pkgutil --check-signature "$output" >"$work/installer-signature.txt"
  grep -Fq "$installer_identity" "$work/installer-signature.txt" || \
    die "installer package does not use the requested Developer ID Installer identity"
else
  mv "$unsigned_product" "$output"
fi
[ -f "$output" ] && [ ! -L "$output" ] && [ -s "$output" ] || \
  die "package output was not created as a regular non-empty file"
chmod 0644 "$output"
expanded_product="$work/expanded-product"
pkgutil --expand-full "$output" "$expanded_product"
distribution="$expanded_product/Distribution"
expanded_resources="$expanded_product/Resources"
expanded_package_info="$expanded_product/wcf-client-component.pkg/PackageInfo"
expanded_bom="$expanded_product/wcf-client-component.pkg/Bom"
[ -f "$distribution" ] && [ ! -L "$distribution" ] || \
  die "package omitted its Distribution requirements"
[ "$(grep -Ec 'hostArchitectures="(x86_64,arm64|arm64,x86_64)"' "$distribution")" = "1" ] || \
  die "package does not restrict installation to Intel and Apple silicon"
[ "$(grep -Ec '<domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>' "$distribution")" = "1" ] && \
  [ "$(grep -Ec '<domains ' "$distribution")" = "1" ] || \
  die "package does not restrict installation to the local system domain"
[ "$(grep -Ec '<welcome file="welcome\.html"/>' "$distribution")" = "1" ] && \
  [ "$(grep -Ec '<welcome ' "$distribution")" = "1" ] || \
  die "package does not declare the exact branded welcome page"
[ "$(grep -Ec '<conclusion file="conclusion\.html"/>' "$distribution")" = "1" ] && \
  [ "$(grep -Ec '<conclusion ' "$distribution")" = "1" ] || \
  die "package does not declare the exact branded conclusion page"
[ "$(grep -Ec '<os-version min="12\.0\.0"/>' "$distribution")" = "1" ] && \
  [ "$(grep -Ec '<os-version ' "$distribution")" = "1" ] || \
  die "package does not declare an exact macOS 12.0 minimum"
domain_info="$work/installer-domains.plist"
LC_ALL=C installer -dominfo -plist -pkg "$output" >"$domain_info" || \
  die "Installer could not evaluate package domains"
[ "$(plutil -extract 0.Domain raw -o - "$domain_info" 2>/dev/null || true)" = "LocalSystem" ] && \
  ! plutil -extract 1 raw -o - "$domain_info" >/dev/null 2>&1 || \
  die "Installer exposes an installation domain other than LocalSystem"
[ -f "$expanded_package_info" ] && [ ! -L "$expanded_package_info" ] && \
  grep -Eq '<pkg-info [^>]*minimumSystemVersion="12\.0"' "$expanded_package_info" || \
  die "component package does not declare its macOS 12.0 minimum"
expanded_scripts="$expanded_product/wcf-client-component.pkg/Scripts"
for script_name in preinstall postinstall postinstall-policy; do
  [ -f "$expanded_scripts/$script_name" ] && [ ! -L "$expanded_scripts/$script_name" ] && \
    [ -x "$expanded_scripts/$script_name" ] && \
    [ "$(stat -f '%Lp' "$expanded_scripts/$script_name")" = "755" ] || \
    die "package omitted executable $script_name"
  cmp "$package_scripts/$script_name" "$expanded_scripts/$script_name" >/dev/null || \
    die "package changed $script_name"
  sh -n "$expanded_scripts/$script_name" || die "package contains invalid $script_name"
done
for installer_resource in welcome.html license.html conclusion.html; do
  [ -f "$expanded_resources/$installer_resource" ] && \
    [ ! -L "$expanded_resources/$installer_resource" ] && \
    [ "$(stat -f '%Lp' "$expanded_resources/$installer_resource")" = "644" ] || \
    die "package omitted canonical installer UI resource $installer_resource"
  cmp "$installer_resources/$installer_resource" "$expanded_resources/$installer_resource" >/dev/null || \
    die "package changed installer UI resource $installer_resource"
done
[ -f "$expanded_bom" ] && [ ! -L "$expanded_bom" ] || die "package omitted its payload BOM"
actual_bom="$work/actual-bom.txt"
expected_bom="$work/expected-bom.txt"
LC_ALL=C lsbom -p fMUG "$expanded_bom" | LC_ALL=C sort >"$actual_bom"
{
  printf '%s\t%s\t%s\t%s\n' '.' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Applications' 'drwxrwxr-x ' root admin
  printf '%s\t%s\t%s\t%s\n' './Applications/WebCook Firewall.app' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Applications/WebCook Firewall.app/Contents' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Applications/WebCook Firewall.app/Contents/Info.plist' '-rw-r--r-- ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Applications/WebCook Firewall.app/Contents/MacOS' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall' '-rwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Applications/WebCook Firewall.app/Contents/_CodeSignature' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources' '-rw-r--r-- ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client/Routing Broker' 'drwx------ ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client/Run' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client/bin' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client/bin/wcf-client' 'lrwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall' 'lrwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client/uninstall.sh' '-rwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client/wcf-client' '-rwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/Application Support/WebCook/WCF Client/wcf-routing-mutator' '-rwx------ ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/LaunchDaemons' 'drwxr-xr-x ' root wheel
  printf '%s\t%s\t%s\t%s\n' './Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist' '-rw-r--r-- ' root wheel
} | LC_ALL=C sort >"$expected_bom"
if ! cmp "$expected_bom" "$actual_bom" >/dev/null; then
  echo "package BOM mismatch (only in expected / only in actual):" >&2
  diff "$expected_bom" "$actual_bom" >&2 || true
  die "package BOM ownership or modes are not exact"
fi
echo "Built: $output"
