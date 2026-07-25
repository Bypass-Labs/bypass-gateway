#!/bin/bash
set -Eeuo pipefail

repo_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-install-team-test.XXXXXX")"
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

fake_bin="$work/bin"
fixture_private="$work/private"
fixture_console="$work/console"
fixture_uid="$(id -u)"
fixture_user="$(id -un)"
mkdir -m 0700 "$fake_bin"
mkdir -m 0700 -p "$fixture_private/var/tmp" "$fixture_private/var/db"
: >"$fixture_console"

make_fake() {
  local name="$1"
  shift
  {
    printf '#!/bin/sh\n'
    printf '%s\n' "$@"
  } >"$fake_bin/$name"
  chmod 0755 "$fake_bin/$name"
}

make_fake uname \
  'case "${1:-}" in' \
  '  -s) echo Darwin ;;' \
  '  -m) echo arm64 ;;' \
  '  *) echo Darwin ;;' \
  'esac'
make_fake curl \
  'output=""; url=""' \
  'while [ "$#" -gt 0 ]; do' \
  '  case "$1" in' \
  '    -o) output="$2"; shift 2 ;;' \
  '    http*) url="$1"; shift ;;' \
  '    *) shift ;;' \
  '  esac' \
  'done' \
  'case "$url" in' \
  '  */checksums.txt) printf "%s  wcf-client-macos-universal.pkg\n" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" >"$output" ;;' \
  '  *) printf "fixture package" >"$output" ;;' \
  'esac'
make_fake sha256sum \
  'printf "%s  %s\n" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "$1"'
make_fake shasum \
  'last=""' \
  'for argument in "$@"; do last="$argument"; done' \
  'printf "%s  %s\n" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "$last"'
make_fake pkgutil \
  'if [ "${1:-}" = --check-signature ]; then' \
  '  printf "Package fixture:\n   Status: signed by a trusted certificate\n   Certificate Chain:\n    1. %s: WebCook Test (%s)\n" "${WCF_TEST_CERTIFICATE_CLASS:-Developer ID Installer}" "${WCF_TEST_SIGNER_TEAM:-ZZZZZZZZZZ}"' \
  '  exit 0' \
  'fi' \
  'if [ "${1:-}" = --expand-full ]; then' \
  '  expanded="$3"' \
  '  component="$expanded/wcf-client-component.pkg"' \
  '  payload="$component/Payload"' \
  '  install_dir="$payload/Library/Application Support/WebCook/WCF Client"' \
  '  cli_dir="$payload/usr/local/bin"' \
  '  launch_daemons="$payload/Library/LaunchDaemons"' \
  '  applications="$payload/Applications"' \
  '  launcher="$applications/WebCook Firewall.app"' \
  '  scripts="$component/Scripts"' \
  '  resources="$expanded/Resources"' \
  '  mkdir -p "$install_dir/Run" "$install_dir/Routing Broker" "$cli_dir" "$launch_daemons" "$scripts" "$resources" "$launcher/Contents/MacOS" "$launcher/Contents/_CodeSignature"' \
  '  chmod 0775 "$applications"' \
  '  chmod 0755 "$launcher" "$launcher/Contents" "$launcher/Contents/MacOS" "$launcher/Contents/_CodeSignature"' \
  '  printf "%s\n" "<?xml version=\"1.0\" encoding=\"utf-8\"?>" "<installer-gui-script minSpecVersion=\"2\">" "  <options hostArchitectures=\"arm64,x86_64\"/>" "  <domains enable_anywhere=\"false\" enable_currentUserHome=\"false\" enable_localSystem=\"true\"/>" "  <welcome file=\"welcome.html\"/>" "  <conclusion file=\"conclusion.html\"/>" "  <volume-check><allowed-os-versions><os-version min=\"12.0.0\"/></allowed-os-versions></volume-check>" "</installer-gui-script>" >"$expanded/Distribution"' \
  '  cp "$WCF_TEST_REPO_ROOT/deployments/macos/installer-ui/welcome.html" "$resources/welcome.html"' \
  '  cp "$WCF_TEST_REPO_ROOT/deployments/macos/installer-ui/conclusion.html" "$resources/conclusion.html"' \
  '  chmod 0644 "$resources/welcome.html" "$resources/conclusion.html"' \
  '  printf "fixture bom\n" >"$component/Bom"' \
  '  printf "<pkg-info identifier=\"ai.webcook.wcf-client\" version=\"%s\" minimumSystemVersion=\"12.0\"/>\n" "${WCF_TEST_PAYLOAD_VERSION:-1.2.3}" >"$component/PackageInfo"' \
  '  printf "#!/bin/sh\nexit 0\n" >"$scripts/preinstall"' \
  '  printf "#!/bin/sh\nexit 0\n" >"$scripts/postinstall"' \
  '  printf "#!/bin/sh\nexit 0\n" >"$scripts/postinstall-policy"' \
  '  chmod 0755 "$scripts/preinstall" "$scripts/postinstall" "$scripts/postinstall-policy"' \
  '  case "${WCF_TEST_PAYLOAD_SHAPE:-valid}" in' \
  '    binary_symlink) ln -s /tmp/foreign-client "$install_dir/wcf-client" ;;' \
  '    *) printf "#!/bin/sh\necho '\''wcf-client %s'\''\n" "${WCF_TEST_PAYLOAD_VERSION:-1.2.3}" >"$install_dir/wcf-client"; chmod 0755 "$install_dir/wcf-client" ;;' \
  '  esac' \
  '  case "${WCF_TEST_PAYLOAD_SHAPE:-valid}" in' \
  '    uninstaller_symlink) ln -s wcf-client "$install_dir/uninstall.sh" ;;' \
  '    *) printf "#!/bin/sh\nexit 0\n" >"$install_dir/uninstall.sh"; chmod 0755 "$install_dir/uninstall.sh" ;;' \
  '  esac' \
  '  printf "#!/bin/sh\nexit 0\n" >"$install_dir/wcf-routing-mutator"' \
  '  chmod 0700 "$install_dir/wcf-routing-mutator" "$install_dir/Routing Broker"' \
  '  chmod 0755 "$install_dir/Run"' \
  '  cp "$WCF_TEST_REPO_ROOT/deployments/macos/ai.webcook.wcf-client.routing-broker.plist" "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist"' \
  '  chmod 0644 "$launch_daemons/ai.webcook.wcf-client.routing-broker.plist"' \
  '  printf "#!/bin/sh\nexit 0\n" >"$launcher/Contents/MacOS/WebCook Firewall"' \
  '  sed "s|__WCF_PACKAGE_VERSION__|${WCF_TEST_PAYLOAD_VERSION:-1.2.3}|g" "$WCF_TEST_REPO_ROOT/deployments/macos/WebCook Firewall-Info.plist" >"$launcher/Contents/Info.plist"' \
  '  printf "fixture CodeResources\n" >"$launcher/Contents/_CodeSignature/CodeResources"' \
  '  chmod 0755 "$launcher/Contents/MacOS/WebCook Firewall"' \
  '  chmod 0644 "$launcher/Contents/Info.plist" "$launcher/Contents/_CodeSignature/CodeResources"' \
  '  client_target="/Library/Application Support/WebCook/WCF Client/wcf-client"' \
  '  if [ "${WCF_TEST_PAYLOAD_SHAPE:-valid}" = wrong_link ]; then client_target=/tmp/foreign-client; fi' \
  '  ln -s "$client_target" "$cli_dir/wcf-client"' \
  '  ln -s "/Library/Application Support/WebCook/WCF Client/uninstall.sh" "$cli_dir/wcf-client-uninstall"' \
  '  if [ "${WCF_TEST_PAYLOAD_SHAPE:-valid}" = extra_file ]; then printf "foreign\n" >"$payload/foreign"; fi' \
  '  exit 0' \
  'fi' \
  'exit 0'
make_fake spctl 'exit 0'
make_fake xcrun \
  'if [ "${1:-}" = vtool ]; then printf "      minos 12.0\n      minos 12.0\n"; fi' \
  'exit 0'
make_fake lipo 'printf "arm64 x86_64\n"'
make_fake lsbom \
  'printf "%s\n" "./Applications	drwxrwxr-x 	root	admin" "./Applications/WebCook Firewall.app	drwxr-xr-x 	root	wheel" "./Applications/WebCook Firewall.app/Contents/Info.plist	-rw-r--r-- 	root	wheel" "./Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall	-rwxr-xr-x 	root	wheel" "./Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources	-rw-r--r-- 	root	wheel"'
make_fake codesign \
  'case " $* " in' \
  '  *" --display "*)' \
  '    team="${WCF_TEST_PAYLOAD_TEAM:-${WCF_TEST_SIGNER_TEAM:-ZZZZZZZZZZ}}"' \
  '    printf "Authority=Developer ID Application: WebCook Test (%s)\nTeamIdentifier=%s\n" "$team" "$team" >&2' \
  '    ;;' \
  'esac' \
  'exit 0'
make_fake plutil 'exit 0'
make_fake sudo \
  'printf "%s\n" "$*" >>"$WCF_TEST_INSTALL_LOG"' \
  'if [ "${1:-}" = -v ]; then exit 0; fi' \
  'if [ "${1:-}" = -n ]; then shift; fi' \
  'if [ "${1:-}" = /usr/bin/install ]; then' \
  '  shift' \
  '  mode=0755' \
  '  while [ "$#" -gt 2 ]; do' \
  '    case "$1" in -m) mode="$2"; shift 2 ;; -o|-g) shift 2 ;; *) exit 64 ;; esac' \
  '  done' \
  '  /usr/bin/install -m "$mode" "$1" "$2"' \
  '  exit' \
  'fi' \
  'exec "$@"'
make_fake chown 'exit 0'
make_fake sysctl 'printf "{ sec = 1234567890, usec = 0 } Mon Jan  1 00:00:00 2009\n"'
make_fake ps \
  'if [ "${WCF_TEST_REQUEST_LIVE:-0}" = 1 ] && [ "${1:-}" = -p ] && [ "${2:-}" = 999 ]; then' \
  '  case " $* " in *" -o comm= "*) printf "%s\n" "$WCF_TEST_EXPECTED_INSTALLER" ;; *) printf "0\n" ;; esac' \
  '  exit 0' \
  'fi' \
  'exit 1'
make_fake lsof \
  'if [ "${WCF_TEST_REQUEST_LIVE:-0}" = 1 ] && [ " $* " = " -a -p 999 -d txt -Fn " ]; then printf "n%s\nn/usr/lib/dyld\n" "$WCF_TEST_EXPECTED_INSTALLER"; exit 0; fi' \
  'exit 1'
make_fake installer \
  'printf "%s\n" "$*" >>"$WCF_TEST_INSTALL_LOG"' \
  'request="$(find "$WCF_TEST_REQUEST_DIR" -mindepth 1 -maxdepth 1 -name '''*.request''' -print 2>/dev/null)"' \
  '[ -n "$request" ] && [ "$(printf "%s\n" "$request" | wc -l | tr -d " ")" = 1 ] || exit 91' \
  '[ "$(stat -f '''%u:%Lp''' "$request")" = "$WCF_TEST_UID:600" ] || exit 92' \
  '[ "$(wc -l <"$request" | tr -d " ")" = 17 ] || exit 93' \
  '[ "$(sed -n '''1p''' "$request")" = schema=2 ] || exit 94' \
  '[ "$(sed -n '''2p''' "$request")" = "installer_pid=$$" ] || exit 95' \
  '[ "$(sed -n '''17p''' "$request")" = end=1 ] || exit 96' \
  'cp "$request" "$WCF_TEST_REQUEST_SNAPSHOT"' \
  'exit 42'

# Exercise a path-rewritten copy. The production script deliberately uses
# absolute system tools; the fixture must intercept those exact invocations
# without weakening the shipped installer or touching protected system paths.
fixture_installer="$work/install.sh"
sed \
  -e "s|PATH=\"/usr/bin:/bin:/usr/sbin:/sbin\"|PATH=\"$fake_bin:/usr/bin:/bin:/usr/sbin:/sbin\"|g" \
  -e "s|/usr/bin/curl|$fake_bin/curl|g" \
  -e "s|/usr/sbin/pkgutil|$fake_bin/pkgutil|g" \
  -e "s|/usr/sbin/spctl|$fake_bin/spctl|g" \
  -e "s|/usr/bin/xcrun|$fake_bin/xcrun|g" \
  -e "s|/usr/bin/lipo|$fake_bin/lipo|g" \
  -e "s|/usr/bin/lsbom|$fake_bin/lsbom|g" \
  -e "s|/usr/bin/codesign|$fake_bin/codesign|g" \
  -e "s|/usr/bin/shasum|$fake_bin/shasum|g" \
  -e "s|/usr/bin/sudo|$fake_bin/sudo|g" \
  -e "s|/usr/sbin/chown|$fake_bin/chown|g" \
  -e "s|/usr/sbin/sysctl|$fake_bin/sysctl|g" \
  -e "s|/bin/ps|$fake_bin/ps|g" \
  -e "s|/usr/sbin/lsof|$fake_bin/lsof|g" \
  -e "s|/usr/sbin/installer|$fake_bin/installer|g" \
  -e "s|/private/var|$fixture_private/var|g" \
  -e "s|/dev/console|$fixture_console|g" \
  -e "s|0:600:1|$fixture_uid:600:1|g" \
  -e "s|0:700|$fixture_uid:700|g" \
  "$repo_root/scripts/install.sh" >"$fixture_installer"
chmod 0755 "$fixture_installer"
sh -n "$fixture_installer"

run_installer() {
  local output="$1"
  shift
  : >"$work/install.log"
  rm -f "$work/install-request.snapshot"
  set +e
  env \
    PATH="$fake_bin:/usr/bin:/bin" \
    TMPDIR="$work" \
    WCF_TEST_INSTALL_LOG="$work/install.log" \
    WCF_TEST_REQUEST_DIR="$fixture_private/var/db/ai.webcook.wcf-client.install-request" \
    WCF_TEST_REQUEST_SNAPSHOT="$work/install-request.snapshot" \
    WCF_TEST_EXPECTED_INSTALLER="$fake_bin/installer" \
    WCF_TEST_REPO_ROOT="$repo_root" \
    WCF_TEST_UID="$fixture_uid" \
    WCF_TEST_SIGNER_TEAM="${WCF_TEST_SIGNER_TEAM:-ZZZZZZZZZZ}" \
    WCF_TEST_CERTIFICATE_CLASS="${WCF_TEST_CERTIFICATE_CLASS:-Developer ID Installer}" \
    WCF_TEST_PAYLOAD_TEAM="${WCF_TEST_PAYLOAD_TEAM:-${WCF_TEST_SIGNER_TEAM:-ZZZZZZZZZZ}}" \
    WCF_TEST_PAYLOAD_VERSION="${WCF_TEST_PAYLOAD_VERSION:-1.2.3}" \
    WCF_TEST_PAYLOAD_SHAPE="${WCF_TEST_PAYLOAD_SHAPE:-valid}" \
    WCF_VERSION=v1.2.3 \
    "$@" \
    /bin/sh "$fixture_installer" >"$output" 2>&1
  RUN_STATUS=$?
  set -e
}

seed_install_request() {
  local pid="$1"
  local boot_id="$2"
  local nonce="99999999999999999999999999999999"
  local request_dir="$fixture_private/var/db/ai.webcook.wcf-client.install-request"
  rm -rf "$request_dir"
  mkdir -m 0700 "$request_dir"
  printf 'schema=2\ninstaller_pid=%s\nboot_id=%s\nnonce=%s\nowner_user=%s\nowner_uid=%s\nowner_home=%s\nowner_generated_uid=11111111-1111-1111-1111-111111111111\ncandidate_package_version=1.2.3\ncandidate_binary_sha256=%s\ncandidate_uninstaller_sha256=%s\ncandidate_mutator_sha256=%s\ncandidate_broker_plist_sha256=%s\ncandidate_launcher_sha256=%s\ncandidate_launcher_info_sha256=%s\ncandidate_launcher_resources_sha256=%s\nend=1\n' \
    "$pid" "$boot_id" "$nonce" "$fixture_user" "$fixture_uid" "$work/home" \
    "$(printf 'a%.0s' {1..64})" "$(printf 'a%.0s' {1..64})" \
    "$(printf 'a%.0s' {1..64})" "$(printf 'a%.0s' {1..64})" \
    "$(printf 'a%.0s' {1..64})" "$(printf 'a%.0s' {1..64})" \
    "$(printf 'a%.0s' {1..64})" >"$request_dir/$nonce.request"
  chmod 0600 "$request_dir/$nonce.request"
}

run_installer "$work/missing.out"
[[ $RUN_STATUS -ne 0 ]] || {
  echo "installer accepted a missing trusted Apple Team ID" >&2
  exit 1
}
grep -Fq 'WCF_APPLE_TEAM_ID must identify' "$work/missing.out" || {
  echo "installer did not report its missing Team ID prerequisite" >&2
  cat "$work/missing.out" >&2
  exit 1
}
[[ ! -s "$work/install.log" ]] || {
  echo "installer reached the root install with no trusted Team ID" >&2
  exit 1
}

WCF_TEST_SIGNER_TEAM=AAAAAAAAAA WCF_TEST_PAYLOAD_TEAM=BBBBBBBBBB \
  run_installer "$work/payload-team.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA
[[ $RUN_STATUS -ne 0 ]] || {
  echo "installer accepted a payload signed by a different Apple team" >&2
  exit 1
}
grep -Fq 'payload client is not signed by the trusted WebCook Apple team' "$work/payload-team.out" || {
  echo "installer did not report the payload signer-team mismatch" >&2
  cat "$work/payload-team.out" >&2
  exit 1
}
[[ ! -s "$work/install.log" ]] || {
  echo "installer reached the root install with a mismatched payload team" >&2
  exit 1
}

WCF_TEST_SIGNER_TEAM=AAAAAAAAAA WCF_TEST_PAYLOAD_VERSION=9.9.9 \
  run_installer "$work/payload-version.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA
[[ $RUN_STATUS -ne 0 ]] || {
  echo "installer accepted a payload with the wrong requested version" >&2
  exit 1
}
[[ ! -s "$work/install.log" ]] || {
  echo "installer reached the root install with the wrong payload version" >&2
  exit 1
}

WCF_TEST_SIGNER_TEAM=AAAAAAAAAA WCF_TEST_PAYLOAD_SHAPE=extra_file \
  run_installer "$work/payload-shape.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA
[[ $RUN_STATUS -ne 0 ]] || {
  echo "installer accepted an unexpected payload filesystem object" >&2
  exit 1
}
grep -Fq 'package payload file shape is unexpected' "$work/payload-shape.out" || {
  echo "installer did not report the wrong payload shape" >&2
  cat "$work/payload-shape.out" >&2
  exit 1
}
[[ ! -s "$work/install.log" ]] || {
  echo "installer reached the root install with the wrong payload shape" >&2
  exit 1
}

for payload_shape in binary_symlink uninstaller_symlink wrong_link; do
  WCF_TEST_SIGNER_TEAM=AAAAAAAAAA WCF_TEST_PAYLOAD_SHAPE="$payload_shape" \
    run_installer "$work/payload-$payload_shape.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA
  [[ $RUN_STATUS -ne 0 ]] || {
    echo "installer accepted unsafe payload shape: $payload_shape" >&2
    exit 1
  }
  [[ ! -s "$work/install.log" ]] || {
    echo "installer reached the root install with unsafe payload shape: $payload_shape" >&2
    exit 1
  }
done

WCF_TEST_SIGNER_TEAM=BBBBBBBBBB \
  run_installer "$work/mismatch.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA
[[ $RUN_STATUS -ne 0 ]] || {
  echo "installer accepted a package signed by a different Apple team" >&2
  exit 1
}
grep -Fq 'not signed by the trusted WebCook Developer ID Installer team' "$work/mismatch.out" || {
  echo "installer did not report the signer-team mismatch" >&2
  cat "$work/mismatch.out" >&2
  exit 1
}
[[ ! -s "$work/install.log" ]] || {
  echo "installer reached the root install with a mismatched signer team" >&2
  exit 1
}

WCF_TEST_SIGNER_TEAM=AAAAAAAAAA WCF_TEST_CERTIFICATE_CLASS='Developer ID Application' \
  run_installer "$work/wrong-class.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA
[[ $RUN_STATUS -ne 0 ]] || {
  echo "installer accepted an application certificate as its package signer" >&2
  exit 1
}
[[ ! -s "$work/install.log" ]] || {
  echo "installer reached the root install with the wrong certificate class" >&2
  exit 1
}

# A live same-boot /usr/sbin/installer request remains exclusive even when a
# second verified wrapper reaches the root publication boundary.
seed_install_request 999 1234567890
WCF_TEST_SIGNER_TEAM=AAAAAAAAAA WCF_TEST_CERTIFICATE_CLASS='Developer ID Installer' \
  run_installer "$work/live-request.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA WCF_TEST_REQUEST_LIVE=1
[[ $RUN_STATUS -ne 0 ]] || { echo "installer replaced a live protected request" >&2; exit 1; }
grep -Fq 'another protected install owner request is live' "$work/live-request.out"
[[ -f "$fixture_private/var/db/ai.webcook.wcf-client.install-request/99999999999999999999999999999999.request" ]] || {
  echo "installer removed a live protected request" >&2
  exit 1
}
rm -rf "$fixture_private/var/db/ai.webcook.wcf-client.install-request"

# A canonical request from a prior boot is root-reclaimed before the new
# schema-2 handoff is published.
seed_install_request 999 1234567889
WCF_TEST_SIGNER_TEAM=AAAAAAAAAA WCF_TEST_CERTIFICATE_CLASS='Developer ID Installer' \
  run_installer "$work/prior-boot-request.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA
[[ $RUN_STATUS -eq 42 ]] || { cat "$work/prior-boot-request.out" >&2; exit 1; }
[[ ! -e "$fixture_private/var/db/ai.webcook.wcf-client.install-request" ]] || {
  echo "installer retained a prior-boot protected request" >&2
  exit 1
}

# PID death on the current boot is equally conclusive; this run also retains
# the existing exact owner/candidate handoff assertions below.
seed_install_request 999 1234567890

WCF_TEST_SIGNER_TEAM=AAAAAAAAAA WCF_TEST_CERTIFICATE_CLASS='Developer ID Installer' \
  run_installer "$work/match.out" WCF_APPLE_TEAM_ID=AAAAAAAAAA
[[ $RUN_STATUS -eq 42 ]] || {
  echo "installer did not reach the controlled root-install boundary for a matching signer" >&2
  cat "$work/match.out" >&2
  exit 1
}
grep -Eq '^-pkg .+ -target /$' "$work/install.log" || {
  echo "matching signer did not reach the root package installer" >&2
  cat "$work/install.log" >&2
  exit 1
}
[[ -f "$work/install-request.snapshot" && \
  "$(wc -l <"$work/install-request.snapshot" | tr -d ' ')" = 17 && \
  "$(sed -n '1p' "$work/install-request.snapshot")" = schema=2 && \
  "$(sed -n '5p' "$work/install-request.snapshot")" = "owner_user=$fixture_user" && \
  "$(sed -n '6p' "$work/install-request.snapshot")" = "owner_uid=$fixture_uid" && \
  "$(sed -n '9p' "$work/install-request.snapshot")" = candidate_package_version=1.2.3 && \
  "$(sed -n '17p' "$work/install-request.snapshot")" = end=1 ]] || {
  echo "matching signer did not publish the canonical protected owner request" >&2
  cat "$work/install-request.snapshot" >&2 || true
  exit 1
}
for line in 10 11 12 13 14 15 16; do
  sed -n "${line}p" "$work/install-request.snapshot" | \
    grep -Eq '^candidate_(binary|uninstaller|mutator|broker_plist|launcher|launcher_info|launcher_resources)_sha256=a{64}$' || {
    echo "protected owner request candidate identity is invalid" >&2
    exit 1
  }
done
[[ ! -e "$fixture_private/var/db/ai.webcook.wcf-client.install-request" ]] || {
  echo "failed privileged install retained the one-time owner request" >&2
  exit 1
}

echo "test-install-team-pinning: PASS"
