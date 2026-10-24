#!/bin/bash
# Exercise the production preinstall/postinstall lifecycle through disposable,
# path-rewritten copies. No protected host path or real launchd domain is used.
set -Eeuo pipefail

repo_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# Keep the UNIX-domain socket below Darwin's sockaddr_un path limit.
work="$(mktemp -d "/tmp/wit.XXXXXX")"
work="$(CDPATH= cd -- "$work" && pwd -P)"
fixture_user="$(id -un)"
fixture_uid="$(id -u)"
fixture_gid="$(id -g)"
fixture_guid="11111111-1111-1111-1111-111111111111"
fixture_home="$work/home"
fake_bin="$work/bin"
private_db="$work/private/var/db"
install_parent="$work/Library/Application Support/WebCook"
install_dir="$install_parent/WCF Client"
binary="$install_dir/wcf-client"
uninstaller="$install_dir/uninstall.sh"
mutator="$install_dir/wcf-routing-mutator"
broker_runtime="$install_dir/Run"
broker_state="$install_dir/Routing Broker"
broker_journal="$broker_state/pac-transaction.json"
broker_socket="$broker_runtime/routing.sock"
launch_daemons="$work/Library/LaunchDaemons"
broker_plist="$launch_daemons/ai.webcook.wcf-client.routing-broker.plist"
cli_dir="$install_dir/bin"
binary_link="$cli_dir/wcf-client"
uninstaller_link="$cli_dir/wcf-client-uninstall"
owner_file="$install_dir/installation-owner"
applications="$work/Applications"
launcher_app="$applications/WebCook Firewall.app"
launcher_contents="$launcher_app/Contents"
launcher_macos="$launcher_contents/MacOS"
launcher_executable="$launcher_macos/WebCook Firewall"
launcher_info="$launcher_contents/Info.plist"
launcher_signature_dir="$launcher_contents/_CodeSignature"
launcher_resources="$launcher_signature_dir/CodeResources"
transaction_root="$private_db/ai.webcook.wcf-client.install-transaction"
transaction_active="$transaction_root/active"
lifecycle_lock_dir="$private_db/ai.webcook.wcf-client.lifecycle-lock"
request_root="$private_db/ai.webcook.wcf-client.install-request"
receipt="$work/package.receipt"
broker_loaded="$work/broker.loaded"
broker_pid_file="$work/broker.pid"
client_loaded="$work/client.loaded"
client_lock="$fixture_home/.wcf/.client-instance.lock"
client_calls="$work/client.calls"
dead_pid_file="$work/dead.pid"
fixture_tmp="$work/tmp"
temporary_output_leaks=0

cleanup() {
  if [[ -s "$broker_pid_file" ]]; then
    kill "$(cat "$broker_pid_file")" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

mkdir -m 0700 -p "$fake_bin" "$private_db" "$fixture_home" "$fixture_tmp"
mkdir -m 0755 -p "$launch_daemons"
mkdir -m 0775 -p "$applications"
chmod 0775 "$applications"
fixture_gid="$(stat -f '%g' "$applications")"

make_fake() {
  local name="$1"
  shift
  {
    printf '#!/bin/sh\n'
    printf '%s\n' "$@"
  } >"$fake_bin/$name"
  chmod 0755 "$fake_bin/$name"
}

make_fake uname 'printf "Darwin\n"'
make_fake id \
  'if [ "${1:-}" = -u ] && [ "$#" = 1 ]; then printf "0\n"; exit 0; fi' \
  'if [ "${1:-}" = -u ] && [ "${2:-}" = "$WCF_TEST_USER" ]; then printf "%s\n" "$WCF_TEST_UID"; exit 0; fi' \
  'if [ "${1:-}" = -un ]; then printf "%s\n" "$WCF_TEST_USER"; exit 0; fi' \
  'exit 64'
make_fake dscl \
  'if [ "${2:-}" = -list ]; then printf "nobody -2\n%s %s\n" "$WCF_TEST_USER" "$WCF_TEST_UID"; exit 0; fi' \
  'if [ "${2:-}" = -read ]; then' \
  '  case " $* " in' \
  '    *" GeneratedUID NFSHomeDirectory RecordName UniqueID "*)' \
  '      printf "GeneratedUID: %s\nNFSHomeDirectory: %s\nRecordName: %s\nUniqueID: %s\n" "$WCF_TEST_GUID" "$WCF_TEST_HOME" "$WCF_TEST_USER" "$WCF_TEST_UID" ;;' \
  '    *) printf "NFSHomeDirectory: %s\n" "$WCF_TEST_HOME" ;;' \
  '  esac' \
  '  exit 0' \
  'fi' \
  'exit 64'
make_fake ps \
  'if [ "${1:-}" = -p ]; then' \
  '  if [ -f "$WCF_TEST_DEAD_PID_FILE" ] && [ "${2:-}" = "$(cat "$WCF_TEST_DEAD_PID_FILE")" ]; then rm -f "$WCF_TEST_DEAD_PID_FILE" "$WCF_TEST_CLIENT_LOCK"; exit 1; fi' \
  '  case " $* " in' \
  '    *" -o lstart= "*) printf "Mon Jan  1 00:00:00 2001\n" ;;' \
  '    *" -o comm= "*)' \
  '      if [ "${2:-}" = 4242 ]; then printf "/usr/sbin/installer\n"' \
  '      elif [ "${2:-}" = 6161 ] || { [ -s "$WCF_TEST_BROKER_PID_FILE" ] && [ "${2:-}" = "$(cat "$WCF_TEST_BROKER_PID_FILE")" ]; }; then printf "%s\n" "$WCF_TEST_BINARY"' \
  '      else printf "/bin/sh\n"; fi ;;' \
  '    *) if [ "${2:-}" = 6161 ]; then printf "%s\n" "$WCF_TEST_UID"; else printf "0\n"; fi ;;' \
  '  esac' \
  '  exit 0' \
  'fi' \
  'exit 1'
make_fake lsof \
  'case " $* " in *" -iTCP:"*) printf "%s\n" "$*" >>"$WCF_TEST_LISTENER_LOG" ;; esac' \
  'case " $* " in' \
  '  *" -a -p 4242 -d txt -Fn "*) printf "n/usr/sbin/installer\nn/usr/lib/dyld\n"; exit 0 ;;' \
  '  *" -a -p 6161 -d txt -Fn "*) [ -f "$WCF_TEST_CLIENT_LOADED" ] && printf "n%s\nn/usr/lib/dyld\n" "$WCF_TEST_BINARY"; exit ;;' \
  '  *" -t $WCF_TEST_CLIENT_LOCK "*)' \
  '    if [ -f "$WCF_TEST_CLIENT_LOADED" ]; then printf "6161\n"' \
  '    elif [ -s "$WCF_TEST_DEAD_PID_FILE" ]; then cat "$WCF_TEST_DEAD_PID_FILE"; fi' \
  '    exit ;;' \
  '  *" -iTCP:$WCF_TEST_DASHBOARD_PORT "*) [ -f "$WCF_TEST_CLIENT_LOADED" ] && printf "6161\n"; exit ;;' \
  '  *" -a -p "*" -d txt -Fn "*)' \
  '    requested_pid=""; previous=""' \
  '    for argument in "$@"; do [ "$previous" = -p ] && requested_pid="$argument"; previous="$argument"; done' \
  '    if [ -s "$WCF_TEST_BROKER_PID_FILE" ] && [ "$requested_pid" = "$(cat "$WCF_TEST_BROKER_PID_FILE")" ]; then' \
  '      printf "n%s\nn/usr/lib/dyld\n" "$WCF_TEST_BINARY"' \
  '    else' \
  '      printf "n/bin/sh\nn/usr/lib/dyld\n"' \
  '    fi' \
  '    exit 0 ;;' \
  'esac' \
  'exit 1'
make_fake sysctl 'printf "{ sec = %s, usec = 0 } Mon Jan  1 00:00:00 2001\n" "$WCF_TEST_BOOT_ID"'
make_fake pkgutil \
  'case "${1:-}" in' \
  '  --pkg-info) [ -s "$WCF_TEST_RECEIPT" ] && printf "package-id: ai.webcook.wcf-client\nversion: %s\nvolume: /\nlocation: \ninstall-time: 123\n" "$(cat "$WCF_TEST_RECEIPT")" ;;' \
  '  --pkg-info-plist) [ -s "$WCF_TEST_RECEIPT" ] && printf "fixture receipt\n" ;;' \
  '  --files) [ -s "$WCF_TEST_RECEIPT" ] && printf "%s\n" "Applications" "Applications/WebCook Firewall.app" "Applications/WebCook Firewall.app/Contents" "Applications/WebCook Firewall.app/Contents/Info.plist" "Applications/WebCook Firewall.app/Contents/MacOS" "Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall" "Applications/WebCook Firewall.app/Contents/_CodeSignature" "Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources" "Library" "Library/Application Support" "Library/Application Support/WebCook" "Library/Application Support/WebCook/WCF Client" "Library/Application Support/WebCook/WCF Client/Routing Broker" "Library/Application Support/WebCook/WCF Client/Run" "Library/Application Support/WebCook/WCF Client/bin" "Library/Application Support/WebCook/WCF Client/bin/wcf-client" "Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall" "Library/Application Support/WebCook/WCF Client/uninstall.sh" "Library/Application Support/WebCook/WCF Client/wcf-client" "Library/Application Support/WebCook/WCF Client/wcf-routing-mutator" "Library/LaunchDaemons" "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist" ;;' \
  '  --lsbom) [ -s "$WCF_TEST_RECEIPT" ] && printf "%s\n" "." "./Applications" "./Applications/WebCook Firewall.app" "./Applications/WebCook Firewall.app/Contents" "./Applications/WebCook Firewall.app/Contents/Info.plist" "./Applications/WebCook Firewall.app/Contents/MacOS" "./Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall" "./Applications/WebCook Firewall.app/Contents/_CodeSignature" "./Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources" "./Library" "./Library/Application Support" "./Library/Application Support/WebCook" "./Library/Application Support/WebCook/WCF Client" "./Library/Application Support/WebCook/WCF Client/Routing Broker" "./Library/Application Support/WebCook/WCF Client/Run" "./Library/Application Support/WebCook/WCF Client/bin" "./Library/Application Support/WebCook/WCF Client/bin/wcf-client" "./Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall" "./Library/Application Support/WebCook/WCF Client/uninstall.sh" "./Library/Application Support/WebCook/WCF Client/wcf-client" "./Library/Application Support/WebCook/WCF Client/wcf-routing-mutator" "./Library/LaunchDaemons" "./Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist" ;;' \
  '  *) exit 64 ;;' \
  'esac'
make_fake plutil \
  'case " $* " in *" $WCF_TEST_LAUNCHER_INFO "*) exec /usr/bin/plutil "$@" ;; esac' \
  'case " $* " in *" $WCF_TEST_CONFIG "*) exec /usr/bin/plutil "$@" ;; esac' \
  'key=""' \
  'while [ "$#" -gt 0 ]; do if [ "$1" = -extract ]; then key="$2"; break; fi; shift; done' \
  'case "$key" in' \
  '  Label) case " $* " in *" $WCF_TEST_CLIENT_PLIST "*) printf "ai.webcook.wcf-client\n" ;; *) printf "ai.webcook.wcf-client.routing-broker\n" ;; esac ;;' \
  '  ProgramArguments.0) printf "%s\n" "$WCF_TEST_BINARY" ;;' \
  '  ProgramArguments.1) case " $* " in *" $WCF_TEST_CLIENT_PLIST "*) exit 1 ;; *) printf "%s\n" --darwin-routing-broker ;; esac ;;' \
  '  ProgramArguments.2) exit 1 ;;' \
  '  EnvironmentVariables.WCF_BACKGROUND_SERVICE) printf "1\n" ;;' \
  '  status) printf "ok\n" ;;' \
  '  version) "$WCF_TEST_BINARY" --version | sed -n "s/^wcf-client //p" ;;' \
  '  UserName) printf "root\n" ;;' \
  '  GroupName) printf "wheel\n" ;;' \
  '  pkg-version) cat "$WCF_TEST_RECEIPT" ;;' \
  '  *) exit 1 ;;' \
  'esac'
make_fake codesign 'exit 0'
make_fake curl \
  'printf "%s\n" "$*" >>"$WCF_TEST_CURL_LOG"' \
  'output=""; cookie_jar=""; request=GET' \
  'while [ "$#" -gt 0 ]; do case "$1" in --output) output="$2"; shift 2 ;; --cookie-jar) cookie_jar="$2"; shift 2 ;; --request) request="$2"; shift 2 ;; *) shift ;; esac; done' \
  'if [ "$request" = POST ]; then printf "{\"ok\":true}\n" >"$output"; rm -f "$WCF_TEST_CLIENT_LOADED" "$WCF_TEST_CLIENT_LOCK"; exit 0; fi' \
  'version="$("$WCF_TEST_BINARY" --version | sed -n "s/^wcf-client //p")"' \
  'printf "{\"status\":\"ok\",\"version\":\"%s\"}\n" "$version" >"$output"' \
  '[ -z "$cookie_jar" ] || printf "127.0.0.1 FALSE / FALSE 0 wcf_csrf fixture-csrf\n" >"$cookie_jar"'
make_fake lipo 'printf "arm64 x86_64\n"'
make_fake xcrun 'printf "      minos 12.0\n      minos 12.0\n"'
make_fake chown 'exit 0'
make_fake sudo \
  'while [ "$#" -gt 0 ]; do' \
  '  case "$1" in -n|-H) shift ;; -u) shift 2 ;; *) break ;; esac' \
  'done' \
  'exec "$@"'
make_fake start-broker \
  'if [ -s "$WCF_TEST_BROKER_PID_FILE" ] && kill -0 "$(cat "$WCF_TEST_BROKER_PID_FILE")" 2>/dev/null; then : >"$WCF_TEST_BROKER_LOADED"; exit 0; fi' \
  'rm -f "$WCF_TEST_BROKER_SOCKET"' \
  '/usr/bin/python3 -c '\''import os,signal,socket,sys; p=sys.argv[1]; s=socket.socket(socket.AF_UNIX); s.bind(p); os.chmod(p,0o600); s.listen(1); signal.pause()'\'' "$WCF_TEST_BROKER_SOCKET" >/dev/null 2>&1 &' \
  'pid=$!' \
  'printf "%s\n" "$pid" >"$WCF_TEST_BROKER_PID_FILE"' \
  ': >"$WCF_TEST_BROKER_LOADED"' \
  'count=0; while [ ! -S "$WCF_TEST_BROKER_SOCKET" ]; do count=$((count + 1)); [ "$count" -lt 100 ] || exit 1; sleep 0.01; done'
make_fake stop-broker \
  'if [ -s "$WCF_TEST_BROKER_PID_FILE" ]; then kill "$(cat "$WCF_TEST_BROKER_PID_FILE")" >/dev/null 2>&1 || true; fi' \
  'rm -f "$WCF_TEST_BROKER_PID_FILE" "$WCF_TEST_BROKER_SOCKET" "$WCF_TEST_BROKER_LOADED"'
make_fake launchctl \
  'if [ "${1:-}" = asuser ]; then shift 2; exec "$@"; fi' \
  'if [ "${1:-}" = print ]; then' \
  '  case "${2:-}" in' \
  '    system/ai.webcook.wcf-client.routing-broker)' \
  '      if [ -f "$WCF_TEST_BROKER_LOADED" ] && [ -s "$WCF_TEST_BROKER_PID_FILE" ]; then' \
  '        printf "path = %s\nprogram = %s\npid = %s\n" "$WCF_TEST_BROKER_PLIST" "$WCF_TEST_BINARY" "$(cat "$WCF_TEST_BROKER_PID_FILE")"; exit 0' \
  '      fi ;;' \
  '    gui/*/ai.webcook.wcf-client)' \
  '      if [ -f "$WCF_TEST_CLIENT_LOADED" ]; then printf "path = %s\nprogram = %s\npid = 6161\n" "$WCF_TEST_CLIENT_PLIST" "$WCF_TEST_BINARY"; exit 0; fi ;;' \
  '  esac' \
  '  printf "launchctl print: service could not find service\n" >&2; exit 113' \
  'fi' \
  'if [ "${1:-}" = bootstrap ]; then' \
  '  if [ "${2:-}" = system ]; then "$WCF_TEST_FAKE_BIN/start-broker"; else : >"$WCF_TEST_CLIENT_LOADED"; fi' \
  '  exit 0' \
  'fi' \
  'if [ "${1:-}" = kickstart ]; then exit 0; fi' \
  'if [ "${1:-}" = bootout ]; then' \
  '  case "${2:-}" in' \
  '    system/ai.webcook.wcf-client.routing-broker) "$WCF_TEST_FAKE_BIN/stop-broker" ;;' \
  '    *)' \
  '      rm -f "$WCF_TEST_CLIENT_LOADED"' \
  '      if [ "${WCF_TEST_STALE_LOCK_AFTER_BOOTOUT:-0}" = 1 ]; then printf "6161\n" >"$WCF_TEST_DEAD_PID_FILE"' \
  '      else rm -f "$WCF_TEST_CLIENT_LOCK"; fi ;;' \
  '  esac' \
  '  exit 0' \
  'fi' \
  'exit 64'

fixture_env=(
  TMPDIR="$fixture_tmp"
  WCF_TEST_USER="$fixture_user"
  WCF_TEST_UID="$fixture_uid"
  WCF_TEST_GUID="$fixture_guid"
  WCF_TEST_HOME="$fixture_home"
  WCF_TEST_BINARY="$binary"
  WCF_TEST_BROKER_PLIST="$broker_plist"
  WCF_TEST_BROKER_SOCKET="$broker_socket"
  WCF_TEST_BROKER_LOADED="$broker_loaded"
  WCF_TEST_BROKER_PID_FILE="$broker_pid_file"
  WCF_TEST_CLIENT_LOADED="$client_loaded"
  WCF_TEST_CLIENT_LOCK="$client_lock"
  WCF_TEST_CLIENT_PLIST="$fixture_home/Library/LaunchAgents/ai.webcook.wcf-client.plist"
  WCF_TEST_CONFIG="$fixture_home/.wcf/client-config.json"
  WCF_TEST_LISTENER_LOG="$work/listener.calls"
  WCF_TEST_CURL_LOG="$work/curl.calls"
  WCF_TEST_LAUNCHER_INFO="$launcher_info"
  WCF_TEST_RECEIPT="$receipt"
  WCF_TEST_FAKE_BIN="$fake_bin"
  WCF_TEST_CALLS="$client_calls"
  WCF_TEST_DEAD_PID_FILE="$dead_pid_file"
  WCF_TEST_STALE_LOCK_AFTER_BOOTOUT=1
  WCF_TEST_BOOT_ID=123
)

make_candidate() {
  local destination="$1"
  local version="$2"
  mkdir -m 0700 -p "$destination"
  {
    printf '#!/bin/sh\n'
    printf 'printf "%%s\\n" "${1:-run}" >>"$WCF_TEST_CALLS"\n'
    printf 'case "${1:-}" in\n'
    printf '  --version) printf "wcf-client %s\\n" ;;\n' "$version"
    printf '  --darwin-routing-broker-recover) rm -f "$WCF_TEST_BROKER_JOURNAL" ;;\n'
    printf '  --darwin-routing-broker-probe) [ -f "$WCF_TEST_BROKER_LOADED" ] && [ -S "$WCF_TEST_BROKER_SOCKET" ] && [ ! -e "$WCF_TEST_BROKER_JOURNAL" ] ;;\n'
    printf '  --clear-proxy|--prepare-upgrade) exit 0 ;;\n'
    printf '  --install) mkdir -p "$(dirname "$WCF_TEST_CLIENT_LOCK")"; : >"$WCF_TEST_CLIENT_LOCK"; chmod 0600 "$WCF_TEST_CLIENT_LOCK"; : >"$WCF_TEST_CLIENT_LOADED" ;;\n'
    printf '  *) exit 0 ;;\n'
    printf 'esac\n'
  } >"$destination/wcf-client"
  printf '#!/bin/sh\n# candidate %s\nexit 0\n' "$version" >"$destination/uninstall.sh"
  printf '#!/bin/sh\n# candidate %s\nexit 0\n' "$version" >"$destination/wcf-routing-mutator"
  printf '<plist>candidate-%s</plist>\n' "$version" >"$destination/broker.plist"
  chmod 0755 "$destination/wcf-client" "$destination/uninstall.sh"
  chmod 0700 "$destination/wcf-routing-mutator"
  chmod 0644 "$destination/broker.plist"
  mkdir -m 0755 -p "$destination/launcher.app/Contents/MacOS" \
    "$destination/launcher.app/Contents/_CodeSignature"
  printf '#!/bin/sh\nexit 0\n' >"$destination/launcher.app/Contents/MacOS/WebCook Firewall"
  sed "s|__WCF_PACKAGE_VERSION__|$version|g" \
    "$repo_root/deployments/macos/WebCook Firewall-Info.plist" \
    >"$destination/launcher.app/Contents/Info.plist"
  printf 'fixture CodeResources %s\n' "$version" \
    >"$destination/launcher.app/Contents/_CodeSignature/CodeResources"
  chmod 0755 "$destination/launcher.app/Contents/MacOS/WebCook Firewall"
  chmod 0644 "$destination/launcher.app/Contents/Info.plist" \
    "$destination/launcher.app/Contents/_CodeSignature/CodeResources"
}

candidate_hash() {
  /usr/bin/shasum -a 256 "$1" | awk '{print $1}'
}

render_scripts() {
  local candidate="$1"
  local version="$2"
  local candidate_binary candidate_uninstaller candidate_mutator candidate_plist
  local candidate_launcher candidate_launcher_info candidate_launcher_resources
  candidate_binary="$(candidate_hash "$candidate/wcf-client")"
  candidate_uninstaller="$(candidate_hash "$candidate/uninstall.sh")"
  candidate_mutator="$(candidate_hash "$candidate/wcf-routing-mutator")"
  candidate_plist="$(candidate_hash "$candidate/broker.plist")"
  candidate_launcher="$(candidate_hash "$candidate/launcher.app/Contents/MacOS/WebCook Firewall")"
  candidate_launcher_info="$(candidate_hash "$candidate/launcher.app/Contents/Info.plist")"
  candidate_launcher_resources="$(candidate_hash "$candidate/launcher.app/Contents/_CodeSignature/CodeResources")"
  rendered="$work/rendered-$version"
  mkdir -m 0700 -p "$rendered"
  for script in preinstall postinstall; do
    sed \
      -e "s|PATH=\"/usr/bin:/bin:/usr/sbin:/sbin\"|PATH=\"$fake_bin:/usr/bin:/bin:/usr/sbin:/sbin\"|g" \
      -e "s|/private/var/db|$private_db|g" \
      -e "s|^install_parent=.*|install_parent=\"$install_parent\"|" \
      -e "s|^install_dir=.*|install_dir=\"$install_dir\"|" \
      -e "s|^binary=.*|binary=\"$binary\"|" \
      -e "s|^uninstaller=.*|uninstaller=\"$uninstaller\"|" \
      -e "s|^binary_link=.*|binary_link=\"$binary_link\"|" \
      -e "s|^uninstaller_link=.*|uninstaller_link=\"$uninstaller_link\"|" \
      -e "s|^broker_plist=.*|broker_plist=\"$broker_plist\"|" \
      -e "s|^transaction_dir=.*|transaction_dir=\"$transaction_root\"|" \
      -e "s|^install_request_dir=.*|install_request_dir=\"$request_root\"|" \
      -e "s|^applications_parent=.*|applications_parent=\"$applications\"|" \
      -e "s|__WCF_CANDIDATE_PACKAGE_VERSION__|$version|g" \
      -e "s|__WCF_CANDIDATE_BINARY_SHA256__|$candidate_binary|g" \
      -e "s|__WCF_CANDIDATE_UNINSTALLER_SHA256__|$candidate_uninstaller|g" \
      -e "s|__WCF_CANDIDATE_MUTATOR_SHA256__|$candidate_mutator|g" \
      -e "s|__WCF_CANDIDATE_BROKER_PLIST_SHA256__|$candidate_plist|g" \
      -e "s|__WCF_CANDIDATE_LAUNCHER_SHA256__|$candidate_launcher|g" \
      -e "s|__WCF_CANDIDATE_LAUNCHER_INFO_SHA256__|$candidate_launcher_info|g" \
      -e "s|__WCF_CANDIDATE_LAUNCHER_RESOURCES_SHA256__|$candidate_launcher_resources|g" \
      -e "s|/usr/sbin/pkgutil|$fake_bin/pkgutil|g" \
      -e "s|/usr/sbin/lsof|$fake_bin/lsof|g" \
      -e "s|/usr/bin/curl|$fake_bin/curl|g" \
      -e "s|/usr/sbin/sysctl|$fake_bin/sysctl|g" \
      -e "s|/usr/bin/codesign|$fake_bin/codesign|g" \
      -e "s|/usr/bin/lipo|$fake_bin/lipo|g" \
      -e "s|/usr/bin/xcrun|$fake_bin/xcrun|g" \
      -e "s|/usr/bin/sudo|$fake_bin/sudo|g" \
      -e "s|/bin/launchctl|$fake_bin/launchctl|g" \
      -e "s|/usr/bin/env -i|/usr/bin/env|g" \
      -e "s|safe_root_directory /Library$|:|" \
      -e "s|safe_root_directory \"/Library/Application Support\"$|:|" \
      -e "s|safe_root_directory \"/Library/Application Support/WebCook\"$|:|" \
      -e "s|safe_root_directory /Library/LaunchDaemons$|:|" \
      -e "s|safe_root_directory /private$|:|" \
      -e "s|safe_root_directory /private/var$|:|" \
      -e "s|safe_root_directory /private/var/db$|:|" \
      -e "s|safe_root_directory /usr$|:|" \
      -e "s|safe_root_directory /usr/local$|:|" \
      -e "s|safe_root_directory /usr/local/bin$|:|" \
      -e "s|0:80:775|__WCF_TEST_APPLICATIONS_METADATA__|g" \
      -e "s|0:\[0-7\]|$fixture_uid:[0-7]|g" \
      -e "s|= \"0:|= \"$fixture_uid:|g" \
      -e "s|__WCF_TEST_APPLICATIONS_METADATA__|$fixture_uid:$fixture_gid:775|g" \
      -e "s@2>/dev/null || true)\" = \"0\" ]@2>/dev/null || true)\" = \"$fixture_uid\" ]@g" \
      -e "s|^root_uid=0$|root_uid=$fixture_uid|" \
      "$repo_root/deployments/macos/$script" >"$rendered/$script"
    chmod 0755 "$rendered/$script"
    sh -n "$rendered/$script"
  done
  printf '#!/bin/sh\nexit 0\n' >"$rendered/postinstall-policy"
  chmod 0755 "$rendered/postinstall-policy"
  preinstall_script="$rendered/preinstall"
  postinstall_script="$rendered/postinstall"
}

run_preinstall() {
  set +e
  env "${fixture_env[@]}" WCF_TEST_BROKER_JOURNAL="$broker_journal" \
    WCF_TEST_DASHBOARD_PORT="${dashboard_port:-8401}" \
    /bin/sh "$preinstall_script" fixture.pkg / / >"$work/preinstall.out" 2>&1
  PREINSTALL_STATUS=$?
  set -e
}

run_postinstall() {
  set +e
  env "${fixture_env[@]}" WCF_TEST_BROKER_JOURNAL="$broker_journal" \
    WCF_TEST_DASHBOARD_PORT="${dashboard_port:-8401}" \
    /bin/sh "$postinstall_script" fixture.pkg / / >"$work/postinstall.out" 2>&1
  POSTINSTALL_STATUS=$?
  set -e
}

transaction_marker() {
  /usr/bin/find "$transaction_active" -mindepth 1 -maxdepth 1 -name '*.marker' -print
}

assert_phase() {
  local expected="$1"
  local marker
  marker="$(transaction_marker)"
  [[ -f "$marker" && "$(sed -n '2p' "$marker")" = "phase=$expected" && \
    "$(wc -l <"$marker" | tr -d ' ')" = 44 ]] || {
    echo "install transaction is not canonical phase $expected" >&2
    cat "$marker" >&2 || true
    exit 1
  }
}

copy_candidate_file() {
  local source="$1"
  local destination="$2"
  local mode="$3"
  /usr/bin/install -m "$mode" "$source" "$destination"
}

install_candidate_tree() {
  local candidate="$1"
  mkdir -m 0755 -p "$install_parent" "$install_dir" "$broker_runtime" "$launch_daemons" "$cli_dir"
  mkdir -m 0700 -p "$broker_state"
  chmod 0755 "$install_parent" "$install_dir" "$broker_runtime"
  chmod 0700 "$broker_state"
  copy_candidate_file "$candidate/wcf-client" "$binary" 0755
  copy_candidate_file "$candidate/uninstall.sh" "$uninstaller" 0755
  copy_candidate_file "$candidate/wcf-routing-mutator" "$mutator" 0700
  copy_candidate_file "$candidate/broker.plist" "$broker_plist" 0644
  mkdir -m 0755 -p "$launcher_macos" "$launcher_signature_dir"
  chmod 0755 "$launcher_app" "$launcher_contents" "$launcher_macos" "$launcher_signature_dir"
  copy_candidate_file "$candidate/launcher.app/Contents/MacOS/WebCook Firewall" \
    "$launcher_executable" 0755
  copy_candidate_file "$candidate/launcher.app/Contents/Info.plist" "$launcher_info" 0644
  copy_candidate_file "$candidate/launcher.app/Contents/_CodeSignature/CodeResources" \
    "$launcher_resources" 0644
  ln -snf "$binary" "$binary_link"
  ln -snf "$uninstaller" "$uninstaller_link"
}

write_lifecycle_lock() {
  local kind="$1"
  local pid="$2"
  local boot_id="$3"
  local start_hash executable_hash
  start_hash="$(printf '%s' 'Mon Jan  1 00:00:00 2001' | shasum -a 256 | awk '{print $1}')"
  executable_hash="$(printf '%s' '/bin/sh' | shasum -a 256 | awk '{print $1}')"
  rm -rf "$lifecycle_lock_dir"
  mkdir -m 0700 "$lifecycle_lock_dir"
  printf 'schema=1\nkind=%s\npid=%s\nuid=0\nboot_id=%s\nprocess_start_sha256=%s\nprocess_executable_sha256=%s\nend=1\n' \
    "$kind" "$pid" "$boot_id" "$start_hash" "$executable_hash" \
    >"$lifecycle_lock_dir/active.lock"
  chmod 0600 "$lifecycle_lock_dir/active.lock"
}

candidate_one="$work/candidate-1.0.0"
candidate_two="$work/candidate-2.0.0"
make_candidate "$candidate_one" 1.0.0
make_candidate "$candidate_two" 2.0.0
render_scripts "$candidate_one" 1.0.0

# An old timestamp never makes a live process-identity lock reclaimable.
write_lifecycle_lock install 999 123
touch -t 200001010000 "$lifecycle_lock_dir/active.lock" "$lifecycle_lock_dir"
live_lock_hash="$(candidate_hash "$lifecycle_lock_dir/active.lock")"
run_preinstall
[[ $PREINSTALL_STATUS -ne 0 ]] || { echo "preinstall reclaimed a live lifecycle lock" >&2; exit 1; }
grep -Fq 'another live install or uninstall lifecycle operation holds the exclusive lock' \
  "$work/preinstall.out"
[[ $PREINSTALL_STATUS -eq 1 && \
   "$(candidate_hash "$lifecycle_lock_dir/active.lock")" = "$live_lock_hash" && \
   "$(stat -f '%u:%Lp' "$lifecycle_lock_dir/active.lock")" = "$fixture_uid:600" ]]
# Observe before the outer fixture cleanup; retain leaks until the final verdict
# so both cleanup boundaries and all existing lifecycle assertions still run.
preinstall_leak="$(find "$fixture_tmp" -mindepth 1 -maxdepth 1 -name 'wcf-preinstall.*' -print -quit)"
if [[ -n "$preinstall_leak" ]]; then
  echo "preinstall leaked temporary work after live-lock refusal: $preinstall_leak" >&2
  find "$preinstall_leak" -mindepth 1 -maxdepth 1 -print >&2
  temporary_output_leaks=1
fi
rm -rf "$lifecycle_lock_dir"

# The public wrapper's root request is the authoritative owner during Fast
# User Switching. It must survive until the prepared marker is published and
# then be consumed exactly once.
request_nonce="11111111111111111111111111111111"
mkdir -m 0700 "$request_root"
printf 'schema=2\ninstaller_pid=4242\nboot_id=123\nnonce=%s\nowner_user=%s\nowner_uid=%s\nowner_home=%s\nowner_generated_uid=%s\ncandidate_package_version=1.0.0\ncandidate_binary_sha256=%s\ncandidate_uninstaller_sha256=%s\ncandidate_mutator_sha256=%s\ncandidate_broker_plist_sha256=%s\ncandidate_launcher_sha256=%s\ncandidate_launcher_info_sha256=%s\ncandidate_launcher_resources_sha256=%s\nend=1\n' \
  "$request_nonce" "$fixture_user" "$fixture_uid" "$fixture_home" "$fixture_guid" \
  "$(candidate_hash "$candidate_one/wcf-client")" \
  "$(candidate_hash "$candidate_one/uninstall.sh")" \
  "$(candidate_hash "$candidate_one/wcf-routing-mutator")" \
  "$(candidate_hash "$candidate_one/broker.plist")" \
  "$(candidate_hash "$candidate_one/launcher.app/Contents/MacOS/WebCook Firewall")" \
  "$(candidate_hash "$candidate_one/launcher.app/Contents/Info.plist")" \
  "$(candidate_hash "$candidate_one/launcher.app/Contents/_CodeSignature/CodeResources")" \
  >"$request_root/$request_nonce.request"
chmod 0600 "$request_root/$request_nonce.request"

# A dead same-boot owner is conclusively stale and must not strand the request.
write_lifecycle_lock install 999 123
printf '999\n' >"$dead_pid_file"

run_preinstall
[[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
rm -f "$dead_pid_file"
assert_phase quiesced
[[ ! -e "$request_root" ]] || { echo "preinstall retained a consumed owner request" >&2; exit 1; }
marker="$(transaction_marker)"
grep -Fxq "owner_user=$fixture_user" "$marker"
grep -Fxq 'prior_install=fresh' "$marker"

# A crash before the first payload copy is retryable; the same ID and owner
# remain authoritative while no package object is executed.
transaction_id="$(sed -n '43s/^transaction_id=//p' "$marker")"
# A lock from an earlier boot is stale even if its PID has been reused.
write_lifecycle_lock install 999 122
run_preinstall
[[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
assert_phase quiesced
[[ "$(basename "$(transaction_marker)")" = "$transaction_id.marker" ]]

# A foreign generation is rejected without deleting the retained marker.
mkdir -m 0755 -p "$install_parent" "$install_dir"
printf 'foreign payload\n' >"$binary"
chmod 0755 "$binary"
run_preinstall
[[ $PREINSTALL_STATUS -ne 0 ]] || { echo "preinstall accepted a foreign payload generation" >&2; exit 1; }
grep -Fq 'neither the recorded prior object nor this candidate' "$work/preinstall.out"
assert_phase quiesced
rm -f "$binary"

# Exercise every missing-to-candidate file/link boundary. Each interrupted
# pass stays quiesced and is safe to retry; only exact candidate bytes pass.
mkdir -m 0755 -p "$broker_runtime" "$launch_daemons" "$cli_dir" \
  "$launcher_macos" "$launcher_signature_dir"
chmod 0755 "$launcher_app" "$launcher_contents" "$launcher_macos" "$launcher_signature_dir"
mkdir -m 0700 -p "$broker_state"
for spec in \
  "wcf-client|$binary|0755" \
  "uninstall.sh|$uninstaller|0755" \
  "wcf-routing-mutator|$mutator|0700" \
  "broker.plist|$broker_plist|0644" \
  "launcher.app/Contents/MacOS/WebCook Firewall|$launcher_executable|0755" \
  "launcher.app/Contents/Info.plist|$launcher_info|0644" \
  "launcher.app/Contents/_CodeSignature/CodeResources|$launcher_resources|0644"; do
  IFS='|' read -r source_name destination mode <<<"$spec"
  run_preinstall
  [[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
  assert_phase quiesced
  copy_candidate_file "$candidate_one/$source_name" "$destination" "$mode"
done
for link_spec in "$binary_link|$binary" "$uninstaller_link|$uninstaller"; do
  IFS='|' read -r link_path target <<<"$link_spec"
  run_preinstall
  [[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
  assert_phase quiesced
  ln -s "$target" "$link_path"
done
run_preinstall
[[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
assert_phase quiesced

# Reboot may auto-load the newly copied LaunchDaemon before PackageKit retries.
# Preinstall must recover and stop it instead of taking the fresh shortcut.
env "${fixture_env[@]}" "$fake_bin/start-broker"
: >"$broker_journal"
run_preinstall
[[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
assert_phase quiesced
[[ ! -e "$broker_loaded" && ! -e "$broker_socket" && ! -e "$broker_journal" ]] || {
  echo "reboot-loaded candidate broker was not quiesced" >&2
  exit 1
}
grep -Fxq -- --clear-proxy "$client_calls"
grep -Fxq -- --darwin-routing-broker-recover "$client_calls"

# Postinstall binds landed identities, creates only the root owner record for
# a fresh profile, starts the exact broker, and leaves receipt finalization to
# the broker reconciler.
run_postinstall
[[ $POSTINSTALL_STATUS -eq 0 ]] || { cat "$work/postinstall.out" >&2; exit 1; }
assert_phase awaiting_receipt
marker="$(transaction_marker)"
[[ -f "$owner_file" && ! -e "$fixture_home/.wcf" && -f "$broker_loaded" && -S "$broker_socket" ]]
grep -Fxq "landed_binary_sha256=$(candidate_hash "$candidate_one/wcf-client")" "$marker"
grep -Fxq 'landed_binary_version=1.0.0' "$marker"

# Simulate its proven successful boundary for the next package generation:
# committed receipt, exact payload, marker removal, active release, permanent
# root retention.
printf '1.0.0\n' >"$receipt"
rm -f "$marker"
rmdir "$transaction_active"
[[ -d "$transaction_root" && -z "$(find "$transaction_root" -mindepth 1 -maxdepth 1 -print -quit)" ]]

# Upgrade from the committed v1 package to v2. Preinstall records all four
# prior identities and loaded-broker intent, then safely accepts prior/candidate
# mixtures at every PackageKit replacement boundary.
render_scripts "$candidate_two" 2.0.0
mkdir -m 0700 -p "$fixture_home/Library/LaunchAgents" "$fixture_home/.wcf"
printf '<plist>owned fixture</plist>\n' \
  >"$fixture_home/Library/LaunchAgents/ai.webcook.wcf-client.plist"
printf '{}\n' >"$fixture_home/.wcf/client-config.json"
chmod 0600 "$fixture_home/Library/LaunchAgents/ai.webcook.wcf-client.plist" \
  "$fixture_home/.wcf/client-config.json"
: >"$client_loaded"
: >"$client_lock"
chmod 0600 "$client_lock"
client_mutations="$(grep -v '^--version$' "$client_calls" || true)"
for invalid_config in '{' '[]' '{"dashboard_addr":null}' '{"proxy_addr":[]}' \
  '{"proxy_addr":{}}' '{"dashboard_addr":18401}' '{"dashboard_addr":"192.0.2.1:18401"}'; do
  printf '%s\n' "$invalid_config" >"$fixture_home/.wcf/client-config.json"
  config_hash="$(candidate_hash "$fixture_home/.wcf/client-config.json")"
  run_preinstall
  case "$invalid_config" in
    *192.0.2.1*) ;;
    *) grep -Fq 'client configuration is invalid' "$work/preinstall.out" || { cat "$work/preinstall.out" >&2; exit 1; } ;;
  esac
  [[ $PREINSTALL_STATUS -ne 0 && -e "$client_loaded" && -e "$client_lock" && \
    -e "$broker_loaded" && -S "$broker_socket" && \
    "$(candidate_hash "$fixture_home/.wcf/client-config.json")" = "$config_hash" && \
    "$(grep -v '^--version$' "$client_calls" || true)" = "$client_mutations" ]] || {
    echo "preinstall accepted or mutated invalid client configuration: $invalid_config" >&2
    exit 1
  }
done
printf '{}\n' >"$fixture_home/.wcf/client-config.json"
config_hash="$(candidate_hash "$fixture_home/.wcf/client-config.json")"
run_preinstall
[[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
[[ "$(candidate_hash "$fixture_home/.wcf/client-config.json")" = "$config_hash" ]]
assert_phase quiesced
marker="$(transaction_marker)"
grep -Fxq 'prior_install=package_with_broker' "$marker"
grep -Fxq 'prior_package_version=1.0.0' "$marker"
grep -Fxq 'prior_client_state=loaded' "$marker"
grep -Fxq 'prior_broker_state=loaded' "$marker"
[[ ! -e "$broker_loaded" && ! -e "$broker_socket" ]]

# Across interrupted payload layouts, reboot/autoload may independently start
# the client, the broker, or both.  Each combination is authenticated and
# returned to the same durable quiesced checkpoint before PackageKit resumes.
printf '{"dashboard_addr":"127.0.0.1:18401","proxy_addr":"127.0.0.1:18400"}\n' \
  >"$fixture_home/.wcf/client-config.json"
config_hash="$(candidate_hash "$fixture_home/.wcf/client-config.json")"
dashboard_port=18401
: >"$work/listener.calls"
: >"$work/curl.calls"
rm -f "$launcher_resources"
for partial_runtime in client broker both; do
  partial_removed=""
  if [ "$partial_runtime" = broker ]; then
    rm -f "$mutator"
    partial_removed=mutator
  elif [ "$partial_runtime" = both ]; then
    rm -f "$broker_plist"
    partial_removed=plist
  fi
  case "$partial_runtime" in client|both)
    : >"$client_loaded"
    : >"$client_lock"
    chmod 0600 "$client_lock"
    ;;
  esac
  case "$partial_runtime" in broker|both)
    env "${fixture_env[@]}" "$fake_bin/start-broker"
    : >"$broker_journal"
    ;;
  esac
  run_preinstall
  [[ $PREINSTALL_STATUS -eq 0 ]] || {
    echo "partial reboot/autoload $partial_runtime preinstall failed" >&2
    cat "$work/preinstall.out" >&2
    printf 'broker_loaded=%s socket=%s pid=%s\n' \
      "$([[ -e "$broker_loaded" ]] && echo yes || echo no)" \
      "$([[ -S "$broker_socket" ]] && echo yes || echo no)" \
      "$(cat "$broker_pid_file" 2>/dev/null || true)" >&2
    cat "$client_calls" >&2 || true
    exit 1
  }
  assert_phase quiesced
  [[ ! -e "$client_loaded" && ! -e "$client_lock" && ! -e "$broker_loaded" && \
    ! -e "$broker_socket" && ! -e "$broker_journal" ]] || {
    echo "partial reboot/autoload $partial_runtime runtime was not quiesced" >&2
    exit 1
  }
  case "$partial_removed" in
    mutator) copy_candidate_file "$candidate_one/wcf-routing-mutator" "$mutator" 0700 ;;
    plist) copy_candidate_file "$candidate_one/broker.plist" "$broker_plist" 0644 ;;
  esac
done
copy_candidate_file "$candidate_one/launcher.app/Contents/_CodeSignature/CodeResources" \
  "$launcher_resources" 0644

for spec in \
  "wcf-client|$binary|0755" \
  "uninstall.sh|$uninstaller|0755" \
  "wcf-routing-mutator|$mutator|0700" \
  "broker.plist|$broker_plist|0644" \
  "launcher.app/Contents/MacOS/WebCook Firewall|$launcher_executable|0755" \
  "launcher.app/Contents/Info.plist|$launcher_info|0644" \
  "launcher.app/Contents/_CodeSignature/CodeResources|$launcher_resources|0644"; do
  IFS='|' read -r source_name destination mode <<<"$spec"
  rm -f "$destination"
  run_preinstall
  [[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
  assert_phase quiesced
  copy_candidate_file "$candidate_two/$source_name" "$destination" "$mode"
  run_preinstall
  [[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
  assert_phase quiesced
done
for link_spec in "$binary_link|$binary" "$uninstaller_link|$uninstaller"; do
  IFS='|' read -r link_path target <<<"$link_spec"
  rm -f "$link_path"
  run_preinstall
  [[ $PREINSTALL_STATUS -eq 0 ]] || { cat "$work/preinstall.out" >&2; exit 1; }
  assert_phase quiesced
  ln -s "$target" "$link_path"
done
run_postinstall
[[ $POSTINSTALL_STATUS -eq 0 ]] || { cat "$work/postinstall.out" >&2; exit 1; }
assert_phase awaiting_receipt
marker="$(transaction_marker)"
grep -Fxq 'landed_binary_version=2.0.0' "$marker"
[[ "$(candidate_hash "$fixture_home/.wcf/client-config.json")" = "$config_hash" ]]
grep -Fq -- '-iTCP:18401 ' "$work/listener.calls"
grep -Fq -- '-iTCP:18400 ' "$work/listener.calls"
grep -Fq 'http://127.0.0.1:18401/api/health' "$work/curl.calls"
if grep -Eq -- '-iTCP:840[01] |http://127\.0\.0\.1:8401/' "$work/listener.calls" "$work/curl.calls"; then
  echo "install transaction used default listeners instead of the configured addresses" >&2
  exit 1
fi
grep -Fq '.client-final-health ' "$work/curl.calls"
final_health_leak="$(find "$fixture_tmp" -mindepth 1 -maxdepth 1 -name 'wcf-postinstall-launchd.*.client-final-health' -print -quit)"
if [[ -n "$final_health_leak" ]]; then
  echo "postinstall leaked loaded-client final-health output: $final_health_leak" >&2
  temporary_output_leaks=1
fi

# A second install cannot consume an awaiting marker until the exact new
# receipt commits; this preserves the broker's sole finalization authority.
run_preinstall
[[ $PREINSTALL_STATUS -ne 0 ]] || { echo "preinstall bypassed awaiting-receipt serialization" >&2; exit 1; }
grep -Fq 'still awaiting its exact committed receipt' "$work/preinstall.out"
assert_phase awaiting_receipt
printf '2.0.0\n' >"$receipt"
rm -f "$marker"
rmdir "$transaction_active"
[[ -d "$transaction_root" && -z "$(find "$transaction_root" -mindepth 1 -maxdepth 1 -print -quit)" ]]

# The production Go reconciler owns exact receipt/CAS release. Its adversarial
# same-ID and different-ID tests run after all shell lifecycle permutations.
go test ./cmd/wcf-client -run 'TestDarwinInstallTransactionReconciler|TestParseDarwinInstallTransaction' -count=1

[[ $temporary_output_leaks -eq 0 ]] || exit 1
echo "test-install-transaction: PASS"
