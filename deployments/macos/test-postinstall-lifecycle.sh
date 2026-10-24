#!/bin/bash
# Validate config-only and fresh-install behavior through a disposable,
# path-rewritten copy of the production root postinstall script.
set -Eeuo pipefail
umask 077

repo_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
source_postinstall="$repo_root/deployments/macos/postinstall"
source_policy="$repo_root/deployments/macos/postinstall-policy"
work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-postinstall-lifecycle.XXXXXX")"
work="$(CDPATH= cd -- "$work" && pwd -P)"
trap 'rm -rf "$work"' EXIT HUP INT TERM

fixture_user="$(id -un)"
fixture_uid="$(id -u)"
fixture_home="$work/home"
install_dir="$work/install"
binary="$install_dir/wcf-client"
broker_mutator="$install_dir/wcf-routing-mutator"
broker_runtime="$install_dir/Run"
broker_state="$install_dir/Routing Broker"
broker_plist="$work/ai.webcook.wcf-client.routing-broker.plist"
command_dir="$install_dir/bin"
binary_link="$command_dir/wcf-client"
uninstaller_link="$command_dir/wcf-client-uninstall"
applications="$work/Applications"
launcher_app="$applications/WebCook Firewall.app"
launcher_contents="$launcher_app/Contents"
launcher_macos="$launcher_contents/MacOS"
launcher_executable="$launcher_macos/WebCook Firewall"
launcher_info="$launcher_contents/Info.plist"
launcher_signature_dir="$launcher_contents/_CodeSignature"
launcher_resources="$launcher_signature_dir/CodeResources"
transaction_dir="$work/install-transaction"
broker_service="$work/broker.loaded"
client_service="$work/client.loaded"
fake_bin="$work/bin"
mkdir -m 0700 -p "$fixture_home" "$install_dir" "$fake_bin"
chmod 0755 "$install_dir"
mkdir -m 0775 -p "$applications"
chmod 0775 "$applications"
applications_gid="$(stat -f '%g' "$applications")"

make_fake() {
  local name="$1"
  shift
  { printf '#!/bin/sh\n'; printf '%s\n' "$@"; } >"$fake_bin/$name"
  chmod 0755 "$fake_bin/$name"
}
make_fake id \
  'if [ "${1:-}" = -u ] && [ "$#" = 1 ]; then printf "0\\n"; exit 0; fi' \
  'if [ "${1:-}" = -u ]; then printf "%s\\n" "$WCF_TEST_UID"; exit 0; fi' \
  'exit 64'
make_fake stat \
  'if [ "${1:-}" = -f ] && [ "${2:-}" = %Su ] && [ "${3:-}" = /dev/console ]; then' \
  '  printf "%s\\n" "$WCF_TEST_USER"; exit 0' \
  'fi' \
  'exec /usr/bin/stat "$@"'
make_fake dscl \
  'if [ "${2:-}" = -list ]; then' \
  '  printf "nobody -2\\n"' \
  '  printf "%s %s\\n" "$WCF_TEST_USER" "$WCF_TEST_UID"' \
  '  [ -z "${WCF_TEST_FOREIGN_HOME:-}" ] || printf "foreign-wcf-user 999\\n"' \
  '  exit 0' \
  'fi' \
  'case "${3:-}" in /Users/foreign-wcf-user) printf "NFSHomeDirectory: %s\\n" "$WCF_TEST_FOREIGN_HOME"; exit 0 ;; esac' \
  'case " $* " in' \
  '  *" GeneratedUID "*)' \
  '    printf "GeneratedUID: 11111111-1111-1111-1111-111111111111\\n"' \
  '    printf "NFSHomeDirectory: %s\\nRecordName: %s\\nUniqueID: %s\\n" "$WCF_TEST_HOME" "$WCF_TEST_USER" "$WCF_TEST_UID" ;;' \
  '  *) printf "NFSHomeDirectory: %s\\n" "$WCF_TEST_HOME" ;;' \
  'esac'
make_fake launchctl \
  'if [ -n "${WCF_TEST_BROKER_FAILURE_COMMAND:-}" ] && [ "${1:-}" = "$WCF_TEST_BROKER_FAILURE_COMMAND" ]; then' \
  '  printf "private-broker-child-output\\n" >&2; exit 23' \
  'fi' \
  'if [ "${1:-}" = print ]; then' \
  '  if [ -n "${WCF_TEST_PRINT_ERROR_TARGET:-}" ] && [ "${2:-}" = "$WCF_TEST_PRINT_ERROR_TARGET" ]; then' \
  '    if [ "${WCF_TEST_PRINT_ERROR_KIND:-transient}" = domain ]; then' \
  '      printf "launchctl print: could not find domain\\n" >&2; exit 113' \
  '    fi' \
  '    printf "launchctl print: transient fixture failure\\n" >&2; exit 5' \
  '  fi' \
  '  if [ "${2:-}" = "system/ai.webcook.wcf-client.routing-broker" ] && [ -f "$WCF_TEST_BROKER_SERVICE" ]; then' \
  '    printf "path = %s\\nprogram = %s\\npid = 5151\\n" "$WCF_TEST_BROKER_PLIST" "$WCF_TEST_BINARY"; exit 0' \
  '  fi' \
  '  if [ "${2:-}" = "gui/$WCF_TEST_UID/ai.webcook.wcf-client" ] && [ -f "$WCF_TEST_CLIENT_SERVICE" ]; then' \
  '    printf "path = %s\\nprogram = %s\\npid = 4242\\n" "$WCF_TEST_CLIENT_PLIST" "$WCF_TEST_BINARY"; exit 0' \
  '  fi' \
  '  printf "launchctl print: service could not find service\\n" >&2; exit 113' \
  'fi' \
  'if [ "${1:-}" = bootstrap ] && [ "${2:-}" = system ]; then : >"$WCF_TEST_BROKER_SERVICE"; exit 0; fi' \
  'if [ "${1:-}" = kickstart ] && [ "${3:-}" = "system/ai.webcook.wcf-client.routing-broker" ]; then exit 0; fi' \
  'if [ "${1:-}" = bootout ] && [ "${2:-}" = "system/ai.webcook.wcf-client.routing-broker" ]; then rm -f "$WCF_TEST_BROKER_SERVICE"; exit 0; fi' \
  'if [ "${1:-}" = bootout ] && [ "${2:-}" = "gui/$WCF_TEST_UID/ai.webcook.wcf-client" ]; then' \
  '  rm -f "$WCF_TEST_CLIENT_SERVICE" "$WCF_TEST_RUNNING" "$WCF_TEST_LOCK"; exit 0' \
  'fi' \
  'if [ "${1:-}" = asuser ]; then' \
  '  case " $* " in' \
  '    *" --darwin-routing-broker-recover "*) printf "%s\\n" --darwin-routing-broker-recover >>"$WCF_TEST_CLIENT_CALLS"; rm -f "$WCF_TEST_BROKER_JOURNAL"; exit 0 ;;' \
  '    *" --darwin-routing-broker-probe "*) printf "%s\\n" --darwin-routing-broker-probe >>"$WCF_TEST_CLIENT_CALLS"; [ ! -e "$WCF_TEST_BROKER_JOURNAL" ]; exit ;;' \
  '    *" --install "*)' \
  '      printf "%s\\n" --install >>"$WCF_TEST_CLIENT_CALLS"' \
  '      if [ "${WCF_TEST_FAIL_INSTALL:-0}" = 1 ]; then' \
  '        : >"$WCF_TEST_BROKER_JOURNAL"' \
  '        if [ "${WCF_TEST_BAD_LOCK:-0}" = 1 ]; then' \
  '          printf "unsafe\\n" >"$WCF_TEST_LOCK"; chmod 0644 "$WCF_TEST_LOCK"' \
  '        else' \
  '          : >"$WCF_TEST_CLIENT_SERVICE"; printf "new\\n" >"$WCF_TEST_RUNNING"; : >"$WCF_TEST_LOCK"; chmod 0600 "$WCF_TEST_LOCK"' \
  '        fi' \
  '        exit 1' \
  '      fi ;;' \
  '  esac' \
  '  printf "new\\n" >"$WCF_TEST_RUNNING"' \
  '  printf "%s\\n" "$*" >>"$WCF_TEST_RESTART_LOG"' \
  '  exit 0' \
  'fi' \
  'exit 64'
make_fake chown 'exit 0'
make_fake codesign 'exit 0'
make_fake lipo 'printf "arm64 x86_64\n"'
make_fake xcrun 'printf "      minos 12.0\n      minos 12.0\n"'
make_fake ps \
  'if [ "${1:-}" = -p ]; then' \
  '  case " $* " in' \
  '    *" -o comm= "*) case "${2:-}" in 4242|5151) printf "%s\\n" "$WCF_TEST_BINARY" ;; *) printf "/bin/sh\\n" ;; esac ;;' \
  '    *) if [ "${2:-}" = 5151 ]; then printf "0\\n"; else printf "%s\\n" "$WCF_TEST_UID"; fi ;;' \
  '  esac' \
  '  exit 0' \
  'fi' \
  'exit 64'
make_fake lsof \
  'case " $* " in *" -iTCP:"*) printf "%s\\n" "$*" >>"$WCF_TEST_LISTENER_LOG" ;; esac' \
  'if [ " $* " = " -a -p 5151 -d txt -Fn " ]; then printf "n%s\\nn/usr/lib/dyld\\n" "$WCF_TEST_BINARY"; exit 0; fi' \
  'if [ -n "${WCF_TEST_RUNNING:-}" ] && [ -f "$WCF_TEST_RUNNING" ]; then' \
  '  case " $* " in' \
  '    *" -d txt "*)' \
  '      if [ "$(cat "$WCF_TEST_RUNNING")" = old ]; then' \
  '        printf "n%s (deleted)\\nn/usr/lib/dyld\\n" "$WCF_TEST_BINARY"' \
  '      else' \
  '        printf "n%s\\nn/usr/lib/dyld\\n" "$WCF_TEST_BINARY"' \
  '      fi' \
  '      exit 0 ;;' \
  '    *" -t $WCF_TEST_LOCK "*|*" -iTCP:$WCF_TEST_DASHBOARD_PORT "*) printf "4242\\n"; exit 0 ;;' \
  '  esac' \
  'fi' \
  'exit 0'
make_fake curl \
  'printf "%s\\n" "$*" >>"$WCF_TEST_CURL_LOG"' \
  'cookie_jar=""; output=""; request="GET"' \
  'while [ "$#" -gt 0 ]; do' \
  '  case "$1" in' \
  '    --cookie-jar) cookie_jar="$2"; shift 2 ;;' \
  '    --output) output="$2"; shift 2 ;;' \
  '    --request) request="$2"; shift 2 ;;' \
  '    *) shift ;;' \
  '  esac' \
  'done' \
  'if [ "$request" = POST ]; then' \
  '  printf "{\"ok\":true}\\n" >"$output"' \
  '  rm -f "$WCF_TEST_RUNNING"' \
  'else' \
  '  printf "{\"status\":\"ok\",\"version\":\"1.0.224\"}\\n" >"$output"' \
  '  [ -z "$cookie_jar" ] || printf "127.0.0.1 FALSE / FALSE 0 wcf_csrf fixture-csrf\\n" >"$cookie_jar"' \
  'fi' \
  'exit 0'

printf '#!/bin/sh\nif [ "${1:-}" = --version ]; then printf "wcf-client 1.0.224\\n"; exit 0; fi\nprintf "%%s\\n" "$1" >>"%s"\nexit 0\n' \
  "$work/client.calls" >"$binary"
chmod 0755 "$binary"
mkdir -m 0755 "$broker_runtime" "$command_dir"
mkdir -m 0700 "$broker_state"
printf '#!/bin/sh\nexit 0\n' >"$broker_mutator"
chmod 0700 "$broker_mutator"
sed "s|/Library/Application Support/WebCook/WCF Client/wcf-client|$binary|" \
  "$repo_root/deployments/macos/ai.webcook.wcf-client.routing-broker.plist" >"$broker_plist"
chmod 0644 "$broker_plist"
ln -s "$binary" "$binary_link"
ln -s "$install_dir/uninstall.sh" "$uninstaller_link"
printf '#!/bin/sh\nexit 0\n' >"$install_dir/uninstall.sh"
chmod 0755 "$install_dir/uninstall.sh"
mkdir -m 0755 -p "$launcher_macos" "$launcher_signature_dir"
# mkdir -p leaves intermediate parents at the private umask; model the package's
# canonical launcher modes explicitly before exercising postinstall validation.
chmod 0755 "$launcher_app" "$launcher_contents" "$launcher_macos" "$launcher_signature_dir"
printf '#!/bin/sh\nexit 0\n' >"$launcher_executable"
sed 's|__WCF_PACKAGE_VERSION__|1.0.224|g' \
  "$repo_root/deployments/macos/WebCook Firewall-Info.plist" >"$launcher_info"
printf 'fixture CodeResources\n' >"$launcher_resources"
chmod 0755 "$launcher_executable"
chmod 0644 "$launcher_info" "$launcher_resources"
cp "$source_policy" "$work/postinstall-policy"
chmod 0755 "$work/postinstall-policy"

candidate_binary_sha256="$(shasum -a 256 "$binary" | awk '{print $1}')"
candidate_uninstaller_sha256="$(shasum -a 256 "$install_dir/uninstall.sh" | awk '{print $1}')"
candidate_mutator_sha256="$(shasum -a 256 "$broker_mutator" | awk '{print $1}')"
candidate_broker_plist_sha256="$(shasum -a 256 "$broker_plist" | awk '{print $1}')"
candidate_launcher_sha256="$(shasum -a 256 "$launcher_executable" | awk '{print $1}')"
candidate_launcher_info_sha256="$(shasum -a 256 "$launcher_info" | awk '{print $1}')"
candidate_launcher_resources_sha256="$(shasum -a 256 "$launcher_resources" | awk '{print $1}')"

sed \
  -e "s|^PATH=.*|PATH=\"$fake_bin:/usr/bin:/bin\"|" \
  -e "s|^root_uid=.*|root_uid=$fixture_uid|" \
  -e "s|^binary=.*|binary=\"$binary\"|" \
  -e "s|^install_dir=.*|install_dir=\"$install_dir\"|" \
  -e "s|^binary_link=.*|binary_link=\"$binary_link\"|" \
  -e "s|^uninstaller_link=.*|uninstaller_link=\"$uninstaller_link\"|" \
  -e "s|^broker_plist=.*|broker_plist=\"$broker_plist\"|" \
  -e "s|^transaction_dir=.*|transaction_dir=\"$transaction_dir\"|" \
  -e "s|^applications_parent=.*|applications_parent=\"$applications\"|" \
  -e "s|/private/var/db/.ai.webcook.wcf-client.install-transaction.|$work/.tx-stage.|g" \
  -e "s|safe_root_directory /Library$|:|" \
  -e "s|safe_root_directory /private$|:|" \
  -e "s|safe_root_directory /private/var$|:|" \
  -e "s|safe_root_directory /private/var/db$|:|" \
  -e "s|safe_root_directory \"/Library/Application Support\"$|:|" \
  -e "s|safe_root_directory \"/Library/Application Support/WebCook\"$|:|" \
  -e 's|/Library/Application Support/WebCook"|/private"|g' \
  -e 's|safe_root_directory "/private"$|:|' \
  -e "s|__WCF_CANDIDATE_PACKAGE_VERSION__|1.0.224|g" \
  -e "s|__WCF_CANDIDATE_BINARY_SHA256__|$candidate_binary_sha256|g" \
  -e "s|__WCF_CANDIDATE_UNINSTALLER_SHA256__|$candidate_uninstaller_sha256|g" \
  -e "s|__WCF_CANDIDATE_MUTATOR_SHA256__|$candidate_mutator_sha256|g" \
  -e "s|__WCF_CANDIDATE_BROKER_PLIST_SHA256__|$candidate_broker_plist_sha256|g" \
  -e "s|__WCF_CANDIDATE_LAUNCHER_SHA256__|$candidate_launcher_sha256|g" \
  -e "s|__WCF_CANDIDATE_LAUNCHER_INFO_SHA256__|$candidate_launcher_info_sha256|g" \
  -e "s|__WCF_CANDIDATE_LAUNCHER_RESOURCES_SHA256__|$candidate_launcher_resources_sha256|g" \
  -e "s|/bin/launchctl|$fake_bin/launchctl|g" \
  -e "s|/usr/sbin/lsof|$fake_bin/lsof|g" \
  -e "s|/usr/bin/curl|$fake_bin/curl|g" \
  -e "s|/usr/bin/codesign|$fake_bin/codesign|g" \
  -e "s|/usr/bin/lipo|$fake_bin/lipo|g" \
  -e "s|/usr/bin/xcrun|$fake_bin/xcrun|g" \
  -e "s|0:80:775|__WCF_TEST_APPLICATIONS_METADATA__|g" \
  -e "s|0:\[0-7\]|$fixture_uid:[0-7]|g" \
  -e "s|= \"0:755\"|= \"$fixture_uid:755\"|g" \
  -e "s|= \"0:600\"|= \"$fixture_uid:600\"|g" \
  -e "s|= \"0:700\"|= \"$fixture_uid:700\"|g" \
  -e "s|= \"0:644\"|= \"$fixture_uid:644\"|g" \
  -e "s|__WCF_TEST_APPLICATIONS_METADATA__|$fixture_uid:$applications_gid:775|g" \
  -e "s|--expected-binary-uid 0|--expected-binary-uid $fixture_uid|g" \
  -e "s@2>/dev/null || true)\" = \"0\" ]@2>/dev/null || true)\" = \"$fixture_uid\" ]@g" \
  "$source_postinstall" >"$work/postinstall"
chmod 0755 "$work/postinstall"
sh -n "$work/postinstall"

run_postinstall() {
  local target_volume="${1:-/}"
  local marker_client_state marker_broker_state marker_prior_install
  marker_client_state=absent
  marker_broker_state=absent
  marker_prior_install=package_with_broker
  if [[ -f "$client_service" ]]; then
    marker_client_state=loaded
  elif [[ -f "$work/runtime.state" ]]; then
    marker_client_state=foreground
  elif [[ -e "$fixture_home/Library/LaunchAgents/ai.webcook.wcf-client.plist" || \
          -e "$fixture_home/.wcf/client-config.json" ]]; then
    marker_client_state=unloaded
  fi
  [[ ! -f "$broker_service" ]] || marker_broker_state=loaded
  rm -rf "$transaction_dir"
  mkdir -m 0700 -p "$transaction_dir/active"
  chmod 0700 "$transaction_dir" "$transaction_dir/active"
  printf 'schema=3\nphase=quiesced\nowner_user=%s\nowner_uid=%s\nowner_home=%s\nowner_generated_uid=%s\nprior_install=%s\nprior_package_version=%s\nprior_client_state=%s\nprior_broker_state=%s\nprior_binary_sha256=%s\nprior_binary_mode=755\nprior_binary_version=1.0.224\nprior_uninstaller_sha256=%s\nprior_uninstaller_mode=755\nprior_mutator_sha256=%s\nprior_mutator_mode=700\nprior_broker_plist_sha256=%s\nprior_broker_plist_mode=644\nprior_launcher_state=absent\nprior_launcher_sha256=\nprior_launcher_mode=\nprior_launcher_info_sha256=\nprior_launcher_info_mode=\nprior_launcher_resources_sha256=\nprior_launcher_resources_mode=\ncandidate_package_version=1.0.224\ncandidate_binary_sha256=%s\ncandidate_uninstaller_sha256=%s\ncandidate_mutator_sha256=%s\ncandidate_broker_plist_sha256=%s\ncandidate_launcher_sha256=%s\ncandidate_launcher_info_sha256=%s\ncandidate_launcher_resources_sha256=%s\nlanded_binary_sha256=\nlanded_binary_version=\nlanded_uninstaller_sha256=\nlanded_mutator_sha256=\nlanded_broker_plist_sha256=\nlanded_launcher_sha256=\nlanded_launcher_info_sha256=\nlanded_launcher_resources_sha256=\ntransaction_id=11111111111111111111111111111111\nend=1\n' \
    "$fixture_user" "$fixture_uid" "$fixture_home" '11111111-1111-1111-1111-111111111111' \
    "$marker_prior_install" '1.0.223' \
    "$marker_client_state" "$marker_broker_state" \
    "$candidate_binary_sha256" "$candidate_uninstaller_sha256" \
    "$candidate_mutator_sha256" "$candidate_broker_plist_sha256" \
    "$candidate_binary_sha256" "$candidate_uninstaller_sha256" "$candidate_mutator_sha256" \
    "$candidate_broker_plist_sha256" "$candidate_launcher_sha256" \
    "$candidate_launcher_info_sha256" "$candidate_launcher_resources_sha256" \
    >"$transaction_dir/active/11111111111111111111111111111111.marker"
  chmod 0600 "$transaction_dir/active/11111111111111111111111111111111.marker"
  rm -f "$broker_service" "$client_service"
  set +e
  env WCF_TEST_USER="$fixture_user" WCF_TEST_UID="$fixture_uid" WCF_TEST_HOME="$fixture_home" \
    WCF_TEST_DASHBOARD_PORT="${dashboard_port:-8401}" \
    WCF_TEST_LISTENER_LOG="$work/listener.calls" WCF_TEST_CURL_LOG="$work/curl.calls" \
    WCF_TEST_FOREIGN_HOME="${foreign_home:-}" WCF_TEST_RUNNING="$work/runtime.state" \
    WCF_TEST_LOCK="$fixture_home/.wcf/.client-instance.lock" WCF_TEST_BINARY="$binary" \
    WCF_TEST_RESTART_LOG="$work/restart.calls" \
    WCF_TEST_BROKER_SERVICE="$broker_service" WCF_TEST_BROKER_PLIST="$broker_plist" \
    WCF_TEST_CLIENT_SERVICE="$client_service" \
    WCF_TEST_CLIENT_PLIST="$fixture_home/Library/LaunchAgents/ai.webcook.wcf-client.plist" \
    WCF_TEST_CLIENT_CALLS="$work/client.calls" WCF_TEST_BROKER_JOURNAL="$broker_state/pac-transaction.json" \
    WCF_TEST_FAIL_INSTALL="${fail_install:-0}" WCF_TEST_BAD_LOCK="${bad_lock:-0}" \
    WCF_TEST_PRINT_ERROR_TARGET="${print_error_target:-}" \
    WCF_TEST_PRINT_ERROR_KIND="${print_error_kind:-transient}" \
    WCF_TEST_BROKER_FAILURE_COMMAND="${broker_failure_command:-}" \
    WCF_TEST_CLOSED_STDERR="${closed_stderr:-0}" \
    /bin/sh -c 'if [ "$WCF_TEST_CLOSED_STDERR" = 1 ]; then exec 2>&-; fi; exec /bin/sh "$@"' \
      postinstall-fixture "$work/postinstall" "$work/fixture.pkg" / "$target_volume" \
      >"$work/postinstall.out" 2>&1
  RUN_STATUS=$?
  set -e
}

# An alternate-volume package transaction must fail before the root script
# creates an owner record, launches a client, or touches any live-system path.
run_postinstall /Volumes/ForeignSystem
[[ $RUN_STATUS -ne 0 && ! -e "$install_dir/installation-owner" && \
  ! -e "$work/client.calls" && ! -e "$work/restart.calls" ]] || {
  echo "postinstall did not reject an alternate target before mutation" >&2
  exit 1
}
grep -Fq 'target volume must be the boot-volume root' "$work/postinstall.out" || {
  echo "postinstall alternate-target failure was not explicit" >&2
  cat "$work/postinstall.out" >&2
  exit 1
}

# Foreground-only/config-only state must remain byte-for-byte untouched and
# must not be silently converted into a LaunchAgent.
mkdir -m 0700 -p "$fixture_home/.wcf"
# Failed extraction must not turn malformed or explicitly invalid values into
# defaults. Keep native plutil here, including its diagnostic stdout behavior.
for invalid_config in '{' '[]' '{"dashboard_addr":null}' '{"proxy_addr":[]}' \
  '{"proxy_addr":{}}' '{"dashboard_addr":18401}' '{"dashboard_addr":"192.0.2.1:18401"}'; do
  printf '%s\n' "$invalid_config" >"$fixture_home/.wcf/client-config.json"
  chmod 0600 "$fixture_home/.wcf/client-config.json"
  config_hash="$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')"
  run_postinstall
  case "$invalid_config" in
    *192.0.2.1*) ;;
    *) grep -Fq 'client configuration is invalid' "$work/postinstall.out" || { cat "$work/postinstall.out" >&2; exit 1; } ;;
  esac
  [[ $RUN_STATUS -ne 0 && ! -e "$install_dir/installation-owner" && \
    ! -e "$work/client.calls" && ! -e "$work/restart.calls" && \
    ! -e "$broker_service" && \
    "$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')" = "$config_hash" ]] || {
    echo "postinstall accepted or mutated invalid client configuration: $invalid_config" >&2
    exit 1
  }
done
printf '{"mode":"org","auth_token":"fixture-secret"}\n' >"$fixture_home/.wcf/client-config.json"
chmod 0600 "$fixture_home/.wcf/client-config.json"
config_hash="$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')"
run_postinstall
[[ $RUN_STATUS -eq 0 ]] || { cat "$work/postinstall.out" >&2; exit 1; }
[[ "$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')" = "$config_hash" ]] || {
  echo "config-only postinstall changed the existing configuration" >&2
  exit 1
}
[[ ! -e "$fixture_home/Library/LaunchAgents/ai.webcook.wcf-client.plist" && \
  -f "$install_dir/installation-owner" && -f "$broker_service" ]] || {
  echo "config-only postinstall mutated service state or omitted owner binding" >&2
  exit 1
}
[[ "$(cat "$work/client.calls" 2>/dev/null || true)" = "$(printf '%s\n%s' --darwin-routing-broker-probe --darwin-routing-broker-probe)" ]] || {
  echo "config-only postinstall did not perform broker readiness and final topology probes" >&2
  cat "$work/client.calls" >&2 || true
  exit 1
}

# If a foreground-only client crossed the preinstall-to-payload window, the
# postinstall must authenticate and stop the exact deleted-image process, then
# prove the replacement process owns the lock/listener and reports the package
# version before treating the package transaction as successful.
touch "$fixture_home/.wcf/.client-instance.lock"
chmod 0600 "$fixture_home/.wcf/.client-instance.lock"
printf 'old\n' >"$work/runtime.state"
rm -f "$work/restart.calls"
run_postinstall
[[ $RUN_STATUS -eq 0 ]] || { cat "$work/postinstall.out" >&2; exit 1; }
for _ in {1..20}; do
  [[ -s "$work/restart.calls" ]] && break
  sleep 0.05
done
[[ "$(cat "$work/runtime.state" 2>/dev/null || true)" = new && \
  "$(cat "$work/restart.calls" 2>/dev/null || true)" == "asuser $fixture_uid "* ]] || {
  echo "postinstall did not prove the replacement foreground runtime" >&2
  exit 1
}
[[ "$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')" = "$config_hash" ]] || {
  echo "foreground replacement changed the existing configuration" >&2
  exit 1
}

# Successful extraction must use the configured listeners, not silently fall
# back to defaults. The existing exact PID/lock/replacement checks still apply.
printf '{"mode":"org","auth_token":"fixture-secret","dashboard_addr":"127.0.0.1:18401","proxy_addr":"127.0.0.1:18400"}\n' \
  >"$fixture_home/.wcf/client-config.json"
config_hash="$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')"
dashboard_port=18401
printf 'old\n' >"$work/runtime.state"
: >"$work/listener.calls"
: >"$work/curl.calls"
run_postinstall
[[ $RUN_STATUS -eq 0 && "$(cat "$work/runtime.state")" = new && \
  "$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')" = "$config_hash" ]] || {
  cat "$work/postinstall.out" >&2
  echo "postinstall did not preserve configured foreground listeners" >&2
  exit 1
}
grep -Fq -- '-iTCP:18401 ' "$work/listener.calls"
grep -Fq -- '-iTCP:18400 ' "$work/listener.calls"
grep -Fq 'http://127.0.0.1:18401/api/health' "$work/curl.calls"
if grep -Eq -- '-iTCP:840[01] |http://127\.0\.0\.1:8401/' "$work/listener.calls" "$work/curl.calls"; then
  echo "postinstall used default listeners instead of the configured addresses" >&2
  exit 1
fi
dashboard_port=8401
rm -f "$work/runtime.state" "$work/restart.calls"

# A genuinely fresh interactive install writes only the root installation
# owner binding; it creates no user profile and starts no client.
rm -rf "$fixture_home/.wcf"
rm -f "$install_dir/installation-owner"
rm -f "$work/client.calls"
foreign_home="$work/foreign-home"
mkdir -m 0700 -p "$foreign_home/Library/LaunchAgents"
printf '<plist>legacy-secret-bearing-fixture</plist>\n' \
  >"$foreign_home/Library/LaunchAgents/ai.webcook.wcf-client.plist"
chmod 0644 "$foreign_home/Library/LaunchAgents/ai.webcook.wcf-client.plist"
run_postinstall
[[ $RUN_STATUS -eq 1 && ! -e "$install_dir/installation-owner" ]] || {
  echo "postinstall did not block an ambiguous non-console legacy profile" >&2
  exit 1
}
grep -Fq 'WCF state belongs to another local user' "$work/postinstall.out" || {
  echo "ambiguous non-console profile failure was not explicit" >&2
  exit 1
}
rm -rf "$foreign_home"
foreign_home=""
rm -f "$work/client.calls"
run_postinstall
[[ $RUN_STATUS -eq 0 ]] || { cat "$work/postinstall.out" >&2; exit 1; }
owner="$install_dir/installation-owner"
[[ -f "$owner" && ! -L "$owner" && "$(stat -f '%Lp' "$owner")" = 600 ]] || {
  echo "fresh postinstall did not create a private owner record" >&2
  exit 1
}
expected="$(printf 'schema=2\nuser=%s\nuid=%s\nhome=%s\ngenerated_uid=%s\nend=1' \
  "$fixture_user" "$fixture_uid" "$fixture_home" '11111111-1111-1111-1111-111111111111')"
[[ "$(cat "$owner")" = "$expected" && ! -e "$fixture_home/.wcf" && \
  "$(cat "$work/client.calls" 2>/dev/null || true)" = "$(printf '%s\n%s' --darwin-routing-broker-probe --darwin-routing-broker-probe)" ]] || {
  echo "fresh postinstall owner-only contract is invalid" >&2
  exit 1
}

# If client installation fails after creating a user service and activating a
# broker journal, rollback must stop the exact partial service, recover PAC,
# restore the byte-exact schema-2 owner record, and restore a broker that was
# already loaded before postinstall entered its replacement cycle.
mkdir -m 0700 -p "$fixture_home/Library/LaunchAgents" "$fixture_home/.wcf"
client_plist="$fixture_home/Library/LaunchAgents/ai.webcook.wcf-client.plist"
printf '<plist>fixture</plist>\n' >"$client_plist"
printf '{}\n' >"$fixture_home/.wcf/client-config.json"
chmod 0600 "$client_plist" "$fixture_home/.wcf/client-config.json"
owner_hash="$(shasum -a 256 "$owner" | awk '{print $1}')"
rm -f "$work/client.calls" "$client_service" "$work/runtime.state" \
  "$fixture_home/.wcf/.client-instance.lock" "$broker_state/pac-transaction.json"
fail_install=1
bad_lock=0
run_postinstall
fail_install=0
[[ $RUN_STATUS -ne 0 ]] || {
  echo "postinstall accepted a client install that failed after bootstrap" >&2
  exit 1
}
grep -Fxq 'macOS postinstall: failed stage=client_install exit=1' "$work/postinstall.out" || {
  echo "failed client install lost its fixed failure stage during cleanup" >&2
  exit 1
}
expected_calls="$(printf '%s\n' \
  --darwin-routing-broker-probe \
  --install \
  --darwin-routing-broker-recover \
  --darwin-routing-broker-probe \
  --darwin-routing-broker-probe)"
[[ -f "$broker_service" && ! -e "$client_service" && ! -e "$work/runtime.state" && \
  ! -e "$fixture_home/.wcf/.client-instance.lock" && \
  ! -e "$broker_state/pac-transaction.json" && \
  "$(shasum -a 256 "$owner" | awk '{print $1}')" = "$owner_hash" && \
  "$(cat "$work/client.calls")" = "$expected_calls" ]] || {
  echo "failed-after-bootstrap rollback did not restore the prior broker and owner safely" >&2
  printf 'broker=%s client=%s runtime=%s lock=%s journal=%s owner=%s\n' \
    "$([[ -f "$broker_service" ]] && echo yes || echo no)" \
    "$([[ -e "$client_service" ]] && echo yes || echo no)" \
    "$([[ -e "$work/runtime.state" ]] && echo yes || echo no)" \
    "$([[ -e "$fixture_home/.wcf/.client-instance.lock" ]] && echo yes || echo no)" \
    "$([[ -e "$broker_state/pac-transaction.json" ]] && echo yes || echo no)" \
    "$([[ "$(shasum -a 256 "$owner" | awk '{print $1}')" = "$owner_hash" ]] && echo same || echo changed)" >&2
  cat "$work/postinstall.out" >&2 || true
  cat "$work/client.calls" >&2 || true
  exit 1
}

# An unsafe lock object is uncertainty, not evidence that no client is
# running. Keep the authenticated broker and journal recovery evidence intact
# for an explicit retry instead of booting out the recovery authority.
rm -f "$work/client.calls"
fail_install=1
bad_lock=1
run_postinstall
fail_install=0
bad_lock=0
[[ $RUN_STATUS -ne 0 && -f "$broker_service" && \
  -f "$broker_state/pac-transaction.json" && \
  "$(stat -f '%Lp' "$fixture_home/.wcf/.client-instance.lock")" = 644 ]] || {
  echo "postinstall treated an ambiguous lock as a clean rollback boundary" >&2
  exit 1
}
grep -Fxq -- --install "$work/client.calls" || {
  echo "ambiguous-lock fixture did not reach the failed client mutation" >&2
  exit 1
}
! grep -Fxq -- --darwin-routing-broker-recover "$work/client.calls" || {
  echo "postinstall attempted recovery despite ambiguous client ownership" >&2
  exit 1
}
rm -f "$fixture_home/.wcf/.client-instance.lock" "$broker_state/pac-transaction.json"

# Both a non-113 launchctl failure and a domain-not-found result are
# inconclusive. Neither is accepted as proof that the system broker is absent.
rm -f "$broker_service"
print_error_target="system/ai.webcook.wcf-client.routing-broker"
for print_error_kind in transient domain; do
  rm -f "$work/client.calls"
  run_postinstall
  [[ $RUN_STATUS -ne 0 && ! -e "$broker_service" ]] || {
    echo "postinstall accepted an inconclusive broker launchctl result: $print_error_kind" >&2
    exit 1
  }
  grep -Fxq 'macOS postinstall: failed stage=broker_previous_service exit=1' "$work/postinstall.out" || {
    echo "inconclusive broker lookup lost its fixed failure stage" >&2
    exit 1
  }
done
print_error_target=""
print_error_kind="transient"

# Failure diagnostics name only the fixed stage. Cleanup must still run when
# the installer's stderr is unavailable; no diagnostic may strand a service.
for broker_failure_command in bootstrap kickstart; do
  rm -f "$broker_service"
  run_postinstall
  [[ $RUN_STATUS -eq 1 && ! -e "$broker_service" ]] || {
    echo "broker failure did not retain the original status and clean its owned service" >&2
    exit 1
  }
  grep -Fxq "macOS postinstall: failed stage=broker_$broker_failure_command exit=1" "$work/postinstall.out" || {
    echo "broker failure stage was not retained" >&2
    exit 1
  }
  ! grep -Fq 'private-broker-child-output' "$work/postinstall.out" || {
    echo "broker failure exposed raw child output" >&2
    exit 1
  }
done
closed_stderr=1
run_postinstall
closed_stderr=0
broker_failure_command=""
[[ $RUN_STATUS -eq 1 && ! -e "$broker_service" ]] || {
  echo "unwritable failure diagnostics interrupted broker cleanup" >&2
  exit 1
}

echo "test-postinstall-lifecycle: PASS"
