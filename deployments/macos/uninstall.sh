#!/bin/sh
# Remove an exact per-user WCF installation without leaving dead routing.  A
# root-owned recovery marker makes every material failure retryable while the
# installed uninstaller is still present.
set -eu
umask 077
PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export PATH

die() {
  echo "wcf-client uninstall: $*" >&2
  exit 1
}

[ "$(uname -s)" = "Darwin" ] || die "macOS is required"
[ "$(id -u)" -ne 0 ] || die "run as the signed-in WCF user, not root"

binary="/Library/Application Support/WebCook/WCF Client/wcf-client"
uninstaller="/Library/Application Support/WebCook/WCF Client/uninstall.sh"
install_dir="/Library/Application Support/WebCook/WCF Client"
install_parent="/Library/Application Support/WebCook"
command_dir="$install_dir/bin"
binary_link="$command_dir/wcf-client"
uninstaller_link="$command_dir/wcf-client-uninstall"
owner_file="$install_dir/installation-owner"
recovery_file="$install_dir/uninstall-recovery"
package_id="ai.webcook.wcf-client"
broker_label="ai.webcook.wcf-client.routing-broker"
broker_target="system/$broker_label"
broker_plist="/Library/LaunchDaemons/$broker_label.plist"
broker_mutator="$install_dir/wcf-routing-mutator"
broker_runtime="$install_dir/Run"
broker_lock="$broker_runtime/routing.lock"
broker_socket="$broker_runtime/routing.sock"
broker_state_dir="$install_dir/Routing Broker"
broker_journal="$broker_state_dir/pac-transaction.json"
transaction_root="/private/var/db/ai.webcook.wcf-client.install-transaction"
transaction_active="$transaction_root/active"
uninstall_transaction_file=""
lifecycle_lock_dir="/private/var/db/ai.webcook.wcf-client.lifecycle-lock"
lifecycle_lock_file="$lifecycle_lock_dir/active.lock"
lifecycle_lock_owned=0
lifecycle_lock_owner_snapshot=""
applications_parent="/Applications"
launcher_app="$applications_parent/WebCook Firewall.app"
launcher_contents="$launcher_app/Contents"
launcher_macos="$launcher_contents/MacOS"
launcher_executable="$launcher_macos/WebCook Firewall"
launcher_info="$launcher_contents/Info.plist"
launcher_signature_dir="$launcher_contents/_CodeSignature"
launcher_resources="$launcher_signature_dir/CodeResources"

exists() {
  [ -e "$1" ] || [ -L "$1" ]
}

# Missing optional keys use the caller's defaults. Some Apple plutil versions
# print extraction errors to stdout, so never treat failed output as a value.
read_client_address() {
  address_config_json="$(plutil -convert json -o - "$config" 2>/dev/null)" || return 1
  case "$address_config_json" in \{*) ;; *) return 1 ;; esac
  if address_type="$(plutil -type "$1" "$config" 2>/dev/null)"; then
    [ "$address_type" = "string" ] || return 1
    plutil -extract "$1" raw -o - "$config" 2>/dev/null
  fi
}

process_executable_path() {
  # Tahoe reports dyld plus lazily mapped logging, ICU, and timezone data as
  # lsof txt entries. ps comm is the single kernel-reported executable path.
  ps -p "$1" -o comm= 2>/dev/null | \
    sed -E 's/^[[:space:]]+//;s/[[:space:]]+$//'
}

safe_root_directory() {
  path="$1"
  [ -d "$path" ] && [ ! -L "$path" ] || die "reserved parent is not a real directory: $path"
  metadata="$(stat -f '%u:%Lp' "$path" 2>/dev/null || true)"
  case "$metadata" in 0:[0-7][0-7][0-7]) ;; *) die "reserved parent has unsafe ownership or mode: $path" ;; esac
  permissions="${metadata#*:}"
  group_digit="$(printf '%s' "$permissions" | cut -c 2)"
  other_digit="$(printf '%s' "$permissions" | cut -c 3)"
  case "$group_digit$other_digit" in *[2367]*) die "reserved parent is writable by another user: $path" ;; esac
}

safe_applications_directory() {
  [ -d "$applications_parent" ] && [ ! -L "$applications_parent" ] || \
    die "Applications parent is not a real directory"
  applications_metadata="$(stat -f '%u:%g:%Lp' "$applications_parent" 2>/dev/null || true)"
  case "$applications_metadata" in
    0:80:775|0:0:755) ;;
    *) die "Applications parent ownership or mode is unsafe: $applications_metadata" ;;
  esac
}

safe_root_file() {
  path="$1"
  [ -f "$path" ] && [ ! -L "$path" ] || die "installed file is missing or unsafe: $path"
  metadata="$(stat -f '%u:%Lp' "$path" 2>/dev/null || true)"
  case "$metadata" in 0:[0-7][0-7][0-7]) ;; *) die "installed file has unsafe ownership or mode: $path" ;; esac
  permissions="${metadata#*:}"
  group_digit="$(printf '%s' "$permissions" | cut -c 2)"
  other_digit="$(printf '%s' "$permissions" | cut -c 3)"
  case "$group_digit$other_digit" in *[2367]*) die "installed file is writable by another user: $path" ;; esac
}

safe_exact_link() {
  path="$1"
  target="$2"
  [ -L "$path" ] && [ "$(readlink "$path" 2>/dev/null || true)" = "$target" ] && \
    [ "$(stat -f '%u' "$path" 2>/dev/null || true)" = "0" ] || \
    die "refuse to remove foreign command path: $path"
}

current_receipt_paths() {
  cat <<'EOF'
Applications
Applications/WebCook Firewall.app
Applications/WebCook Firewall.app/Contents
Applications/WebCook Firewall.app/Contents/Info.plist
Applications/WebCook Firewall.app/Contents/MacOS
Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall
Applications/WebCook Firewall.app/Contents/_CodeSignature
Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources
Library
Library/Application Support
Library/Application Support/WebCook
Library/Application Support/WebCook/WCF Client
Library/Application Support/WebCook/WCF Client/Routing Broker
Library/Application Support/WebCook/WCF Client/Run
Library/Application Support/WebCook/WCF Client/bin
Library/Application Support/WebCook/WCF Client/bin/wcf-client
Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall
Library/Application Support/WebCook/WCF Client/uninstall.sh
Library/Application Support/WebCook/WCF Client/wcf-client
Library/Application Support/WebCook/WCF Client/wcf-routing-mutator
Library/LaunchDaemons
Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist
EOF
}

read_current_receipt() {
  receipt_metadata="$(LC_ALL=C /usr/sbin/pkgutil --pkg-info "$package_id")" || \
    die "installed package receipt metadata is unavailable"
  [ "$(printf '%s\n' "$receipt_metadata" | grep -c '^package-id: ')" = 1 ] && \
    [ "$(printf '%s\n' "$receipt_metadata" | grep -c '^version: ')" = 1 ] && \
    [ "$(printf '%s\n' "$receipt_metadata" | grep -c '^volume: ')" = 1 ] && \
    [ "$(printf '%s\n' "$receipt_metadata" | grep -c '^location: ')" = 1 ] || \
    die "installed package receipt metadata is not canonical"
  receipt_package_id="$(printf '%s\n' "$receipt_metadata" | sed -n 's/^package-id: //p')"
  receipt_version="$(printf '%s\n' "$receipt_metadata" | sed -n 's/^version: //p')"
  receipt_volume="$(printf '%s\n' "$receipt_metadata" | sed -n 's/^volume: //p')"
  receipt_location="$(printf '%s\n' "$receipt_metadata" | sed -n 's/^location: //p')"
  [ "$receipt_package_id" = "$package_id" ] && [ "$receipt_volume" = / ] && \
    { [ -z "$receipt_location" ] || [ "$receipt_location" = / ]; } || \
    die "installed package receipt authority is invalid"
  printf '%s\n' "$receipt_version" | \
    grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || \
    die "installed package receipt version is invalid"
  receipt_files_raw="$(LC_ALL=C /usr/sbin/pkgutil --files "$package_id")" || \
    die "installed package receipt file list is unavailable"
  receipt_bom_raw="$(LC_ALL=C /usr/sbin/pkgutil --lsbom "$package_id")" || \
    die "installed package receipt BOM is unavailable"
  [ "$(printf '%s\n' "$receipt_files_raw" | wc -c | tr -d ' ')" -le 65536 ] && \
    [ "$(printf '%s\n' "$receipt_bom_raw" | wc -c | tr -d ' ')" -le 65536 ] || \
    die "installed package receipt inventory is oversized"
  receipt_paths_unsorted="$(printf '%s\n' "$receipt_files_raw" | LC_ALL=C awk '
    BEGIN { valid=1; count=0 }
    /^$/ || /^\// || /(^|\/)\.\.?($|\/)/ || /^\.\// || seen[$0]++ { valid=0; next }
    { count++; print }
    END { if (!valid || count == 0) exit 1 }
  ')" || die "installed package receipt paths are invalid"
  receipt_paths="$(printf '%s\n' "$receipt_paths_unsorted" | LC_ALL=C sort)"
  receipt_bom_paths_unsorted="$(printf '%s\n' "$receipt_bom_raw" | LC_ALL=C awk '
    BEGIN { valid=1; root=0; count=0 }
    $0 == "." { root++; next }
    $0 !~ /^\.\// { valid=0; next }
    {
      path=substr($0, 3)
      if (path == "" || path ~ /^\// || path ~ /(^|\/)\.\.?($|\/)/ || seen[path]++) {
        valid=0
        next
      }
      count++
      print path
    }
    END { if (!valid || root != 1 || count == 0) exit 1 }
  ')" || die "installed package receipt BOM paths are invalid"
  receipt_bom_paths="$(printf '%s\n' "$receipt_bom_paths_unsorted" | LC_ALL=C sort)"
  [ "$receipt_paths" = "$receipt_bom_paths" ] && \
    [ "$receipt_paths" = "$(current_receipt_paths)" ] || \
    die "installed package receipt path and BOM inventories are not exact"
}

validate_launcher_removal_topology() {
  launcher_complete_required="$1"
  if ! exists "$launcher_app"; then
    [ "$launcher_complete_required" = 0 ] || die "package-owned launcher bundle is missing"
    return 0
  fi
  for launcher_directory_spec in \
    "$launcher_app:755" "$launcher_contents:755" "$launcher_macos:755" \
    "$launcher_signature_dir:755"; do
    launcher_directory="${launcher_directory_spec%:*}"
    launcher_mode="${launcher_directory_spec##*:}"
    if exists "$launcher_directory"; then
      safe_root_directory "$launcher_directory"
      [ "$(stat -f '%Lp' "$launcher_directory" 2>/dev/null || true)" = "$launcher_mode" ] || \
        die "package-owned launcher directory mode is unsafe: $launcher_directory"
    elif [ "$launcher_complete_required" = 1 ]; then
      die "package-owned launcher directory is missing: $launcher_directory"
    fi
  done
  if [ -d "$launcher_app" ] && [ ! -L "$launcher_app" ]; then
    launcher_extra="$(/usr/bin/find "$launcher_app" -mindepth 1 -maxdepth 1 ! -name Contents -print -quit 2>/dev/null || true)"
    [ -z "$launcher_extra" ] || die "package-owned launcher contains a foreign object: $launcher_extra"
  fi
  if [ -d "$launcher_contents" ] && [ ! -L "$launcher_contents" ]; then
    launcher_extra="$(/usr/bin/find "$launcher_contents" -mindepth 1 -maxdepth 1 \
      ! -name Info.plist ! -name MacOS ! -name _CodeSignature -print -quit 2>/dev/null || true)"
    [ -z "$launcher_extra" ] || die "package-owned launcher contains a foreign content object: $launcher_extra"
  fi
  if [ -d "$launcher_macos" ] && [ ! -L "$launcher_macos" ]; then
    launcher_extra="$(/usr/bin/find "$launcher_macos" -mindepth 1 -maxdepth 1 \
      ! -name 'WebCook Firewall' -print -quit 2>/dev/null || true)"
    [ -z "$launcher_extra" ] || die "package-owned launcher contains a foreign executable object: $launcher_extra"
  fi
  if [ -d "$launcher_signature_dir" ] && [ ! -L "$launcher_signature_dir" ]; then
    launcher_extra="$(/usr/bin/find "$launcher_signature_dir" -mindepth 1 -maxdepth 1 \
      ! -name CodeResources -print -quit 2>/dev/null || true)"
    [ -z "$launcher_extra" ] || die "package-owned launcher contains a foreign signature object: $launcher_extra"
  fi
  if [ "$launcher_complete_required" = 1 ]; then
    for launcher_required_file in "$launcher_executable" "$launcher_info" "$launcher_resources"; do
      exists "$launcher_required_file" || die "package-owned launcher file is missing: $launcher_required_file"
    done
  fi
}

validate_launcher_removal_file() {
  launcher_file="$1"
  launcher_mode="$2"
  launcher_hash="$3"
  if ! exists "$launcher_file"; then return 0; fi
  safe_root_file "$launcher_file"
  [ "$(stat -f '%Lp:%l' "$launcher_file" 2>/dev/null || true)" = "$launcher_mode:1" ] && \
    [ "$(/usr/bin/shasum -a 256 "$launcher_file" | awk '{print $1}')" = "$launcher_hash" ] || \
    die "package-owned launcher file changed before removal: $launcher_file"
}

read_owner_record() {
  [ -f "$owner_file" ] && [ ! -L "$owner_file" ] && \
    [ "$(stat -f '%u:%Lp' "$owner_file" 2>/dev/null || true)" = "0:600" ] && \
    [ "$(stat -f '%z' "$owner_file" 2>/dev/null || echo 4097)" -le 4096 ] || \
    die "installation owner record is missing or unsafe"
  owner_snapshot="$work/installation-owner"
  sudo /usr/bin/head -c 4097 "$owner_file" >"$owner_snapshot" || \
    die "installation owner record could not be read"
  [ "$(stat -f '%z' "$owner_snapshot" 2>/dev/null || echo 4097)" -le 4096 ] || \
    die "installation owner record is too large"
  {
    IFS= read -r owner_schema || die "installation owner record is truncated"
    IFS= read -r owner_user_line || die "installation owner record is truncated"
    IFS= read -r owner_uid_line || die "installation owner record is truncated"
    IFS= read -r owner_home_line || die "installation owner record is truncated"
    IFS= read -r owner_generated_uid_line || die "installation owner record is truncated"
    IFS= read -r owner_end || die "installation owner record is truncated"
    if IFS= read -r owner_extra; then die "installation owner record has trailing data"; fi
  } <"$owner_snapshot"
  [ "$owner_schema" = "schema=2" ] && [ "$owner_end" = "end=1" ] || \
    die "installation owner record schema is invalid"
  owner_user="${owner_user_line#user=}"
  owner_uid="${owner_uid_line#uid=}"
  owner_home="${owner_home_line#home=}"
  owner_generated_uid="${owner_generated_uid_line#generated_uid=}"
  [ "user=$owner_user" = "$owner_user_line" ] && [ "uid=$owner_uid" = "$owner_uid_line" ] && \
    [ "home=$owner_home" = "$owner_home_line" ] && \
    [ "generated_uid=$owner_generated_uid" = "$owner_generated_uid_line" ] || \
    die "installation owner record fields are invalid"
}

identity_sha256() {
  printf '%s' "$1" | /usr/bin/shasum -a 256 | awk '{print $1}'
}

current_boot_identity() {
  /usr/sbin/sysctl -n kern.boottime 2>/dev/null | \
    sed -E 's/^.*sec = ([0-9]+),.*$/\1/'
}

process_identity() {
  identity_pid="$1"
  process_identity_uid="$(ps -p "$identity_pid" -o uid= 2>/dev/null | tr -d ' ')"
  process_identity_start="$(ps -p "$identity_pid" -o lstart= 2>/dev/null | \
    sed -E 's/^[[:space:]]+//;s/[[:space:]]+$//')"
  # Current macOS reports both the executable and dyld as lsof txt entries.
  # ps comm is the single kernel-reported executable path used by the lock.
  process_identity_executable="$(ps -p "$identity_pid" -o comm= 2>/dev/null | \
    sed -E 's/^[[:space:]]+//;s/[[:space:]]+$//')"
  case "$process_identity_uid" in ""|*[!0-9]*) return 1 ;; esac
  [ -n "$process_identity_start" ] && \
    [ "$(printf '%s\n' "$process_identity_start" | wc -l | tr -d ' ')" = 1 ] && \
    [ -n "$process_identity_executable" ] && \
    [ "$(printf '%s\n' "$process_identity_executable" | wc -l | tr -d ' ')" = 1 ] && \
    case "$process_identity_executable" in /*) true ;; *) false ;; esac
}

lifecycle_lock_is_live() {
  sudo /bin/test -d "$lifecycle_lock_dir" && sudo /bin/test ! -L "$lifecycle_lock_dir" && \
    [ "$(sudo /usr/bin/stat -f '%u:%Lp' "$lifecycle_lock_dir" 2>/dev/null || true)" = "0:700" ] || \
    die "lifecycle lock directory is unsafe"
  sudo /bin/test -f "$lifecycle_lock_file" && sudo /bin/test ! -L "$lifecycle_lock_file" && \
    [ "$(sudo /usr/bin/stat -f '%u:%Lp:%l' "$lifecycle_lock_file" 2>/dev/null || true)" = "0:600:1" ] && \
    [ "$(sudo /usr/bin/stat -f '%z' "$lifecycle_lock_file" 2>/dev/null || echo 1025)" -le 1024 ] || \
    die "lifecycle lock owner is unsafe"
  lifecycle_lock_existing="$work/lifecycle-lock-existing"
  lifecycle_lock_second="$work/lifecycle-lock-second"
  sudo /usr/bin/head -c 1025 "$lifecycle_lock_file" >"$lifecycle_lock_existing" && \
    sudo /usr/bin/head -c 1025 "$lifecycle_lock_file" >"$lifecycle_lock_second" && \
    cmp "$lifecycle_lock_existing" "$lifecycle_lock_second" >/dev/null 2>&1 || \
    die "lifecycle lock owner changed while reading"
  [ "$(wc -l <"$lifecycle_lock_existing" | tr -d ' ')" = 8 ] && \
    [ "$(sed -n '1p' "$lifecycle_lock_existing")" = "schema=1" ] && \
    [ "$(sed -n '8p' "$lifecycle_lock_existing")" = "end=1" ] || \
    die "lifecycle lock owner schema is invalid"
  lock_kind="$(sed -n '2s/^kind=//p' "$lifecycle_lock_existing")"
  lock_pid="$(sed -n '3s/^pid=//p' "$lifecycle_lock_existing")"
  lock_uid="$(sed -n '4s/^uid=//p' "$lifecycle_lock_existing")"
  lock_boot_id="$(sed -n '5s/^boot_id=//p' "$lifecycle_lock_existing")"
  lock_start_sha256="$(sed -n '6s/^process_start_sha256=//p' "$lifecycle_lock_existing")"
  lock_executable_sha256="$(sed -n '7s/^process_executable_sha256=//p' "$lifecycle_lock_existing")"
  [ "$(sed -n '2p' "$lifecycle_lock_existing")" = "kind=$lock_kind" ] && \
    [ "$(sed -n '3p' "$lifecycle_lock_existing")" = "pid=$lock_pid" ] && \
    [ "$(sed -n '4p' "$lifecycle_lock_existing")" = "uid=$lock_uid" ] && \
    [ "$(sed -n '5p' "$lifecycle_lock_existing")" = "boot_id=$lock_boot_id" ] && \
    [ "$(sed -n '6p' "$lifecycle_lock_existing")" = "process_start_sha256=$lock_start_sha256" ] && \
    [ "$(sed -n '7p' "$lifecycle_lock_existing")" = "process_executable_sha256=$lock_executable_sha256" ] || \
    die "lifecycle lock owner fields are invalid"
  case "$lock_kind" in install|uninstall) ;; *) die "lifecycle lock kind is invalid" ;; esac
  case "$lock_pid" in ""|0|*[!0-9]*) die "lifecycle lock PID is invalid" ;; esac
  case "$lock_uid" in ""|*[!0-9]*) die "lifecycle lock UID is invalid" ;; esac
  case "$lock_boot_id" in ""|*[!0-9]*) die "lifecycle lock boot identity is invalid" ;; esac
  for lock_hash in "$lock_start_sha256" "$lock_executable_sha256"; do
    printf '%s\n' "$lock_hash" | grep -Eq '^[0-9a-f]{64}$' || \
      die "lifecycle lock process identity is invalid"
  done
  lock_current_boot="$(current_boot_identity || true)"
  case "$lock_current_boot" in ""|*[!0-9]*) die "current boot identity is unavailable" ;; esac
  [ "$lock_boot_id" = "$lock_current_boot" ] || return 1
  process_identity "$lock_pid" || return 1
  [ "$process_identity_uid" = "$lock_uid" ] && \
    [ "$(identity_sha256 "$process_identity_start")" = "$lock_start_sha256" ] && \
    [ "$(identity_sha256 "$process_identity_executable")" = "$lock_executable_sha256" ]
}

acquire_lifecycle_lock() {
  safe_root_directory /private
  safe_root_directory /private/var
  safe_root_directory /private/var/db
  lock_boot_id="$(current_boot_identity || true)"
  case "$lock_boot_id" in ""|*[!0-9]*) die "current boot identity is unavailable" ;; esac
  process_identity "$$" || die "current lifecycle process identity is unavailable"
  lifecycle_lock_owner_snapshot="$work/lifecycle-lock-owner"
  printf 'schema=1\nkind=uninstall\npid=%s\nuid=%s\nboot_id=%s\nprocess_start_sha256=%s\nprocess_executable_sha256=%s\nend=1\n' \
    "$$" "$process_identity_uid" "$lock_boot_id" \
    "$(identity_sha256 "$process_identity_start")" \
    "$(identity_sha256 "$process_identity_executable")" >"$lifecycle_lock_owner_snapshot"
  chmod 0600 "$lifecycle_lock_owner_snapshot"
  lock_attempt=0
  while [ "$lock_attempt" -lt 4 ]; do
    lock_attempt=$((lock_attempt + 1))
    if ! sudo /bin/test -e "$lifecycle_lock_dir" && ! sudo /bin/test -L "$lifecycle_lock_dir"; then
      sudo /bin/mkdir -m 0700 "$lifecycle_lock_dir" 2>/dev/null || true
      if sudo /bin/test -d "$lifecycle_lock_dir"; then sudo /usr/sbin/chown 0:0 "$lifecycle_lock_dir"; fi
    fi
    sudo /bin/test -d "$lifecycle_lock_dir" && sudo /bin/test ! -L "$lifecycle_lock_dir" && \
      [ "$(sudo /usr/bin/stat -f '%u:%Lp' "$lifecycle_lock_dir" 2>/dev/null || true)" = "0:700" ] || \
      die "lifecycle lock directory is unsafe"
    lock_foreign_entry="$(sudo /usr/bin/find "$lifecycle_lock_dir" -mindepth 1 -maxdepth 1 \
      ! -name active.lock -print -quit 2>/dev/null)" || \
      die "lifecycle lock directory could not be inspected"
    [ -z "$lock_foreign_entry" ] || die "lifecycle lock directory contains a foreign object"
    lifecycle_lock_stage="$(sudo /usr/bin/mktemp "$lifecycle_lock_dir/.stage.XXXXXX")"
    sudo /usr/bin/install -o root -g wheel -m 0600 \
      "$lifecycle_lock_owner_snapshot" "$lifecycle_lock_stage"
    if sudo /bin/ln "$lifecycle_lock_stage" "$lifecycle_lock_file" 2>/dev/null; then
      sudo /bin/rm -f "$lifecycle_lock_stage"
      lifecycle_lock_owned=1
      sudo /bin/sync
      return 0
    fi
    sudo /bin/rm -f "$lifecycle_lock_stage"
    if lifecycle_lock_is_live; then
      die "another live install or uninstall lifecycle operation holds the exclusive lock"
    fi
    sudo /usr/bin/head -c 1025 "$lifecycle_lock_file" >"$lifecycle_lock_second" && \
      cmp "$lifecycle_lock_existing" "$lifecycle_lock_second" >/dev/null 2>&1 || \
      die "stale lifecycle lock changed before reclamation"
    sudo /bin/rm -f "$lifecycle_lock_file" || die "could not reclaim stale lifecycle lock"
    sudo /bin/sync
  done
  die "could not acquire the exclusive lifecycle lock"
}

release_lifecycle_lock() {
  [ "${lifecycle_lock_owned:-0}" = 1 ] || return 0
  lifecycle_lock_release_snapshot="$work/lifecycle-lock-release"
  sudo /bin/test -f "$lifecycle_lock_file" && sudo /bin/test ! -L "$lifecycle_lock_file" && \
    [ "$(sudo /usr/bin/stat -f '%u:%Lp:%l' "$lifecycle_lock_file" 2>/dev/null || true)" = "0:600:1" ] && \
    sudo /usr/bin/head -c 1025 "$lifecycle_lock_file" >"$lifecycle_lock_release_snapshot" && \
    cmp "$lifecycle_lock_release_snapshot" "$lifecycle_lock_owner_snapshot" >/dev/null 2>&1 || return 1
  sudo /bin/rm -f "$lifecycle_lock_file" || return 1
  lifecycle_lock_owned=0
  sudo /bin/sync || return 1
  sudo /bin/rmdir "$lifecycle_lock_dir" 2>/dev/null || true
}

safe_root_directory /Library
safe_root_directory "/Library/Application Support"
safe_applications_directory
safe_root_directory "$install_parent"
safe_root_directory "$install_dir"
[ ! -e "$command_dir" ] || safe_root_directory "$command_dir"
safe_root_directory /Library/LaunchDaemons
safe_root_file "$uninstaller"
command -v sudo >/dev/null 2>&1 || die "sudo is required to remove package-owned files"
# Command authorization can be passwordless even when validation-only sudo is not.
sudo -n /usr/bin/true >/dev/null 2>&1 || sudo -v
work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-uninstall.XXXXXX")"
cleanup() {
  cleanup_status=$?
  release_lifecycle_lock || true
  rm -rf "$work" || true
  exit "$cleanup_status"
}
trap cleanup EXIT HUP INT TERM
read_owner_record

current_user="$(id -un 2>/dev/null || true)"
current_uid="$(id -u)"
case "$current_user" in ""|root|loginwindow|*[!A-Za-z0-9._-]*) die "current user identity is invalid" ;; esac
[ "$current_user" = "$owner_user" ] && [ "$current_uid" = "$owner_uid" ] || \
  die "only the recorded WCF installation owner may uninstall this client"
owner_identity_file="$(mktemp "${TMPDIR:-/tmp}/wcf-uninstall-owner.XXXXXX")"
if ! dscl . -read "/Users/$current_user" GeneratedUID NFSHomeDirectory RecordName UniqueID \
    >"$owner_identity_file" 2>/dev/null ||
   [ "$(stat -f '%z' "$owner_identity_file" 2>/dev/null || echo 4097)" -gt 4096 ]; then
  rm -f "$owner_identity_file"
  die "recorded WCF installation owner account is unavailable"
fi
current_generated_uid="$(sed -n 's/^GeneratedUID: //p' "$owner_identity_file")"
current_home="$(sed -n 's/^NFSHomeDirectory: //p' "$owner_identity_file")"
current_record_name="$(sed -n 's/^RecordName: //p' "$owner_identity_file")"
current_record_uid="$(sed -n 's/^UniqueID: //p' "$owner_identity_file")"
[ "$(grep -Ec '^(GeneratedUID|NFSHomeDirectory|RecordName|UniqueID): ' "$owner_identity_file")" = "4" ] && \
  [ "$(wc -l <"$owner_identity_file" | tr -d ' ')" = "4" ] || {
  rm -f "$owner_identity_file"
  die "recorded WCF installation owner account record is invalid"
}
rm -f "$owner_identity_file"
printf '%s\n' "$current_generated_uid" | grep -Eq '^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$' || \
  die "recorded WCF installation owner stable identity is invalid"
[ "$current_record_name" = "$owner_user" ] && [ "$current_record_uid" = "$owner_uid" ] && \
  [ "$current_generated_uid" = "$owner_generated_uid" ] && [ "$current_home" = "$owner_home" ] && \
  [ -d "$owner_home" ] && [ ! -L "$owner_home" ] && \
  [ "$(CDPATH= cd -- "$owner_home" 2>/dev/null && pwd -P)" = "$owner_home" ] && \
[ "$(stat -f '%u' "$owner_home" 2>/dev/null || true)" = "$owner_uid" ] || \
  die "recorded WCF installation owner home is unsafe"

acquire_lifecycle_lock

acquire_uninstall_transaction() {
  [ ! -e /private ] || safe_root_directory /private
  [ ! -e /private/var ] || safe_root_directory /private/var
  safe_root_directory /private/var/db
  if ! exists "$transaction_root"; then
    sudo /bin/mkdir -m 0700 "$transaction_root" || die "could not create lifecycle transaction root"
    sudo /usr/sbin/chown 0:0 "$transaction_root"
  fi
  [ -d "$transaction_root" ] && [ ! -L "$transaction_root" ] && \
    [ "$(stat -f '%u:%Lp' "$transaction_root" 2>/dev/null || true)" = "0:700" ] || \
    die "lifecycle transaction root is unsafe"

  transaction_wait_deadline=$(( $(date +%s) + 45 ))
  while sudo /bin/test -e "$transaction_active" || sudo /bin/test -L "$transaction_active"; do
    sudo /bin/test -d "$transaction_active" && sudo /bin/test ! -L "$transaction_active" && \
      [ "$(sudo /usr/bin/stat -f '%u:%Lp' "$transaction_active" 2>/dev/null || true)" = "0:700" ] || \
      die "active lifecycle transaction directory is unsafe"
    transaction_entries="$work/lifecycle-entries"
    sudo /usr/bin/find "$transaction_active" -mindepth 1 -maxdepth 1 -print >"$transaction_entries" || \
      die "could not inspect active lifecycle transaction"
    transaction_count="$(sed '/^$/d' "$transaction_entries" | wc -l | tr -d ' ')"
    if [ "$transaction_count" = "0" ]; then
      # The process-identity lock above excludes every live package or
      # uninstall script. An empty active directory is therefore a crash
      # remnant, regardless of age, and can be reclaimed without a 120-second
      # liveness guess.
      sudo /bin/rmdir "$transaction_active" 2>/dev/null || \
        die "empty lifecycle lock changed during stale reclamation"
      break
    elif [ "$transaction_count" = "1" ]; then
      transaction_entry="$(cat "$transaction_entries")"
      transaction_name="$(basename "$transaction_entry")"
      case "$transaction_name" in
        uninstall.[0-9a-f]*.marker)
          printf '%s\n' "$transaction_name" | grep -Eq '^uninstall\.[0-9a-f]{32}\.marker$' || \
            die "uninstall lifecycle marker filename is invalid"
          sudo /bin/test -f "$transaction_entry" && sudo /bin/test ! -L "$transaction_entry" && \
            [ "$(sudo /usr/bin/stat -f '%u:%Lp' "$transaction_entry" 2>/dev/null || true)" = "0:600" ] || \
            die "uninstall lifecycle marker is unsafe"
          uninstall_transaction_snapshot="$work/uninstall-lifecycle"
          sudo /usr/bin/head -c 4097 "$transaction_entry" >"$uninstall_transaction_snapshot" || \
            die "uninstall lifecycle marker could not be read"
          [ "$(cat "$uninstall_transaction_snapshot")" = "schema=1
kind=uninstall
owner_user=$owner_user
owner_uid=$owner_uid
owner_generated_uid=$owner_generated_uid
end=1" ] || die "uninstall lifecycle marker belongs to another owner"
          uninstall_transaction_file="$transaction_entry"
          return 0
          ;;
        [0-9a-f]*.marker)
          printf '%s\n' "$transaction_name" | grep -Eq '^[0-9a-f]{32}\.marker$' || \
            die "install lifecycle marker filename is invalid"
          sudo /bin/test -f "$transaction_entry" && sudo /bin/test ! -L "$transaction_entry" && \
            [ "$(sudo /usr/bin/stat -f '%u:%Lp' "$transaction_entry" 2>/dev/null || true)" = "0:600" ] || \
            die "install lifecycle marker is unsafe"
          install_transaction_snapshot="$work/install-lifecycle"
          sudo /usr/bin/head -c 16385 "$transaction_entry" >"$install_transaction_snapshot" || \
            die "install lifecycle marker could not be read"
          [ "$(stat -f '%z' "$install_transaction_snapshot" 2>/dev/null || echo 16385)" -le 16384 ] && \
            [ "$(sed -n '1p' "$install_transaction_snapshot")" = "schema=3" ] && \
            [ "$(wc -l <"$install_transaction_snapshot" | tr -d ' ')" = "44" ] && \
            [ "$(sed -n '44p' "$install_transaction_snapshot")" = "end=1" ] || \
            die "install lifecycle marker schema is invalid"
          install_transaction_phase_line="$(sed -n '2p' "$install_transaction_snapshot")"
          install_transaction_phase="${install_transaction_phase_line#phase=}"
          [ "phase=$install_transaction_phase" = "$install_transaction_phase_line" ] || \
            die "install lifecycle marker phase is invalid"
          case "$install_transaction_phase" in
            awaiting_receipt)
              # The receipt reconciler owns this last, successful boundary.
              # Give it a bounded window to remove this exact marker.
              if [ "$(date +%s)" -lt "$transaction_wait_deadline" ]; then
                sleep 1
                continue
              fi
              ;;
            prepared|quiesced|recovery_pending)
              die "an incomplete install transaction requires repair before uninstalling"
              ;;
            *) die "install lifecycle marker phase is invalid" ;;
          esac
          die "an install transaction is still awaiting receipt reconciliation; retry before uninstalling"
          ;;
        *) die "active lifecycle transaction contains a foreign record" ;;
      esac
    else
      die "active lifecycle transaction contents are ambiguous"
    fi
    [ "$(date +%s)" -lt "$transaction_wait_deadline" ] || \
      die "an install transaction did not reach a retryable state"
    sleep 1
  done
  if ! sudo /bin/mkdir -m 0700 "$transaction_active" 2>/dev/null; then
    die "another install or uninstall lifecycle operation won the active lock"
  fi
  sudo /usr/sbin/chown 0:0 "$transaction_active"
  uninstall_nonce="$(/usr/bin/uuidgen | tr -d '-' | tr '[:upper:]' '[:lower:]')"
  printf '%s\n' "$uninstall_nonce" | grep -Eq '^[0-9a-f]{32}$' || \
    die "could not create uninstall lifecycle ID"
  uninstall_transaction_file="$transaction_active/uninstall.$uninstall_nonce.marker"
  uninstall_transaction_stage="$work/uninstall-lifecycle-stage"
  printf 'schema=1\nkind=uninstall\nowner_user=%s\nowner_uid=%s\nowner_generated_uid=%s\nend=1\n' \
    "$owner_user" "$owner_uid" "$owner_generated_uid" >"$uninstall_transaction_stage"
  sudo /usr/bin/install -o root -g wheel -m 0600 \
    "$uninstall_transaction_stage" "$uninstall_transaction_file" || \
    die "could not publish uninstall lifecycle marker"
  sudo /bin/sync
}

acquire_uninstall_transaction

recovery=0
if exists "$recovery_file"; then
  [ -f "$recovery_file" ] && [ ! -L "$recovery_file" ] && \
    [ "$(stat -f '%u:%Lp' "$recovery_file" 2>/dev/null || true)" = "0:600" ] && \
    [ "$(stat -f '%z' "$recovery_file" 2>/dev/null || echo 513)" -le 512 ] || \
    die "uninstall recovery marker is unsafe"
  recovery_snapshot="$work/uninstall-recovery"
  sudo /usr/bin/head -c 513 "$recovery_file" >"$recovery_snapshot" || \
    die "uninstall recovery marker could not be read"
  [ "$(stat -f '%z' "$recovery_snapshot" 2>/dev/null || echo 513)" -le 512 ] && \
    [ "$(wc -l <"$recovery_snapshot" | tr -d ' ')" = 6 ] && \
    [ "$(sed -n '1p' "$recovery_snapshot")" = "schema=2" ] && \
    [ "$(sed -n '2p' "$recovery_snapshot")" = "phase=security-clean" ] && \
    [ "$(sed -n '6p' "$recovery_snapshot")" = "end=1" ] || \
    die "uninstall recovery marker is unsafe"
  launcher_sha256="$(sed -n '3s/^launcher_sha256=//p' "$recovery_snapshot")"
  launcher_info_sha256="$(sed -n '4s/^launcher_info_sha256=//p' "$recovery_snapshot")"
  launcher_resources_sha256="$(sed -n '5s/^launcher_resources_sha256=//p' "$recovery_snapshot")"
  [ "$(sed -n '3p' "$recovery_snapshot")" = "launcher_sha256=$launcher_sha256" ] && \
    [ "$(sed -n '4p' "$recovery_snapshot")" = "launcher_info_sha256=$launcher_info_sha256" ] && \
    [ "$(sed -n '5p' "$recovery_snapshot")" = "launcher_resources_sha256=$launcher_resources_sha256" ] || \
    die "uninstall recovery marker fields are invalid"
  for launcher_hash in "$launcher_sha256" "$launcher_info_sha256" "$launcher_resources_sha256"; do
    printf '%s\n' "$launcher_hash" | grep -Eq '^[0-9a-f]{64}$' || \
      die "uninstall recovery marker launcher hash is invalid"
  done
  recovery=1
fi

if [ "$recovery" = "0" ]; then
  safe_root_file "$binary"
  safe_exact_link "$binary_link" "$binary"
  safe_exact_link "$uninstaller_link" "$uninstaller"
  read_current_receipt
  [ "$(stat -f '%u:%Lp:%l' "$binary" 2>/dev/null || true)" = "0:755:1" ] && \
    [ "$(stat -f '%u:%Lp:%l' "$uninstaller" 2>/dev/null || true)" = "0:755:1" ] || \
    die "installed package executable identity is unsafe"
  /usr/bin/codesign --verify --strict --verbose=2 "$binary" >/dev/null 2>&1 || \
    die "installed client signature is invalid"
  [ "$("$binary" --version 2>/dev/null || true)" = "wcf-client $receipt_version" ] || \
    die "installed client version does not match the package receipt"
  /bin/sh -n "$uninstaller" || die "installed package uninstaller is invalid"
  receipt_launcher_paths="$(printf '%s\n' "$receipt_paths" | \
    grep '^Applications/WebCook Firewall\.app\(/\|$\)' || true)"
  [ "$(printf '%s\n' "$receipt_launcher_paths" | sed '/^$/d' | wc -l | tr -d ' ')" = 7 ] || \
    die "installed package receipt does not exactly own the launcher bundle"
  for receipt_launcher_path in \
    'Applications/WebCook Firewall.app' \
    'Applications/WebCook Firewall.app/Contents' \
    'Applications/WebCook Firewall.app/Contents/Info.plist' \
    'Applications/WebCook Firewall.app/Contents/MacOS' \
    'Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall' \
    'Applications/WebCook Firewall.app/Contents/_CodeSignature' \
    'Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources'; do
    printf '%s\n' "$receipt_launcher_paths" | grep -Fqx "$receipt_launcher_path" || \
      die "installed package receipt launcher topology is incomplete"
  done
  validate_launcher_removal_topology 1
  launcher_sha256="$(/usr/bin/shasum -a 256 "$launcher_executable" | awk '{print $1}')"
  launcher_info_sha256="$(/usr/bin/shasum -a 256 "$launcher_info" | awk '{print $1}')"
  launcher_resources_sha256="$(/usr/bin/shasum -a 256 "$launcher_resources" | awk '{print $1}')"
  validate_launcher_removal_file "$launcher_executable" 755 "$launcher_sha256"
  validate_launcher_removal_file "$launcher_info" 644 "$launcher_info_sha256"
  validate_launcher_removal_file "$launcher_resources" 644 "$launcher_resources_sha256"
  /usr/bin/codesign --verify --strict --verbose=2 "$launcher_app" >/dev/null 2>&1 || \
    die "installed launcher bundle signature is invalid"
  [ "$(grep -c '<key>' "$launcher_info" 2>/dev/null | tr -d ' ')" = 13 ] && \
    [ "$(plutil -extract CFBundleIdentifier raw -o - "$launcher_info" 2>/dev/null || true)" = \
      "ai.webcook.wcf-client.launcher" ] && \
    [ "$(plutil -extract CFBundleExecutable raw -o - "$launcher_info" 2>/dev/null || true)" = \
      "WebCook Firewall" ] && \
    [ "$(plutil -extract CFBundleVersion raw -o - "$launcher_info" 2>/dev/null || true)" = \
      "$receipt_version" ] || die "installed launcher Info.plist identity is invalid"
  safe_root_file "$broker_plist"
  [ "$(stat -f '%u:%Lp:%l' "$broker_plist" 2>/dev/null || true)" = "0:644:1" ] || \
    die "routing broker LaunchDaemon mode is unsafe"
  safe_root_file "$broker_mutator"
  [ "$(stat -f '%u:%Lp:%l' "$broker_mutator" 2>/dev/null || true)" = "0:700:1" ] || \
    die "routing broker mutator mode is unsafe"
  sudo /usr/bin/codesign --verify --strict --verbose=2 "$broker_mutator" >/dev/null 2>&1 || \
    die "routing broker mutator signature is invalid"
  safe_root_directory "$broker_runtime"
  [ "$(stat -f '%u:%Lp' "$broker_runtime" 2>/dev/null || true)" = "0:755" ] || \
    die "routing broker runtime mode is unsafe"
  safe_root_directory "$broker_state_dir"
  [ "$(stat -f '%u:%Lp' "$broker_state_dir" 2>/dev/null || true)" = "0:700" ] || \
    die "routing broker state mode is unsafe"
  [ "$(plutil -extract Label raw -o - "$broker_plist" 2>/dev/null || true)" = "$broker_label" ] && \
    [ "$(plutil -extract ProgramArguments.0 raw -o - "$broker_plist" 2>/dev/null || true)" = "$binary" ] && \
    [ "$(plutil -extract ProgramArguments.1 raw -o - "$broker_plist" 2>/dev/null || true)" = "--darwin-routing-broker" ] && \
    [ "$(plutil -extract UserName raw -o - "$broker_plist" 2>/dev/null || true)" = "root" ] && \
    [ "$(plutil -extract GroupName raw -o - "$broker_plist" 2>/dev/null || true)" = "wheel" ] || \
    die "routing broker LaunchDaemon identity is foreign"
  ! plutil -extract ProgramArguments.2 raw -o - "$broker_plist" >/dev/null 2>&1 || \
    die "routing broker LaunchDaemon has extra arguments"
fi

root_path_absent() {
  path="$1"
  sudo /bin/test ! -e "$path" && sudo /bin/test ! -L "$path"
}

validate_broker_snapshot() {
  [ "$(sed -n 's/^[[:space:]]*path = //p' "$work/broker-launchctl.txt")" = "$broker_plist" ] && \
    [ "$(sed -n 's/^[[:space:]]*program = //p' "$work/broker-launchctl.txt")" = "$binary" ] || return 1
  broker_pid="$(sed -n 's/^[[:space:]]*pid = //p' "$work/broker-launchctl.txt")"
  case "$broker_pid" in ''|*[!0-9]*) return 1 ;; esac
  [ "$(ps -p "$broker_pid" -o uid= 2>/dev/null | tr -d ' ')" = "0" ] && \
    [ "$(process_executable_path "$broker_pid")" = "$binary" ]
}

validate_broker_state() {
  launchctl print "$broker_target" >"$work/broker-launchctl.txt" 2>&1 || return 1
  validate_broker_snapshot
}

broker_absence_is_conclusive() {
  [ "$1" = "113" ] && grep -Fqi 'could not find service' "$work/broker-launchctl.txt" && \
    ! grep -Fqi 'could not find domain' "$work/broker-launchctl.txt"
}

wait_for_broker_stop() {
  broker_stop_error="$1"
  broker_deadline=$(( $(date +%s) + 20 ))
  while :; do
    if launchctl print "$broker_target" >"$work/broker-launchctl.txt" 2>&1; then
      validate_broker_snapshot || die "routing broker identity changed while stopping"
    else
      broker_print_status=$?
      broker_absence_is_conclusive "$broker_print_status" || \
        die "could not conclusively determine that the routing broker stopped"
      if ! exists "$broker_socket"; then return 0; fi
    fi
    [ "$(date +%s)" -lt "$broker_deadline" ] || die "$broker_stop_error"
    sleep 1
  done
}

ensure_broker_running() {
  broker_started_here=0
  if launchctl print "$broker_target" >"$work/broker-launchctl.txt" 2>&1; then
    validate_broker_snapshot || die "loaded routing broker identity is foreign"
  else
    broker_print_status=$?
    broker_absence_is_conclusive "$broker_print_status" || \
      die "could not conclusively determine that the routing broker is absent"
    sudo /bin/launchctl bootstrap system "$broker_plist" >/dev/null 2>&1 || \
      die "could not bootstrap the routing broker for uninstall recovery"
    broker_started_here=1
  fi
  if [ "$broker_started_here" = "1" ]; then
    sudo /bin/launchctl kickstart -k "$broker_target" >/dev/null 2>&1 || \
      die "could not start the routing broker for uninstall recovery"
  fi
  broker_deadline=$(( $(date +%s) + 20 ))
  while [ "$(date +%s)" -lt "$broker_deadline" ]; do
    if validate_broker_state && [ -S "$broker_socket" ] && \
       [ "$(stat -f '%u:%Lp' "$broker_socket" 2>/dev/null || true)" = "$owner_uid:600" ]; then
      return 0
    fi
    sleep 1
  done
  die "routing broker did not become authenticated and ready"
}

if [ "$recovery" = "1" ]; then
  if launchctl print "$broker_target" >"$work/broker-launchctl.txt" 2>&1; then
    safe_root_file "$binary"
    validate_broker_snapshot || die "reloaded routing broker identity is foreign"
    "$binary" --darwin-routing-broker-recover >/dev/null 2>&1 || \
      die "reloaded routing broker could not complete recovery"
    "$binary" --darwin-routing-broker-probe >/dev/null 2>&1 || \
      die "reloaded routing broker is not clean"
    sudo /bin/launchctl bootout "$broker_target" >/dev/null 2>&1 || \
      die "could not stop the reloaded routing broker"
    wait_for_broker_stop "reloaded routing broker did not stop cleanly"
  else
    broker_print_status=$?
    broker_absence_is_conclusive "$broker_print_status" || \
      die "could not conclusively determine that the reloaded routing broker is absent"
    if exists "$broker_socket"; then
      die "routing broker socket exists without its exact system service"
    fi
  fi
  root_path_absent "$broker_journal" || \
    die "routing broker journal exists despite the security-clean marker"
fi

if [ "$recovery" = "0" ]; then
  ensure_broker_running
  config="$owner_home/.wcf/client-config.json"
  lock_file="$owner_home/.wcf/.client-instance.lock"
  dashboard_addr="127.0.0.1:8401"
  proxy_addr="127.0.0.1:8400"
  if exists "$config"; then
    [ -f "$config" ] && [ ! -L "$config" ] && \
      [ "$(stat -f '%u:%Lp' "$config" 2>/dev/null || true)" = "$owner_uid:600" ] || \
      die "client configuration is unsafe"
    configured_dashboard="$(read_client_address dashboard_addr)" || die "client configuration is invalid or dashboard_addr is not a string"
    configured_proxy="$(read_client_address proxy_addr)" || die "client configuration is invalid or proxy_addr is not a string"
    [ -z "$configured_dashboard" ] || dashboard_addr="$configured_dashboard"
    [ -z "$configured_proxy" ] || proxy_addr="$configured_proxy"
  fi
  for address in "$dashboard_addr" "$proxy_addr"; do
    case "$address" in localhost:[0-9]*|127.0.0.1:[0-9]*|'[::1]:'[0-9]*) ;; *) die "saved client listener is not exact loopback: $address" ;; esac
    port="${address##*:}"
    case "$port" in ""|*[!0-9]*) die "saved client listener port is invalid: $address" ;; esac
    [ "$port" -ge 1 ] 2>/dev/null && [ "$port" -le 65535 ] 2>/dev/null || die "saved client listener port is invalid: $address"
  done

  lock_pids() {
    if ! exists "$lock_file"; then return 0; fi
    [ -f "$lock_file" ] && [ ! -L "$lock_file" ] && \
      [ "$(stat -f '%u:%Lp' "$lock_file" 2>/dev/null || true)" = "$owner_uid:600" ] || \
      die "client profile lock path is unsafe"
    /usr/sbin/lsof -t "$lock_file" 2>/dev/null | sort -u || true
  }
  initial_holders="$(lock_pids)"
  if [ -n "$initial_holders" ]; then
    [ "$(printf '%s\n' "$initial_holders" | sed '/^$/d' | wc -l | tr -d ' ')" = "1" ] || \
      die "multiple processes hold the client profile lock"
    initial_pid="$initial_holders"
    case "$initial_pid" in *[!0-9]*) die "client profile lock holder PID is invalid" ;; esac
    [ "$(ps -p "$initial_pid" -o uid= 2>/dev/null | tr -d ' ')" = "$owner_uid" ] || \
      die "client profile lock is held by a foreign user"
    [ "$(process_executable_path "$initial_pid")" = "$binary" ] || \
      die "client profile lock is held by a foreign executable"
  fi

  "$binary" --remove

  holders="$(lock_pids)"
  if [ -n "$holders" ]; then
    [ "$(printf '%s\n' "$holders" | sed '/^$/d' | wc -l | tr -d ' ')" = "1" ] || \
      die "multiple processes hold the client profile lock"
    runtime_pid="$holders"
    case "$runtime_pid" in *[!0-9]*) die "client profile lock holder PID is invalid" ;; esac
    [ "$(ps -p "$runtime_pid" -o uid= 2>/dev/null | tr -d ' ')" = "$owner_uid" ] || \
      die "client profile lock is held by a foreign user"
    [ "$(process_executable_path "$runtime_pid")" = "$binary" ] || \
      die "client profile lock is held by a foreign executable"
    dashboard_port="${dashboard_addr##*:}"
    [ "$(/usr/sbin/lsof -nP -iTCP:"$dashboard_port" -sTCP:LISTEN -t 2>/dev/null | sort -u || true)" = "$runtime_pid" ] || \
      die "client profile lock holder does not exclusively own the dashboard listener"
    headers="$work/health.headers"
    health="$work/health.json"
    cookies="$work/cookies.txt"
    response="$work/shutdown.json"
    /usr/bin/curl --noproxy '*' --silent --show-error --fail --max-time 3 \
      --dump-header "$headers" --cookie-jar "$cookies" --output "$health" \
      "http://$dashboard_addr/api/health" || die "owned client dashboard did not answer"
    expected_version="$("$binary" --version 2>/dev/null | sed -n 's/^wcf-client //p')"
    [ -n "$expected_version" ] && \
      [ "$(plutil -extract version raw -o - "$health" 2>/dev/null || true)" = "$expected_version" ] || \
      die "running dashboard does not match the installed client"
    csrf="$(awk '$6 == "wcf_csrf" { value=$7 } END { print value }' "$cookies")"
    [ -n "$csrf" ] || die "owned client dashboard did not authorize shutdown"
    /usr/bin/curl --noproxy '*' --silent --show-error --fail --max-time 3 \
      --header "X-WCF-CSRF: $csrf" --cookie "wcf_csrf=$csrf" --request POST \
      --output "$response" "http://$dashboard_addr/api/shutdown" || die "owned client shutdown failed"
    [ "$(plutil -extract ok raw -o - "$response" 2>/dev/null || true)" = "true" ] || \
      die "owned client shutdown response was invalid"
  fi

  deadline=$(( $(date +%s) + 15 ))
  while [ -n "$(lock_pids)" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || die "timed out waiting for the client profile lock"
    sleep 1
  done
  for address in "$proxy_addr" "$dashboard_addr"; do
    port="${address##*:}"
    [ -z "$(/usr/sbin/lsof -nP -iTCP:"$port" -sTCP:LISTEN -t 2>/dev/null || true)" ] || \
      die "client listener remains active after shutdown: $address"
  done

  # This operation is intentionally before the recovery marker.  On any
  # failure every package file and the advertised uninstaller remain intact.
  "$binary" --uninstall-cleanup
  "$binary" --darwin-routing-broker-recover >/dev/null 2>&1 || \
    die "routing broker could not complete uninstall recovery"
  "$binary" --darwin-routing-broker-probe >/dev/null 2>&1 || \
    die "routing broker is not clean after uninstall recovery"
  root_path_absent "$broker_journal" || \
    die "routing broker journal remains after uninstall recovery"
  validate_broker_state || die "routing broker identity changed before uninstall shutdown"
  sudo /bin/launchctl bootout "$broker_target" >/dev/null 2>&1 || \
    die "could not stop the exact routing broker"
  wait_for_broker_stop "routing broker did not stop cleanly"
  root_path_absent "$broker_journal" || \
    die "routing broker journal reappeared during uninstall shutdown"
  marker_stage="$work/uninstall-recovery"
  printf 'schema=2\nphase=security-clean\nlauncher_sha256=%s\nlauncher_info_sha256=%s\nlauncher_resources_sha256=%s\nend=1\n' \
    "$launcher_sha256" "$launcher_info_sha256" "$launcher_resources_sha256" >"$marker_stage"
  sudo /usr/bin/install -o root -g wheel -m 0600 "$marker_stage" "$recovery_file"
  sudo /bin/sync
fi

remove_exact_link() {
  path="$1"
  target="$2"
  if exists "$path"; then
    safe_exact_link "$path" "$target"
    sudo /bin/rm -f "$path"
  fi
}

remove_exact_file() {
  path="$1"
  if exists "$path"; then
    safe_root_file "$path"
    sudo /bin/rm -f "$path"
  fi
}

remove_exact_launcher_bundle() {
  validate_launcher_removal_topology 0
  validate_launcher_removal_file "$launcher_executable" 755 "$launcher_sha256"
  validate_launcher_removal_file "$launcher_info" 644 "$launcher_info_sha256"
  validate_launcher_removal_file "$launcher_resources" 644 "$launcher_resources_sha256"
  for launcher_file in "$launcher_resources" "$launcher_info" "$launcher_executable"; do
    if exists "$launcher_file"; then sudo /bin/rm -f "$launcher_file"; fi
  done
  for launcher_directory in "$launcher_signature_dir" "$launcher_macos" \
    "$launcher_contents" "$launcher_app"; do
    if exists "$launcher_directory"; then
      safe_root_directory "$launcher_directory"
      sudo /bin/rmdir "$launcher_directory" || \
        die "package-owned launcher directory is not empty: $launcher_directory"
    fi
  done
}

# Preserve the uninstaller, its link, the owner record, and the recovery marker
# through every binary-removal and receipt-forget failure.
root_path_absent "$broker_journal" || \
  die "routing broker journal exists at the security-clean checkpoint"
remove_exact_link "$binary_link" "$binary"
remove_exact_file "$broker_plist"
remove_exact_file "$broker_mutator"
if exists "$broker_socket"; then
  die "routing broker socket reappeared after security-clean checkpoint"
fi
if ! root_path_absent "$broker_journal"; then
  die "routing broker journal reappeared after security-clean checkpoint"
fi
remove_exact_file "$broker_lock"
if exists "$broker_runtime"; then
  safe_root_directory "$broker_runtime"
  sudo /bin/rmdir "$broker_runtime" || die "routing broker runtime directory is not empty"
fi
if exists "$broker_state_dir"; then
  safe_root_directory "$broker_state_dir"
  sudo /bin/rmdir "$broker_state_dir" || die "routing broker state directory is not empty"
fi
remove_exact_launcher_bundle
remove_exact_file "$binary"
if /usr/sbin/pkgutil --pkg-info "$package_id" >/dev/null 2>&1; then
  sudo /usr/sbin/pkgutil --forget "$package_id" >/dev/null
fi

# Once the binary is absent and the receipt is forgotten, only inert recovery
# residue remains.  Keep the direct uninstaller and its authenticated owner and
# recovery records until every checked lifecycle release has completed.  A
# failure at any boundary below therefore leaves this exact direct retry path.
remove_exact_link "$uninstaller_link" "$uninstaller"
if exists "$command_dir"; then
  safe_root_directory "$command_dir"
  sudo /bin/rmdir "$command_dir" || die "package-owned command directory is not empty"
fi
if exists "$recovery_file"; then
  [ -f "$recovery_file" ] && [ ! -L "$recovery_file" ] && \
    [ "$(stat -f '%u:%Lp' "$recovery_file" 2>/dev/null || true)" = "0:600" ] || \
    die "uninstall recovery marker changed before terminal release"
fi
[ -f "$owner_file" ] && [ ! -L "$owner_file" ] && \
  [ "$(stat -f '%u:%Lp' "$owner_file" 2>/dev/null || true)" = "0:600" ] || \
  die "installation owner record changed before terminal release"
terminal_foreign_entry="$(sudo /usr/bin/find "$install_dir" -mindepth 1 -maxdepth 1 \
  ! -name uninstall.sh ! -name installation-owner ! -name uninstall-recovery \
  -print -quit 2>/dev/null)" || \
  die "installation directory could not be inspected at the terminal boundary"
[ -z "$terminal_foreign_entry" ] || \
  die "installation directory contains a foreign terminal object: $terminal_foreign_entry"
sudo /bin/test -f "$uninstall_transaction_file" && sudo /bin/test ! -L "$uninstall_transaction_file" && \
  [ "$(sudo /usr/bin/stat -f '%u:%Lp' "$uninstall_transaction_file" 2>/dev/null || true)" = "0:600" ] || \
  die "uninstall lifecycle marker changed before final release"
sudo /bin/rm -f "$uninstall_transaction_file"
sudo /bin/rmdir "$transaction_active" || die "lifecycle transaction active directory is not empty"
sudo /bin/rmdir "$transaction_root" || die "lifecycle transaction root is not empty"
/bin/sync
release_lifecycle_lock || die "could not release the exclusive lifecycle lock"

# This is the final fallible uninstall operation.  If it fails, the exact
# executable plus the owner and security-clean records remain sufficient for a
# retry.  Everything afterwards removes inert residue on a best-effort basis.
remove_exact_file "$uninstaller"
sudo /bin/rm -f "$recovery_file" "$owner_file" >/dev/null 2>&1 || true
sudo /bin/rmdir "$install_dir" >/dev/null 2>&1 || true
sudo /bin/rmdir "$install_parent" >/dev/null 2>&1 || true
/bin/sync >/dev/null 2>&1 || true

printf '%s\n' "Bypass Gateway Client was removed." || true
