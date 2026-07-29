#!/bin/bash
set -euo pipefail
umask 077

usage() {
  echo "usage: $0 build|qualification|all" >&2
  exit 64
}

mode="${1:-}"
case "$mode" in
  build|qualification|all) ;;
  *) usage ;;
esac

[[ "$(uname -s)" == "Darwin" ]] || {
  echo "The macOS release job is not running on Darwin." >&2
  exit 1
}
[[ "${RUNNER_OS:-}" == "macOS" ]] || {
  echo "RUNNER_OS does not identify a GitHub macOS runner." >&2
  exit 1
}
[[ "${RUNNER_ARCH:-}" == "ARM64" && "$(uname -m)" == "arm64" ]] || {
  echo "The macOS release runner must execute natively on Apple silicon." >&2
  exit 1
}
[[ "$(id -u)" -ne 0 ]] || {
  echo "The GitHub runner must not run as root." >&2
  exit 1
}

runner_user="$(id -un)"
[[ "$runner_user" == "webcook-runner" ]] || {
  echo "The GitHub runner must use the isolated webcook-runner account." >&2
  exit 1
}
console_user="$(/usr/bin/stat -f '%Su' /dev/console)"
[[ -n "$console_user" && "$console_user" != "root" &&
   "$console_user" != "loginwindow" && "$console_user" == "$runner_user" ]] || {
  echo "The runner account must own the active GUI session." >&2
  echo "runner=$runner_user console=$console_user" >&2
  exit 1
}

common_tools=(
  bash
  curl
  dscl
  git
  openssl
  python3
  rg
  security
  shasum
  sw_vers
)
build_tools=(
  codesign
  go
  lipo
  pkgbuild
  pkgutil
  productbuild
  productsign
  spctl
  xcrun
)
qualification_tools=(
  aws
  codesign
  gh
  lipo
  pkgutil
  spctl
  xcrun
)

required_tools=("${common_tools[@]}")
if [[ "$mode" == "build" || "$mode" == "all" ]]; then
  required_tools+=("${build_tools[@]}")
fi
if [[ "$mode" == "qualification" || "$mode" == "all" ]]; then
  required_tools+=("${qualification_tools[@]}")
fi

missing_tools=()
for tool in "${required_tools[@]}"; do
  command -v "$tool" >/dev/null 2>&1 || missing_tools+=("$tool")
done
if ((${#missing_tools[@]})); then
  printf 'The macOS release runner is missing required tools: %s\n' \
    "${missing_tools[*]}" >&2
  exit 1
fi

for xcode_tool in notarytool stapler; do
  xcrun --find "$xcode_tool" >/dev/null 2>&1 || {
    echo "Xcode command-line tool is unavailable: $xcode_tool" >&2
    exit 1
  }
done

/usr/bin/sudo -n /usr/bin/true >/dev/null 2>&1 || {
  echo "The isolated release environment needs pre-authorized non-interactive sudo." >&2
  exit 1
}

runner_temp="${RUNNER_TEMP:-}"
[[ -n "$runner_temp" && -d "$runner_temp" && -w "$runner_temp" ]] || {
  echo "RUNNER_TEMP is missing or not writable." >&2
  exit 1
}
runner_home="$(dscl . -read "/Users/$runner_user" NFSHomeDirectory |
  awk '{ print $2 }')"
[[ "$HOME" == "$runner_home" ]] || {
  echo "The runner HOME does not belong to the isolated account." >&2
  exit 1
}
runner_workspace="${RUNNER_WORKSPACE:-}"
[[ "$runner_workspace" == "$runner_home/actions-runner/_work/"* ]] || {
  echo "RUNNER_WORKSPACE is outside the isolated runner home." >&2
  exit 1
}
available_kib="$(df -Pk "$runner_temp" | awk 'NR == 2 { print $4 }')"
[[ "$available_kib" =~ ^[0-9]+$ ]] || {
  echo "Could not determine free runner disk space." >&2
  exit 1
}
minimum_kib=$((20 * 1024 * 1024))
((available_kib >= minimum_kib)) || {
  echo "The macOS release runner requires at least 20 GiB free." >&2
  exit 1
}

echo "runner=$RUNNER_NAME os=$RUNNER_OS arch=$RUNNER_ARCH user=$runner_user"
echo "macOS runner preflight passed for mode=$mode."
