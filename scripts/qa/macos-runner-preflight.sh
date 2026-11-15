#!/bin/bash
set -euo pipefail
umask 077

usage() {
  echo "usage: $0 build|qualification" >&2
  exit 64
}

mode="${1:-}"
case "$mode" in
  build|qualification) ;;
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
expected_runner=webcook-macos-release-01
[[ "$mode" == qualification ]] && expected_runner=webcook-macos-qa-01
[[ "${RUNNER_NAME:-}" == "$expected_runner" ]] || {
  echo "Wrong runner identity for macOS role=$mode (expected $expected_runner)." >&2
  exit 1
}
if [[ "$mode" == qualification ]]; then
  id -Gn | tr ' ' '\n' | grep -qx admin || {
    echo "The QA runner process must have macOS admin group membership for native package tests." >&2
    echo "Provision the isolated QA account as an administrator and restart its runner session." >&2
    exit 1
  }
fi
if [[ "$mode" == qualification ]]; then
  console_user="$(/usr/bin/stat -f '%Su' /dev/console)"
  if [[ "${WCF_MACOS_BACKGROUND_QA:-0}" == 1 ]]; then
    [[ "${WCF_MACOS_SMOKE_ALLOW_ADHOC:-0}" == 1 ]] || {
      echo 'Background GUI qualification is limited to the ad-hoc alpha.' >&2
      exit 1
    }
    /bin/launchctl print "gui/$(id -u)" >/dev/null &&
      [[ "$(/bin/launchctl managername)" == Aqua ]] || {
      echo 'The QA runner must execute inside its own logged-in Aqua session.' >&2
      exit 1
    }
    echo "Using logged-in runner GUI session (foreground user=$console_user)."
  elif [[ -z "$console_user" || "$console_user" != "$runner_user" ]]; then
    echo "The runner account must own the active GUI session." >&2
    echo "runner=$runner_user console=$console_user" >&2
    exit 1
  fi
fi

common_tools=(
  bash
  curl
  dscl
  git
  gh
  jq
  openssl
  python3
  rg
  security
  shasum
  sw_vers
)
build_tools=(
  brew
  codesign
  clang
  go
  lipo
  pkgbuild
  pkgutil
  productbuild
  productsign
  spctl
  xcode-select
  xcrun
)
qualification_tools=(
  go
  aws
  brew
  codesign
  clang
  gh
  lipo
  pkgutil
  spctl
  xcode-select
  xcrun
)

required_tools=("${common_tools[@]}")
if [[ "$mode" == "build" ]]; then
  required_tools+=("${build_tools[@]}")
fi
if [[ "$mode" == "qualification" ]]; then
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

brew_path="$(command -v brew)"
brew_version="$(brew --version | head -n 1)"
[[ -n "$brew_version" ]] || {
  echo "Could not identify Homebrew." >&2
  exit 1
}

browser_identities=()
if [[ "$mode" == qualification ]]; then
  for browser in \
    "/Applications/Safari.app:com.apple.Safari" \
    "/Applications/Google Chrome.app:com.google.Chrome"; do
    app="${browser%%:*}"
    expected_id="${browser#*:}"
    plist="$app/Contents/Info.plist"
    [[ -d "$app" && -f "$plist" ]] || {
      echo "Required qualification browser is missing: $app" >&2
      exit 1
    }
    actual_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist" 2>/dev/null)"
    version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist" 2>/dev/null)"
    [[ "$actual_id" == "$expected_id" && -n "$version" ]] || {
      echo "Required browser identity is invalid: $app" >&2
      exit 1
    }
    browser_identities+=("$actual_id=$version")
  done

  /usr/bin/sudo -n /usr/bin/true >/dev/null 2>&1 || {
    echo "The isolated release environment needs pre-authorized non-interactive sudo." >&2
    exit 1
  }
fi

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
expected_root="$runner_home/actions-runner/_work/"
[[ "$mode" == qualification ]] && expected_root="$runner_home/actions-runner-qa/_work/"
[[ "$runner_workspace" == "$expected_root"* ||
   ( "$mode" == qualification && "$runner_workspace" == "$runner_home/actions-runner/_work/"* ) ]] || {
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

# BEGIN selected Apple toolchain capability probe (compile/link only).
developer_dir="$(xcode-select -p)" || {
  echo "Selected Apple developer directory is unavailable." >&2
  exit 1
}
[[ -n "$developer_dir" && -d "$developer_dir" ]] || {
  echo "Selected Apple developer directory is missing: $developer_dir" >&2
  exit 1
}
sdk_path="$(xcrun --sdk macosx --show-sdk-path)" || {
  echo "Selected macOS SDK is unavailable." >&2
  exit 1
}
[[ -n "$sdk_path" && -d "$sdk_path" ]] || {
  echo "Selected macOS SDK directory is missing: $sdk_path" >&2
  exit 1
}
sdk_version="$(xcrun --sdk macosx --show-sdk-version)"
[[ "$sdk_version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ && "${sdk_version%%.*}" -ge 12 ]] || {
  echo "Selected macOS SDK must support macOS 12.0 or later: $sdk_version" >&2
  exit 1
}
for xcode_tool in clang vtool notarytool stapler; do
  tool_path="$(xcrun --find "$xcode_tool")" && [[ -n "$tool_path" && -x "$tool_path" ]] || {
    echo "Apple toolchain executable is unavailable: $xcode_tool" >&2
    exit 1
  }
done
compiler_version="$(clang --version)"
package_sources="${GITHUB_WORKSPACE:-$PWD}/deployments/macos"
probe_dir="$(mktemp -d "$runner_temp/macos-toolchain.XXXXXX")"
cleanup_toolchain_probe() {
  status=$?
  rm -rf -- "$probe_dir" || status=1
  exit "$status"
}
trap cleanup_toolchain_probe EXIT

# Match build-package.sh's real helper sources and flags. Never run either helper.
clang -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 -fobjc-arc \
  -Wall -Wextra -Werror -framework Foundation -framework SystemConfiguration \
  "$package_sources/wcf-routing-mutator.m" -o "$probe_dir/wcf-routing-mutator" || {
  echo "Selected Apple toolchain cannot compile/link routing helper (Foundation/SystemConfiguration)." >&2
  exit 1
}
clang -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 -fobjc-arc \
  -Wall -Wextra -Werror -framework AppKit -DWCF_LAUNCHER_PRODUCTION_BUILD=1 \
  "$package_sources/wcf-app-launcher.m" -o "$probe_dir/wcf-app-launcher" || {
  echo "Selected Apple toolchain cannot compile/link launcher helper (AppKit)." >&2
  exit 1
}
for helper in wcf-routing-mutator wcf-app-launcher; do
  architectures="$(lipo -archs "$probe_dir/$helper")"
  [[ "$(printf '%s\n' "$architectures" | wc -w | tr -d ' ')" == 2 &&
     " $architectures " == *" arm64 "* && " $architectures " == *" x86_64 "* ]] || {
    echo "Compiled $helper is not exactly arm64 and x86_64: $architectures" >&2
    exit 1
  }
  build_versions="$(xcrun vtool -show-build "$probe_dir/$helper")"
  [[ "$(printf '%s\n' "$build_versions" | grep -c '^[[:space:]]*minos 12\.0$')" == 2 ]] || {
    echo "Both $helper slices must target macOS 12.0." >&2
    exit 1
  }
  printf 'compiled_helper=%s architectures=%s minos=12.0,12.0\n' "$helper" "$architectures"
done
rm -rf -- "$probe_dir"
trap - EXIT
printf 'developer_dir=%s\nsdk=%s version=%s\n%s\n' "$developer_dir" "$sdk_path" "$sdk_version" "$compiler_version"
# END selected Apple toolchain capability probe.

printf 'runner=%s os=%s arch=%s user=%s\n' \
  "$RUNNER_NAME" "$RUNNER_OS" "$RUNNER_ARCH" "$runner_user"
printf 'homebrew=%s path=%s\n' "$brew_version" "$brew_path"
if [[ "$mode" == qualification ]]; then
  printf 'browser=%s\n' "${browser_identities[@]}"
fi
echo "macOS runner preflight passed for mode=$mode."
