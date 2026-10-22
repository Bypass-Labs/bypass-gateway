#!/bin/sh
set -eu
umask 077

die() {
  echo "macOS app launcher test: $*" >&2
  exit 1
}

[ "$(uname -s)" = "Darwin" ] || die "requires macOS"

script_dir="$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)"
source_file="$script_dir/wcf-app-launcher.m"
plist_source="$script_dir/WebCook Firewall-Info.plist"
target_source="$script_dir/wcf-app-launcher-test-target.c"
for required_file in "$source_file" "$plist_source" "$target_source"; do
  [ -f "$required_file" ] && [ ! -L "$required_file" ] || die "missing source: $required_file"
done
plutil -lint "$plist_source" >/dev/null || die "launcher Info.plist source is invalid"
[ "$(grep -o '__WCF_PACKAGE_VERSION__' "$plist_source" | wc -l | tr -d ' ')" = '2' ] || \
  die "launcher Info.plist must contain exactly two package-version placeholders"

test_parent="$(CDPATH= cd -- "${HOME:?HOME is required}" && pwd -P)"
work="$(mktemp -d "$test_parent/.wcf-app-launcher-test.XXXXXX")"
lsregister='/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister'
[ -x "$lsregister" ] || die "LaunchServices registration tool is unavailable"
registered_finder_app=''
cleanup() {
  if [ -n "$registered_finder_app" ] && [ -d "$registered_finder_app" ] && \
    [ ! -L "$registered_finder_app" ]; then
    "$lsregister" -u "$registered_finder_app" >/dev/null 2>&1 || true
  fi
  chmod -R u+rwX "$work" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

target_dir="$work/protected/WCF Client"
target="$target_dir/wcf-client"
report="$work/launch-report.txt"
launcher="$work/test-launcher"
production_launcher="$work/production-launcher"
mkdir -m 0700 -p "$target_dir"

clang -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 \
  -Wall -Wextra -Werror \
  "-DWCF_LAUNCHER_TEST_REPORT=\"$report\"" \
  "$target_source" -o "$target"
chmod 0700 "$target"

clang -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 -fobjc-arc \
  -Wall -Wextra -Werror -framework AppKit \
  -DWCF_LAUNCHER_TEST_BUILD=1 "-DWCF_LAUNCHER_TEST_TARGET=\"$target\"" \
  "$source_file" -o "$launcher"
clang -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 -fobjc-arc \
  -Wall -Wextra -Werror -framework AppKit \
  -DWCF_LAUNCHER_PRODUCTION_BUILD=1 \
  "$source_file" -o "$production_launcher"

if clang -arch "$(uname -m)" -mmacosx-version-min=12.0 -fobjc-arc \
  -Wall -Wextra -Werror -framework AppKit \
  -DWCF_LAUNCHER_PRODUCTION_BUILD=1 "-DWCF_LAUNCHER_TEST_TARGET=\"$target\"" \
  "$source_file" -o "$work/forbidden-production-launcher" >"$work/forbidden.out" 2>&1; then
  die "production compilation accepted the test target seam"
fi
grep -Fq 'cannot override its protected client path' "$work/forbidden.out" || \
  die "production test-target rejection was not explicit"

for executable in "$target" "$launcher" "$production_launcher"; do
  architectures="$(lipo -archs "$executable")" || die "could not inspect $executable architectures"
  [ "$(printf '%s\n' "$architectures" | wc -w | tr -d ' ')" = "2" ] || \
    die "$executable is not exactly universal: $architectures"
  case " $architectures " in *" arm64 "*) true ;; *) die "$executable lacks arm64" ;; esac
  case " $architectures " in *" x86_64 "*) true ;; *) die "$executable lacks x86_64" ;; esac
  build_versions="$(xcrun vtool -show-build "$executable")" || \
    die "could not inspect $executable deployment targets"
  [ "$(printf '%s\n' "$build_versions" | grep -c '^[[:space:]]*minos 12\.0$')" = "2" ] || \
    die "$executable slices do not both target macOS 12.0"
done

codesign --force --options runtime --sign - "$production_launcher" >/dev/null
codesign --verify --strict --verbose=2 "$production_launcher" >/dev/null 2>&1 || \
  die "hardened-runtime ad-hoc production launcher signature is invalid"
codesign --display --verbose=4 "$production_launcher" >"$work/codesign.out" 2>&1 || true
grep -Eq 'flags=0x[0-9a-f]+\([^)]*runtime' "$work/codesign.out" || \
  die "production launcher signature lacks the hardened-runtime flag"
nm -u "$production_launcher" >"$work/undefined-symbols.txt" || \
  die "could not inspect production launcher imports"
[ "$(grep -c '^_execve$' "$work/undefined-symbols.txt")" = '1' ] || \
  die "production launcher does not import exactly one direct exec primitive"
for forbidden_symbol in _system _popen _posix_spawn _execl _execle _execlp _execv _execvp; do
  ! grep -Fqx "$forbidden_symbol" "$work/undefined-symbols.txt" || \
    die "production launcher imports forbidden execution primitive: $forbidden_symbol"
done

for forbidden_call in 'system(' 'popen(' 'posix_spawn' 'NSTask' '/bin/sh' '/bin/bash' '/usr/bin/open'; do
  ! grep -Fq "$forbidden_call" "$source_file" || die "launcher contains forbidden execution path: $forbidden_call"
done
grep -Fq 'execve(WCFClientPath, clientArguments, environ)' "$source_file" || \
  die "launcher does not directly exec the protected client"
grep -Fq 'char *const clientArguments[] = {(char *)WCFClientPath, NULL};' "$source_file" || \
  die "launcher child argument vector is not fixed and empty"
grep -Fq '[alert runModal]' "$source_file" || die "launcher lacks a user-visible native failure alert"
for secret_surface in 'tenant-url' 'app-id' 'auth-token' 'client-config.json' '.wcf/'; do
  ! grep -Fiq "$secret_surface" "$source_file" "$plist_source" || \
    die "launcher sources contain configuration or secret surface: $secret_surface"
done

finder_app="$work/Finder Test/WebCook Firewall.app"
mkdir -m 0755 -p "$finder_app/Contents/MacOS"
sed 's/__WCF_PACKAGE_VERSION__/1.2.3/g' "$plist_source" >"$finder_app/Contents/Info.plist"
install -m 0755 "$launcher" "$finder_app/Contents/MacOS/WebCook Firewall"
codesign --force --options runtime --sign - "$finder_app" >/dev/null
registered_finder_app="$finder_app"
/usr/bin/open -W -n "$finder_app" --args ignored --tenant-url https://invalid.example
[ -f "$report" ] || die "LaunchServices did not run the Finder/Spotlight app launcher"
grep -Fqx 'argc=1' "$report" || die "Finder/Spotlight launch passed extra arguments to the client"
grep -Fqx "argv0=$target" "$report" || die "Finder/Spotlight launch did not exec the fixed client"
"$lsregister" -u "$finder_app" >/dev/null 2>&1 || die "could not unregister temporary Finder app"
lsregister_dump="$work/lsregister-after-finder-unregister.txt"
lsregister_dump_stderr="$work/lsregister-after-finder-unregister.stderr"
if ! "$lsregister" -dump >"$lsregister_dump" 2>"$lsregister_dump_stderr"; then
  die "could not verify temporary Finder app LaunchServices cleanup"
fi
if grep -Fq "$finder_app" "$lsregister_dump"; then
  die "temporary Finder app remained registered with LaunchServices"
fi
registered_finder_app=''
rm -f "$report"

WCF_BACKGROUND_SERVICE=1 \
WCF_ALLOW_PUBLIC_DASHBOARD=1 \
WCF_ALLOW_PUBLIC_PROXY=1 \
WCF_DOWNLOAD_BASE_URL=http://127.0.0.1:9/latest \
WCF_TEST_LOCAL_MACHINE_ROOT=1 \
WCF_TEST_NATIVE_LINUX_ROUTING=1 \
WCF_TEST_REAL_CHROMIUM_SNAP=1 \
WCF_LAUNCHER_TEST_NO_ALERT=1 \
WCF_DISABLE_UPDATE_CHECK=1 \
HOME="$HOME" \
  "$launcher" ignored --tenant-url https://invalid.example --app-id not-a-secret

[ -f "$report" ] || die "test target did not run"
grep -Fqx 'argc=1' "$report" || die "launcher passed extra arguments to the client"
grep -Fqx "argv0=$target" "$report" || die "launcher did not use the fixed client path as argv[0]"
grep -Fqx "home=$HOME" "$report" || die "launcher did not preserve HOME for the user profile and Keychain"
for removed in background public_dashboard public_proxy download_override windows_test linux_test browser_test alert_test; do
  grep -Fqx "$removed=0" "$report" || die "launcher retained unsafe environment control: $removed"
done
grep -Fqx 'disable_updates=1' "$report" || die "launcher removed the supported update opt-out"

valid_target="$work/valid-target"
cp "$target" "$valid_target"
chmod 0700 "$valid_target"
rm -f "$report" "$target"
clang -arch "$(uname -m)" -mmacosx-version-min=12.0 \
  -Wall -Wextra -Werror \
  "-DWCF_LAUNCHER_TEST_REPORT=\"$report\"" \
  "$target_source" -o "$target"
chmod 0700 "$target"
WCF_LAUNCHER_TEST_NO_ALERT=1 "$launcher"
[ -f "$report" ] || die "launcher did not accept a valid native thin Mach-O client"
grep -Fqx 'argc=1' "$report" || die "thin Mach-O launch received extra arguments"

rm -f "$report" "$target"
ln -s "$valid_target" "$target"
if WCF_LAUNCHER_TEST_NO_ALERT=1 "$launcher" >"$work/symlink.out" 2>&1; then
  die "launcher followed a symlinked client target"
fi
grep -Fq 'Bypass Gateway Client could not open.' "$work/symlink.out" || \
  die "symlink rejection did not produce a bounded error"

rm -f "$target"
cp "$valid_target" "$target"
chmod 0770 "$target"
if WCF_LAUNCHER_TEST_NO_ALERT=1 "$launcher" >"$work/writable.out" 2>&1; then
  die "launcher accepted a group-writable client target"
fi

chmod 0700 "$target"
chmod +a 'everyone allow write' "$target"
if WCF_LAUNCHER_TEST_NO_ALERT=1 "$launcher" >"$work/acl.out" 2>&1; then
  die "launcher accepted a client target with a write-granting ACL"
fi
chmod -N "$target"

printf '%s\n' '#!/bin/sh' 'exit 0' >"$target"
chmod 0700 "$target"
if WCF_LAUNCHER_TEST_NO_ALERT=1 "$launcher" >"$work/script.out" 2>&1; then
  die "launcher accepted a non-Mach-O executable"
fi

rm -f "$target"
if WCF_LAUNCHER_TEST_NO_ALERT=1 "$launcher" >"$work/missing.out" 2>&1; then
  die "launcher accepted a missing client target"
fi

cp "$valid_target" "$target"
chmod 0700 "$target"
chmod 0770 "$target_dir"
if WCF_LAUNCHER_TEST_NO_ALERT=1 "$launcher" >"$work/directory.out" 2>&1; then
  die "launcher accepted a writable client directory"
fi
chmod 0700 "$target_dir"

app="$work/WebCook Firewall.app"
mkdir -m 0755 -p "$app/Contents/MacOS"
sed 's/__WCF_PACKAGE_VERSION__/1.2.3/g' "$plist_source" >"$app/Contents/Info.plist"
install -m 0755 "$production_launcher" "$app/Contents/MacOS/WebCook Firewall"
plutil -lint "$app/Contents/Info.plist" >/dev/null || die "copied launcher Info.plist is invalid"
[ "$(plutil -extract CFBundleIdentifier raw -o - "$app/Contents/Info.plist")" = \
  'ai.webcook.wcf-client.launcher' ] || die "launcher bundle identifier is invalid"
[ "$(plutil -extract CFBundleExecutable raw -o - "$app/Contents/Info.plist")" = \
  'WebCook Firewall' ] || die "launcher bundle executable is invalid"
[ "$(plutil -extract CFBundlePackageType raw -o - "$app/Contents/Info.plist")" = 'APPL' ] || \
  die "launcher bundle package type is invalid"
[ "$(plutil -extract CFBundleShortVersionString raw -o - "$app/Contents/Info.plist")" = '1.2.3' ] && \
[ "$(plutil -extract CFBundleVersion raw -o - "$app/Contents/Info.plist")" = '1.2.3' ] || \
  die "launcher bundle version substitution is invalid"
[ "$(plutil -extract LSMinimumSystemVersion raw -o - "$app/Contents/Info.plist")" = '12.0' ] || \
  die "launcher bundle minimum system version is invalid"
[ "$(plutil -extract LSUIElement raw -o - "$app/Contents/Info.plist")" = 'true' ] || \
  die "launcher bundle is not an LSUIElement"
! grep -Fq '__WCF_PACKAGE_VERSION__' "$app/Contents/Info.plist" || \
  die "launcher bundle retained a version placeholder"

PLIST_PATH="$app/Contents/Info.plist" /usr/bin/python3 - <<'PY'
import os
import plistlib

expected = {
    "CFBundleDevelopmentRegion",
    "CFBundleDisplayName",
    "CFBundleExecutable",
    "CFBundleIdentifier",
    "CFBundleInfoDictionaryVersion",
    "CFBundleName",
    "CFBundlePackageType",
    "CFBundleShortVersionString",
    "CFBundleVersion",
    "LSMinimumSystemVersion",
    "LSUIElement",
    "NSHighResolutionCapable",
    "NSPrincipalClass",
}
with open(os.environ["PLIST_PATH"], "rb") as handle:
    payload = plistlib.load(handle)
if set(payload) != expected:
    raise SystemExit(f"unexpected Info.plist keys: {sorted(set(payload) ^ expected)}")
if payload["LSUIElement"] is not True or payload["NSHighResolutionCapable"] is not True:
    raise SystemExit("Info.plist boolean values are invalid")
PY

codesign --force --options runtime --sign - "$app" >/dev/null
codesign --verify --strict --verbose=2 "$app" >/dev/null 2>&1 || \
  die "copied launcher app bundle signature is invalid"

echo "macOS app launcher tests: PASS"
