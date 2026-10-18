#!/bin/bash
set -uo pipefail

mode="${1:-}"
case "$mode" in
  build|qualification) ;;
  *) echo "usage: $0 build|qualification" >&2; exit 64 ;;
esac

failures=0
attempt() {
  "$@" || {
    printf 'cleanup command failed:' >&2
    printf ' %q' "$@" >&2
    printf '\n' >&2
    failures=$((failures + 1))
  }
}

paths=("$RUNNER_TEMP"/macos-handoff-* "$RUNNER_TEMP/macos-develop-handoff")
if [[ "$mode" == build ]]; then
  keychain="$RUNNER_TEMP/wcf-signing.keychain-db"
  [[ -e "$keychain" || -L "$keychain" ]] && attempt security delete-keychain "$keychain"
  paths+=(
    "$RUNNER_TEMP"/AuthKey_*.p8
    "$RUNNER_TEMP/macos-validated-build-provenance.json"
    "$keychain"
    "$RUNNER_TEMP/wcf-application.p12"
    "$RUNNER_TEMP/wcf-installer.p12"
    "$RUNNER_TEMP/wcf-notary-result.json"
  )
else
  paths+=(
    "$RUNNER_TEMP"/wcf-trust-settings-*
    "$RUNNER_TEMP/wcf-extension-candidate"
    "$RUNNER_TEMP/wcf-macos-smoke-evidence"
    "$RUNNER_TEMP/candidate-run.json"
    "$RUNNER_TEMP/macos-release-qualification"
    "$RUNNER_TEMP/wcf-prior-release-bootstrap"
    "$RUNNER_TEMP/expanded-macos-candidate"
  )
fi

for path in "${paths[@]}"; do
  [[ -e "$path" || -L "$path" ]] && attempt rm -rf -- "$path"
done
attempt git clean -ffdx

for path in "${paths[@]}"; do
  if [[ -e "$path" || -L "$path" ]]; then
    echo "sensitive runner state remains after cleanup: $path" >&2
    failures=$((failures + 1))
  fi
done

((failures == 0)) || {
  echo "persistent macOS runner cleanup failed ($failures failure(s))" >&2
  exit 1
}
