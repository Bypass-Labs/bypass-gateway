#!/bin/bash
set -Eeuo pipefail

repo_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
helper="$repo_root/deployments/macos/derive-package-version.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-macos-version-test.XXXXXX")"
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

fixture="$work/repo"
git init -q "$fixture"
git -C "$fixture" config user.name 'WCF Version Test'
git -C "$fixture" config user.email 'version-test@invalid.example'

commit() {
  local message="$1"
  printf '%s\n' "$message" >>"$fixture/history"
  git -C "$fixture" add history
  git -C "$fixture" commit -qm "$message"
}

derive() {
  "$helper" --repo "$fixture" "$@"
}

set +e
derive >"$work/no-head.out" 2>&1
status=$?
set -e
[[ $status -ne 0 ]] || {
  echo 'version helper accepted a repository with no HEAD' >&2
  exit 1
}

commit initial
set +e
derive >"$work/no-tag.out" 2>&1
status=$?
set -e
[[ $status -ne 0 ]] || {
  echo 'version helper invented a baseline with no merged semver tag' >&2
  exit 1
}
[[ "$(derive --explicit 0.9.7)" == '0.9.7' ]] || {
  echo 'version helper rejected a strict explicit baseline' >&2
  exit 1
}

git -C "$fixture" tag v1.0.19
[[ "$(derive)" == '1.0.19' ]] || {
  echo 'exact semver tag was not authoritative' >&2
  exit 1
}
set +e
derive --explicit 1.0.20 >"$work/exact-mismatch.out" 2>&1
status=$?
set -e
[[ $status -ne 0 ]] || {
  echo 'explicit version overrode an exact tag' >&2
  exit 1
}

commit after-19
git -C "$fixture" tag malformed-version
git -C "$fixture" tag v1.00.999
[[ "$(derive)" == '1.0.20' ]] || {
  echo 'untagged checkout did not increment the highest strict merged patch' >&2
  exit 1
}

git -C "$fixture" tag v1.0.223
[[ "$(derive)" == '1.0.223' ]] || {
  echo 'high exact patch tag was not authoritative' >&2
  exit 1
}
commit after-223
[[ "$(derive)" == '1.0.224' ]] || {
  echo 'untagged checkout did not derive 1.0.224 after v1.0.223' >&2
  exit 1
}
for rejected in 0.9.999 1.0.223; do
  set +e
  derive --explicit "$rejected" >"$work/explicit-$rejected.out" 2>&1
  status=$?
  set -e
  [[ $status -ne 0 ]] || {
    echo "version helper accepted lower/equal explicit version $rejected" >&2
    exit 1
  }
done
[[ "$(derive --explicit 1.1.0)" == '1.1.0' ]] || {
  echo 'version helper rejected an explicit version above the highest merged tag' >&2
  exit 1
}

main_branch="$(git -C "$fixture" branch --show-current)"
git -C "$fixture" checkout -qb future HEAD~1
commit future
git -C "$fixture" tag v9.9.9
git -C "$fixture" checkout -q "$main_branch"
[[ "$(derive)" == '1.0.224' ]] || {
  echo 'version helper considered an unmerged future tag' >&2
  exit 1
}

# Untagged local derivation intentionally follows merged history, but a real
# exact candidate tag must never be lower than a tag on any other branch.
git -C "$fixture" tag v1.0.224
set +e
derive >"$work/unmerged-higher-than-exact.out" 2>&1
status=$?
set -e
[[ $status -ne 0 ]] || {
  echo 'version helper accepted an exact tag below an unmerged repository tag' >&2
  exit 1
}
git -C "$fixture" tag -d v1.0.224 v9.9.9 >/dev/null

commit lower-tag-after-223
git -C "$fixture" tag v1.0.200
set +e
derive >"$work/lower-exact-tag.out" 2>&1
status=$?
set -e
[[ $status -ne 0 ]] || {
  echo 'version helper accepted an exact tag below a previously merged release' >&2
  exit 1
}

# Continue ambiguity coverage from an untagged commit so the deliberately
# lower exact tag above is not one of the two tags at this HEAD.
commit after-lower-tag

git -C "$fixture" tag v1.0.224
git -C "$fixture" tag v2.0.0
set +e
derive >"$work/ambiguous.out" 2>&1
status=$?
set -e
[[ $status -ne 0 ]] || {
  echo 'version helper accepted multiple exact semver tags' >&2
  exit 1
}

set +e
derive --explicit 01.2.3 >"$work/leading-zero.out" 2>&1
status=$?
set -e
[[ $status -ne 0 ]] || {
  echo 'version helper accepted a non-strict explicit version' >&2
  exit 1
}

current_version="$($helper --repo "$repo_root")"
[[ "$current_version" == '1.0.224' ]] || {
  echo "current branch package version is $current_version, expected 1.0.224 from v1.0.223" >&2
  exit 1
}

echo 'test-derive-package-version: PASS'
