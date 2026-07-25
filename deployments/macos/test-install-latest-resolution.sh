#!/bin/bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-install-latest-test.XXXXXX")"
cleanup() {
  rm -rf -- "$work"
}
trap cleanup EXIT

fake_bin="$work/bin"
fixture="$work/release"
mkdir -p "$fake_bin" "$fixture/v1.2.3" "$fixture/latest" \
  "$fixture/version-mismatch" "$work/tmp" "$work/dest"

cat >"$fake_bin/uname" <<'SH'
#!/bin/sh
case "${1:-}" in
  -s) printf '%s\n' Linux ;;
  -m) printf '%s\n' x86_64 ;;
  *) exit 2 ;;
esac
SH

cat >"$fixture/v1.2.3/wcf-client-linux-amd64" <<'SH'
#!/bin/sh
case "${1:-}" in
  --version) printf '%s\n' 'wcf-client 1.2.3' ;;
  *) exit 0 ;;
esac
SH
chmod 0755 "$fake_bin/uname" "$fixture/v1.2.3/wcf-client-linux-amd64"

printf '%s\n' \
  '{"schema_version":4,"version":"1.2.3","tag":"v1.2.3","commit":"1111111111111111111111111111111111111111"}' \
  >"$fixture/v1.2.3/version.json"
manifest_sha="$(sha256sum "$fixture/v1.2.3/version.json" | awk '{print $1}')"
artifact_sha="$(sha256sum "$fixture/v1.2.3/wcf-client-linux-amd64" | awk '{print $1}')"
printf '%s  version.json\n%s  wcf-client-linux-amd64\n' \
  "$manifest_sha" "$artifact_sha" >"$fixture/v1.2.3/checksums.txt"

# These mutable latest payloads are internally consistent but do not belong to
# the marker's immutable object set. A pre-fix installer would consume them.
cat >"$fixture/latest/wcf-client-linux-amd64" <<'SH'
#!/bin/sh
case "${1:-}" in
  --version) printf '%s\n' 'wcf-client 1.2.3' ;;
  *) exit 0 ;;
esac
SH
chmod 0755 "$fixture/latest/wcf-client-linux-amd64"
staged_sha="$(sha256sum "$fixture/latest/wcf-client-linux-amd64" | awk '{print $1}')"
printf '%s  wcf-client-linux-amd64\n' "$staged_sha" >"$fixture/latest/checksums.txt"

cat >"$fixture/version-mismatch/wcf-client-linux-amd64" <<'SH'
#!/bin/sh
case "${1:-}" in
  --version) printf '%s\n' 'wcf-client 9.9.9' ;;
  *) exit 0 ;;
esac
SH
chmod 0755 "$fixture/version-mismatch/wcf-client-linux-amd64"
mismatch_sha="$(sha256sum "$fixture/version-mismatch/wcf-client-linux-amd64" | awk '{print $1}')"
printf '%s  version.json\n%s  wcf-client-linux-amd64\n' \
  "$manifest_sha" "$mismatch_sha" >"$fixture/version-mismatch/checksums.txt"

printf '%s\n' \
  '{"schema_version":4,"version":"1.2.3","tag":"v1.2.3","tag":"v1.2.3"}' \
  >"$fixture/duplicate-tag.json"
printf '%s\n' \
  '{"schema_version":4,"version":"1.2.3","tag":"latest"}' \
  >"$fixture/malformed-tag.json"
printf '%s\n' \
  '{"schema_version":4,"version":"1.2.4","tag":"v1.2.4","commit":"2222222222222222222222222222222222222222"}' \
  >"$fixture/changed-version.json"

cat >"$fake_bin/curl" <<'SH'
#!/bin/sh
set -eu
url=''
output=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o)
      output="$2"
      shift 2
      ;;
    https://*)
      url="$1"
      shift
      ;;
    *)
      shift
      ;;
  esac
done
[ -n "$url" ] && [ -n "$output" ] || exit 2
printf '%s\n' "$url" >>"$WCF_TEST_REQUEST_LOG"
relative="${url#https://fixtures.invalid/}"
case "$relative" in
  latest/version.json)
    count=0
    [ ! -f "$WCF_TEST_POINTER_COUNT" ] || count="$(cat "$WCF_TEST_POINTER_COUNT")"
    count=$((count + 1))
    printf '%s\n' "$count" >"$WCF_TEST_POINTER_COUNT"
    case "$WCF_TEST_SCENARIO" in
      duplicate_tag) source_file="$WCF_TEST_FIXTURE/duplicate-tag.json" ;;
      malformed_tag) source_file="$WCF_TEST_FIXTURE/malformed-tag.json" ;;
      pointer_change)
        if [ "$count" -gt 1 ]; then
          source_file="$WCF_TEST_FIXTURE/changed-version.json"
        else
          source_file="$WCF_TEST_FIXTURE/v1.2.3/version.json"
        fi
        ;;
      *) source_file="$WCF_TEST_FIXTURE/v1.2.3/version.json" ;;
    esac
    ;;
  v1.2.3/version.json) source_file="$WCF_TEST_FIXTURE/v1.2.3/version.json" ;;
  v1.2.3/checksums.txt)
    if [ "$WCF_TEST_SCENARIO" = internal_version_mismatch ]; then
      source_file="$WCF_TEST_FIXTURE/version-mismatch/checksums.txt"
    else
      source_file="$WCF_TEST_FIXTURE/v1.2.3/checksums.txt"
    fi
    ;;
  v1.2.3/wcf-client-linux-amd64)
    if [ "$WCF_TEST_SCENARIO" = internal_version_mismatch ]; then
      source_file="$WCF_TEST_FIXTURE/version-mismatch/wcf-client-linux-amd64"
    else
      source_file="$WCF_TEST_FIXTURE/v1.2.3/wcf-client-linux-amd64"
    fi
    ;;
  latest/checksums.txt) source_file="$WCF_TEST_FIXTURE/latest/checksums.txt" ;;
  latest/wcf-client-linux-amd64)
    source_file="$WCF_TEST_FIXTURE/latest/wcf-client-linux-amd64"
    ;;
  *) exit 22 ;;
esac
cp "$source_file" "$output"
SH
chmod 0755 "$fake_bin/curl"

# The production installer intentionally pins absolute curl and a minimal PATH.
# Rewrite only those two tool boundaries in the disposable test copy.
fixture_installer="$work/install.sh"
sed \
  -e "s|PATH=\"/usr/bin:/bin:/usr/sbin:/sbin\"|PATH=\"$fake_bin:/usr/bin:/bin:/usr/sbin:/sbin\"|g" \
  -e "s|/usr/bin/curl|$fake_bin/curl|g" \
  "$repo_root/scripts/install.sh" >"$fixture_installer"
chmod 0755 "$fixture_installer"
sh -n "$fixture_installer"

run_installer() {
  local scenario="$1"
  local version="$2"
  local output="$work/${scenario}.out"
  rm -f "$work/requests.log" "$work/pointer-count" "$work/dest/wcf-client"
  set +e
  env \
    TMPDIR="$work/tmp" \
    WCF_BASE_URL=https://fixtures.invalid \
    WCF_DEST="$work/dest/wcf-client" \
    WCF_VERSION="$version" \
    WCF_TEST_FIXTURE="$fixture" \
    WCF_TEST_REQUEST_LOG="$work/requests.log" \
    WCF_TEST_POINTER_COUNT="$work/pointer-count" \
    WCF_TEST_SCENARIO="$scenario" \
    /bin/sh "$fixture_installer" >"$output" 2>&1
  RUN_STATUS=$?
  set -e
  RUN_OUTPUT="$output"
}

run_installer normal latest
[[ $RUN_STATUS -eq 0 && -x "$work/dest/wcf-client" ]] || {
  echo 'latest installer did not complete the immutable normal flow' >&2
  cat "$RUN_OUTPUT" >&2
  exit 1
}
[[ "$(grep -Fc 'https://fixtures.invalid/latest/version.json' "$work/requests.log")" -eq 2 ]]
grep -Fqx 'https://fixtures.invalid/v1.2.3/version.json' "$work/requests.log"
grep -Fqx 'https://fixtures.invalid/v1.2.3/checksums.txt' "$work/requests.log"
grep -Fqx 'https://fixtures.invalid/v1.2.3/wcf-client-linux-amd64' "$work/requests.log"

run_installer staged_mixed_latest latest
[[ $RUN_STATUS -eq 0 ]] || {
  echo 'immutable resolution was disrupted by uncommitted mutable latest payloads' >&2
  cat "$RUN_OUTPUT" >&2
  exit 1
}
if grep -Eq '/latest/(checksums\.txt|wcf-client-linux-amd64)$' "$work/requests.log"; then
  echo 'installer consumed staged mutable latest payloads before marker commit' >&2
  cat "$work/requests.log" >&2
  exit 1
fi
[[ "$(sha256sum "$work/dest/wcf-client" | awk '{print $1}')" = "$artifact_sha" ]]

run_installer duplicate_tag latest
[[ $RUN_STATUS -ne 0 ]] || {
  echo 'installer accepted a duplicate latest tag field' >&2
  exit 1
}
grep -Fq 'duplicate field: tag' "$RUN_OUTPUT"

run_installer malformed_tag latest
[[ $RUN_STATUS -ne 0 ]] || {
  echo 'installer accepted a malformed latest tag' >&2
  exit 1
}
grep -Fq 'tag does not match its version' "$RUN_OUTPUT"

run_installer pointer_change latest
[[ $RUN_STATUS -ne 0 ]] || {
  echo 'installer accepted a latest marker that changed during download' >&2
  exit 1
}
grep -Fq 'latest release marker changed during download' "$RUN_OUTPUT"
[[ ! -e "$work/dest/wcf-client" ]]

run_installer internal_version_mismatch latest
[[ $RUN_STATUS -ne 0 ]] || {
  echo 'installer accepted checksummed bytes whose internal version differed from the pointer' >&2
  exit 1
}
grep -Fq 'binary version does not match requested release' "$RUN_OUTPUT"
[[ ! -e "$work/dest/wcf-client" ]]

run_installer explicit_tag v1.2.3
[[ $RUN_STATUS -eq 0 && -x "$work/dest/wcf-client" ]] || {
  echo 'explicit immutable WCF_VERSION behavior regressed' >&2
  cat "$RUN_OUTPUT" >&2
  exit 1
}
if grep -Fq '/latest/' "$work/requests.log"; then
  echo 'explicit WCF_VERSION unexpectedly consulted the latest pointer' >&2
  cat "$work/requests.log" >&2
  exit 1
fi

echo 'install latest immutable-resolution tests passed'
