#!/bin/sh
# Print the strict package version for this checkout without using commit count.
set -eu

usage() {
  cat <<'EOF'
Usage: derive-package-version.sh [--repo DIR] [--explicit X.Y.Z]

An exact vX.Y.Z tag yields X.Y.Z only when it is newer than every other strict
semver tag in the repository. An untagged checkout yields the next patch after
the highest strict semver tag merged into HEAD. If no merged semver tag exists,
an explicit version is required.
EOF
}

die() {
  echo "macOS package version: $*" >&2
  exit 1
}

repo=""
explicit=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--repo requires a value"
      repo="$2"
      shift 2
      ;;
    --explicit)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--explicit requires a value"
      explicit="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown argument: $1"
      ;;
  esac
done

strict_version() {
  printf '%s\n' "$1" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
}

[ -z "$explicit" ] || strict_version "$explicit" || die "--explicit must be strict X.Y.Z"
command -v git >/dev/null 2>&1 || die "git is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"

if [ -z "$repo" ]; then
  repo="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)"
else
  [ -d "$repo" ] || die "repository directory does not exist: $repo"
  repo="$(CDPATH= cd -- "$repo" && pwd -P)"
fi
git -C "$repo" rev-parse --is-inside-work-tree >/dev/null 2>&1 || \
  die "not a Git worktree: $repo"
git -C "$repo" rev-parse --verify 'HEAD^{commit}' >/dev/null 2>&1 || \
  die "repository has no commit at HEAD"

exact_tags="$(git -C "$repo" tag --points-at HEAD | python3 -c '
import re, sys
tags = sorted({line.strip() for line in sys.stdin if re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", line.strip())})
print("\n".join(tags))
')"
exact_count="$(printf '%s\n' "$exact_tags" | awk 'NF {count++} END {print count+0}')"
if [ "$exact_count" -gt 1 ]; then
  die "HEAD has multiple strict semver tags; refusing an ambiguous package version"
fi
if [ "$exact_count" -eq 1 ]; then
  exact_version="${exact_tags#v}"
  if [ -n "$explicit" ] && [ "$explicit" != "$exact_version" ]; then
    die "--explicit $explicit disagrees with exact tag $exact_tags"
  fi
  highest_other_version="$(git -C "$repo" tag --list | python3 -c '
import re, sys
exact = sys.argv[1]
versions = []
for raw in sys.stdin:
    tag = raw.strip()
    if tag == exact:
        continue
    match = re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag)
    if match:
        versions.append(tuple(int(value) for value in match.groups()))
if versions:
    print(".".join(str(value) for value in max(versions)))
' "$exact_tags")"
  if [ -n "$highest_other_version" ]; then
    python3 - "$exact_version" "$highest_other_version" <<'PY' || \
      die "exact tag $exact_tags must be numerically greater than every other repository semver tag (highest: v$highest_other_version)"
import sys
exact = tuple(int(value) for value in sys.argv[1].split("."))
highest = tuple(int(value) for value in sys.argv[2].split("."))
raise SystemExit(0 if exact > highest else 1)
PY
  fi
  printf '%s\n' "$exact_version"
  exit 0
fi

merged_tags="$(git -C "$repo" tag --merged HEAD)"
highest_version="$(printf '%s\n' "$merged_tags" | python3 -c '
import re, sys
versions = []
for raw in sys.stdin:
    match = re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", raw.strip())
    if match:
        versions.append(tuple(int(value) for value in match.groups()))
if versions:
    print(".".join(str(value) for value in max(versions)))
')"
if [ -n "$explicit" ]; then
  if [ -n "$highest_version" ]; then
    python3 - "$explicit" "$highest_version" <<'PY' || \
      die "--explicit must be numerically greater than the highest merged semver tag v$highest_version"
import sys
explicit = tuple(int(value) for value in sys.argv[1].split("."))
highest = tuple(int(value) for value in sys.argv[2].split("."))
raise SystemExit(0 if explicit > highest else 1)
PY
  fi
  printf '%s\n' "$explicit"
  exit 0
fi
[ -n "$highest_version" ] || die "no merged strict semver tag; pass --explicit X.Y.Z"
next_version="$(python3 - "$highest_version" <<'PY'
import sys
major, minor, patch = (int(value) for value in sys.argv[1].split("."))
print(f"{major}.{minor}.{patch + 1}")
PY
)"
strict_version "$next_version" || die "derived version is not strict semver"
printf '%s\n' "$next_version"
