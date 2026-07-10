#!/usr/bin/env bash
set -euo pipefail

readonly GITLEAKS_VERSION="v8.30.1"

usage() {
  cat <<'EOF'
Usage: scripts/scan-release-secrets.sh [--history]

Scans the tracked and non-ignored files that can enter a release. Pass
--history before publishing or sharing the repository to scan Git history too.
EOF
}

scan_history=0
case "${1:-}" in
  "") ;;
  --history) scan_history=1 ;;
  -h|--help)
    usage
    exit 0
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

if (( $# > 1 )); then
  usage >&2
  exit 2
fi

repo_root="$(git rev-parse --show-toplevel)"
scan_root="$(mktemp -d)"
trap 'rm -rf "$scan_root"' EXIT

run_gitleaks() {
  if command -v gitleaks >/dev/null 2>&1; then
    gitleaks "$@"
    return
  fi

  command -v go >/dev/null 2>&1 || {
    echo "error: gitleaks or Go is required" >&2
    return 127
  }
  go run "github.com/zricethezav/gitleaks/v8@${GITLEAKS_VERSION}" "$@"
}

# Copy Git's release/shareable file set without pulling ignored local secrets,
# worktrees, build outputs or other machine-specific state into the scan.
git -C "$repo_root" ls-files -co --exclude-standard -z \
  | while IFS= read -r -d '' path; do
      if [[ -f "$repo_root/$path" || -L "$repo_root/$path" ]]; then
        printf '%s\0' "$path"
      fi
    done \
  | tar --create --file=- --directory="$repo_root" --null --no-recursion \
      --ignore-failed-read --files-from=- \
  | tar --extract --file=- --directory="$scan_root"

(
  cd "$scan_root"
  run_gitleaks dir --no-banner --redact .
)

if (( scan_history )); then
  (
    cd "$repo_root"
    run_gitleaks git --no-banner --redact .
  )
fi
