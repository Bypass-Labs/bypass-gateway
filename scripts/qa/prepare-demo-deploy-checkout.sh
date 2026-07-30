#!/usr/bin/env bash
set -euo pipefail

target_sha="${1:-}"
if [[ ! "$target_sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "ERROR: deployment checkout target must be an exact lowercase commit" >&2
  exit 1
fi

if ! git diff --quiet; then
  echo "ERROR: refusing to overwrite unstaged tracked changes in the deployment checkout" >&2
  git status --short --untracked-files=no >&2
  exit 1
fi

if ! git diff --cached --quiet; then
  # A failed `git reset --hard` can update the index and worktree before
  # failing to move an unwritable branch ref. Recover only when that staged
  # tree is byte-for-byte an ancestor of the tested main commit. Any unique
  # operator change still fails closed.
  index_tree="$(git write-tree)"
  recovery_sha="$(
    git log --format='%H %T' "$target_sha" -- |
      awk -v tree="$index_tree" '$2 == tree && !found { print $1; found=1 }'
  )"
  if [ -z "$recovery_sha" ]; then
    echo "ERROR: refusing to overwrite staged changes that are not an exact historical main tree" >&2
    git status --short --untracked-files=no >&2
    exit 1
  fi
  echo "Recovering exact historical main tree left staged by a failed reset: $recovery_sha"
fi

# The canonical checkout may have been left on any historical local branch.
# Deploy the tested commit without updating that branch ref: stale refs can be
# owned by a different service account, and no deployment needs to mutate them.
git checkout --detach --force "$target_sha"
test "$(git rev-parse HEAD)" = "$target_sha"
