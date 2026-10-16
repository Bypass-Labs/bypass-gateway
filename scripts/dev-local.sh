#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ ! -f .env.demo ]]; then
  echo "Missing .env.demo; follow docs/local-development.md." >&2
  exit 1
fi

# Load only this checkout's configuration; the binary otherwise searches parents.
set -a
source .env.demo
set +a
export AIFW_DEMO_IGNORE_ENV_FILE=1

make demo-build
exec ./bin/aifw-demo -addr 127.0.0.1:48081 -configs configs/demo
