#!/bin/sh
set -eu

[ "$(uname -s)" = "Darwin" ] || {
  echo "test-postinstall-policy: SKIP (macOS required)"
  exit 0
}

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
policy="$script_dir/postinstall-policy"
work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-postinstall-policy-test.XXXXXX")"
work="$(CDPATH= cd -- "$work" && pwd -P)"
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

user="$(id -un)"
uid="$(id -u)"
home="$work/home"
plist="$home/Library/LaunchAgents/ai.webcook.wcf-client.plist"
config="$home/.wcf/client-config.json"
binary="$work/wcf-client"
state="$work/launchctl.txt"
mkdir -m 0700 "$home" "$home/.wcf"
mkdir -m 0755 "$home/Library" "$home/Library/LaunchAgents"
printf '{"mode":"org","app_id":"fixture-app","auth_token":"fixture-secret"}\n' >"$config"
chmod 0600 "$config"
printf '#!/bin/sh\nexit 0\n' >"$binary"
chmod 0755 "$binary"

# Exact v1.0.223 unmarked plist fixture: 0644 with historical secret-bearing
# arguments. The package boundary accepts only its path/ownership for handoff;
# the Go ownership parser is what authoritatively accepts and migrates schema.
cat >"$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>ai.webcook.wcf-client</string>
<key>ProgramArguments</key><array>
<string>/usr/local/bin/wcf-client</string>
<string>--tenant-url</string><string>https://tenant.example</string>
<string>--app-id</string><string>fixture-secret-app</string>
<string>--mode</string><string>org</string>
<string>--listen</string><string>127.0.0.1:8400</string>
<string>--dashboard</string><string>127.0.0.1:8401</string>
</array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>30</integer>
<key>StandardOutPath</key><string>$home/.wcf/logs/wcf-client.log</string>
<key>StandardErrorPath</key><string>$home/.wcf/logs/wcf-client.err</string>
</dict></plist>
EOF
chmod 0644 "$plist"
printf 'path = %s\nprogram = /usr/local/bin/wcf-client\n' "$plist" >"$state"

validate() {
  service_loaded="${1:-1}"
  "$policy" --console-user "$user" --uid "$uid" --home "$home" \
    --plist "$plist" --config "$config" --binary "$binary" \
    --expected-binary-uid "$uid" --service-loaded "$service_loaded" --service-state "$state"
}

validate
cp "$state" "$work/state-good"

printf 'launchctl print: service could not find service\n' >"$state"
validate 0
printf 'launchctl print: could not find domain for service\n' >"$state"
if validate 0 >/dev/null 2>&1; then
  echo "postinstall policy accepted a missing GUI domain as an unloaded service" >&2
  exit 1
fi
cp "$work/state-good" "$state"
printf 'path = %s\n' "$work/foreign.plist" >"$state"
if validate >/dev/null 2>&1; then
  echo "postinstall policy accepted a mismatched loaded plist path" >&2
  exit 1
fi
cp "$work/state-good" "$state"

chmod 0644 "$config"
if validate >/dev/null 2>&1; then
  echo "postinstall policy accepted a non-private client config" >&2
  exit 1
fi
chmod 0600 "$config"

chmod 0777 "$binary"
if validate >/dev/null 2>&1; then
  echo "postinstall policy accepted a writable installed binary" >&2
  exit 1
fi
chmod 0755 "$binary"

mv "$plist" "$work/real.plist"
ln -s "$work/real.plist" "$plist"
if validate >/dev/null 2>&1; then
  echo "postinstall policy accepted a symlink plist" >&2
  exit 1
fi
rm "$plist"
mv "$work/real.plist" "$plist"

chmod 0666 "$plist"
if validate >/dev/null 2>&1; then
  echo "postinstall policy accepted a writable plist" >&2
  exit 1
fi

echo "test-postinstall-policy: PASS"
