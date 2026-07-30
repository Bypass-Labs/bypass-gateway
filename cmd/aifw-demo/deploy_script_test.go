package main

import (
	"os"
	"strings"
	"testing"
)

func TestDeployDemoPreflightGatesLivePromotion(t *testing.T) {
	data, err := os.ReadFile("../../scripts/deploy-demo.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)

	for _, required := range []string{
		`umask 077`,
		`--format=custom --serializable-deferrable`,
		`sudo -n -u postgres createdb --no-password --owner="$PGUSER" "$PREFLIGHT_CLONE_DB"`,
		`--exit-on-error --single-transaction`,
		`AIFW_DEMO_DATABASE_URL=%s\n`,
		`AIFW_DEMO_IGNORE_ENV_FILE=1`,
		`chmod 600 "$PREFLIGHT_ENV"`,
		`--property="EnvironmentFile=$PREFLIGHT_ENV"`,
		`--working-directory="$REPO_DIR"`,
		`-addr "$PREFLIGHT_ADDR" -configs "$BUILD_ROOT/configs/demo"`,
		`curl --fail --silent --max-time 2 --output /dev/null "$PREFLIGHT_HEALTH_URL"`,
		`systemctl --user stop "$PREFLIGHT_UNIT"`,
		`dropdb --if-exists --force --no-password "$PREFLIGHT_CLONE_DB"`,
		`DEPLOY_PREFLIGHT_ONLY`,
		`automatic rollback restores only the previous binary, not database migrations`,
		`if the candidate advanced the schema, the previous binary may refuse to start`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("deployment preflight is missing contract %q", required)
		}
	}

	buildCandidate := strings.Index(script, `-o "$CANDIDATE_BIN" ./cmd/aifw-demo`)
	preflight := strings.Index(script, "\nrun_candidate_preflight\n")
	preflightOnly := strings.Index(script, `if [ "${DEPLOY_PREFLIGHT_ONLY:-0}" = "1" ]`)
	createLiveBinDir := strings.Index(script, `mkdir -p "$BIN_DIR"`)
	promote := strings.Index(script, `cp -p "$CANDIDATE_BIN" "$CURRENT_BIN.new"`)
	if buildCandidate < 0 || preflight < buildCandidate || preflightOnly < preflight || createLiveBinDir < preflightOnly || promote < createLiveBinDir {
		t.Fatalf("candidate must build, pass preflight, and pass the preflight-only boundary before live filesystem changes: build=%d preflight=%d only=%d mkdir=%d promote=%d",
			buildCandidate, preflight, preflightOnly, createLiveBinDir, promote)
	}
	if strings.Contains(script[:preflightOnly], `systemctl --user restart "$SERVICE"`) ||
		strings.Contains(script[:preflightOnly], `mv -f "$CURRENT_BIN.new" "$CURRENT_BIN"`) {
		t.Fatal("preflight-only path can mutate the live service or binary")
	}

	for _, forbidden := range []string{
		`pg_dump "$production_url"`,
		`createdb --maintenance-db="$production_url"`,
		`dropdb --maintenance-db="$production_url"`,
		`set -x`,
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("deployment script can expose the production database URI through %q", forbidden)
		}
	}
}

func TestProductionDeploymentEnablesApprovedUnverifiedNativeSignup(t *testing.T) {
	data, err := os.ReadFile("../../scripts/deploy-demo.sh")
	if err != nil {
		t.Fatal(err)
	}
	const optIn = `AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP=1`
	if !strings.Contains(string(data), `/usr/bin/env `+optIn+` "$CANDIDATE_BIN"`) {
		t.Fatal("candidate preflight does not exercise the PM-approved optional-verification signup path")
	}

	unit, err := os.ReadFile("../../deployments/systemd/aifw-demo.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), `ExecStart=/usr/bin/env `+optIn+` /home/walter/walter/ai-firewall-deploy/bin/aifw-demo`) {
		t.Fatal("production service does not enable the PM-approved optional-verification signup path")
	}
}
