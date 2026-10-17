package main

import (
	"os"
	"os/exec"
	"path/filepath"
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
	const contentCapture = `AIFW_DEMO_CAPTURE_CONTENT=1`
	if !strings.Contains(string(data), `/usr/bin/env `+optIn+` `+contentCapture+` "$CANDIDATE_BIN"`) {
		t.Fatal("candidate preflight does not exercise the approved signup and content-capture runtime")
	}

	unit, err := os.ReadFile("../../deployments/systemd/aifw-demo.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), `ExecStart=/usr/bin/env `+optIn+` `+contentCapture+` /home/walter/walter/ai-firewall-deploy/bin/aifw-demo`) {
		t.Fatal("production service does not enable approved signup and content capture")
	}
}

func TestProductionSuperAdminEnvironmentMerge(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), ".env.demo")
	original := strings.Join([]string{
		"AIFW_DEMO_DATABASE_URL=postgres://existing",
		"AIFW_SUPER_ADMIN_EMAIL=old@example.test",
		"AIFW_SUPER_ADMIN_PASSWORD_BCRYPT=$2y$12$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"AIFW_SUPER_ADMIN_SESSION_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"AIFW_SUPER_ADMIN_ALLOW_INSECURE_LOOPBACK=1",
		"AIFW_SUPER_ADMIN_RECOVERY_DAYS=7",
		"UNCHANGED_SECRET=preserve-me",
		"",
	}, "\n")
	if err := os.WriteFile(envFile, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	passwordHash := "$2y$12$0jyydrqyUog8Xwr0ntnX8Oyhp3/xMYXuyAMGqBzwU9UQnkhH1Avte"
	sessionSecret := strings.Repeat("b", 64)
	command := exec.Command("python3", "../../scripts/configure-super-admin-env.py", envFile)
	command.Env = append(os.Environ(),
		"AIFW_DEPLOY_SUPER_ADMIN_EMAIL=CI-Super-Admin@WebCook.AI",
		"AIFW_DEPLOY_SUPER_ADMIN_PASSWORD_BCRYPT="+passwordHash,
		"AIFW_DEPLOY_SUPER_ADMIN_SESSION_SECRET="+sessionSecret,
		"AIFW_DEPLOY_SUPER_ADMIN_RECOVERY_DAYS=30",
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("configure super-admin env: %v\n%s", err, output)
	}
	if strings.Contains(string(output), passwordHash) || strings.Contains(string(output), sessionSecret) {
		t.Fatal("configuration helper logged a credential")
	}

	mergedBytes, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	merged := string(mergedBytes)
	for _, required := range []string{
		"AIFW_DEMO_DATABASE_URL=postgres://existing",
		"UNCHANGED_SECRET=preserve-me",
		"AIFW_SUPER_ADMIN_EMAIL=ci-super-admin@webcook.ai",
		"AIFW_SUPER_ADMIN_PASSWORD_BCRYPT=" + passwordHash,
		"AIFW_SUPER_ADMIN_SESSION_SECRET=" + sessionSecret,
		"AIFW_SUPER_ADMIN_RECOVERY_DAYS=30",
	} {
		if !strings.Contains(merged, required) {
			t.Errorf("merged environment is missing %q", required)
		}
	}
	for _, removed := range []string{
		"old@example.test",
		"AIFW_SUPER_ADMIN_ALLOW_INSECURE_LOOPBACK",
		"AIFW_SUPER_ADMIN_RECOVERY_DAYS=7",
	} {
		if strings.Contains(merged, removed) {
			t.Errorf("merged environment retained %q", removed)
		}
	}
	for _, key := range []string{
		"AIFW_SUPER_ADMIN_EMAIL=",
		"AIFW_SUPER_ADMIN_PASSWORD_BCRYPT=",
		"AIFW_SUPER_ADMIN_SESSION_SECRET=",
		"AIFW_SUPER_ADMIN_RECOVERY_DAYS=",
	} {
		if count := strings.Count(merged, key); count != 1 {
			t.Errorf("%s count=%d, want 1", key, count)
		}
	}
	if info, err := os.Stat(envFile); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("merged environment mode=%o, want 600", info.Mode().Perm())
	}
}

func TestProductionSuperAdminEnvironmentMergeFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		env  []string
		mode os.FileMode
	}{
		{
			name: "partial",
			env:  []string{"AIFW_DEPLOY_SUPER_ADMIN_EMAIL=ci-super-admin@webcook.ai"},
			mode: 0o600,
		},
		{
			name: "weak bcrypt",
			env: []string{
				"AIFW_DEPLOY_SUPER_ADMIN_EMAIL=ci-super-admin@webcook.ai",
				"AIFW_DEPLOY_SUPER_ADMIN_PASSWORD_BCRYPT=$2y$10$0jyydrqyUog8Xwr0ntnX8Oyhp3/xMYXuyAMGqBzwU9UQnkhH1Avte",
				"AIFW_DEPLOY_SUPER_ADMIN_SESSION_SECRET=" + strings.Repeat("b", 64),
			},
			mode: 0o600,
		},
		{
			name: "public env file",
			env: []string{
				"AIFW_DEPLOY_SUPER_ADMIN_EMAIL=ci-super-admin@webcook.ai",
				"AIFW_DEPLOY_SUPER_ADMIN_PASSWORD_BCRYPT=$2y$12$0jyydrqyUog8Xwr0ntnX8Oyhp3/xMYXuyAMGqBzwU9UQnkhH1Avte",
				"AIFW_DEPLOY_SUPER_ADMIN_SESSION_SECRET=" + strings.Repeat("b", 64),
			},
			mode: 0o644,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			envFile := filepath.Join(t.TempDir(), ".env.demo")
			const original = "UNCHANGED_SECRET=preserve-me\n"
			if err := os.WriteFile(envFile, []byte(original), test.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(envFile, test.mode); err != nil {
				t.Fatal(err)
			}
			command := exec.Command("python3", "../../scripts/configure-super-admin-env.py", envFile)
			command.Env = append(os.Environ(), test.env...)
			if output, err := command.CombinedOutput(); err == nil {
				t.Fatalf("invalid configuration succeeded: %s", output)
			}
			if contents, err := os.ReadFile(envFile); err != nil {
				t.Fatal(err)
			} else if string(contents) != original {
				t.Fatal("failed configuration modified the destination")
			}
		})
	}
}

func TestProductionSuperAdminEnvironmentMergePreservesFileWhenSecretsAreAbsent(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), ".env.demo")
	const original = "UNCHANGED_SECRET=preserve-me\n"
	if err := os.WriteFile(envFile, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("python3", "../../scripts/configure-super-admin-env.py", envFile)
	command.Env = filteredEnvironment("AIFW_DEPLOY_SUPER_ADMIN_")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("absent configuration failed: %v\n%s", err, output)
	}
	if contents, err := os.ReadFile(envFile); err != nil {
		t.Fatal(err)
	} else if string(contents) != original {
		t.Fatal("absent configuration modified the destination")
	}
}

func TestProductionSuperAdminEnvironmentRequiredModeFailsBeforeMutation(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), ".env.demo")
	const original = "UNCHANGED_SECRET=preserve-me\n"
	if err := os.WriteFile(envFile, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--check-required"},
		{"--require", envFile},
	} {
		command := exec.Command("python3", append([]string{"../../scripts/configure-super-admin-env.py"}, args...)...)
		command.Env = filteredEnvironment("AIFW_DEPLOY_SUPER_ADMIN_")
		if output, err := command.CombinedOutput(); err == nil {
			t.Fatalf("%v accepted absent production credentials: %s", args, output)
		}
		if contents, err := os.ReadFile(envFile); err != nil {
			t.Fatal(err)
		} else if string(contents) != original {
			t.Fatalf("%v modified the destination before validation", args)
		}
	}
}

func filteredEnvironment(prefix string) []string {
	var filtered []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, prefix) {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

func TestProductionSuperAdminSmokeWorkflowIsReadOnlyAndFixedOrigin(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/super-admin-production-smoke.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(workflowBytes)
	for _, required := range []string{
		"workflow_run:",
		"workflows: [Deploy demo]",
		"branches: [main]",
		"github.event.workflow_run.head_branch == 'main'",
		"DEPLOYED_SHA: ${{ github.event.workflow_run.head_sha }}",
		"ref: ${{ steps.target.outputs.sha }}",
		"fetch-depth: 0",
		`git merge-base --is-ancestor "$DEPLOYED_SHA" refs/remotes/origin/main`,
		"base_url: https://gateway.bypasslabs.ai",
		"base_url: https://gateway.webcook.app",
		"SUPER_ADMIN_BASE_URL: ${{ matrix.base_url }}",
		"fail-fast: false",
		"SUPER_ADMIN_EMAIL: ${{ secrets.PROD_SUPER_ADMIN_EMAIL }}",
		"SUPER_ADMIN_PASSWORD: ${{ secrets.PROD_SUPER_ADMIN_PASSWORD }}",
		"persist-credentials: false",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("production smoke workflow is missing %q", required)
		}
	}
	verifyStep := strings.Index(workflow, "- name: Verify authenticated production access")
	firstEmailSecret := strings.Index(workflow, "SUPER_ADMIN_EMAIL: ${{ secrets.PROD_SUPER_ADMIN_EMAIL }}")
	firstPasswordSecret := strings.Index(workflow, "SUPER_ADMIN_PASSWORD: ${{ secrets.PROD_SUPER_ADMIN_PASSWORD }}")
	if verifyStep < 0 || firstEmailSecret < verifyStep || firstPasswordSecret < verifyStep {
		t.Fatal("plaintext smoke credentials must be scoped only to the verification step")
	}
	for _, forbidden := range []string{"workflow_dispatch:", "pull_request:", "tenants/", "schedule-delete", "restore", "purge"} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("production smoke workflow contains forbidden capability %q", forbidden)
		}
	}

	scriptBytes, err := os.ReadFile("../../scripts/qa/super-admin-production-smoke.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(scriptBytes)
	for _, required := range []string{
		`https://gateway.bypasslabs.ai|https://gateway.webcook.app)`,
		`readonly expected_base_url="$SUPER_ADMIN_BASE_URL"`,
		`set +x`,
		`--max-redirs 0`,
		`/api/super-admin/login`,
		`/api/super-admin/session`,
		`/api/super-admin/overview`,
		`/api/super-admin/logout`,
		`if [ "$revoked_status" != "401" ]`,
		`SUPER_ADMIN_EMAIL="${SUPER_ADMIN_EMAIL,,}"`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("production smoke script is missing %q", required)
		}
	}
	for _, forbidden := range []string{"tenants/", "schedule-delete", "restore", "purge", "set -x"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("production smoke script contains forbidden capability %q", forbidden)
		}
	}
}

func TestProductionDeployRequiresSuperAdminSecretsBeforeLiveEnvironmentMutation(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/deploy.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(workflowBytes)
	validate := strings.Index(workflow, "- name: Validate production super-admin secrets")
	writeEnvironment := strings.Index(workflow, "- name: Write .env.demo from secret")
	configure := strings.Index(workflow, "- name: Configure production super-admin")
	restart := strings.Index(workflow, "- name: Build and restart demo")
	if validate < 0 || writeEnvironment < validate || configure < writeEnvironment || restart < configure {
		t.Fatalf("production credential validation must precede env mutation and restart: validate=%d write=%d configure=%d restart=%d",
			validate, writeEnvironment, configure, restart)
	}
	if !strings.Contains(workflow[validate:writeEnvironment], "configure-super-admin-env.py --check-required") {
		t.Fatal("production deploy does not validate the complete runtime credential trio before env mutation")
	}
	if !strings.Contains(workflow[configure:restart], "configure-super-admin-env.py --require") {
		t.Fatal("production deploy does not require the credential trio while merging the runtime env")
	}
	if strings.Contains(workflow[validate:writeEnvironment], "needs.test_gate.outputs.target_branch == 'develop'") ||
		strings.Contains(workflow[configure:restart], "needs.test_gate.outputs.target_branch == 'develop'") {
		t.Fatal("production super-admin secret validation and merge must run for main deployments")
	}
}

func TestProductionSuperAdminSmokeRejectsUnapprovedOriginsBeforeCredentials(t *testing.T) {
	for _, target := range []string{
		"https://gateway.bypasslabs.ai", "https://gateway.webcook.app",
		"", "http://gateway.bypasslabs.ai", "https://gateway.bypasslabs.ai/",
		"https://gateway.bypasslabs.ai:443", "https://gateway.bypasslabs.ai.evil.example",
		"https://gateway.bypasslabs.ai@evil.example", "https://evil.example@gateway.bypasslabs.ai",
		"https://gateway.bypasslabs.ai?redirect=https://evil.example", "https://gateway.webcook.app.evil.example",
		"https://GATEWAY.BYPASSLABS.AI", "https://gateway.bypasslabs.ai#fragment",
	} {
		t.Run(target, func(t *testing.T) {
			command := exec.Command("bash", "../../scripts/qa/super-admin-production-smoke.sh")
			command.Env = append(filteredEnvironment("SUPER_ADMIN_"), "SUPER_ADMIN_BASE_URL="+target)
			output, err := command.CombinedOutput()
			if err == nil {
				t.Fatal("smoke accepted missing credentials")
			}
			approved := target == "https://gateway.bypasslabs.ai" || target == "https://gateway.webcook.app"
			if approved {
				if !strings.Contains(string(output), "credentials are not configured") {
					t.Fatalf("approved origin did not reach credential validation: %s", output)
				}
			} else if !strings.Contains(string(output), "production smoke target must be exactly") {
				t.Fatalf("unapproved origin was not rejected before credential handling: %s", output)
			}
		})
	}
}
