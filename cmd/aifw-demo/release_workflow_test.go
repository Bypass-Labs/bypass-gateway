package main

import (
	"os"
	"strings"
	"testing"
)

func TestPublicReleaseWorkflowIsImmutableAndFailClosed(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(workflowBytes)

	for _, required := range []string{
		"Require release tag at current main head",
		`main_ref='refs/remotes/origin/main'`,
		`if [[ "$tag_sha" != "$main_sha" ]]`,
		"Require public release storage configuration",
		`"tag": "v" + sys.argv[1]`,
		`if [[ "$R2_ENABLED" != 'true' ]]`,
		"Public release publication requires R2_ENABLED=true",
		"Publish immutable release to Cloudflare R2",
		`aws_checked s3api list-objects-v2`,
		"endpoint and credential details are suppressed",
		`publish_immutable "$file" "${TAG}/${name}"`,
		"verify_immutable_object_set",
		"does not exactly match the release asset set",
		"R2 object checksum mismatch",
		"verify_release_assets",
		"validate_owned_draft",
		"refresh_owned_draft_metadata",
		"snapshot_release_assets subset",
		"verify_snapshotted_assets",
		"upload_missing_assets",
		`gh release download "$GITHUB_REF_NAME"`,
		`gh release upload "$GITHUB_REF_NAME" "release/$name"`,
		"Existing GitHub release asset checksum mismatch",
		"Existing GitHub draft was not created by this workflow for the exact tag and commit",
		`author.get("login") == "github-actions[bot]"`,
		"wcf-release-workflow:v1",
		"commit=${GITHUB_SHA}",
		"--draft",
		`--target "$GITHUB_SHA"`,
		`--notes "$ownership_marker"`,
		`gh release edit "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --draft=false`,
		"Publish verified latest release to Cloudflare R2",
		"version.json is the latest-prefix commit marker",
		"R2 latest object checksum mismatch",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("release workflow is missing immutable publication guard %q", required)
		}
	}
	if count := strings.Count(workflow, "refresh_owned_draft_metadata"); count < 4 {
		t.Fatalf("release workflow must refresh and validate draft metadata after creation and immediately before each publication; found %d references", count)
	}
	for _, forbidden := range []string{
		"--clobber",
		"gh release delete ",
		"gh release delete-asset",
		`release.get("targetCommitish") == expected_commit`,
	} {
		if strings.Contains(workflow, forbidden) {
			t.Fatalf("release workflow contains destructive GitHub release operation %q", forbidden)
		}
	}

	recoveryStart := strings.Index(workflow, `if gh release view "$GITHUB_REF_NAME"`)
	if recoveryStart < 0 {
		t.Fatal("release workflow is missing existing-release recovery branch")
	}
	recovery := workflow[recoveryStart:]
	identityCheck := strings.Index(recovery, "validate_owned_draft")
	existingAssetCheck := strings.Index(recovery, "verify_snapshotted_assets")
	missingUpload := strings.Index(recovery, "upload_missing_assets")
	if identityCheck < 0 || existingAssetCheck < identityCheck || missingUpload < existingAssetCheck {
		t.Fatal("release workflow must validate draft ownership and existing asset hashes before resumable upload")
	}

	immutable := strings.Index(workflow, "- name: Publish immutable release to Cloudflare R2")
	githubRelease := strings.Index(workflow, "- name: Create GitHub Release")
	latest := strings.Index(workflow, "- name: Publish verified latest release to Cloudflare R2")
	if immutable < 0 || githubRelease < 0 || latest < 0 || immutable > githubRelease || githubRelease > latest {
		t.Fatal("release workflow must verify immutable R2 and GitHub publication before advancing latest")
	}
}

func TestWindowsWiXBuildsTreatWarningsAsErrors(t *testing.T) {
	for _, build := range []struct {
		name string
		path string
	}{
		{name: "release workflow", path: "../../.github/workflows/release.yml"},
		{name: "local MSI build", path: "../../deployments/msi/build-msi.sh"},
	} {
		t.Run(build.name, func(t *testing.T) {
			data, err := os.ReadFile(build.path)
			if err != nil {
				t.Fatal(err)
			}
			for _, executable := range []string{"candle.exe", "light.exe"} {
				var invocations, strictInvocations int
				for _, line := range strings.Split(string(data), "\n") {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, executable+" ") {
						invocations++
						if strings.HasPrefix(line, executable+" -wx ") {
							strictInvocations++
						}
					}
				}
				if invocations != 1 || strictInvocations != invocations {
					t.Fatalf("%s invocations=%d strict invocations=%d, want exactly 1 invocation with -wx", executable, invocations, strictInvocations)
				}
			}
		})
	}
}
