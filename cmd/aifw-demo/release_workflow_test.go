package main

import (
	"os"
	"strings"
	"testing"
)

func releaseWorkflowContractText(t *testing.T, releaseWorkflow []byte) string {
	t.Helper()
	privilegedWorkflow, err := os.ReadFile("../../.github/workflows/macos-release-privileged.yml")
	if err != nil {
		t.Fatal(err)
	}
	// The tag workflow is the caller; protected-main macOS compute is defined
	// in the selected reusable workflow. Present that selected job at the
	// caller's position while retaining the caller contract in the same
	// bounded section, so order- and count-sensitive checks inspect both
	// layers without accidentally including unrelated jobs.
	releaseText := string(releaseWorkflow)
	privilegedText := string(privilegedWorkflow)
	callerStart := strings.Index(releaseText, "\n  build-macos:\n")
	callerEnd := strings.Index(releaseText, "\n  build-linux:\n")
	privilegedStart := strings.Index(privilegedText, "\n  build-macos:\n")
	if callerStart < 0 || callerEnd <= callerStart || privilegedStart < 0 {
		t.Fatal("release workflow is missing the reusable macOS build boundary")
	}
	return releaseText[:callerStart] +
		privilegedText[privilegedStart:] +
		"\n  # Reusable workflow caller contract follows.\n" +
		releaseText[callerStart:callerEnd] +
		releaseText[callerEnd:]
}

func TestPublicReleaseWorkflowIsImmutableAndFailClosed(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)

	for _, required := range []string{
		"Tagged candidates are immutable pre-merge artifacts",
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
		"verify_remote_object_metadata",
		`aws_checked s3api head-object`,
		"verify-r2-object-metadata.py",
		"--expected-content-type",
		"--expected-length",
		"verify_release_assets",
		"validate_owned_draft",
		"refresh_owned_draft_metadata",
		"snapshot_release_assets subset",
		"verify_snapshotted_assets",
		"upload_missing_assets",
		`gh release download "$RELEASE_TAG"`,
		`gh release upload "$RELEASE_TAG" "release/$name"`,
		"Existing GitHub release asset checksum mismatch",
		"Existing GitHub draft was not created by this workflow for the exact tag and commit",
		`author.get("login") == "github-actions[bot]"`,
		"wcf-release-workflow:v1",
		"commit=${CANDIDATE_SHA}",
		"candidate_run=${CANDIDATE_RUN_ID}",
		"Revalidate authorities and publish verified GitHub release",
		"Candidate stopped being current main immediately before GitHub publication",
		`RELEASE_ALREADY_PUBLIC: ${{ steps.github_release_draft.outputs.already_public }}`,
		`published_by_this_run=true`,
		`gh release edit "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --draft=true`,
		"Authority drift was detected immediately after GitHub publication",
		"--draft",
		`--target "$CANDIDATE_SHA"`,
		`release_notes="$ownership_marker"`,
		`--notes "$release_notes"`,
		"publication-qualification.json",
		`"candidate_run_id": candidate_run_id`,
		`"candidate_run_attempt": candidate_run_attempt`,
		`gh release edit "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --draft=false`,
		"Publish verified latest release to Cloudflare R2",
		"version.json is the latest-prefix commit marker",
		"R2 latest object checksum mismatch",
		"workflow_dispatch:",
		"candidate_run_id:",
		"qualify-macos-release:",
		"environment: macos-production-qualification",
		"Download immutable candidate-run artifacts",
		"run-id: ${{ inputs.candidate_run_id }}",
		`"event": "push"`,
		`"conclusion": "success"`,
		"it never",
		"rebuilds or publishes directly from a tag-push candidate job",
		"release-publication",
		"--if-none-match '*'",
		`marker_condition=(--if-match "$previous_etag")`,
		"snapshot_authorities pre-cas",
		"validate_authorities pre-cas",
		"snapshot_authorities post-cas",
		"validate_authorities post-cas",
		"snapshot_authorities idempotent-final",
		"validate_authorities idempotent-final",
		"Authority drift was detected while verifying an idempotent latest publication",
		"R2 marker requires operator reconciliation",
		"./deployments/macos/test-install-latest-resolution.sh",
		"Installed AWS CLI lacks conditional PutObject support",
		"version.json as the CAS commit marker",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("release workflow is missing immutable publication guard %q", required)
		}
	}
	if count := strings.Count(workflow, "verify_remote_object_metadata()"); count != 2 {
		t.Fatalf("immutable and latest publication must each define remote metadata verification; found %d definitions", count)
	}
	if count := strings.Count(workflow, `verify_remote_object_metadata "$file" "$key"`); count != 2 {
		t.Fatalf("new immutable/latest objects must be metadata-verified; found %d direct verifications", count)
	}
	if count := strings.Count(workflow, `verify_remote_object_metadata "$verify_file" "$verify_key"`); count != 1 {
		t.Fatalf("idempotent latest publication must verify remote metadata; found %d verifications", count)
	}
	if count := strings.Count(workflow, "refresh_owned_draft_metadata"); count < 4 {
		t.Fatalf("release workflow must refresh and validate draft metadata after creation and immediately before each publication; found %d references", count)
	}
	for _, forbidden := range []string{
		"--clobber",
		"gh release delete ",
		"gh release delete-asset",
		`release.get("targetCommitish") == expected_commit`,
		"object_exists()",
		"[!WARNING]",
		"macOS is an alpha artifact",
		"not Apple-notarized",
	} {
		if strings.Contains(workflow, forbidden) {
			t.Fatalf("release workflow contains destructive GitHub release operation %q", forbidden)
		}
	}

	recoveryStart := strings.Index(workflow, `if gh release view "$RELEASE_TAG"`)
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
	prePublication := strings.Index(workflow, "- name: Revalidate current main and all authorities immediately before publication")
	githubRelease := strings.Index(workflow, "- name: Create GitHub Release")
	publicize := strings.Index(workflow, "- name: Revalidate authorities and publish verified GitHub release")
	latest := strings.Index(workflow, "- name: Publish verified latest release to Cloudflare R2")
	if prePublication < 0 || immutable < 0 || githubRelease < 0 || publicize < 0 || latest < 0 ||
		prePublication > immutable || immutable > githubRelease || githubRelease > publicize || publicize > latest {
		t.Fatal("release workflow must verify immutable R2 and GitHub publication before advancing latest")
	}
	prePublicationWindow := workflow[prePublication:immutable]
	for _, required := range []string{
		`/git/ref/tags/${RELEASE_TAG}`,
		`/git/tags/${tag_sha}`,
		"Remote release tag stopped naming the candidate before immutable publication",
	} {
		if !strings.Contains(prePublicationWindow, required) {
			t.Errorf("pre-publication authority gate is missing live remote-tag guard %q", required)
		}
	}
	if strings.Contains(workflow[githubRelease:publicize], "--draft=false") {
		t.Fatal("GitHub release preparation must retain a recoverable draft until fresh authority validation")
	}
}

func TestWindowsReleaseUsesReviewedReusableWorkflow(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(workflowBytes)
	jobStart := strings.Index(workflow, "\n  build-windows:\n")
	nextJob := strings.Index(workflow, "\n  authorize-macos-runner:\n")
	if jobStart < 0 || nextJob <= jobStart {
		t.Fatal("release workflow is missing its bounded Windows caller job")
	}
	job := workflow[jobStart:nextJob]
	for _, required := range []string{
		"if: github.event_name == 'push'",
		"needs: test",
		"uses: Bypass-Labs/bypass-gateway/.github/workflows/windows-release.yml@main",
		"secrets: inherit",
	} {
		if !strings.Contains(job, required) {
			t.Errorf("Windows caller job is missing %q", required)
		}
	}
	if strings.Contains(job, "runs-on:") || strings.Contains(job, "steps:") {
		t.Fatal("Windows caller job must delegate execution to the reviewed reusable workflow")
	}
}

func TestTaggedMacOSCandidateCanBeQualifiedBeforeExactMainPromotion(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)

	testJob := strings.Index(workflow, "\n  test:\n")
	buildWindows := strings.Index(workflow, "\n  build-windows:\n")
	if testJob < 0 || buildWindows <= testJob {
		t.Fatal("release workflow has no bounded tagged-candidate test phase")
	}
	candidateTestPhase := workflow[testJob:buildWindows]
	for _, forbidden := range []string{
		"Require release tag at current main head",
		`main_ref='refs/remotes/origin/main'`,
		`if [[ "$tag_sha" != "$main_sha" ]]`,
	} {
		if strings.Contains(candidateTestPhase, forbidden) {
			t.Fatalf("pre-merge candidate build is incorrectly gated on current main by %q", forbidden)
		}
	}
	for _, required := range []string{
		"candidate source is not the current main commit",
		"Qualified candidate is no longer the current main commit",
		"Candidate stopped being current main immediately before GitHub publication",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("post-qualification promotion/publication is missing exact-main guard %q", required)
		}
	}
}

func TestPublicReleaseRevalidatesImmediatelyAroundMutableTransitions(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	publicize := strings.Index(workflow, "- name: Revalidate authorities and publish verified GitHub release")
	latest := strings.Index(workflow, "- name: Publish verified latest release to Cloudflare R2")
	if publicize < 0 || latest < 0 || publicize >= latest {
		t.Fatal("release workflow is missing the guarded GitHub-to-R2 publication sequence")
	}
	githubWindow := workflow[publicize:latest]
	for _, required := range []string{
		"snapshot_authorities pre-public",
		"validate_authorities pre-public",
		"resolve_remote_tag_commit",
		`/git/ref/tags/${RELEASE_TAG}`,
		`/git/tags/${tag_sha}`,
		"Remote release tag stopped naming the qualified candidate before GitHub publication",
		`--json tagName,name,isDraft,isPrerelease,author,body,assets`,
		"validate_release_assets",
		`asset.get("digest")`,
		"GitHub release asset set or digest differs from the candidate",
		"validate_source_at_transition",
		`gh release edit "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --draft=false`,
		"snapshot_authorities post-public",
		"validate_authorities post-public",
		"withdraw_owned_public_release",
	} {
		if !strings.Contains(githubWindow, required) {
			t.Errorf("GitHub public transition is missing guard %q", required)
		}
	}
	prePublic := strings.Index(githubWindow, "validate_authorities pre-public")
	draftBranch := strings.Index(githubWindow, `validate_release_identity true`)
	draftAssets, transitionSource, makePublic := -1, -1, -1
	if draftBranch >= 0 {
		draftWindow := githubWindow[draftBranch:]
		if offset := strings.Index(draftWindow, "\n            validate_release_assets\n"); offset >= 0 {
			draftAssets = draftBranch + offset
		}
		if offset := strings.Index(draftWindow, "\n            validate_source_at_transition\n"); offset >= 0 {
			transitionSource = draftBranch + offset
		}
		if offset := strings.Index(draftWindow, "--draft=false"); offset >= 0 {
			makePublic = draftBranch + offset
		}
	}
	postPublic := strings.Index(githubWindow, "validate_authorities post-public")
	if prePublic < 0 || draftBranch <= prePublic || draftAssets <= draftBranch ||
		transitionSource <= draftAssets || makePublic <= transitionSource || postPublic <= makePublic {
		t.Fatal("GitHub release must be authority-checked immediately before and after becoming public")
	}

	latestWindow := workflow[latest:]
	for _, required := range []string{
		"resolve_remote_tag_commit",
		`/git/ref/tags/${RELEASE_TAG}`,
		`/git/tags/${tag_sha}`,
		"Remote release tag stopped naming the qualified candidate before latest publication",
		"validate_source_at_cas",
		"Candidate source authority drifted immediately before the latest CAS",
	} {
		if !strings.Contains(latestWindow, required) {
			t.Errorf("latest publication is missing live remote-tag guard %q", required)
		}
	}
	checksums := strings.Index(latestWindow, "publish_latest release/checksums.txt latest/checksums.txt")
	preCAS := strings.Index(latestWindow, "validate_authorities pre-cas")
	sourceCAS := strings.Index(latestWindow, "\n          if ! validate_source_at_cas; then")
	markerCAS := -1
	if preCAS >= 0 {
		if offset := strings.Index(latestWindow[preCAS:], "--key latest/version.json"); offset >= 0 {
			markerCAS = preCAS + offset
		}
	}
	postCAS := strings.Index(latestWindow, "validate_authorities post-cas")
	if checksums < 0 || preCAS <= checksums || sourceCAS <= preCAS ||
		markerCAS <= sourceCAS || postCAS <= markerCAS {
		t.Fatal("latest marker CAS must be authority-checked after final staging and checked again after commit")
	}

	verifyIdempotent := strings.Index(latestWindow, "if ! verify_all_latest")
	idempotentFinal := strings.Index(latestWindow, "validate_authorities idempotent-final")
	idempotentExit := strings.Index(latestWindow, "Verified byte-identical idempotent latest publication")
	if verifyIdempotent < 0 || idempotentFinal <= verifyIdempotent || idempotentExit <= idempotentFinal {
		t.Fatal("idempotent latest verification must finish with a fresh authority/main check before exiting")
	}

	for _, driftGuard := range []string{
		"Final authority validation failed before the GitHub release became public",
		"Authority drift was detected immediately after GitHub publication",
		"Authority drift was detected while verifying an idempotent latest publication",
		"Authority drift was detected immediately before the latest CAS",
		"Authority drift was detected immediately after the latest CAS",
	} {
		if !strings.Contains(workflow, driftGuard) {
			t.Errorf("release workflow is missing drift behavior %q", driftGuard)
		}
	}
	for _, containmentGuard := range []string{
		`[[ "$PUBLISHED_BY_THIS_RUN" == 'true' ]] || return 0`,
		"validate_owned_public_release",
		`release.get("isDraft") is False`,
		`author.get("login") == "github-actions[bot]"`,
		`ownership_marker in (release.get("body") or "")`,
		`gh release edit "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --draft=true`,
	} {
		if !strings.Contains(latestWindow, containmentGuard) {
			t.Errorf("latest drift withdrawal is missing safety guard %q", containmentGuard)
		}
	}
}

func TestWindowsWiXBuildsTreatWarningsAsErrors(t *testing.T) {
	for _, build := range []struct {
		name string
		path string
	}{
		{name: "Windows release workflow", path: "../../.github/workflows/windows-release.yml"},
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

func TestTaggedCandidatesRequireAzureSigningConfiguration(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/windows-release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(workflowBytes)
	gateStart := strings.Index(workflow, "- name: Require Azure release credentials for tags")
	signStart := strings.Index(workflow, "- name: Sign executable with Azure Trusted Signing")
	if gateStart < 0 || signStart < 0 || gateStart >= signStart {
		t.Fatal("tagged candidates must validate Azure signing configuration before signing")
	}
	gate := workflow[gateStart:signStart]
	for _, required := range []string{
		"if: startsWith(github.ref, 'refs/tags/v')",
		"Tagged candidates require AZURE_SIGNING_ENABLED=true",
		"SIGNING_ENDPOINT",
		"SIGNING_ACCOUNT",
		"SIGNING_PROFILE",
		"AZURE_TENANT_ID",
		"AZURE_CLIENT_ID",
		"AZURE_CLIENT_SECRET",
	} {
		if !strings.Contains(gate, required) {
			t.Errorf("tagged-candidate Azure signing gate is missing %q", required)
		}
	}
}

func TestTaggedMacOSProvenanceIsBoundBeforeEvidenceRetention(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	bind := strings.Index(workflow, "- name: Bind tagged candidate provenance before retention")
	retainEvidence := strings.Index(workflow, "- name: Retain native macOS qualification evidence")
	retainStage := strings.Index(workflow, "- name: Retain tagged immutable macOS candidate")
	retainCandidate := strings.Index(workflow, "- name: Retain canonical macOS candidate after QA")
	if bind < 0 || retainEvidence < 0 || retainCandidate < 0 ||
		bind >= retainStage || retainStage >= retainEvidence || retainEvidence >= retainCandidate {
		t.Fatal("tagged macOS provenance must be bound before retaining evidence and candidate artifacts")
	}
	evidenceStep := workflow[retainEvidence : strings.Index(workflow[retainEvidence:], "- name: Scrub persistent macOS QA runner state")+retainEvidence]
	if !strings.Contains(evidenceStep, "if: always()") ||
		!strings.Contains(evidenceStep, "if-no-files-found: warn") {
		t.Fatal("macOS evidence retention must preserve an earlier qualification failure when no evidence was produced")
	}
}

func TestAdhocMacOSPublicationSummaryRetainsOptionalFailureTruthfully(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	summary := strings.Index(workflow, "- name: Record tagged ad-hoc publication qualification summary")
	retainEvidence := strings.Index(workflow, "- name: Retain native macOS qualification evidence")
	retainCandidate := strings.Index(workflow, "- name: Retain canonical macOS candidate after QA")
	flatten := strings.Index(workflow, "artifacts/macos-native-qualification-evidence/publication-qualification.json")
	revalidate := strings.Index(workflow, "- name: Revalidate exact ad-hoc macOS alpha artifact and evidence")
	manifest := strings.Index(workflow, "- name: Write version manifest")
	if summary < 0 || retainEvidence < 0 || retainCandidate < 0 || flatten < 0 || revalidate < 0 || manifest < 0 ||
		summary >= retainEvidence || retainEvidence >= retainCandidate || flatten >= revalidate || revalidate >= manifest {
		t.Fatal("ad-hoc macOS publication summary is not retained, copied, revalidated, and published in the required order")
	}
	for _, required := range []string{
		"publication-qualification.json",
		"native_alpha_smoke_failed",
		"native_alpha_smoke_passed",
		`cmp "$publication_summary" "$qualification"`,
		"Published alpha package claims native qualification without retained evidence.",
		"failed publication summary must not claim a native attestation",
		`"native_validation": native_validation_state`,
		`"candidate_run_id": candidate_run_id`,
		`"candidate_run_attempt": candidate_run_attempt`,
		`if: ${{ always() && startsWith(github.ref, 'refs/tags/v') }}`,
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("ad-hoc macOS publication summary is missing %q", required)
		}
	}
}

func TestMacOSNativeQualificationBindsPublishedChromeExtension(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	for _, required := range []string{
		"Download exact extension handoff",
		`--extension-zip "$extension_zip"`,
		`--expected-extension-version "$extension_version"`,
		`qualification_data.get("extension_zip_sha256") != extension_sha256`,
		`native_data.get("extension_zip_sha256") != extension_sha256`,
		`artifacts[extension.name]["native_validation"] = "passed"`,
		`"sha256": extension_sha256`,
		"published extension bytes differ from the native qualification",
		"extension artifact is not bound to passed macOS alpha qualification",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("macOS extension qualification is missing %q", required)
		}
	}
	for _, dependencyLayer := range []string{
		"needs: [test, build-extension]",
		"needs: [authorize-macos-runner]",
		"needs: [authorize-macos-runner, build-macos]",
		"artifact-ids: ${{ inputs.extension_artifact_id }}",
		"digest-mismatch: error",
	} {
		if !strings.Contains(workflow, dependencyLayer) {
			t.Errorf("macOS extension qualification is missing dependency layer %q", dependencyLayer)
		}
	}
	if !strings.Contains(workflow, `"wcf-sensor-chrome.zip": {`) ||
		!strings.Contains(workflow, `"native_validation": "not_run"`) {
		t.Fatal("release manifest does not default the extension to unqualified")
	}
}

func TestMacOSReleaseRevalidatesImportedEvidenceWithSourceAnchoredPins(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	for _, required := range []string{
		"MACOS_PRODUCTION_EVIDENCE_MANIFEST_B64",
		"MACOS_PRODUCTION_EVIDENCE_CASES_GZIP_B64",
		"MACOS_PRODUCTION_DESKTOP_IMPORT_B64",
		"MACOS_PRODUCTION_EXTENSION_IMPORT_B64",
		"MACOS_PRODUCTION_WATCHDOG_SUMMARY_B64",
		"MACOS_PRIOR_UPGRADE_EVIDENCE_MANIFEST_B64",
		"MACOS_PRIOR_UPGRADE_EVIDENCE_LIFECYCLE_B64",
		"MACOS_LAB_MATRIX_ATTESTATION_B64",
		"MACOS_LAB_MATRIX_ATTESTATION_SIG_B64",
		"MACOS_LAB_MATRIX_QA_PUBLIC_KEY_B64",
		"MACOS_LAB_MATRIX_EVIDENCE_MANIFEST_B64",
		"MACOS_LAB_MATRIX_EVIDENCE_CASES_GZIP_B64",
		"decode_gzip_bounded",
		"decode_bounded",
		`"$evidence_dir/production-evidence/cases.json" 262144`,
		`"$evidence_dir/production-evidence/desktop-activity-import.json" 16384`,
		`"$evidence_dir/production-evidence/macos-production-extension-import-receipt.json" 32768`,
		`"$evidence_dir/production-evidence/routing-watchdog-summary.json" 16384`,
		"Download immutable Chrome extension candidate",
		"path: candidate/extension",
		`--extension-zip "$extension_zip"`,
		`--extension-zip release/wcf-sensor-chrome.zip`,
		`--expected-extension-version "$extension_version"`,
		`--production-evidence-dir "$EVIDENCE_DIR/production-evidence"`,
		`--prior-upgrade-evidence-dir "$EVIDENCE_DIR/prior-upgrade-evidence"`,
		`--production-evidence-dir "$evidence/production-evidence"`,
		`--prior-upgrade-evidence-dir "$evidence/prior-upgrade-evidence"`,
		`--lab-matrix-evidence-dir "$EVIDENCE_DIR/lab-matrix-evidence"`,
		`--lab-matrix-evidence-dir "$evidence/lab-matrix-evidence"`,
		`--authority-pins "$PWD/deployments/macos/qa-authority-pins.json"`,
		`--support-matrix "$PWD/deployments/macos/macos-support-matrix.json"`,
		`cmp deployments/macos/qa-authority-pins.json`,
		`cmp deployments/macos/macos-support-matrix.json`,
		`find "$EVIDENCE_DIR" -type f -exec chmod 0644 {} +`,
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("macOS release evidence gate is missing %q", required)
		}
	}
	if count := strings.Count(workflow, "--authority-pins"); count != 2 {
		t.Fatalf("macOS qualification must use source-anchored pins in both validations; found %d", count)
	}
	if count := strings.Count(workflow, "--support-matrix"); count != 2 {
		t.Fatalf("macOS qualification must use the reviewed support matrix twice; found %d", count)
	}
	if count := strings.Count(workflow, "--expected-extension-version"); count != 5 {
		t.Fatalf("native smoke, native validator, signed release validations, and alpha publication revalidation must bind the source extension version; found %d", count)
	}
	for _, forbidden := range []string{
		"MACOS_PRODUCTION_QA_PUBLIC_KEY_SHA256",
		"MACOS_UPGRADE_QA_PUBLIC_KEY_SHA256",
		"MACOS_LAB_MATRIX_QA_PUBLIC_KEY_SHA256",
		"--production-public-key-sha256",
		"--prior-upgrade-public-key-sha256",
		"--lab-matrix-public-key-sha256",
	} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("macOS release workflow accepts mutable key-pin input %q", forbidden)
		}
	}
}

func TestReleaseAuthoritiesAreMonotonicDeterministicAndCurrent(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	for _, required := range []string{
		"Validate candidate against all release authorities",
		"Revalidate candidate release authorities before protected QA",
		"Revalidate current main and all authorities immediately before publication",
		"deployments/macos/validate-release-authorities.py",
		`candidate_sha != current_main`,
		"Candidate stopped being current main before publication",
		"--phase candidate",
		"--phase publication",
		"--candidate-manifest release/version.json",
		"--release-dir release",
		`"${r2_args[@]}"`,
		"candidate_release_date",
		`"published": stable_date`,
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("release workflow is missing authority/determinism guard %q", required)
		}
	}
	if count := strings.Count(workflow, "deployments/macos/validate-release-authorities.py"); count < 4 {
		t.Fatalf("release authorities must be checked at candidate, protected QA, pre-publication, and latest commit phases; found %d", count)
	}
	for _, forbidden := range []string{
		"datetime.date.today()",
		"datetime.datetime.now(",
		"git tag --merged HEAD",
	} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("release workflow contains nondeterministic or incomplete authority logic %q", forbidden)
		}
	}
}

func TestFirstPackagedMacOSReleaseUsesExactReviewedBootstrap(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	for _, required := range []string{
		"Reverify one-time v1.0.223 raw-binary upgrade bootstrap",
		"steps.candidate.outputs.candidate_version == '1.0.224'",
		"deployments/macos/prior-release-bootstrap.json",
		"deployments/macos/validate-prior-release-bootstrap.py",
		"drawrowfly/walter/releases/tags/v1.0.223",
		"gh release download v1.0.223",
		"wcf-client-macos-universal",
		"lipo -archs",
		"wcf-client 1.0.223",
		"codesign --verify --strict",
		"spctl --assess --type execute",
		"--prior-release-bootstrap",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("first packaged macOS release is missing bootstrap guard %q", required)
		}
	}
	if count := strings.Count(workflow, "--prior-release-bootstrap"); count != 2 {
		t.Fatalf("bootstrap config must bind both aggregate validations; found %d", count)
	}
}

func TestMacOSPackageVersionDoesNotUseCommitCount(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	start := strings.Index(workflow, "  build-macos:")
	end := strings.Index(workflow, "  build-linux:")
	if start < 0 || end <= start {
		t.Fatal("release workflow is missing bounded build-macos job")
	}
	macOSJob := workflow[start:end]
	if !strings.Contains(macOSJob, `VER="$(./deployments/macos/derive-package-version.sh)"`) {
		t.Fatal("macOS build must derive its package version from strict merged semver tags")
	}
	for _, forbidden := range []string{"git rev-list --count", `VER="1.0.${BUILD_NUM}"`} {
		if strings.Contains(macOSJob, forbidden) {
			t.Errorf("macOS build contains downgrade-prone version fallback %q", forbidden)
		}
	}
}

func TestMacOSReleaseComputeIsPinnedToIsolatedSelfHostedRunner(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	buildStart := strings.Index(workflow, "  build-macos:")
	buildEnd := strings.Index(workflow, "  qualify-macos-candidate:")
	qualificationStart := strings.Index(workflow, "  qualify-macos-release:")
	qualificationEnd := strings.Index(workflow, "  release:")
	if buildStart < 0 || buildEnd <= buildStart || qualificationStart < 0 || qualificationEnd <= qualificationStart {
		t.Fatal("release workflow is missing bounded macOS release jobs")
	}
	for name, job := range map[string]string{
		"build-macos":             workflow[buildStart:buildEnd],
		"qualify-macos-release":   workflow[qualificationStart:qualificationEnd],
		"qualify-macos-candidate": workflow[buildEnd:strings.Index(workflow, "  build-linux:")],
	} {
		role := "webcook-macos-qa"
		if name == "build-macos" {
			role = "webcook-macos-release"
		}
		for _, required := range []string{
			"runs-on:\n      group: " + role,
			"labels: [self-hosted, macOS, ARM64, " + role + "]",
			"group: macos-release-host",
			"cancel-in-progress: false",
		} {
			if !strings.Contains(job, required) {
				t.Errorf("%s is missing self-hosted runner guard %q", name, required)
			}
		}
		if strings.Contains(job, "macos-latest") {
			t.Errorf("%s must never fall back to billable macos-latest", name)
		}
	}
}

func TestMacOSRunnerSmokeIsMainOnlyNonSecretAndFailClosed(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/macos-runner-smoke.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(workflowBytes)
	for _, required := range []string{
		"github.ref == 'refs/heads/main'",
		"runs-on:\n      group: webcook-macos-release",
		"labels: [self-hosted, macOS, ARM64, webcook-macos-release]",
		"group: macos-release-host",
		"./scripts/qa/macos-runner-preflight.sh build",
		"./scripts/qa/macos-runner-preflight.sh qualification",
		"permissions:\n  contents: read",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("macOS runner smoke is missing guard %q", required)
		}
	}
	for _, forbidden := range []string{"pull_request:", "macos-latest", "secrets."} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("macOS runner smoke contains forbidden contract %q", forbidden)
		}
	}
}

func TestMacOSDevelopCandidateBuildIsExactAndNonPublishing(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/macos-runner-smoke.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(workflowBytes)
	for _, required := range []string{
		"develop-release-candidate:",
		"inputs.mode == 'develop-release-candidate'",
		"SOURCE_SHA: ${{ inputs.develop_sha }}",
		"Requested source is not the current develop commit.",
		"ref: ${{ inputs.develop_sha }}",
		"persist-credentials: false",
		"go-version-file: go.mod\n          cache: false",
		"actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1",
		"node-version: '24'",
		`bash "$RUNNER_TEMP/macos-role-controls/macos-runner-preflight.sh" build`,
		"--adhoc",
		`"purpose": "non_publishing_develop_release_candidate_test"`,
		`"distribution": "internal_test_only"`,
		`"notarized": False`,
		"name: macos-develop-rc-artifacts",
		`bash "$RUNNER_TEMP/macos-role-controls/scrub-persistent-macos-runner.sh" build`,
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("macOS develop candidate workflow is missing guard %q", required)
		}
	}
	for _, forbidden := range []string{
		"contents: write",
		"gh release",
		"R2_",
		"APPLE_",
		"AZURE_",
	} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("macOS develop candidate workflow contains forbidden contract %q", forbidden)
		}
	}
}

func TestMacOSPackageLifecycleContractsRunInCI(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	start := strings.Index(workflow, "  build-macos:")
	end := strings.Index(workflow, "  build-linux:")
	if start < 0 || end <= start {
		t.Fatal("release workflow is missing bounded build-macos job")
	}
	macOSJob := workflow[start:end]
	for _, contract := range []string{
		"./deployments/macos/test-derive-package-version.sh",
		"./deployments/macos/test-postinstall-policy.sh",
		"./deployments/macos/test-app-launcher.sh",
		"./deployments/macos/test-postinstall-lifecycle.sh",
		"./deployments/macos/test-uninstall-retry.sh",
		"./deployments/macos/test-install-team-pinning.sh",
		"./deployments/macos/test-install-transaction.sh",
		"./deployments/macos/test-smoke-cleanup-recovery.sh",
		"./deployments/macos/test-smoke-pristine-refusal.sh",
		"python3 deployments/macos/test-smoke-safety-contract.py",
	} {
		if count := strings.Count(macOSJob, contract); count != 1 {
			t.Errorf("macOS package contract %q occurs %d times in build-macos job, want 1", contract, count)
		}
	}
}

func TestMacOSReleaseJobKeepsCheckoutFreeOfPythonBytecode(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	start := strings.Index(workflow, "  build-macos:")
	end := strings.Index(workflow, "  build-linux:")
	if start < 0 || end <= start {
		t.Fatal("release workflow is missing bounded build-macos job")
	}
	macOSJob := workflow[start:end]
	bytecodeGuard := strings.Index(macOSJob, "      PYTHONDONTWRITEBYTECODE: '1'")
	steps := strings.Index(macOSJob, "    steps:")
	if bytecodeGuard < 0 || steps < 0 || bytecodeGuard >= steps {
		t.Fatal("build-macos must disable Python bytecode before any step can contaminate exact-package source qualification")
	}
	if strings.Contains(macOSJob, "__pycache__") {
		t.Fatal("build-macos must prevent Python bytecode instead of deleting or exempting untracked source inputs")
	}
}

func TestMacOSRunnerVerifiesPreinstalledDependenciesBeforeClientTests(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	start := strings.Index(workflow, "  qualify-macos-candidate:")
	end := strings.Index(workflow, "  build-linux:")
	if start < 0 || end <= start {
		t.Fatal("release workflow is missing bounded qualify-macos-candidate job")
	}
	macOSJob := workflow[start:end]
	preflightStep := strings.Index(macOSJob, "      - name: Verify isolated macOS QA runner")
	clientTests := strings.Index(macOSJob, "      - name: Native macOS client tests")
	if preflightStep < 0 {
		t.Fatal("qualify-macos-candidate is missing its native runner preflight")
	}
	if clientTests < 0 {
		t.Fatal("qualify-macos-candidate is missing native macOS client tests")
	}
	if preflightStep >= clientTests {
		t.Fatal("qualify-macos-candidate must verify native test dependencies before client tests")
	}
	preflight := macOSJob[preflightStep:clientTests]
	if count := strings.Count(preflight, "./scripts/qa/macos-runner-preflight.sh qualification"); count != 1 {
		t.Errorf("macOS runner preflight occurs %d times, want 1", count)
	}
	if strings.Contains(macOSJob, "brew install") {
		t.Fatal("persistent macOS release jobs must not mutate Homebrew dependencies")
	}
}

func TestMacOSQualificationValidatorContractsUseHostAppropriateRunners(t *testing.T) {
	workflowBytes, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := releaseWorkflowContractText(t, workflowBytes)
	start := strings.Index(workflow, "      - name: Portable macOS qualification evidence validator tests")
	if start < 0 {
		t.Fatal("release workflow is missing the portable macOS validator test step")
	}
	endOffset := strings.Index(workflow[start+1:], "\n      - name:")
	if endOffset < 0 {
		t.Fatal("release workflow has an unbounded portable macOS validator test step")
	}
	portableStep := workflow[start : start+1+endOffset]
	portableContracts := []string{
		"deployments/macos/test_validate_qualification.py",
		"deployments/macos/test_validate_candidate_provenance.py",
		"deployments/macos/test_validate_alpha_candidate_provenance.py",
		"deployments/macos/test_validate_prior_release_bootstrap.py",
		"deployments/macos/test_validate_release_authorities.py",
		"deployments/macos/test_aggregate_qualification.py",
	}
	for _, contract := range portableContracts {
		if count := strings.Count(portableStep, contract); count != 1 {
			t.Errorf("portable macOS validator contract %q occurs %d times, want 1", contract, count)
		}
	}
	if count := strings.Count(portableStep, ".py"); count != len(portableContracts) {
		t.Errorf("portable macOS validator step runs %d Python modules, want exact reviewed set of %d", count, len(portableContracts))
	}

	macOSStart := strings.Index(workflow, "  build-macos:")
	macOSEnd := strings.Index(workflow, "  build-linux:")
	if macOSStart < 0 || macOSEnd <= macOSStart {
		t.Fatal("release workflow is missing bounded build-macos job")
	}
	macOSJob := workflow[macOSStart:macOSEnd]
	nativeStart := strings.Index(macOSJob, "      - name: Native macOS qualification harness tests")
	if nativeStart < 0 {
		t.Fatal("build-macos is missing the native macOS qualification harness test step")
	}
	nativeEndOffset := strings.Index(macOSJob[nativeStart+1:], "\n      - name:")
	if nativeEndOffset < 0 {
		t.Fatal("build-macos has an unbounded native macOS qualification harness test step")
	}
	nativeStep := macOSJob[nativeStart : nativeStart+1+nativeEndOffset]
	nativeContracts := []string{
		"scripts/qa/test_macos_install_owner_request.py",
		"scripts/qa/test_macos_production_extension_evidence.py",
		"scripts/qa/test_macos_chrome_extension_install.py",
		"scripts/qa/test_macos_dashboard_enrollment.py",
		"scripts/qa/test_macos_hosts_owned_block.py",
		"scripts/qa/test_macos_safari_webdriver.py",
		"scripts/qa/test_macos_managed_startup_evidence.py",
		"scripts/qa/test_macos_routing_watchdog.py",
	}
	for _, contract := range nativeContracts {
		if count := strings.Count(nativeStep, contract); count != 1 {
			t.Errorf("native macOS harness contract %q occurs %d times, want 1", contract, count)
		}
	}
	if count := strings.Count(nativeStep, ".py"); count != len(nativeContracts) {
		t.Errorf("native macOS harness step runs %d Python modules, want exact reviewed set of %d", count, len(nativeContracts))
	}
}
