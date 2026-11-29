# Releases and qualification

The immutable desktop release audited on 2026-11-15 is
[v1.0.273](https://github.com/Bypass-Labs/bypass-gateway/releases/tag/v1.0.273), built from
`9dca39f834c248eff954d3ac46aa57df9c84552c`. Documentation and licensing changes
after that commit do not rebuild or change those artifacts.

| Evidence | Result |
| --- | --- |
| [Candidate 43757387211](https://github.com/Bypass-Labs/bypass-gateway/actions/runs/43757387211) | Tests, Windows signing/qualification, Linux packages, extension, and macOS native alpha qualification passed |
| [Windows QA 43761199019](https://github.com/Bypass-Labs/bypass-gateway/actions/runs/43761199019) | Passed for the candidate |
| [Publication 43761441399](https://github.com/Bypass-Labs/bypass-gateway/actions/runs/43761441399) | GitHub and immutable/latest mirror publication passed |
| [Public downloads 43761791277](https://github.com/Bypass-Labs/bypass-gateway/actions/runs/43761791277) | Active-origin UI/download qualification passed |
| Independent public verification | Every published asset's bytes/size/SHA-256 matched release metadata; canonical Windows, Mac, extension, and version routes resolved to this release |

The Mac package SHA-256 is
`1a7210b29b10ba21511a4d238c6ad6ab45102884114cecee952d089449c93697`.
Its published qualification state is `native_alpha_smoke_passed`. It is locally
ad-hoc signed, not Developer ID signed or notarized. Native alpha evidence is
not full production, Safari, prior-version upgrade, or support-matrix acceptance.

## Publication model

1. Merge a reviewed source change and pass the required checks on `main`.
2. Create an immutable version tag at the intended source. Tagged workflows
   build candidate artifacts and retain provenance/qualification evidence.
3. Check every required platform job and the exact candidate evidence. Overall
   workflow success or an artifact filename alone is insufficient.
4. Use the protected manual publication workflow on `main` with the qualified
   candidate. It rechecks source/tag/candidate authority and required Windows
   and Mac evidence. Apple production signing is optional for the alpha lane.
5. Verify immutable GitHub/mirror assets, checksums, the latest manifest, and
   public routes. Publication is complete only after those agree.

The Windows publisher uses Azure signing. Mac production qualification and
unsigned-alpha qualification are separate paths. Release credentials, trusted
workflow authority, and dedicated native runner accounts belong to maintainers;
they are not prerequisites for ordinary source contributions.

Use the release's `version.json`, `checksums.txt`, and platform provenance files.
Confirm the exact tag, source, package digest, and qualification state before
deployment. Do not infer all-platform production readiness from a version number.
Do not replace already published files with new builds using the same tag.

## Source license and older binaries

The Apache-2.0 adoption applies to source revisions containing [LICENSE](../LICENSE).
v1.0.273 predates that adoption and contains the former installer notices.
New source builds use the updated license metadata. A future release must carry
the new license and third-party notices through its ordinary build/qualification
pipeline; relabeling existing immutable files is not a substitute.

There is no promised LTS line or semantic-versioning compatibility guarantee
for every endpoint/configuration in this actively developed project. Review
release notes and [known limitations](known-limitations.md) before upgrading.
