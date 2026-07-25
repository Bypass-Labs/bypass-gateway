# Linux client v1.0.223 qualification record

Status: **PASS — accepted with two retained build-metadata/toolchain caveats**

This record binds the published v1.0.223 Linux artifacts to the native desktop,
browser-extension, policy, Activity, update, offline, and cleanup evidence used
for release acceptance. Use the [Linux admin-portal QA guide](linux-client-admin-portal-qa.md)
to reproduce the operator-facing checks. That guide keeps the broad isolated
rule corpus separate from the narrower real-admin-product journey.

## Accepted release identity

- Repository: `drawrowfly/walter`
- Version/tag: `1.0.223` / `v1.0.223`
- Commit: `af067af2cbca1688d6802f4fed17ed61cc593cc8`
- Tree: `6d959f02073bed1451e234a93ecb65f6dbf715f4`
- Annotated tag object: `3f28ec4a24afa5d16af1244c005db2f495d2082b`
- [GitHub release](https://github.com/drawrowfly/walter/releases/tag/v1.0.223):
  final, non-prerelease, published 2026-07-20
- [Release workflow](https://github.com/drawrowfly/walter/actions/runs/29785996411):
  six jobs passed at the exact release commit

## Published Linux inputs

| File | SHA-256 |
|---|---|
| `checksums.txt` | `55196f8758a84060d67fa00ab808045fb495edffc75aae780e0e8bdbd68396fb` |
| `version.json` | `84627de5c751424b4b8e76ca20258be9c44918c8d0ef27fc4fbf308b833d5b65` |
| `wcf-client-linux-amd64` | `4737bd532c0a26aac7114c7e6b67d27e49ea5a3e51a8d6507eaf09af26b818cd` |
| `wcf-client-linux-amd64.deb` | `62540f788a3901f39cb4dac8ac1b150994facbcb59b48a3ba17b647ebb68fa90` |
| `wcf-client-linux-amd64.rpm` | `b68ca79fee07c543c0a05d457d8487af594abbb2c2ef2cc781fca11ed6023c0d` |
| `wcf-client-linux-arm64` | `599c8f5cac463f00ba1b270ae8ee240a009ad3fed4260ca5e8153b563284d5ea` |
| `wcf-client-linux-arm64.deb` | `9fb14c65d3152c17f9282509ac85d42172da7b5c0f5472f74bf186a1ed11b3c5` |
| `wcf-client-linux-arm64.rpm` | `08eb317aff73e8d7cc638ba25c713008c04ad2b87af13e0a824292ea5cd08b36` |
| `wcf-sensor-chrome.zip` | `c5ce550d4e5242227787737ee35a7b267cd4c343b965aeb78318bc579a035b04` |

## Acceptance gates

| Gate | Result | Evidence |
|---|---|---|
| Release CI and publication | PASS | Exact tag/commit; all six workflow jobs succeeded |
| Public distribution stability | PASS | 14/14 tag, release, asset, immutable/latest R2, metadata, and public-route checks |
| Exact-tag raw reproducibility | PASS | Both published Linux raw binaries reproduced byte-for-byte from the exact tag |
| Fedora native qualification | PASS | Fedora 44 KDE Plasma 6 Wayland `arm64`, SELinux Enforcing; exact raw/RPM/extension |
| Ubuntu native qualification | PASS | Ubuntu 24.04 GNOME Wayland `amd64`, snap Chromium; exact raw/DEB/extension |
| Real admin-portal journey | PASS | Ubuntu exact DEB/extension, real account/org/UI rules/onboarding, two browser profiles, 16 Activity records |
| Composite validation | PASS | Release, reproducibility, native, portal, live-stability, and stopped-VM evidence bound together |

## Native qualification coverage

### Fedora 44, KDE Plasma 6 Wayland, `arm64`

The exact published raw binary, RPM, and extension passed with SELinux Enforcing:

- all 51 managed rules, six created custom rules, baseline/exception coverage,
  and correlated Activity evidence;
- eight mutable-policy cases and eleven role, quota, and routing cases;
- two clean native Chromium extension profiles and 118 extension policy cases;
- visible headed Chromium success and certificate rejection after trust removal;
- notify-only updater selection, authenticated offline last-known-good enforcement,
  restart persistence, package removal, security cleanup, and pristine postflight.

### Ubuntu 24.04, GNOME Wayland, `amd64`

The exact published raw binary, DEB, and extension passed with strict snap
Chromium:

- 51 managed rules, six created custom rules, a custom exception, and a baseline
  before and after upgrade: 59 cases per phase and 118 correlated Activity IDs;
- eight mutable-policy cases and eleven role, quota, and routing cases;
- two clean extension profiles and 118 extension policy cases;
- visible headed Chromium success and certificate rejection after trust removal;
- notify-only updater selection, authenticated offline last-known-good enforcement,
  restart persistence, package removal, security cleanup, and pristine postflight.

The Ubuntu upgrade began with a **qualification-only, non-published** v1.0.18
DEB (`49863cafa9ac6e4cd195c762e7ff7d64c2e574f9899b5ff3d0ab7cf4d0a56ea2`)
and installed the exact published v1.0.223 DEB. The predecessor is not a GitHub
or R2 release artifact and must not be redistributed as one. Fedora's exact
official qualification did not include an upgrade. Separate legacy-compatibility
harnesses based on the published v1.0.16 raw binary are supporting evidence only;
their qualification wrappers are not release artifacts or exact-v1.0.223-package
qualification.

## Real admin-portal product journey

A separate pristine Ubuntu 24.04 clone exercised the exact published DEB and
extension against the real PostgreSQL-backed admin product:

- registered a test account and created an organization through the UI;
- created and activated one custom Monitor rule and one custom Block rule through
  the UI;
- downloaded the extension through onboarding and proved byte identity with the
  published ZIP;
- installed and enrolled the Linux client, enabled routing/trust in its local
  dashboard, and generated native desktop traffic;
- enrolled two simultaneous isolated snap Chromium profiles as distinct devices;
- exercised baseline, custom Monitor, custom Block, application-policy-only Block,
  browser restart/resume, and post-restart custom Block behavior;
- verified exactly 16 unique sanitized Activity records through the real admin
  UI and API: four from Linux and six from each extension profile;
- passed a 57-check independent evidence audit, original-resolution screenshot
  review, cleanup, pristine postflight, and stopped-VM verification.

This journey is stronger evidence of real product integration but intentionally
narrower than the native smoke matrix. It did **not** rerun all 51 managed rules
or the expanded six-custom-rule matrix through the real portal. Its two extension
profiles used installed native snap Chromium with `--headless=new`; visible headed
GNOME coverage comes from the separate Ubuntu native lane. Do not combine these
results into a claimed real-portal 51-by-3 matrix.

## Retained caveats

1. The published `arm64` ELF deterministically reports module
   `v1.0.223+dirty` and Go BuildInfo `vcs.modified=true`. Exact-tag reproduction
   recreated the official bytes from a clean tracked tree, identifying release
   workflow build ordering and its earlier untracked output as the cause. Native
   qualification proves the published bytes function; it does not rewrite this
   metadata defect.
2. The official RPMs record RPM builder 4.18.2, while the pre-tag comparison RPMs
   used 4.18.0. Exact payload contracts and native Fedora qualification passed,
   but this does not make the two package containers byte-identical.

Correct both issues in a future release-pipeline change. Do not mutate or
republish v1.0.223 to disguise them.

## Evidence seals

Each value below is the SHA-256 of the named manifest file, not a hash of an
unsealed directory:

| Evidence bundle | Manifest | Manifest SHA-256 |
|---|---|---|
| Fedora exact-official native qualification | `HOST_SHA256SUMS` | `14f273d996a7d7f5325d6e18337c3cf767728a82ee85a1cbedc228b900671f5f` |
| Ubuntu exact-official native qualification | `QUALIFICATION_SHA256SUMS` | `db0bdb85f3caa3f86f7c883cf1713fd107fcf9fb8ace457e33d6488d408bb698` |
| Ubuntu exact-official real-admin-product journey | `QUALIFICATION_SHA256SUMS` | `0f05a9e8e03523d4f1227b97d3234f50bdbc006c5261a0522b4d0d5f4f1fc00e` |
| Final composite acceptance | `SHA256SUMS` | `60f8f16b66a951691d214c733455f7407408d18842643d3d41308f2a893f73c2` |

All five relevant qualification VMs were stopped at acceptance; the Fedora and
Ubuntu base VMs remained protected. No repository, release, or public-storage
mutation was performed while composing or validating the evidence.
