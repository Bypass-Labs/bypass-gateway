# Task: Adopt Purview policy-as-container model (progressive, keep Rules screen) (2026-07-16)

Direction: Policy is the container (audience → entitlements + which rules apply + actions);
Rules screen stays intact as the shared **Rule library** policies reference. Adopt the
relationship legibly, do NOT merge screens or dump everything on one screen.

Files: cmd/aifw-demo/webdemo/app.html (copy/framing + light cross-links only)

- [ ] Sidebar: relabel "Rules" → "Rule library" (EN+RU i18n + hardcoded fallback). Keeps screen/UX.
- [ ] Policies header subtitle: reframe to container language (access + protection per subject).
- [ ] Policies "Detection rules" accordion: retitle "· from library"; add lead line (actions
      managed in library, here you choose which apply) + "Open Rule library →" link (nav rules).
- [ ] Rules screen header: add one framing line ("shared rule library that policies reference")
      + "Used in Policies →" link (nav roles). No control/UX changes.
- [ ] Build, restart 8081, screenshot both screens, 0 console errors.

## Results
(pending)
