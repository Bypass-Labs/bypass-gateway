# Work order: AD groups + policies data model, membership UI, terminology, dark mode

Source: /Users/stepan/Downloads/ad_groups_sample.yaml (13 groups), ai_policies_sample.yaml (11 policies)
Model: users → AD-synced groups (many-to-many); policies → groups (NOT users). pol-000 default.
Display name_ru in UI by default; name_en behind the EN/RU toggle.

## Tasks
- [ ] #1 Data model (DEMO/meridian): replace sampleGroups (13 AD groups w/ guid, sAMAccountName,
      name_ru/en, desc, member_count, nested), samplePolicies (11, assigned_groups), sampleUsers
      (each in 1+ groups; every group has visible sample members). Policy applied to a group is
      derived from assigned_groups.
- [ ] #6 Group drawer: list actual member users (not just count).
- [ ] #5 User drawer: show the user's groups + add-to-group / remove-from-group.
- [ ] #4 Terminology sweep role -> group (Fleet Devices "Role" column, etc.).
- [ ] #2 Live-demo dark mode: audit every demo-flow screen; surfaces must respect theme.
- [ ] Verify each with screenshots (demo tenant) + pageerror=NONE (learned: raw ' breaks the module).

## Notes
- Real-org (verifyco*) groups use the /api/admin/groups backend already built; this rework is the
  DEMO showcase data (sampleGroups/sampleUsers/samplePolicies).
- ALWAYS capture pageerror in verification, not just console.error.
