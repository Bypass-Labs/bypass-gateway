# Real (non-demo) Users & groups — verified with founder@testverify.io

Login (real org, NOT demo): founder@testverify.io / Verify-Real-Traffic-2026!  (tenant=testverify)
Server must run with AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP=1 AIFW_DEMO_CAPTURE_CONTENT=1

## Confirmed bug (live)
- renderAgentsView / renderGroupsView use hardcoded sampleAgents/sampleGroups UNCONDITIONALLY.
- Real org "testverify" shows Meridian demo groups (Executive Leadership…) and agents
  (Fraud Triage Copilot…) that it never created. People tab is fine (renderUsersViewReal).

## Tasks
- [ ] Backend: per-tenant groups store + CRUD (GET/POST/PUT/DELETE /api/admin/groups)
      adminGroup{id,name,source(entra|ad|manual),policy,members,sync}. Seed SSO groups from
      org_registry.Groups; manual groups created by admin when not SSO-managed.
- [ ] api.js: getGroups/createGroup/updateGroup/deleteGroup
- [ ] renderGroupsView: demo(meridian)=sampleGroups; real org=fetch real groups; **New group**
      + edit/delete for manual (non-SSO) groups; honest empty state; ties to policy.
- [ ] renderAgentsView: demo=sampleAgents; real org=honest empty state (no fake agents).
- [ ] Label consistency: request/activity metric labels follow the same design as other tables.
- [ ] Re-verify with founder@testverify.io (real traffic already posted, 30 events / 3 devices).
