## Task: Fix Windows client setup wizard — Organization flow dead-end

Branch: `fix/wcf-client-setup-wizard`
Files: cmd/wcf-client/setup.html

### Root cause (confirmed by reproduction)
On the Organization "Account" step (`#page2b`), after entering Tenant URL + App ID
there is **no visible control to proceed**:
- The only enroll trigger, `doOrgEnroll()`, is reachable only via `doOrgAuth()`,
  wired to `#orgAuthBtn`, which lives inside `#orgAuthSection` (CSS `display:none`).
- `#orgAuthSection` is only revealed *after* a successful enrollment → circular dead-end.
- The footer "Next" button is hard-disabled at step 2 until `authenticated`
  (shows "Waiting for sign-in...").
Repro (Playwright): on page2b the only enabled button is "Back".

Secondary: the wizard ignores the `authenticated` field returned by `/api/enroll`.
The backend (`auth.go Enroll`, `handleEnroll`) does device-based enrollment where the
App ID + device info IS the authentication and returns a token directly
("no separate browser login step is needed") — but the wizard always forces the
browser sign-in sub-step.

### Plan
- [v] Reproduce the dead-end with the running client
- [v] Add a visible primary "Connect" button to `#page2b` that runs enrollment
- [v] Honor `data.authenticated` from `/api/enroll`: if device-auth succeeded,
      mark authenticated + auto-advance; else reveal browser-login fallback section
- [v] Reset/restore: handle Connect button in `resetModeState()`; prefill
      Tenant URL + App ID from `/api/status` in `init()`
- [v] Rebuild Linux client, rerun, drive with Playwright (all paths verified)
- [v] Full build incl. Windows .exe cross-compile + go vet + go test — all green

## Results
Fixed in `cmd/wcf-client/setup.html` (1 file, +41/-2). Root cause: the Organization
step had no visible control to submit Tenant URL + App ID — the only enroll trigger
lived inside a `display:none` section that was itself only revealed after enrolling
(circular dead-end), while the footer "Next" was hard-disabled until authenticated.

Verified with a running client + stub gateway (Playwright + curl):
- Device-auth success → "Connected and signed in as <email>" → auto-advances to Complete.
- Gateway returns no token → reveals browser sign-in fallback (existing path preserved).
- Unreachable gateway → visible error, Connect button re-enabled (no dead-end).
- Empty fields → "Both fields are required." validation.
- Individual/self-serve callback path still authenticates correctly (unchanged).
- `go vet` clean, `go test ./cmd/wcf-client ./cmd/wcf` pass, Windows `.exe` builds.

NOTE: Individual mode is structurally correct in code; in real testing it still
requires a reachable gateway login page that redirects back to
`localhost:8401/auth/callback`. If "Individual" appeared stuck during testing, that
is the external login server not completing the redirect, not a client markup bug.
Left on branch `fix/wcf-client-setup-wizard` for review before merge.

---

## Task: Deploy-on-merge CI for the demo server (self-hosted runner)  [PARKED]
Files: ~/.config/systemd/user/aifw-demo.service (new),
       .github/workflows/deploy.yml (new), scripts/deploy-demo.sh (new)

Env: demo runs as orphaned nohup `./bin/aifw-demo --addr 127.0.0.1:48081`;
nginx fronts public :58081 → 127.0.0.1:48081; Postgres up; .env.demo on box;
Go 1.25; no runner yet. Decisions: self-hosted runner, private repo, systemd --user.

- [ ] Confirm sudo/linger capability + demo /healthz + .gitignore covers .env.demo/bin
- [ ] Create systemd --user unit aifw-demo.service (EnvironmentFile, Restart=always)
- [ ] enable-linger walter; migrate live nohup process → service; verify 48081+58081+healthz
- [ ] Write scripts/deploy-demo.sh (fetch→reset→build temp→swap→restart→healthcheck)
- [ ] Write .github/workflows/deploy.yml (push:main, runs-on self-hosted, runs deploy script)
- [ ] Commit + push workflow + script
- [ ] Download/extract Actions runner to ~/actions-runner; print registration steps (USER token)
- [ ] (after user registers) install runner as systemd --user service + linger; test deploy

## Results
(pending)
