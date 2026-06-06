## Task: Deploy-on-merge CI for the demo server (self-hosted runner)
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
