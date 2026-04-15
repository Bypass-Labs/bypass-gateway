# Task: Slice 5.1 — Deployment artifacts (Docker, Compose, nginx, README)

Zero new Go code. Zero new dependencies. Purely additive operator-facing assets
for two supported topologies: standalone and behind nginx.

## Files

### deployments/docker
- [v] deployments/docker/Dockerfile
- [v] deployments/docker/Dockerfile.admin

### deployments/nginx
- [v] deployments/nginx/aifw.conf

### deployments/compose/standalone
- [v] deployments/compose/standalone/docker-compose.yaml
- [v] deployments/compose/standalone/.env.example
- [v] deployments/compose/standalone/config/README.md

### deployments/compose/with-nginx
- [v] deployments/compose/with-nginx/docker-compose.yaml
- [v] deployments/compose/with-nginx/.env.example
- [v] deployments/compose/with-nginx/certs/.gitkeep
- [v] deployments/compose/with-nginx/certs/.gitignore

### Root
- [v] Makefile — add dev-up-standalone, dev-up-nginx, dev-down, help
- [v] README.md — new "Deployment topologies" subsection + checklist update

## Verify
- [v] nginx -t on deployments/nginx/aifw.conf
- [v] make all clean (no Go changes; sanity)
- [v] go test -race -count=1 ./... (sanity)
- [v] All 5 lint scripts still green
- [v] find deployments -type f lists all new files
- [v] make help prints new dev-up-* targets
- [v] grep "Deployment topologies" README.md returns a line

## Results

Shipped 10 deployment artifacts + Makefile targets + README section. Zero Go
code touched. Full test suite (23 packages) and all 5 lint scripts still green.
nginx -t on the config: syntax is ok / test is successful (validated by
dropping into /etc/nginx/conf.d/ with a throw-away self-signed cert). `make
help` prints the new dev-up-standalone / dev-up-nginx / dev-down targets.
`make all` clean. Docker images were hand-validated only (no Docker daemon
available in this environment — noted in the report).
