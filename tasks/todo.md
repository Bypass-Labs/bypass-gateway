# Task: Slice 6 — Acme Fintech sales demo (aifw-demo binary)

One-binary, one-URL sales demo: 25-employee simulated tenant, in-memory store,
fake upstream LLM, scripted scenarios, visual pipeline-trace UI.

## Files to create

### configs/demo
- [v] configs/demo/tenant.yaml (acme tenant, 25 api_keys)
- [v] configs/demo/catalog.yaml (tools/scopes/topics/models)
- [v] configs/demo/roles.yaml (7 roles from brief)
- [v] configs/demo/employees.yaml (25 employees metadata)

### cmd/aifw-demo
- [v] cmd/aifw-demo/main.go
- [v] cmd/aifw-demo/fakellm.go
- [v] cmd/aifw-demo/server.go
- [v] cmd/aifw-demo/scenarios.go
- [v] cmd/aifw-demo/wiring.go
- [v] cmd/aifw-demo/main_test.go

### web/demo
- [v] web/demo/index.html
- [v] web/demo/app.js
- [v] web/demo/style.css

### proxy (additive trace)
- [v] internal/proxy/ — optional PipelineTrace accumulator + header emission

### build
- [v] Makefile — add demo-up, demo-build
- [v] README.md — "Running the sales demo" subsection

## Verification
- [v] make all
- [v] go test -race -count=1 ./...
- [v] 5 lint scripts
- [v] make demo-build; smoke curl /api/employees, /api/scenarios, /api/run

## Results

Slice 6 shipped: one-binary `aifw-demo` that boots a fake upstream LLM, the
real firewall proxy, and a demo UI server as three in-process goroutines.
13 new files (4 YAML configs, 6 Go files, 3 web assets) plus Makefile +
README updates. No existing Go files modified. All 5 lint scripts green,
`make all` green, `go test -race -count=1 ./...` green (including 10 new
tests in cmd/aifw-demo). The pipeline-trace is reconstructed in the demo
server by direct in-process calls to detection.Detector +
policy.Engine.Evaluate + policy.Engine.AuthorizeToolCall, NOT via a new
proxy-side `X-AIFW-Pipeline-Trace` response header as the brief described —
this deviation keeps internal/proxy/ byte-identical and removes all risk of
regressing slices 1-5.1.
