# AI Firewall

Identity-aware, rule-based, hybrid-detection security proxy for LLM applications.

See [docs/AI_Firewall_TRD.md](docs/AI_Firewall_TRD.md) for the full Technical Requirements Document.

## Quick start

```
make build      # builds bin/aifw and bin/aifw-admin
make test       # runs unit tests
make test-race  # runs unit tests with the race detector
```

## Layout

The project follows the layout in TRD §17.1. Briefly:

- `cmd/aifw` — the proxy daemon
- `cmd/aifw-admin` — operational CLI (catalog import, audit verify, GDPR shred)
- `internal/` — all business logic, grouped by TRD pillar
- `api/` — external API contracts (OpenAPI for admin, OpenAI-compat surface for proxy)
- `migrations/` — SQL migrations for the audit log store
- `configs/` — example configs and built-in policy templates
- `test/` — cross-package integration and e2e tests
