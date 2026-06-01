## Task: Full accuracy pass on README.md
File: README.md (single file, large multi-section rewrite)

Ground truth gathered (vs README's stale "Slice 4 / 6-commit" snapshot):
- commits 6→144; prod ~10.6k→~76k; test ~8.8k→~44k LOC
- internal pkgs 17→27; lint scripts 4→6; named tests ~280→597; fuzz 8→12
- deps "2"→many (OPA, pgx, goose, jwx, gofpdf, golang-jwt, yaml…)
- daemon binary ~7.3MB→~27MB; CLI ~1.5MB→~11MB
- rules "32+9"→49 across 8 cats (ED,JI,OM,PE,PI,PII,RM,RP); homoglyphs ~640→~600
- judge: SHIPPED (Groq llama-3.1-8b-instant, breaker+ratelimit), not "planned"
- audit: hash-chain+Merkle+Postgres SHIPPED; HSM/RFC3161/WORM still NOT
- policy now OPA/Rego-backed (opa.go) alongside Go evaluator
- new subsystems: store/{memstore,migrate,pgstore,seed}, compliance(OSCAL+PDF),
  dashboard(SSE feed+GDPR export), setup(AI policy wizard)
- PII redaction still hooks-only (field plumbed, no redaction logic)
- demo: Acme/39/14/25/in-memory/fake-LLM → Meridian Bank/100/46/90/live Claude
  Sonnet 4.5 + Groq judge + optional Postgres; needs .env.demo keys; port 8081

- [v] §Feature overview — statuses fixed; added OPA/Postgres/compliance/dashboard/setup rows
- [v] §Build status — all metrics; binary sizes; deps; reframed "What's shipped"
- [v] §Architecture — added OPA/audit/store/compliance/dashboard/setup; fixed sharedstore contract
- [v] §Project structure — added cmd/aifw-demo + all missing internal pkgs + 6 lint scripts
- [v] §Running the sales demo — full rewrite (Meridian/100/46/90/live Claude+judge/Postgres/EN-RU)
- [v] §Deployment — binary ~27MB; helm marked planned (not present)
- [v] §Testing — fuzz names corrected (12, dropped nonexistent); lint scripts (6); 27 pkgs
- [v] §Security — T1 judge shipped
- [v] §Compliance posture — noted reporter (OSCAL/PDF) shipped; SOC2 row
- [v] §Roadmap — moved judge/audit/compliance/dashboard/setup/demo to Shipped
- [v] §Observability — removed false MetricsSink/metrics.go claim
- [v] Config examples — softened drifted attributions (daemon, tenant); catalog/roles verified accurate
- [v] Final sweep — zero residual stale tokens (Acme/39/25/32/9combo/640/18pkgs/7.3MB/MetricsSink)

## Results
README brought current: ~30 factual corrections across 12 sections. Key fixes — 6→144 commits,
~10.6k→~76k LOC, 17→27 pkgs, 4→6 lint scripts, 8→12 fuzz, 2→many deps, 7.3MB→27MB binary,
32+9→49 rules, judge/audit/OPA/compliance/dashboard/setup reclassified shipped, demo section
rewritten to Meridian Bank (live Claude + Postgres), false MetricsSink claim removed.
All claims verified against the actual code/git/go.mod — not from memory.
