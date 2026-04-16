# Competitor Analysis: cqrt.ai vs AI Gateway

*Date: 2026-04-16*

---

## cqrt.ai — What They Are

**"AI Control & Trust Platform"** — an enterprise product making AI transparent, manageable, and secure. Five pillars: **Guard** (protection), **Audit** (logging), **Explain** (XAI/explainability), **Report** (compliance docs in GOST/ISO format), **Monitor** (drift, toxicity, overconfidence detection).

They position against the same problem we do — uncontrolled AI in enterprises — but with a **much wider scope**. Originally Russian-focused (FZ-152, GOST, Bank of Russia), but they have **paying customers across Russia, UAE, and Europe**. This is a shipped, revenue-generating product — not a pitch deck looking for funding.

---

## Head-to-Head Comparison

| Dimension | **AI Gateway (us)** | **cqrt.ai** |
|---|---|---|
| **Core architecture** | Single Go binary, OpenAI-compatible proxy — one `base_url` change | Platform with multiple modules (Guard, Audit, Explain, Report, Monitor) — heavier integration |
| **Primary job** | Identity-aware RBAC for AI + threat detection | Broader: guardrails + audit + explainability + compliance reporting + model monitoring |
| **RBAC / Access control** | Deep — 14-role demo, ABAC predicates, scope tokens, derived deny, tool-level auth | Mentioned ("role-based access policies") — deck doesn't detail implementation, but paying customers suggest it works |
| **Threat detection** | 6-step normalizer, 32+ rules, homoglyph folding, session escalation, indirect injection defense | "Prompt attack filtering, PII leak prevention, jailbreak exploits" — deck is a sales tool, not a technical spec; actual implementation depth is unknown |
| **Explainability (XAI)** | Not in our scope — different problem | Core pillar — "explain model decisions," valued by compliance buyers |
| **Model monitoring** | Not in our scope — we're request-time, not long-term | Core pillar — drift detection, toxicity, overconfidence |
| **Compliance reporting** | Audit trail designed for SOC2/ISO/HIPAA/GDPR, but no report generator yet | Auto-generated PDF/JSON reports in GOST/ISO format — strong selling point across all their markets |
| **GPU-level security** | Not in scope | Claimed capability — GPU driver-level filtering, model signature verification, cryptographic signing. Depth of implementation unknown; relevant for air-gapped/sovereign deployments |
| **Deployment** | Single binary, Docker, K8s, behind any edge | On-prem only, also offer a hardware appliance ("AI server" with GPU + software) |
| **Target market** | Global, English-first, any OpenAI-compatible stack | Multi-region — Russia/CIS, UAE, Europe. Banks, government, universities, manufacturing |
| **Regulatory focus** | SOC2, ISO 27001, HIPAA, GDPR, EU AI Act | FZ-152, GOST, Bank of Russia, ISO 42001 — adapting to other jurisdictions |
| **Maturity** | 4 slices shipped, ~10.6K LOC, 280 tests, working demo — no revenue yet | Shipped product with paying customers across multiple regions |
| **Integration model** | Zero-code (proxy) | Appears to require deeper integration (modules, configuration, custom rules) |

---

## Where They Have Something We Don't

1. **Explainability (XAI)** — "why did the model say that?" This matters for regulated industries. We don't address this and probably shouldn't — it's a different product.

2. **Model monitoring** — drift detection, toxicity scoring over time, quality regression. We're a request-time proxy, not a model observability platform.

3. **GPU-level security** — model signature verification, blocking unsigned models, GPU call monitoring. This is a unique (and ambitious) claim. Relevant for air-gapped government deployments.

4. **Compliance report generation** — they auto-generate PDF/JSON audit reports in regulatory formats. We have the audit data but no report builder yet.

5. **Benchmarking/attestation workflow** — test suites, quality gates, model certification with versioned history. We have nothing here.

---

## Where We're Stronger

1. **Documented depth in access control** — our RBAC is well-documented and tested: scope tokens, ABAC predicates, derived deny, tool-argument-level authorization, catalog cross-validation. Their deck doesn't show comparable detail — but a sales deck wouldn't. We can prove ours works; we can't assess theirs from a PDF.

2. **Documented depth in detection** — our normalizer + rule engine is concrete and proven (homoglyph tables, stacked encoding, session escalation, indirect injection). Same caveat: we're comparing our internals to their marketing. They may have equivalent depth that they simply don't put in slides.

3. **Zero-integration deployment** — proxy architecture means one URL change. No modules to install, no teams to coordinate, no inference stack to modify. This is our strongest differentiator and it's structural, not something they can easily replicate with a platform architecture.

4. **Engineering rigor is demonstrable** — 10.6K lines, 280 tests, 82.9% coverage, working demo with 25 scenarios, 8 fuzz targets, race-clean across 18 packages. A technical buyer can verify our claims by reading the code and running the tests.

5. **Privacy by design** — HMAC'd identities, crypto-shredding, no raw prompts in logs. Their deck mentions logging "all input/output data" — their actual implementation may be more nuanced, but if taken literally that's a GDPR liability their European customers would push back on.

---

## Key Takeaway

**They're proving the market. We need to catch up on the wrapper.**

cqrt.ai has paying customers in Russia, UAE, and Europe. That validates the core thesis: enterprises will pay for AI governance. Their broad platform (Guard + Audit + Explain + Report + Monitor) is what buyers want — not just a proxy layer, but something a CISO can show to a regulator and a board.

Our engine is technically deeper — more sophisticated RBAC, better detection engineering, zero-integration deployment. But a CISO can't hand our audit trail to a regulator today. There's no report generator, no compliance export, no dashboard. cqrt.ai can do all of that.

**The real competitive question isn't "who has better detection engineering" — it's who gets to the buyer first with something they can deploy and show to their board.** Right now cqrt.ai has that. We have a strong engine that needs the presentation layer to become a complete product.

Their breadth is a feature, not a weakness — the market is buying the full platform. Their on-prem model plays well in all sovereignty-conscious markets (UAE, EU data residency, government). Their regulatory starting point (GOST, FZ-152) isn't limiting them — it's a beachhead they're expanding from.

### Where we win deals they can't

1. **Any company already on OpenAI/Anthropic APIs.** They change one URL and get governance tomorrow. No platform install, no infra project, no multi-team coordination. cqrt.ai can't match this — their architecture requires deeper integration.
2. **Cloud-native / SaaS companies.** Our single binary deploys anywhere (Docker, K8s, behind any edge). Their on-prem platform model is heavier and less natural for teams already in the cloud.
3. **Speed-to-pilot.** A security team can evaluate us in a day without involving the AI/ML team. cqrt.ai requires a project.
4. **Technical buyers who want to verify claims.** Our code is testable, our demo runs 25 scenarios, our detection is provable. A platform pitch requires trust; a working proxy requires a curl command.

### What we still need

1. **The admin dashboard and compliance reporting aren't "nice to have" — they're table stakes.** Without them we're selling an engine, not a product. The CISO needs something to show the board.
2. **Our zero-integration proxy model is our core advantage** — we're already on the right track. Protect this as we add the dashboard and reporting layers.
3. **We don't need to match their scope** (XAI, model monitoring, GPU security) — but we need the audit-to-report pipeline to compete for the same buyer.
4. **Watch their white-label/OEM channel.** cqrt.ai offers white-label integration — IT companies can embed it in their own products. That's a distribution multiplier we don't have yet and should consider.
5. **Speed matters.** They have revenue and references. Every month we delay the dashboard/reporting layer is a month they're building relationships we'll have to displace.

---

## cqrt.ai Use Cases from Their Deck

1. **Bank HR assistant** — employee asks "how much does the CEO earn?", model hallucinates an answer, info leaks to chat. Their Guard filters sensitive questions, Audit logs it, Explain shows why the model answered that way.

2. **University AI server** — on-prem deployment for education, worry about student PII leaks. They deploy on-prem with prompt attack protection and compliance reporting.

3. **Factory AI planner** — AI planner tells a robot arm to skip mandatory cooling, causes emergency shutdown. Their system blocks dangerous AI commands and logs telemetry.

4. **IT company selling AI chatbot** — chatbot for insurance company produces ambiguous contract language. They provide pre-deployment model audit and white-label integration.

5. **Government meeting transcription** — LLM in isolated system, concerns about model substitution, data leaks during fine-tuning, backdoor activation. They monitor GPU calls, require model signatures, log everything.

## cqrt.ai Distribution Model — Worth Noting

Their white-label/OEM offering (listed under add-on services) means IT companies and software vendors can embed cqrt.ai into their own products and sell it as their own. This creates a distribution channel beyond direct sales — every partner becomes a reseller. If they're executing on this, their market footprint grows faster than their sales team alone could deliver.

---

## cqrt.ai Delivery Models

- **Standard**: on-prem software + docs
- **Pro**: on-prem + custom configuration + GPU-level protection
- **Hardware appliance**: AI server (GPU + software) — "all-in-one" for government/critical infrastructure

## cqrt.ai Services

- Setup Standard: regulatory analysis, high-level filter rules, integration design
- Setup Pro: + low-level filter rules configuration
- Subscription: quarterly security updates, new features, incident support
- Add-ons: custom reports, SIEM/DLP/MLflow integration, white-label/OEM
