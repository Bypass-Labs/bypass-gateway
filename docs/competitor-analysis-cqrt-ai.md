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
| **RBAC / Access control** | Deep — 14-role demo, ABAC predicates, scope tokens, derived deny, tool-level auth | Mentioned ("role-based access policies") but not detailed — likely shallower |
| **Threat detection** | Specific and technical — 6-step normalizer, 32+ rules, homoglyph folding, session escalation, indirect injection defense | "Prompt attack filtering, PII leak prevention, jailbreak exploits" — stated but no technical depth shown |
| **Explainability (XAI)** | Not in scope | Core pillar — "explain model decisions," important for their market |
| **Model monitoring** | Not in scope | Core pillar — drift detection, toxicity, overconfidence |
| **Compliance reporting** | Audit trail designed for SOC2/ISO/HIPAA/GDPR, but no report generator yet | Auto-generated PDF/JSON reports in GOST/ISO format — strong selling point for Russian market |
| **GPU-level security** | Not in scope | Unique differentiator — GPU driver-level filtering, model signature verification, cryptographic signing of inference requests/responses |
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

1. **Technical depth in access control** — our RBAC is significantly more sophisticated (scope tokens, ABAC predicates, derived deny, tool-argument-level authorization, catalog cross-validation). Their slides mention "role-based access" as a checkbox.

2. **Detection engineering** — our normalizer + rule engine is concrete and proven (homoglyph tables, stacked encoding, session escalation, indirect injection). They say "prompt attack filtering" without showing how.

3. **Zero-integration deployment** — proxy architecture means one line change. They require module integration.

4. **Shipped code with test discipline** — 10.6K lines, 280 tests, 82.9% coverage, working demo with 25 scenarios. Our engineering rigor is demonstrable.

5. **Privacy by design** — HMAC'd identities, crypto-shredding, no raw prompts in logs. They mention logging "all input/output data" which is actually a liability.

---

## Key Takeaway

**They're proving the market. We need to catch up on the wrapper.**

cqrt.ai has paying customers in Russia, UAE, and Europe. That validates the core thesis: enterprises will pay for AI governance. Their broad platform (Guard + Audit + Explain + Report + Monitor) is what buyers want — not just a proxy layer, but something a CISO can show to a regulator and a board.

Our engine is technically deeper — more sophisticated RBAC, better detection engineering, zero-integration deployment. But a CISO can't hand our audit trail to a regulator today. There's no report generator, no compliance export, no dashboard. cqrt.ai can do all of that.

**The real competitive question isn't "who has better detection engineering" — it's who gets to the buyer first with something they can deploy and show to their board.** Right now cqrt.ai has that. We have a better engine with no wrapper around it.

Their breadth is a feature, not a weakness — the market is buying the full platform. Their on-prem model plays well in all sovereignty-conscious markets (UAE, EU data residency, government). Their regulatory starting point (GOST, FZ-152) isn't limiting them — it's a beachhead they're expanding from.

### What this means for us

1. **The admin dashboard and compliance reporting aren't "nice to have" — they're table stakes.** Without them we're selling an engine, not a product.
2. **Our zero-integration proxy model is a genuine differentiator** — cqrt.ai requires deeper integration. We should lean into this.
3. **We don't need to match their scope** (XAI, model monitoring, GPU security) — but we need the audit-to-report pipeline to compete for the same buyer.
4. **Speed matters.** They have revenue and references. Every month we delay the dashboard/reporting layer is a month they're building relationships we'll have to displace.

---

## cqrt.ai Use Cases from Their Deck

1. **Bank HR assistant** — employee asks "how much does the CEO earn?", model hallucinates an answer, info leaks to chat. Their Guard filters sensitive questions, Audit logs it, Explain shows why the model answered that way.

2. **University AI server** — on-prem deployment for education, worry about student PII leaks. They deploy on-prem with prompt attack protection and compliance reporting.

3. **Factory AI planner** — AI planner tells a robot arm to skip mandatory cooling, causes emergency shutdown. Their system blocks dangerous AI commands and logs telemetry.

4. **IT company selling AI chatbot** — chatbot for insurance company produces ambiguous contract language. They provide pre-deployment model audit and white-label integration.

5. **Government meeting transcription** — LLM in isolated system, concerns about model substitution, data leaks during fine-tuning, backdoor activation. They monitor GPU calls, require model signatures, log everything.

## cqrt.ai Delivery Models

- **Standard**: on-prem software + docs
- **Pro**: on-prem + custom configuration + GPU-level protection
- **Hardware appliance**: AI server (GPU + software) — "all-in-one" for government/critical infrastructure

## cqrt.ai Services

- Setup Standard: regulatory analysis, high-level filter rules, integration design
- Setup Pro: + low-level filter rules configuration
- Subscription: quarterly security updates, new features, incident support
- Add-ons: custom reports, SIEM/DLP/MLflow integration, white-label/OEM
