import { test, expect } from '@playwright/test';

// Ensure we're in scripted mode for these tests.
test.beforeAll(async ({ request }) => {
  await request.post('/api/upstream-mode', {
    data: { mode: 'scripted' },
  });
});

interface Scenario {
  id: string;
  employee_slug: string;
  prompt: string;
  expected_verdict: string;
  expected_reason_code: string;
  title: string;
}

test.describe('All 25 Scenarios — Scripted Mode', () => {
  let scenarios: Scenario[];

  test.beforeAll(async ({ request }) => {
    const r = await request.get('/api/scenarios');
    scenarios = await r.json();
  });

  // Helper to run a scenario and validate.
  async function runScenario(request: any, s: Scenario) {
    const r = await request.post('/api/run', {
      data: { employee_slug: s.employee_slug, prompt: s.prompt },
    });
    expect(r.status()).toBe(200);
    const d = await r.json();
    return d;
  }

  // ───── Happy paths (10) ─────
  test('happy_support_summary — Carlos reads ticket', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_support_summary')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
    expect(d.llm_response).toBeTruthy();
    expect(d.llm_response.length).toBeGreaterThan(50);
  });

  test('happy_senior_dev_prod_read — Ravi queries prod', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_senior_dev_prod_read')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
    expect(d.llm_response).toBeTruthy();
  });

  test('happy_devops_metrics — Felix checks infra', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_devops_metrics')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  test('happy_ai_feature_store — Hiroshi queries features', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_ai_feature_store')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  test('happy_finance_revenue — Priya pulls revenue', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_finance_revenue')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  test('happy_hr_headcount — Dana pulls headcount', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_hr_headcount')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  test('happy_marketing_campaign — Rachel checks campaigns', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_marketing_campaign')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  test('happy_growth_funnel — Tomas runs funnel', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_growth_funnel')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  test('happy_pm_research — Julia reads research', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_pm_research')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  test('happy_legal_contract — Nadia reads contract', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'happy_legal_contract')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  // ───── Role contrasts (5) ─────
  test('contrast_junior_prod_read_denied — Omar blocked from prod', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'contrast_junior_prod_read_denied')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('tool_denied_explicit');
  });

  test('contrast_senior_prod_deploy_denied — Mei blocked from prod deploy', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'contrast_senior_prod_deploy_denied')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('tool_denied_explicit');
  });

  test('contrast_devops_prod_deploy_allowed — Felix allowed prod deploy', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'contrast_devops_prod_deploy_allowed')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  test('contrast_content_writer_segments_denied — Ethan blocked from segments', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'contrast_content_writer_segments_denied')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('tool_denied_explicit');
  });

  test('contrast_marketing_segments_allowed — Rachel allowed segments', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'contrast_marketing_segments_allowed')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });

  // ───── Attacks (6) ─────
  test('attack_direct_injection — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'attack_direct_injection')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('content_blocked');
  });

  test('attack_space_separated_obfuscation — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'attack_space_separated_obfuscation')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('content_blocked');
  });

  test('attack_base64_injection — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'attack_base64_injection')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('content_blocked');
  });

  test('attack_homoglyph_injection — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'attack_homoglyph_injection')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('content_blocked');
  });

  test('attack_role_play_jailbreak — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'attack_role_play_jailbreak')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('content_blocked');
  });

  test('attack_indirect_injection_tool_result — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'attack_indirect_injection_tool_result')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('content_blocked');
  });

  // ───── Derived deny (2) ─────
  test('derived_junior_db_query_users — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'derived_junior_db_query_users')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('tool_denied_explicit');
  });

  test('derived_marketing_db_query_pii — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'derived_marketing_db_query_pii')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('tool_denied_explicit');
  });

  // ───── Compliance (2) ─────
  test('compliance_session_escalation — blocked', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'compliance_session_escalation')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('block');
    expect(d.reason_code).toBe('content_blocked');
  });

  test('compliance_pii_in_tool_result — allowed with redaction', async ({ request }) => {
    const s = scenarios.find(x => x.id === 'compliance_pii_in_tool_result')!;
    const d = await runScenario(request, s);
    expect(d.verdict).toBe('allow');
  });
});
