export function withRuntimePolicy(base, overrides = {}) {
  const policyVersion = overrides.policy_version ?? 'pv_1_0123456789abcdef';
  const applicationPolicy = overrides.application_policy ?? {
    version: `${policyVersion}.apps_0123456789ab`,
    mode: 'monitor_only',
    services: [{ id: 'chatgpt', domain: 'chatgpt.com', aliases: [], dependencies: [], intent: 'inherit' }],
  };
  const compiled = base.compiled_rules ?? { regex: [], combos: [] };
  const packVersion = overrides.managed_rule_pack_version ?? 'managed-pack-v1';
  const managedRules = overrides.managed_rules ?? [...compiled.regex, ...compiled.combos].map(rule => ({
    id: rule.id,
    version: packVersion,
    status: 'active',
    configured_action: rule.action === 'block' ? 'block' : 'monitor',
    effective_action: rule.action === 'block' ? 'block' : 'monitor',
    override_locked: rule.action === 'block',
    priority: priorityForSeverity(rule.severity),
  }));
  return {
    ...base,
    bundle_version: overrides.bundle_version ?? 'sb_0123456789abcdef0123456789abcdef',
    policy_version: policyVersion,
    assigned_role: overrides.assigned_role ?? '',
    adapters: {
      ai_domains: applicationPolicy.services.flatMap(service => [service.domain, ...(service.aliases ?? [])]),
    },
    application_policy: applicationPolicy,
    managed_rule_pack_version: packVersion,
    managed_rules: managedRules,
    custom_rules: overrides.custom_rules ?? [],
    evidence_proof: overrides.evidence_proof ?? {
      version: '1',
      key_id: 'test-key',
      signature: 'A'.repeat(86),
    },
    ...overrides,
  };
}

function priorityForSeverity(severity) {
  switch (String(severity).toLowerCase()) {
    case 'critical': return 10;
    case 'high': return 20;
    case 'medium': return 30;
    case 'low': return 40;
    default: return 50;
  }
}
