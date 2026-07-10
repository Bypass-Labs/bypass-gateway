// narrator.js — plain-language recap strip.
// Lens-aware framing prefix prepended to the recap.

import { t } from './i18n.js';
import { verdictKind } from './scene-loop.js';

const LENS_PREFIX_KEY = {
  overview:    null,
  security:    'narr_prefix_security',
  compliance:  'narr_prefix_compliance',
  engineering: 'narr_prefix_engineering',
  business:    'narr_prefix_business',
};

function humanRoleName(roleName) {
  if (!roleName) return t('narr_this_user');
  return roleName.replace(/_/g, ' ');
}

// Reason-code → catalog key for the verdict explanation.
const REASON_KEY = {
  tool_denied_explicit: 'narr_tool_not_allowed',
  tool_not_allowed:     'narr_tool_not_allowed',
  tool_denied_derived:  'narr_tool_denied_derived',
  topic_denied:         'narr_topic_denied',
  content_blocked:      'narr_content_blocked',
  scope_denied_explicit:'narr_scope_denied',
  scope_no_allow_match: 'narr_scope_denied',
  model_denied:         'narr_model_denied',
  rate_limited:         'narr_rate_limited',
  invalid_request:      'narr_invalid_request',
  upstream_error:       'narr_upstream_error',
  identity_invalid:     'narr_identity_invalid',
};

// Pulled from app.js plainEnglishRecap, adapted.
function recapBody(verdict, observed, reasonCode, employee, roleName) {
  const first = employee ? employee.full_name.split(/\s+/)[0] : t('narr_the_user');
  const rname = humanRoleName(roleName);
  const who = t('narr_who', { first, role: rname });

  const kind = verdictKind({ verdict, observed });
  if (kind === 'observed') {
    return t('narr_observed', { who, reason: reasonCode || 'policy' });
  }
  if (kind === 'allow') {
    return t('narr_allow', { who });
  }
  if (kind === 'restricted') {
    return t('narr_allow_restricted', { who });
  }
  const key = REASON_KEY[reasonCode] || 'narr_default';
  return t(key, { who, first });
}

export function mountNarrator(containerEl) {
  containerEl.innerHTML = `<div class="narrator-card hidden" role="status"></div>`;
  const card = containerEl.querySelector('.narrator-card');

  function show({ verdict, observed, reasonCode, employee, roleName, lens }) {
    const prefixKey = LENS_PREFIX_KEY[lens];
    const prefix = prefixKey ? t(prefixKey) : '';
    const body = recapBody(verdict, observed, reasonCode, employee, roleName);
    card.textContent = prefix + body;
    const kind = verdictKind({ verdict, observed });
    card.dataset.verdict = kind === 'observed'
      ? 'would_block'
      : kind === 'restricted' ? 'allow_restricted' : (verdict || 'unknown');
    card.classList.remove('hidden');
  }
  function hide() { card.classList.add('hidden'); }

  return { show, hide };
}
