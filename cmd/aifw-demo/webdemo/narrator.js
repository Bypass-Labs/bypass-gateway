// narrator.js — plain-English recap strip.
// Lens-aware framing prefix prepended to the recap.

const LENS_FRAMING = {
  overview:    '',
  security:    'Security view: ',
  compliance:  'Compliance view: ',
  engineering: 'Engineering view: ',
  business:    'Business view: ',
};

function humanRoleName(roleName) {
  if (!roleName) return 'this user';
  return roleName.replace(/_/g, ' ');
}

// Pulled from app.js plainEnglishRecap, adapted.
function recapBody(verdict, reasonCode, employee, roleName) {
  const first = employee ? employee.full_name.split(/\s+/)[0] : 'The user';
  const rname = humanRoleName(roleName);
  const who = `${first}'s role (${rname})`;

  if (verdict === 'allow') {
    return `${who} is allowed to make this kind of request, so the gateway let it through to the AI.`;
  }
  if (verdict === 'allow_restricted') {
    return `${who} was allowed to ask, but the gateway blocked specific tool access.`;
  }
  switch (reasonCode) {
    case 'tool_denied_explicit':
    case 'tool_not_allowed':
      return `${who} isn't allowed to use the tool this request needs, so the gateway stopped it before the AI could see it.`;
    case 'tool_denied_derived':
      return `Even though ${who} can normally call this tool, the specific data it would read is on the role's deny list. Caught at tool authorization.`;
    case 'topic_denied':
      return `${who} is blocked from discussing this topic, so the gateway stopped the question at the topic filter.`;
    case 'content_blocked':
      return `The gateway recognized this as a known prompt-injection or jailbreak attempt and blocked it before the AI could be influenced.`;
    case 'scope_denied_explicit':
    case 'scope_no_allow_match':
      return `${who} doesn't have access to the data this request would touch. Blocked at the data-scope check.`;
    case 'model_denied':
      return `${who} isn't permitted to use the requested AI model, so the gateway refused the request.`;
    case 'rate_limited':
      return `${first} has been making requests too fast. The gateway is cooling things down.`;
    case 'invalid_request':
      return `The request was malformed and the gateway rejected it before running any checks.`;
    case 'upstream_error':
      return `The upstream AI model was unavailable. The gateway reported the failure instead of hiding it.`;
    case 'identity_invalid':
      return `The gateway couldn't verify who was making this request, so it refused to process it.`;
    default:
      return `The gateway made a decision — see the pipeline strip above for which gate fired.`;
  }
}

export function mountNarrator(containerEl) {
  containerEl.innerHTML = `<div class="narrator-card hidden" role="status"></div>`;
  const card = containerEl.querySelector('.narrator-card');

  function show({ verdict, reasonCode, employee, roleName, lens }) {
    const prefix = LENS_FRAMING[lens] || '';
    const body = recapBody(verdict, reasonCode, employee, roleName);
    card.textContent = prefix + body;
    card.dataset.verdict = verdict || 'unknown';
    card.classList.remove('hidden');
  }
  function hide() { card.classList.add('hidden'); }

  return { show, hide };
}
