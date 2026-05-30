// console.js — native interactive "Chat as an employee" console.
// mountConsole renders a two-column picker+chat UI into the employees drawer
// body. No iframe, no classic shell — this is the demo's hands-on heart.

const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const initials = (name) =>
  String(name || '?').split(/\s+/).map((s) => s[0]).slice(0, 2).join('').toUpperCase();

// Stable department order matching the live /api/employees data.
const DEPT_ORDER = [
  'Executive', 'Retail Banking', 'Commercial Lending', 'Treasury & Finance',
  'Risk & Compliance', 'Legal', 'Operations', 'IT & InfoSec', 'Marketing',
  'Wealth Management', 'Human Resources',
];

// Role permissions are stable per role for the page session, so cache them.
const roleCache = new Map();
function fetchRole(role) {
  if (roleCache.has(role)) return Promise.resolve(roleCache.get(role));
  return fetch('/api/role/' + encodeURIComponent(role))
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => { roleCache.set(role, data); return data; })
    .catch(() => null);
}

export function mountConsole(containerEl, { employees, scenarios, runScenario }) {
  let selected = null;

  containerEl.innerHTML = `
    <div class="console">
      <div class="con-picker">
        <div class="con-search-wrap">
          <input class="con-search" type="text" placeholder="Search 100 employees…" aria-label="Search employees" />
        </div>
        <div class="con-list" role="listbox" aria-label="Employees"></div>
      </div>
      <div class="con-chat">
        <div class="con-empty">
          <div class="con-empty-icon">👥</div>
          <div class="con-empty-title">Pick someone to chat as</div>
          <div class="con-empty-sub">Choose an employee on the left to send prompts through the AI Gateway with their role's permissions.</div>
        </div>
      </div>
    </div>
  `;

  const searchEl = containerEl.querySelector('.con-search');
  const listEl = containerEl.querySelector('.con-list');
  const chatEl = containerEl.querySelector('.con-chat');

  // ---- Left column: employee picker ----------------------------------
  function renderList(filter) {
    const q = (filter || '').trim().toLowerCase();
    const match = (e) =>
      !q ||
      e.full_name.toLowerCase().includes(q) ||
      (e.title || '').toLowerCase().includes(q) ||
      (e.role || '').toLowerCase().includes(q);

    const byDept = new Map();
    for (const e of employees) {
      if (!match(e)) continue;
      if (!byDept.has(e.department)) byDept.set(e.department, []);
      byDept.get(e.department).push(e);
    }

    const depts = [...byDept.keys()].sort(
      (a, b) => DEPT_ORDER.indexOf(a) - DEPT_ORDER.indexOf(b));

    if (depts.length === 0) {
      listEl.innerHTML = '<div class="con-noresult">No employees match.</div>';
      return;
    }

    listEl.innerHTML = depts.map((dept) => {
      const rows = byDept.get(dept).map((e) => `
        <button class="con-emp${selected && selected.slug === e.slug ? ' is-selected' : ''}"
                data-slug="${esc(e.slug)}" role="option"
                aria-selected="${selected && selected.slug === e.slug}">
          <span class="con-emp-avatar">${esc(e.avatar || initials(e.full_name))}</span>
          <span class="con-emp-meta">
            <span class="con-emp-name">${esc(e.full_name)}</span>
            <span class="con-emp-title">${esc(e.title || '')}</span>
          </span>
          <span class="con-emp-role">${esc(e.role || '')}</span>
        </button>
      `).join('');
      return `<div class="con-dept">
        <div class="con-dept-label">${esc(dept)}</div>
        ${rows}
      </div>`;
    }).join('');
  }

  searchEl.addEventListener('input', () => renderList(searchEl.value));

  listEl.addEventListener('click', (e) => {
    const btn = e.target.closest('.con-emp');
    if (!btn) return;
    const emp = employees.find((x) => x.slug === btn.dataset.slug);
    if (emp) selectEmployee(emp);
  });

  // ---- Right column: chat --------------------------------------------
  function selectEmployee(emp) {
    selected = emp;
    renderList(searchEl.value);
    renderChatShell(emp);
  }

  function renderChatShell(emp) {
    const empScenarios = scenarios.filter((s) => s.employee_slug === emp.slug);
    const chips = empScenarios.map((s) => `
      <button class="con-chip" data-prompt="${esc(s.prompt)}" title="${esc(s.description || s.title)}">
        ${esc(s.title)}
      </button>`).join('');

    chatEl.innerHTML = `
      <div class="con-acting">
        <span class="con-acting-avatar">${esc(emp.avatar || initials(emp.full_name))}</span>
        <span class="con-acting-meta">
          <span class="con-acting-name">${esc(emp.full_name)}</span>
          <span class="con-acting-title">${esc(emp.title || '')} · ${esc(emp.role || '')}</span>
        </span>
        <button class="con-perms-toggle" type="button" aria-expanded="false">Permissions ▾</button>
      </div>
      <div class="con-perms" hidden></div>
      <div class="con-transcript" aria-live="polite"></div>
      <div class="con-compose">
        <div class="con-chips" role="group" aria-label="Try a scenario">${chips || ''}</div>
        <div class="con-input-row">
          <textarea class="con-textarea" rows="1" placeholder="Type a prompt as ${esc(emp.full_name)}…" aria-label="Prompt"></textarea>
          <button class="con-send" type="button">Send</button>
        </div>
      </div>
    `;

    const permsEl = chatEl.querySelector('.con-perms');
    const toggleEl = chatEl.querySelector('.con-perms-toggle');
    const transcriptEl = chatEl.querySelector('.con-transcript');
    const textareaEl = chatEl.querySelector('.con-textarea');
    const sendEl = chatEl.querySelector('.con-send');
    const chipsEl = chatEl.querySelector('.con-chips');

    // Permissions summary (collapsible, lazy-fetched).
    toggleEl.addEventListener('click', () => {
      const open = permsEl.hidden;
      permsEl.hidden = !open;
      toggleEl.setAttribute('aria-expanded', String(open));
      toggleEl.textContent = open ? 'Permissions ▴' : 'Permissions ▾';
      if (open && permsEl.dataset.loaded !== '1') {
        permsEl.dataset.loaded = '1';
        permsEl.innerHTML = '<div class="con-perms-loading">Loading role…</div>';
        fetchRole(emp.role).then((role) => renderPerms(permsEl, role));
      }
    });

    // Sending logic, scoped to this employee's shell.
    let inFlight = false;
    async function send(prompt) {
      const text = (prompt ?? textareaEl.value).trim();
      if (!text || inFlight) return;
      inFlight = true;
      sendEl.disabled = true;
      textareaEl.value = '';
      autosize(textareaEl);

      appendUser(transcriptEl, text);
      const typing = appendTyping(transcriptEl);

      try {
        const resp = await runScenario(emp, text);
        typing.remove();
        appendResponse(transcriptEl, resp);
      } catch (err) {
        typing.remove();
        appendError(transcriptEl, err);
      } finally {
        inFlight = false;
        sendEl.disabled = false;
        textareaEl.focus();
      }
    }

    sendEl.addEventListener('click', () => send());
    textareaEl.addEventListener('input', () => autosize(textareaEl));
    textareaEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
    });
    chipsEl.addEventListener('click', (e) => {
      const chip = e.target.closest('.con-chip');
      if (chip) send(chip.dataset.prompt);
    });

    textareaEl.focus();
  }

  // Default to the first employee so the console is never empty on open.
  if (employees.length) selectEmployee(employees[0]);
  renderList('');

  return { selectEmployee };
}

// ---- transcript rendering helpers ------------------------------------

function appendUser(transcriptEl, text) {
  const turn = document.createElement('div');
  turn.className = 'con-turn';
  turn.innerHTML = `<div class="msg-user">${esc(text)}</div>`;
  transcriptEl.appendChild(turn);
  scrollEnd(transcriptEl);
  return turn;
}

function appendTyping(transcriptEl) {
  const t = document.createElement('div');
  t.className = 'con-turn';
  t.innerHTML = '<div class="msg-typing"><span></span><span></span><span></span></div>';
  transcriptEl.appendChild(t);
  scrollEnd(transcriptEl);
  return t;
}

function appendResponse(transcriptEl, resp) {
  const verdict = resp.verdict || 'block';
  let cls = 'msg-block';
  let body;
  if (verdict === 'allow') {
    cls = 'msg-allow';
    body = esc(resp.llm_response || '✓ Allowed');
  } else if (verdict === 'allow_restricted') {
    cls = 'msg-restricted';
    const stripped = (resp.tools_stripped || []).length
      ? `<div class="con-stripped">Tools stripped: ${(resp.tools_stripped || []).map(esc).join(', ')}</div>`
      : '';
    body = esc(resp.llm_response || 'Restricted response') + stripped;
  } else {
    body = `Blocked — ${esc(resp.reason_code || 'policy')}`;
  }

  const pipes = (resp.stage_results || []).map((s) => {
    const failed = s.status === 'block' || s.status === 'fail';
    const title = s.detail ? ` title="${esc(s.detail)}"` : '';
    return `<span class="pipe ${failed ? 'fail' : ''}"${title}>${esc(s.stage)} ${failed ? '✕' : '✓'}</span>`;
  }).join('');

  const turn = document.createElement('div');
  turn.className = 'con-turn';
  turn.innerHTML = `
    <div class="${cls}">${body}</div>
    ${pipes ? `<div class="pipeline con-pipeline">${pipes}</div>` : ''}
  `;
  transcriptEl.appendChild(turn);
  scrollEnd(transcriptEl);
}

function appendError(transcriptEl, err) {
  const turn = document.createElement('div');
  turn.className = 'con-turn';
  turn.innerHTML = `<div class="msg-block">Request failed — ${esc(err?.message || err)}</div>`;
  transcriptEl.appendChild(turn);
  scrollEnd(transcriptEl);
}

function renderPerms(el, role) {
  if (!role) {
    el.innerHTML = '<div class="con-perms-loading">Role details unavailable.</div>';
    return;
  }
  const group = (label, items, kind) => {
    if (!items || !items.length) return '';
    const tags = items.map((i) => `<span class="con-tag ${kind}">${esc(i)}</span>`).join('');
    return `<div class="con-perms-group"><span class="con-perms-label">${label}</span><div class="con-tags">${tags}</div></div>`;
  };
  el.innerHTML =
    group('Allowed tools', role.tool_allow, 'ok') +
    group('Denied tools', role.tool_deny, 'block') +
    group('Denied topics', role.topic_deny, 'warn') ||
    '<div class="con-perms-loading">No explicit permissions.</div>';
}

function autosize(ta) {
  ta.style.height = 'auto';
  ta.style.height = Math.min(ta.scrollHeight, 140) + 'px';
}

function scrollEnd(el) {
  el.scrollTop = el.scrollHeight;
}
