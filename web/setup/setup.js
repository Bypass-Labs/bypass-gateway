'use strict';

// --- State ---
const state = {
  conversationId: null,
  config: null,
};

// --- DOM refs ---
const messagesEl  = document.getElementById('messages');
const userInput   = document.getElementById('userInput');
const sendBtn     = document.getElementById('sendBtn');
const quickStarts = document.getElementById('quickStarts');
const configTree  = document.getElementById('configTree');
const validateBtn = document.getElementById('validateBtn');
const exportBtn   = document.getElementById('exportBtn');
const applyBtn    = document.getElementById('applyBtn');
const notifEl     = document.getElementById('notification');

// --- Notification ---
let notifTimer = null;
function showNotif(msg, type) {
  notifEl.textContent = msg;
  notifEl.className = 'notification ' + type;
  if (notifTimer) clearTimeout(notifTimer);
  notifTimer = setTimeout(() => { notifEl.className = 'notification hidden'; }, 5000);
}

// --- Message rendering ---
function appendMessage(text, role) {
  const el = document.createElement('div');
  el.className = role === 'user' ? 'msg-user' : 'msg-ai';
  el.textContent = text;
  messagesEl.appendChild(el);
  messagesEl.scrollTop = messagesEl.scrollHeight;
  return el;
}

function showTyping() {
  const el = document.createElement('div');
  el.className = 'typing-indicator';
  el.id = 'typing';
  el.innerHTML = '<span></span><span></span><span></span>';
  messagesEl.appendChild(el);
  messagesEl.scrollTop = messagesEl.scrollHeight;
}

function removeTyping() {
  const el = document.getElementById('typing');
  if (el) el.remove();
}

// --- Config tree rendering ---
function renderConfig(config) {
  if (!config) {
    configTree.innerHTML = '<p class="config-empty">Start a conversation to build your configuration.</p>';
    return;
  }

  const tools   = config.tools   || [];
  const scopes  = config.scopes  || [];
  const roles   = config.roles   || [];
  const topics  = config.topics  || [];
  const apiKeys = config.api_keys || [];
  const identity = config.identity;

  const hasIdentity = identity && (identity.org_name || identity.domain);

  configTree.innerHTML = '';
  configTree.appendChild(buildSection('Tools',    tools.length,  tools.map(t => ({ name: t.name, desc: t.description }))));
  configTree.appendChild(buildSection('Scopes',   scopes.length, scopes.map(s => ({ name: s.pattern, desc: s.classification }))));
  configTree.appendChild(buildSection('Roles',    roles.length,  roles.map(r => ({ name: r.role_name || r.name, desc: '' }))));
  configTree.appendChild(buildSection('Topics',   topics.length, topics.map(t => ({ name: t.name || t, desc: '' }))));
  configTree.appendChild(buildSection('API Keys', apiKeys.length, apiKeys.map(k => ({ name: k.provider || k.name || k, desc: '' }))));
  configTree.appendChild(buildIdentitySection(hasIdentity, identity));

  // Enable/disable action buttons
  const ready = tools.length >= 1 && roles.length >= 1;
  validateBtn.disabled = !ready;
  exportBtn.disabled   = !ready;
  applyBtn.disabled    = !ready;
}

function buildSection(label, count, items) {
  const section = document.createElement('div');
  section.className = 'tree-section';

  const header = document.createElement('div');
  header.className = 'tree-section-header';

  const icon = document.createElement('span');
  icon.className = 'status-icon ' + (count > 0 ? 'has-items' : 'empty');
  icon.textContent = count > 0 ? '✓' : '○';

  const labelSpan = document.createElement('span');
  labelSpan.textContent = label;

  const countBadge = document.createElement('span');
  countBadge.className = 'tree-count';
  countBadge.textContent = count;

  header.appendChild(icon);
  header.appendChild(labelSpan);
  header.appendChild(countBadge);
  section.appendChild(header);

  if (items.length > 0) {
    const list = document.createElement('div');
    list.className = 'tree-items';
    items.forEach(item => {
      const row = document.createElement('div');
      row.className = 'tree-item';
      const name = document.createElement('span');
      name.className = 'tree-item-name';
      name.textContent = item.name;
      row.appendChild(name);
      if (item.desc) {
        const desc = document.createElement('span');
        desc.className = 'tree-item-desc';
        desc.textContent = '— ' + item.desc;
        row.appendChild(desc);
      }
      list.appendChild(row);
    });
    section.appendChild(list);
  }

  return section;
}

function buildIdentitySection(hasIdentity, identity) {
  const section = document.createElement('div');
  section.className = 'tree-section';

  const header = document.createElement('div');
  header.className = 'tree-section-header';

  const icon = document.createElement('span');
  icon.className = 'status-icon ' + (hasIdentity ? 'has-items' : 'empty');
  icon.textContent = hasIdentity ? '✓' : '○';

  const label = document.createElement('span');
  label.textContent = 'Identity';

  header.appendChild(icon);
  header.appendChild(label);
  section.appendChild(header);

  if (hasIdentity && identity) {
    const list = document.createElement('div');
    list.className = 'tree-items';
    if (identity.org_name) {
      const row = document.createElement('div');
      row.className = 'tree-item';
      const name = document.createElement('span');
      name.className = 'tree-item-name';
      name.textContent = identity.org_name;
      if (identity.domain) {
        const desc = document.createElement('span');
        desc.className = 'tree-item-desc';
        desc.textContent = '— ' + identity.domain;
        row.appendChild(name);
        row.appendChild(desc);
      } else {
        row.appendChild(name);
      }
      list.appendChild(row);
    }
    section.appendChild(list);
  }

  return section;
}

// --- API calls ---
const tenant = document.body.dataset.tenant || 'default';

async function startConversation() {
  const res = await fetch('/api/setup/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tenant }),
  });
  if (!res.ok) throw new Error('Failed to start conversation: ' + res.status);
  return res.json();
}

async function sendMessage(text) {
  const res = await fetch('/api/setup/message', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ conversation_id: state.conversationId, message: text }),
  });
  if (!res.ok) throw new Error('Server error: ' + res.status);
  return res.json();
}

// --- Send flow ---
async function handleSend(text) {
  text = text.trim();
  if (!text || !state.conversationId) return;

  // Hide quick starts on first send
  if (quickStarts.style.display !== 'none') {
    quickStarts.style.display = 'none';
  }

  appendMessage(text, 'user');
  userInput.value = '';
  sendBtn.disabled = true;
  showTyping();

  try {
    const data = await sendMessage(text);
    removeTyping();
    appendMessage(data.response || '(no response)', 'ai');
    if (data.config) {
      state.config = data.config;
      renderConfig(data.config);
    }
  } catch (err) {
    removeTyping();
    appendMessage('Error: ' + err.message, 'ai');
  } finally {
    sendBtn.disabled = false;
    userInput.focus();
  }
}

// --- Validate ---
validateBtn.addEventListener('click', async () => {
  if (!state.conversationId) return;
  validateBtn.disabled = true;
  try {
    const res = await fetch('/api/setup/validate/' + state.conversationId, { method: 'POST' });
    const data = await res.json();
    if (data.valid) {
      showNotif('Configuration is valid.', 'ok');
    } else {
      const errs = (data.errors || []).join('\n');
      showNotif('Validation errors:\n' + errs, 'error');
    }
  } catch (err) {
    showNotif('Validate failed: ' + err.message, 'error');
  } finally {
    validateBtn.disabled = false;
  }
});

// --- Export ---
exportBtn.addEventListener('click', async () => {
  if (!state.conversationId) return;
  exportBtn.disabled = true;
  try {
    const res = await fetch('/api/setup/export/' + state.conversationId, { method: 'POST' });
    const data = await res.json();
    if (data.catalog_yaml) downloadText('catalog.yaml', data.catalog_yaml);
    if (data.roles_yaml)   downloadText('roles.yaml',   data.roles_yaml);
    if (data.tenant_yaml)  downloadText('tenant.yaml',  data.tenant_yaml);
    showNotif('YAML files downloaded.', 'ok');
  } catch (err) {
    showNotif('Export failed: ' + err.message, 'error');
  } finally {
    exportBtn.disabled = false;
  }
});

function downloadText(filename, text) {
  const blob = new Blob([text], { type: 'text/yaml' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// --- Apply ---
applyBtn.addEventListener('click', async () => {
  if (!state.conversationId) return;
  if (!confirm('Apply this configuration to the gateway? This will overwrite current settings.')) return;
  applyBtn.disabled = true;
  try {
    const res = await fetch('/api/setup/apply/' + state.conversationId, { method: 'POST' });
    const data = await res.json();
    if (data.applied) {
      showNotif('Configuration applied to gateway.', 'ok');
    } else {
      showNotif('Apply did not complete. Check gateway logs.', 'error');
    }
  } catch (err) {
    showNotif('Apply failed: ' + err.message, 'error');
  } finally {
    applyBtn.disabled = false;
  }
});

// --- Event listeners ---
sendBtn.addEventListener('click', () => handleSend(userInput.value));
userInput.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    handleSend(userInput.value);
  }
});

document.querySelectorAll('.qs-chip').forEach(btn => {
  btn.addEventListener('click', () => {
    // Strip surrounding quotes from display text
    const text = btn.textContent.replace(/^"|"$/g, '');
    handleSend(text);
  });
});

// --- Init ---
(async function init() {
  renderConfig(null);
  try {
    const data = await startConversation();
    state.conversationId = data.conversation_id;
    if (data.greeting) {
      appendMessage(data.greeting, 'ai');
    }
  } catch (err) {
    appendMessage('Could not connect to setup service: ' + err.message, 'ai');
  }
})();
