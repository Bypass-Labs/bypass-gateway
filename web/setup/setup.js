'use strict';

// ----- i18n -----------------------------------------------------------------
// Self-contained translations for the static chrome + seeded greeting.
// Live AI replies are dynamic (English) unless the backend is told otherwise.
var I18N = {
  en: {
    'header.title': 'Setup',
    'greeting': "Hello! I'd love to help you set up your AI Gateway. What industry or sector does your organization operate in?",
    'quickStarts.label': 'Get started with a prompt:',
    'quickStarts.chip1': '"We\'re a regional bank..."',
    'quickStarts.chip2': '"Set up a support team role"',
    'quickStarts.chip3': '"We need HIPAA compliance"',
    'input.placeholder': 'Describe your organization and how you use AI...',
    'input.send': 'Send',
    'config.header': 'Configuration',
    'config.empty': 'Start a conversation to build your configuration.',
    'action.validate': 'Validate',
    'action.export': 'Export YAML',
    'action.apply': 'Apply to Gateway',
    'msg.noResponse': '(no response)',
    'msg.error': 'Error: {msg}',
    'msg.connectFail': 'Could not connect to setup service. Make sure the Anthropic API key is configured.',
    'apply.confirm': 'Apply this configuration to the gateway? This will overwrite current settings.',
    'notif.valid': 'Configuration is valid ✓',
    'notif.validationIssues': 'Validation issues: {errs}',
    'notif.validateFailed': 'Validate failed: {msg}',
    'notif.exported': 'YAML files downloaded ✓',
    'notif.exportFailed': 'Export failed: {msg}',
    'notif.applied': 'Configuration applied to gateway ✓',
    'notif.applyError': 'Apply: {msg}',
    'notif.applyIncomplete': 'Apply did not complete. Check gateway logs.',
    'notif.applyFailed': 'Apply failed: {msg}',
  },
  ru: {
    'header.title': 'Настройка',
    'greeting': 'Здравствуйте! Я помогу вам настроить ваш AI-шлюз. В какой отрасли или сфере работает ваша организация?',
    'quickStarts.label': 'Начните с подсказки:',
    'quickStarts.chip1': '«Мы — региональный банк...»',
    'quickStarts.chip2': '«Настройте роль для службы поддержки»',
    'quickStarts.chip3': '«Нам нужно соответствие HIPAA»',
    'input.placeholder': 'Опишите вашу организацию и то, как вы используете ИИ...',
    'input.send': 'Отправить',
    'config.header': 'Конфигурация',
    'config.empty': 'Начните диалог, чтобы построить конфигурацию.',
    'action.validate': 'Проверить',
    'action.export': 'Экспорт YAML',
    'action.apply': 'Применить к шлюзу',
    'msg.noResponse': '(нет ответа)',
    'msg.error': 'Ошибка: {msg}',
    'msg.connectFail': 'Не удалось подключиться к службе настройки. Убедитесь, что ключ API Anthropic настроен.',
    'apply.confirm': 'Применить эту конфигурацию к шлюзу? Текущие настройки будут перезаписаны.',
    'notif.valid': 'Конфигурация корректна ✓',
    'notif.validationIssues': 'Проблемы проверки: {errs}',
    'notif.validateFailed': 'Не удалось выполнить проверку: {msg}',
    'notif.exported': 'Файлы YAML загружены ✓',
    'notif.exportFailed': 'Не удалось выполнить экспорт: {msg}',
    'notif.applied': 'Конфигурация применена к шлюзу ✓',
    'notif.applyError': 'Применение: {msg}',
    'notif.applyIncomplete': 'Применение не завершено. Проверьте журналы шлюза.',
    'notif.applyFailed': 'Не удалось применить: {msg}',
  },
};

// Resolve language: ?lang= → localStorage → 'en'. localStorage is authoritative.
var LANG = (function resolveLang() {
  var q = new URLSearchParams(location.search).get('lang');
  var ls = null;
  try { ls = localStorage.getItem('aifw_lang'); } catch (e) { /* storage blocked */ }
  var lang = q || ls || 'en';
  return I18N[lang] ? lang : 'en';
})();

function t(key, vars) {
  var dict = I18N[LANG] || I18N.en;
  var str = (key in dict) ? dict[key] : (key in I18N.en ? I18N.en[key] : key);
  if (vars) {
    str = str.replace(/\{(\w+)\}/g, function(_, name) {
      return (name in vars) ? vars[name] : '{' + name + '}';
    });
  }
  return str;
}

function applyI18n() {
  document.documentElement.setAttribute('lang', LANG);
  document.querySelectorAll('[data-i18n]').forEach(function(el) {
    el.textContent = t(el.getAttribute('data-i18n'));
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach(function(el) {
    el.setAttribute('placeholder', t(el.getAttribute('data-i18n-placeholder')));
  });
}
// ----------------------------------------------------------------------------

// ----- Embed-mode shim ------------------------------------------------------
(function aifwEmbedShim() {
  const params = new URLSearchParams(location.search);
  if (params.get('embed') !== '1') return;
  document.documentElement.classList.add('aifw-embed');
  window.addEventListener('DOMContentLoaded', () => {
    if (window.parent !== window) {
      window.parent.postMessage({ type: 'ready', route: 'setup' }, location.origin);
    }
  });
  window.addEventListener('message', (e) => {
    if (e.origin !== location.origin) return;
    if (e.data?.type === 'lens') {
      document.documentElement.dataset.lens = e.data.value;
    }
  });
})();
// ----------------------------------------------------------------------------

// --- Lightweight Markdown → HTML ---
// Handles: **bold**, *italic*, `code`, ```code blocks```,
// numbered lists, bullet lists (- and *), headings (#), paragraphs.
function renderMarkdown(text) {
  if (!text) return '';

  // Escape HTML entities first
  text = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  // Code blocks (``` ... ```)
  text = text.replace(/```(\w*)\n?([\s\S]*?)```/g, function(_, lang, code) {
    return '<pre><code>' + code.trim() + '</code></pre>';
  });

  // Split into lines for block-level processing
  var lines = text.split('\n');
  var html = [];
  var inList = false;
  var listType = '';

  for (var i = 0; i < lines.length; i++) {
    var line = lines[i];

    // Headings
    var headingMatch = line.match(/^(#{1,4})\s+(.+)/);
    if (headingMatch) {
      if (inList) { html.push('</' + listType + '>'); inList = false; }
      var level = headingMatch[1].length;
      html.push('<h' + (level + 2) + '>' + inlineMarkdown(headingMatch[2]) + '</h' + (level + 2) + '>');
      continue;
    }

    // Bullet list items (- or *)
    var bulletMatch = line.match(/^\s*[-*]\s+(.+)/);
    if (bulletMatch) {
      if (!inList || listType !== 'ul') {
        if (inList) html.push('</' + listType + '>');
        html.push('<ul>');
        inList = true;
        listType = 'ul';
      }
      html.push('<li>' + inlineMarkdown(bulletMatch[1]) + '</li>');
      continue;
    }

    // Numbered list items
    var numMatch = line.match(/^\s*(\d+)[.)]\s+(.+)/);
    if (numMatch) {
      if (!inList || listType !== 'ol') {
        if (inList) html.push('</' + listType + '>');
        html.push('<ol>');
        inList = true;
        listType = 'ol';
      }
      html.push('<li>' + inlineMarkdown(numMatch[2]) + '</li>');
      continue;
    }

    // Close list if we hit a non-list line
    if (inList && line.trim() === '') {
      html.push('</' + listType + '>');
      inList = false;
      continue;
    }
    if (inList && !bulletMatch && !numMatch) {
      html.push('</' + listType + '>');
      inList = false;
    }

    // Empty line = paragraph break
    if (line.trim() === '') {
      continue;
    }

    // Regular paragraph
    html.push('<p>' + inlineMarkdown(line) + '</p>');
  }

  if (inList) html.push('</' + listType + '>');
  return html.join('\n');
}

function inlineMarkdown(text) {
  // Inline code
  text = text.replace(/`([^`]+)`/g, '<code>$1</code>');
  // Bold
  text = text.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  // Italic
  text = text.replace(/\*(.+?)\*/g, '<em>$1</em>');
  return text;
}

// --- State ---
var state = {
  conversationId: null,
  config: null,
};

// --- DOM refs ---
var messagesEl  = document.getElementById('messages');
var userInput   = document.getElementById('userInput');
var sendBtn     = document.getElementById('sendBtn');
var quickStarts = document.getElementById('quickStarts');
var configTree  = document.getElementById('configTree');
var validateBtn = document.getElementById('validateBtn');
var exportBtn   = document.getElementById('exportBtn');
var applyBtn    = document.getElementById('applyBtn');
var notifEl     = document.getElementById('notification');

// --- Notification ---
var notifTimer = null;
function showNotif(msg, type) {
  notifEl.textContent = msg;
  notifEl.className = 'notification ' + type;
  if (notifTimer) clearTimeout(notifTimer);
  notifTimer = setTimeout(function() { notifEl.className = 'notification hidden'; }, 5000);
}

// --- Message rendering ---
function appendMessage(text, role) {
  var el = document.createElement('div');
  el.className = role === 'user' ? 'msg-user' : 'msg-ai';
  if (role === 'user') {
    el.textContent = text;
  } else {
    // AI messages: render markdown to HTML
    el.innerHTML = renderMarkdown(text);
  }
  messagesEl.appendChild(el);
  messagesEl.scrollTop = messagesEl.scrollHeight;
  return el;
}

function showTyping() {
  var el = document.createElement('div');
  el.className = 'typing-indicator';
  el.id = 'typing';
  el.innerHTML = '<span></span><span></span><span></span>';
  messagesEl.appendChild(el);
  messagesEl.scrollTop = messagesEl.scrollHeight;
}

function removeTyping() {
  var el = document.getElementById('typing');
  if (el) el.remove();
}

// --- Config tree rendering ---
function renderConfig(config) {
  if (!config) {
    configTree.innerHTML = '<p class="config-empty">' + t('config.empty') + '</p>';
    return;
  }

  var tools   = config.tools   || [];
  var scopes  = config.scopes  || [];
  var roles   = config.roles   || [];
  var topics  = config.topics  || [];
  var apiKeys = config.api_keys || [];
  var identity = config.identity || {};

  var hasIdentity = identity.method && identity.method !== '';

  configTree.innerHTML = '';

  // Show roles as the primary view — tools and scopes grouped under each role
  if (roles.length > 0) {
    configTree.appendChild(buildRolesWithDetails(roles, tools, scopes));
  }

  // Ungrouped tools (not assigned to any role yet)
  var assignedTools = {};
  roles.forEach(function(r) { (r.tools_allow || []).forEach(function(t) { assignedTools[t] = true; }); });
  var unassignedTools = tools.filter(function(t) { return !assignedTools[t.name]; });
  if (unassignedTools.length > 0) {
    configTree.appendChild(buildSection('Unassigned Tools', unassignedTools.length,
      unassignedTools.map(function(t) { return { name: t.name, desc: t.description || '' }; })));
  } else if (roles.length === 0 && tools.length > 0) {
    configTree.appendChild(buildSection('Tools', tools.length,
      tools.map(function(t) { return { name: t.name, desc: t.description || '' }; })));
  }

  // Scopes not yet visible under roles
  if (roles.length === 0 && scopes.length > 0) {
    configTree.appendChild(buildSection('Scopes', scopes.length,
      scopes.map(function(s) { return { name: s.pattern, desc: s.classification || '' }; })));
  }

  configTree.appendChild(buildSection('Topics', topics.length, topics.map(function(t) { return { name: t.id || t.name || t, desc: t.description || '' }; })));
  configTree.appendChild(buildIdentitySection(hasIdentity, identity));

  // Enable/disable action buttons
  var ready = tools.length >= 1 && roles.length >= 1;
  validateBtn.disabled = !ready;
  exportBtn.disabled   = !ready;
  applyBtn.disabled    = !ready;
}

function buildSection(label, count, items) {
  var section = document.createElement('div');
  section.className = 'tree-section';

  var header = document.createElement('div');
  header.className = 'tree-section-header';

  var icon = document.createElement('span');
  icon.className = 'status-icon ' + (count > 0 ? 'has-items' : 'empty');
  icon.textContent = count > 0 ? '✓' : '○';

  var labelSpan = document.createElement('span');
  labelSpan.textContent = label;

  var countBadge = document.createElement('span');
  countBadge.className = 'tree-count';
  countBadge.textContent = count;

  header.appendChild(icon);
  header.appendChild(labelSpan);
  header.appendChild(countBadge);
  section.appendChild(header);

  if (items.length > 0) {
    var list = document.createElement('div');
    list.className = 'tree-items';
    items.forEach(function(item) {
      if (!item.name || item.name.trim() === '') return; // skip empty entries
      var row = document.createElement('div');
      row.className = 'tree-item';
      var name = document.createElement('span');
      name.className = 'tree-item-name';
      name.textContent = item.name;
      row.appendChild(name);
      if (item.desc) {
        var desc = document.createElement('span');
        desc.className = 'tree-item-desc';
        desc.textContent = ' — ' + item.desc;
        row.appendChild(desc);
      }
      list.appendChild(row);
    });
    section.appendChild(list);
  }

  return section;
}

function buildRolesWithDetails(roles, tools, scopes) {
  var section = document.createElement('div');
  section.className = 'tree-section';

  var header = document.createElement('div');
  header.className = 'tree-section-header';
  var icon = document.createElement('span');
  icon.className = 'status-icon has-items';
  icon.textContent = '✓';
  var label = document.createElement('span');
  label.textContent = 'Roles';
  var countBadge = document.createElement('span');
  countBadge.className = 'tree-count';
  countBadge.textContent = roles.length;
  header.appendChild(icon);
  header.appendChild(label);
  header.appendChild(countBadge);
  section.appendChild(header);

  roles.forEach(function(r) {
    if (!r.name && !r.role_name) return;
    var roleName = r.name || r.role_name;
    var roleDiv = document.createElement('div');
    roleDiv.className = 'tree-role';

    var roleHeader = document.createElement('div');
    roleHeader.className = 'tree-role-name';
    roleHeader.textContent = roleName;
    roleDiv.appendChild(roleHeader);

    var allowed = r.tools_allow || [];
    if (allowed.length > 0) {
      var toolsRow = document.createElement('div');
      toolsRow.className = 'tree-role-sub';
      toolsRow.innerHTML = '<span class="tree-sub-label">Allow:</span> ' +
        allowed.map(function(t) { return '<span class="tree-chip allow">' + t + '</span>'; }).join(' ');
      roleDiv.appendChild(toolsRow);
    }

    var denied = r.tools_deny || [];
    if (denied.length > 0) {
      var denyRow = document.createElement('div');
      denyRow.className = 'tree-role-sub';
      denyRow.innerHTML = '<span class="tree-sub-label">Deny:</span> ' +
        denied.map(function(t) { return '<span class="tree-chip deny">' + t + '</span>'; }).join(' ');
      roleDiv.appendChild(denyRow);
    }

    var scopesAllow = r.scopes_allow || [];
    if (scopesAllow.length > 0) {
      var scopeRow = document.createElement('div');
      scopeRow.className = 'tree-role-sub';
      scopeRow.innerHTML = '<span class="tree-sub-label">Scopes:</span> ' +
        scopesAllow.map(function(s) { return '<span class="tree-chip scope">' + s + '</span>'; }).join(' ');
      roleDiv.appendChild(scopeRow);
    }

    section.appendChild(roleDiv);
  });

  return section;
}

function buildIdentitySection(hasIdentity, identity) {
  var section = document.createElement('div');
  section.className = 'tree-section';

  var header = document.createElement('div');
  header.className = 'tree-section-header';

  var icon = document.createElement('span');
  icon.className = 'status-icon ' + (hasIdentity ? 'has-items' : 'empty');
  icon.textContent = hasIdentity ? '✓' : '○';

  var label = document.createElement('span');
  label.textContent = 'Identity';

  header.appendChild(icon);
  header.appendChild(label);
  section.appendChild(header);

  if (hasIdentity && identity) {
    var list = document.createElement('div');
    list.className = 'tree-items';

    var row = document.createElement('div');
    row.className = 'tree-item';
    var name = document.createElement('span');
    name.className = 'tree-item-name';
    name.textContent = identity.method;
    row.appendChild(name);

    if (identity.issuers && identity.issuers.length > 0) {
      var desc = document.createElement('span');
      desc.className = 'tree-item-desc';
      desc.textContent = ' — ' + identity.issuers[0];
      row.appendChild(desc);
    }
    list.appendChild(row);
    section.appendChild(list);
  }

  return section;
}

// --- API calls ---
var tenant = document.body.dataset.tenant || 'acme';

async function startConversation() {
  var res = await fetch('/api/setup/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tenant: tenant }),
  });
  if (!res.ok) throw new Error('Failed to start conversation: ' + res.status);
  return res.json();
}

async function sendMessageAPI(text) {
  var res = await fetch('/api/setup/message', {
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
    var data = await sendMessageAPI(text);
    removeTyping();
    appendMessage(data.response || t('msg.noResponse'), 'ai');
    if (data.config) {
      state.config = data.config;
      renderConfig(data.config);
    }
  } catch (err) {
    removeTyping();
    appendMessage(t('msg.error', { msg: err.message }), 'ai');
  } finally {
    sendBtn.disabled = false;
    userInput.focus();
  }
}

// --- Validate ---
validateBtn.addEventListener('click', async function() {
  if (!state.conversationId) return;
  validateBtn.disabled = true;
  try {
    var res = await fetch('/api/setup/validate/' + state.conversationId, { method: 'POST' });
    var data = await res.json();
    if (data.valid) {
      showNotif(t('notif.valid'), 'ok');
    } else {
      var errs = (data.errors || []).map(function(e) {
        return (e.field || '') + ': ' + (e.message || e);
      }).join('; ');
      showNotif(t('notif.validationIssues', { errs: errs }), 'error');
    }
  } catch (err) {
    showNotif(t('notif.validateFailed', { msg: err.message }), 'error');
  } finally {
    validateBtn.disabled = false;
  }
});

// --- Export ---
exportBtn.addEventListener('click', async function() {
  if (!state.conversationId) return;
  exportBtn.disabled = true;
  try {
    var res = await fetch('/api/setup/export/' + state.conversationId, { method: 'POST' });
    var data = await res.json();
    if (data.catalog_yaml) downloadText('catalog.yaml', data.catalog_yaml);
    if (data.roles_yaml)   downloadText('roles.yaml',   data.roles_yaml);
    if (data.tenant_yaml)  downloadText('tenant.yaml',  data.tenant_yaml);
    showNotif(t('notif.exported'), 'ok');
  } catch (err) {
    showNotif(t('notif.exportFailed', { msg: err.message }), 'error');
  } finally {
    exportBtn.disabled = false;
  }
});

function downloadText(filename, text) {
  var blob = new Blob([text], { type: 'text/yaml' });
  var url  = URL.createObjectURL(blob);
  var a    = document.createElement('a');
  a.href     = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// --- Apply ---
applyBtn.addEventListener('click', async function() {
  if (!state.conversationId) return;
  if (!confirm(t('apply.confirm'))) return;
  applyBtn.disabled = true;
  try {
    var res = await fetch('/api/setup/apply/' + state.conversationId, { method: 'POST' });
    var data = await res.json();
    if (data.applied) {
      showNotif(t('notif.applied'), 'ok');
    } else if (data.error) {
      showNotif(t('notif.applyError', { msg: data.error }), 'error');
    } else {
      showNotif(t('notif.applyIncomplete'), 'error');
    }
  } catch (err) {
    showNotif(t('notif.applyFailed', { msg: err.message }), 'error');
  } finally {
    applyBtn.disabled = false;
  }
});

// --- Event listeners ---
sendBtn.addEventListener('click', function() { handleSend(userInput.value); });
userInput.addEventListener('keydown', function(e) {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    handleSend(userInput.value);
  }
});

document.querySelectorAll('.qs-chip').forEach(function(btn) {
  btn.addEventListener('click', function() {
    var text = btn.textContent.replace(/^["«]|["»]$/g, '');
    handleSend(text);
  });
});

// --- Init ---
(async function init() {
  applyI18n();
  renderConfig(null);
  try {
    var data = await startConversation();
    state.conversationId = data.conversation_id;
    // The backend greeting is AI-generated (English). For non-English UI, show
    // the localized seeded greeting so the opening message matches the chrome.
    if (LANG !== 'en') {
      appendMessage(t('greeting'), 'ai');
    } else if (data.greeting) {
      appendMessage(data.greeting, 'ai');
    }
  } catch (err) {
    appendMessage(t('msg.connectFail'), 'ai');
  }
})();
