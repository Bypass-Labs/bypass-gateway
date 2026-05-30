// Admin UI — Role Management Console
// Two modes: Technical (manual CRUD) + AI Assistant (chat-based role config)

// ----- Embed-mode shim ------------------------------------------------------
(function aifwEmbedShim() {
  const params = new URLSearchParams(location.search);
  if (params.get('embed') !== '1') return;
  document.documentElement.classList.add('aifw-embed');
  window.addEventListener('DOMContentLoaded', () => {
    if (window.parent !== window) {
      window.parent.postMessage({ type: 'ready', route: 'admin' }, location.origin);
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

let roles = [];
let catalog = { tools: [], scopes: [], topics: [], models: [] };
let editingRole = null; // null = create, string = edit

// --- Init ---
async function init() {
  try {
    const [r, c] = await Promise.all([
      fetchJSON("/api/admin/roles"),
      fetchJSON("/api/admin/catalog"),
    ]);
    roles = r;
    catalog = c;
    renderRoles();
  } catch (e) {
    showToast("Failed to load: " + e.message, "error");
  }
}

async function fetchJSON(url, opts) {
  const r = await fetch(url, opts);
  if (!r.ok) {
    const txt = await r.text();
    throw new Error(txt || r.statusText);
  }
  return r.json();
}

// --- Tab switching ---
function switchTab(tab) {
  document.getElementById("panel-roles").classList.toggle("hidden", tab !== "roles");
  document.getElementById("panel-ai").classList.toggle("hidden", tab !== "ai");
  document.getElementById("panel-opa").classList.toggle("hidden", tab !== "opa");
  document.getElementById("tab-roles").classList.toggle("tab-active", tab === "roles");
  document.getElementById("tab-ai").classList.toggle("tab-active", tab === "ai");
  document.getElementById("tab-opa").classList.toggle("tab-active", tab === "opa");
  if (tab === "opa") loadOPAPolicy();
}

// --- Role list ---
function renderRoles() {
  const list = document.getElementById("role-list");
  if (roles.length === 0) {
    list.innerHTML = '<div class="text-slate-500 text-sm py-8 text-center">No roles configured.</div>';
    return;
  }
  list.innerHTML = roles.map(r => {
    const allowCount = (r.tools_allow || []).length;
    const denyCount = (r.tools_deny || []).length;
    const scopeCount = (r.scopes_allow || []).length;
    const topicDenyCount = (r.topics_deny || []).length;
    const badges = [];
    if (r.sensitive) badges.push('<span class="badge badge-sensitive">Sensitive</span>');
    (r.tools_allow || []).slice(0, 4).forEach(t =>
      badges.push('<span class="badge badge-allow">' + esc(t) + '</span>'));
    if (allowCount > 4) badges.push('<span class="badge badge-allow">+' + (allowCount - 4) + ' more</span>');
    (r.tools_deny || []).slice(0, 3).forEach(t =>
      badges.push('<span class="badge badge-deny">&#10005; ' + esc(t) + '</span>'));
    if (denyCount > 3) badges.push('<span class="badge badge-deny">+' + (denyCount - 3) + ' more</span>');

    return `
      <div class="role-card" onclick="editRole('${esc(r.name)}')">
        <div class="flex items-center justify-between">
          <div class="role-name">${esc(r.name)}</div>
          <div class="flex gap-2">
            <button class="btn btn-sm btn-secondary" onclick="event.stopPropagation(); editRole('${esc(r.name)}')">Edit</button>
            <button class="btn btn-sm btn-danger" onclick="event.stopPropagation(); deleteRole('${esc(r.name)}')">Delete</button>
          </div>
        </div>
        <div class="role-meta">
          <span class="role-stat"><strong>${allowCount}</strong> tools allowed</span>
          <span class="role-stat"><strong>${denyCount}</strong> denied</span>
          <span class="role-stat"><strong>${scopeCount}</strong> scopes</span>
          <span class="role-stat"><strong>${topicDenyCount}</strong> topics denied</span>
          <span class="role-stat"><strong>${r.tokens_per_day?.toLocaleString() || 0}</strong> tokens/day</span>
        </div>
        <div class="role-badges">${badges.join("")}</div>
      </div>`;
  }).join("");
}

// --- CRUD ---
function openCreateRole() {
  editingRole = null;
  document.getElementById("modal-title").textContent = "Create Role";
  document.getElementById("f-name").value = "";
  document.getElementById("f-name").disabled = false;
  document.getElementById("f-sensitive").value = "false";
  document.getElementById("f-scopes-allow").value = "";
  document.getElementById("f-scopes-deny").value = "";
  document.getElementById("f-pii").value = "redact";
  document.getElementById("f-tokens").value = "50000";
  document.getElementById("f-rpm").value = "30";
  renderChips("f-tools-allow", catalog.tools.map(t => t.name), []);
  renderChips("f-tools-deny", catalog.tools.map(t => t.name), [], true);
  renderChips("f-topics-deny", catalog.topics.map(t => t.id), [], true);
  renderChips("f-models-allow", catalog.models, ["gpt-4o-mini"]);
  document.getElementById("role-modal").classList.remove("hidden");
}

function editRole(name) {
  const r = roles.find(x => x.name === name);
  if (!r) return;
  editingRole = name;
  document.getElementById("modal-title").textContent = "Edit Role: " + name;
  document.getElementById("f-name").value = name;
  document.getElementById("f-name").disabled = true;
  document.getElementById("f-sensitive").value = String(r.sensitive);
  document.getElementById("f-scopes-allow").value = (r.scopes_allow || []).join("\n");
  document.getElementById("f-scopes-deny").value = (r.scopes_deny || []).join("\n");
  document.getElementById("f-pii").value = r.pii_policy || "redact";
  document.getElementById("f-tokens").value = r.tokens_per_day || 50000;
  document.getElementById("f-rpm").value = r.requests_per_minute || 30;
  renderChips("f-tools-allow", catalog.tools.map(t => t.name), r.tools_allow || []);
  renderChips("f-tools-deny", catalog.tools.map(t => t.name), r.tools_deny || [], true);
  renderChips("f-topics-deny", catalog.topics.map(t => t.id), r.topics_deny || [], true);
  renderChips("f-models-allow", catalog.models, r.models_allow || []);
  document.getElementById("role-modal").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("role-modal").classList.add("hidden");
}

async function saveRole(e) {
  e.preventDefault();
  const dto = {
    name: document.getElementById("f-name").value.trim(),
    sensitive: document.getElementById("f-sensitive").value === "true",
    tools_allow: getSelectedChips("f-tools-allow"),
    tools_deny: getSelectedChips("f-tools-deny"),
    scopes_allow: document.getElementById("f-scopes-allow").value.split("\n").map(s => s.trim()).filter(Boolean),
    scopes_deny: document.getElementById("f-scopes-deny").value.split("\n").map(s => s.trim()).filter(Boolean),
    topics_deny: getSelectedChips("f-topics-deny"),
    models_allow: getSelectedChips("f-models-allow"),
    tokens_per_day: parseInt(document.getElementById("f-tokens").value) || 50000,
    requests_per_minute: parseInt(document.getElementById("f-rpm").value) || 30,
    pii_policy: document.getElementById("f-pii").value,
    mode: "block",
  };

  try {
    if (editingRole) {
      await fetchJSON("/api/admin/roles/" + editingRole, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(dto),
      });
      showToast("Role '" + dto.name + "' updated. OPA policy reloaded.", "ok");
    } else {
      await fetchJSON("/api/admin/roles", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(dto),
      });
      showToast("Role '" + dto.name + "' created. OPA policy reloaded.", "ok");
    }
    closeModal();
    roles = await fetchJSON("/api/admin/roles");
    renderRoles();
  } catch (e) {
    showToast("Save failed: " + e.message, "error");
  }
}

async function deleteRole(name) {
  if (!confirm("Delete role '" + name + "'? This takes effect immediately.")) return;
  try {
    await fetchJSON("/api/admin/roles/" + name, { method: "DELETE" });
    showToast("Role '" + name + "' deleted.", "ok");
    roles = await fetchJSON("/api/admin/roles");
    renderRoles();
  } catch (e) {
    showToast("Delete failed: " + e.message, "error");
  }
}

async function resetRoles() {
  if (!confirm("Reset all roles to seed defaults? All custom roles will be lost.")) return;
  try {
    await fetchJSON("/api/admin/reset", { method: "POST" });
    showToast("Roles reset to seed defaults.", "ok");
    roles = await fetchJSON("/api/admin/roles");
    renderRoles();
  } catch (e) {
    showToast("Reset failed: " + e.message, "error");
  }
}

// --- Chip selector ---
function renderChips(containerId, allItems, selected, isDeny) {
  const container = document.getElementById(containerId);
  container.innerHTML = allItems.map(item => {
    const sel = selected.includes(item);
    const cls = sel ? (isDeny ? "chip selected-deny" : "chip selected") : "chip";
    return `<span class="${cls}" data-value="${esc(item)}" onclick="toggleChip(this, ${isDeny || false})">${esc(item)}</span>`;
  }).join("");
}

function toggleChip(el, isDeny) {
  if (isDeny) {
    el.classList.toggle("selected-deny");
  } else {
    el.classList.toggle("selected");
  }
}

function getSelectedChips(containerId) {
  const container = document.getElementById(containerId);
  const chips = container.querySelectorAll(".selected, .selected-deny");
  return Array.from(chips).map(c => c.dataset.value);
}

// --- AI Assistant ---
function transitionToChat() {
  const hero = document.getElementById("ai-hero");
  const suggestions = document.getElementById("ai-suggestions");
  const inputWrapper = document.querySelector(".ai-input-wrapper");
  if (hero) hero.style.display = "none";
  if (suggestions) suggestions.style.display = "none";
  if (inputWrapper) inputWrapper.classList.add("ai-input-fixed");
}

function quickSuggest(btn) {
  const input = document.getElementById("ai-input");
  input.value = btn.textContent;
  sendAIMessage();
}

async function sendAIMessage() {
  const input = document.getElementById("ai-input");
  const msg = input.value.trim();
  if (!msg) return;

  transitionToChat();
  input.value = "";
  input.style.height = "auto";
  addChatMessage("user", msg);

  const typing = addTypingIndicator();

  try {
    const data = await fetchJSON("/api/admin/ai-suggest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: msg }),
    });
    typing.remove();
    addChatMessage("assistant", data.suggestion);
  } catch (e) {
    typing.remove();
    addChatMessage("assistant", "Error: " + e.message);
  }
}

function addChatMessage(role, text) {
  const chat = document.getElementById("ai-chat");
  const div = document.createElement("div");
  div.className = "ai-msg ai-msg-" + role;

  if (role === "assistant") {
    // Normalize smart/curly quotes to straight quotes so JSON parses.
    text = text.replace(/[\u201C\u201D\u201E\u201F\u2033\u2036]/g, '"')
               .replace(/[\u2018\u2019\u201A\u201B\u2032\u2035]/g, "'");

    // Extract code blocks BEFORE escaping so JSON stays valid.
    // Match ```json, ``` , or just detect raw JSON objects.
    const codeBlocks = [];
    let processed = text.replace(/`{3,}json?\s*\n?([\s\S]*?)`{3,}/g, (_, code) => {
      const idx = codeBlocks.length;
      codeBlocks.push(code.trim());
      return "%%CODEBLOCK_" + idx + "%%";
    });
    // Fallback: if no fenced blocks found, try to extract JSON object.
    if (codeBlocks.length === 0) {
      processed = processed.replace(/(\{[\s\S]*?"name"[\s\S]*?\})\s*$/gm, (match) => {
        // Find the balanced braces.
        let depth = 0, start = -1, end = -1;
        for (let i = 0; i < match.length; i++) {
          if (match[i] === '{') { if (start === -1) start = i; depth++; }
          if (match[i] === '}') { depth--; if (depth === 0) { end = i; break; } }
        }
        if (start >= 0 && end > start) {
          const json = match.substring(start, end + 1);
          const idx = codeBlocks.length;
          codeBlocks.push(json);
          return match.substring(0, start) + "%%CODEBLOCK_" + idx + "%%" + match.substring(end + 1);
        }
        return match;
      });
    }

    let html = esc(processed);
    // Restore code blocks with raw (unescaped) content.
    codeBlocks.forEach((code, idx) => {
      html = html.replace("%%CODEBLOCK_" + idx + "%%",
        '<pre><code>' + esc(code) + '</code></pre>' +
        '<button class="ai-apply-btn" onclick="applyAISuggestion(this)">Apply this configuration</button>');
    });
    html = html
      .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
      .replace(/\n/g, '<br>');
    div.innerHTML = html;
  } else {
    div.textContent = text;
  }

  chat.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
}

function addTypingIndicator() {
  const chat = document.getElementById("ai-chat");
  const div = document.createElement("div");
  div.className = "ai-msg ai-msg-assistant ai-typing";
  div.innerHTML = "<span></span><span></span><span></span>";
  chat.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
  return div;
}

function applyAISuggestion(btn) {
  // Walk up to find the nearest code block — handles varying DOM structures.
  let codeText = "";
  const parent = btn.closest(".ai-msg-assistant");
  if (parent) {
    const codeEl = parent.querySelector("pre code");
    if (codeEl) codeText = codeEl.textContent;
  }
  if (!codeText) {
    const pre = btn.previousElementSibling;
    if (pre) {
      const code = pre.querySelector("code");
      if (code) codeText = code.textContent;
    }
  }
  if (!codeText) {
    showToast("Could not find the JSON configuration block.", "warn");
    return;
  }
  try {
    // Normalize smart quotes before parsing.
    codeText = codeText
      .replace(/[\u201C\u201D\u201E\u201F\u2033\u2036]/g, '"')
      .replace(/[\u2018\u2019\u201A\u201B\u2032\u2035]/g, "'");
    const raw = JSON.parse(codeText);
    const dto = normalizeRoleDTO(raw);
    switchTab("roles");
    // Pre-fill the form.
    editingRole = null;
    document.getElementById("modal-title").textContent = "Create Role (AI-suggested)";
    document.getElementById("f-name").value = dto.name;
    document.getElementById("f-name").disabled = false;
    document.getElementById("f-sensitive").value = String(dto.sensitive || false);
    document.getElementById("f-scopes-allow").value = (dto.scopes_allow || []).join("\n");
    document.getElementById("f-scopes-deny").value = (dto.scopes_deny || []).join("\n");
    document.getElementById("f-pii").value = dto.pii_policy || "redact";
    document.getElementById("f-tokens").value = dto.tokens_per_day || 50000;
    document.getElementById("f-rpm").value = dto.requests_per_minute || 30;
    renderChips("f-tools-allow", catalog.tools.map(t => t.name), dto.tools_allow || []);
    renderChips("f-tools-deny", catalog.tools.map(t => t.name), dto.tools_deny || [], true);
    renderChips("f-topics-deny", catalog.topics.map(t => t.id), dto.topics_deny || [], true);
    renderChips("f-models-allow", catalog.models, dto.models_allow || ["gpt-4o-mini"]);
    document.getElementById("role-modal").classList.remove("hidden");
    showToast("AI suggestion loaded into the editor. Review and save.", "ok");
  } catch (e) {
    showToast("Could not parse AI suggestion: " + e.message, "error");
  }
}

// Enter key sends AI message.
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("ai-input").addEventListener("keydown", e => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendAIMessage(); }
  });
});

// --- Normalize AI-generated role JSON ---
function normalizeRoleDTO(raw) {
  const dto = {};
  // Name
  dto.name = raw.name || raw.role_name || raw.role || "";
  // Sensitive
  dto.sensitive = raw.sensitive || false;
  // Tools
  dto.tools_allow = raw.tools_allow || raw.granted_tools || raw.allowed_tools || raw.tools || [];
  dto.tools_deny = raw.tools_deny || raw.denied_tools || raw.blocked_tools || raw.forbidden_tools || [];
  // Scopes
  dto.scopes_allow = raw.scopes_allow || raw.granted_scopes || raw.allowed_scopes || raw.scopes || [];
  dto.scopes_deny = raw.scopes_deny || raw.denied_scopes || raw.blocked_scopes || raw.forbidden_scopes || [];
  // Topics
  dto.topics_deny = raw.topics_deny || raw.denied_topics || raw.blocked_topics || raw.forbidden_topics || [];
  // Models
  dto.models_allow = raw.models_allow || raw.allowed_models || raw.models || ["gpt-4o-mini"];
  // Budgets
  dto.tokens_per_day = raw.tokens_per_day || raw.daily_tokens || raw.token_budget || 50000;
  dto.requests_per_minute = raw.requests_per_minute || raw.rpm || raw.rate_limit || 30;
  // Policy
  dto.pii_policy = raw.pii_policy || raw.pii || "redact";
  dto.mode = raw.mode || "block";
  return dto;
}

// --- Helpers ---
function esc(s) {
  const d = document.createElement("div");
  d.textContent = s;
  return d.innerHTML;
}

function showToast(msg, kind) {
  const host = document.getElementById("toast-host");
  const t = document.createElement("div");
  t.className = "toast toast-" + (kind || "ok");
  t.textContent = msg;
  host.appendChild(t);
  setTimeout(() => t.remove(), 4000);
}

// --- OPA Policy viewer ---
async function loadOPAPolicy() {
  try {
    const data = await fetchJSON("/api/admin/opa-policy");
    document.getElementById("opa-rego").textContent = data.rego_template;
    document.getElementById("opa-data").textContent = JSON.stringify(data.role_data, null, 2);
    document.getElementById("opa-meta").textContent =
      "Engine: " + data.engine + " | Pattern: " + data.pattern + " | Roles: " + data.role_count;
  } catch (e) {
    showToast("Failed to load OPA policy: " + e.message, "error");
  }
}

// --- Boot ---
init();
