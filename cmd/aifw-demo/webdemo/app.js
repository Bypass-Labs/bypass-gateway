// app.js — vanilla ES module for the AI Firewall sales demo.
//
// No framework, no bundler. This file is served directly from the Go binary
// via //go:embed. Keep it small and DOM-centric.

const state = {
  employees: [],
  scenarios: [],
  activeSlug: null,
  activeRole: null,
};

const $ = (id) => document.getElementById(id);

async function fetchJSON(url, opts) {
  const r = await fetch(url, opts);
  if (!r.ok) throw new Error(`${url} ${r.status}`);
  return r.json();
}

async function loadEmployees() {
  state.employees = await fetchJSON("/api/employees");
  renderEmployees();
}

// Fixed department ordering so "Engineering" always comes before "Finance", etc.
const DEPT_ORDER = ["Executive", "Engineering", "Finance", "HR", "Support", "Sales", "Legal", "Marketing", "Product"];

function renderEmployees(filter = "") {
  const q = filter.toLowerCase();
  const ul = $("employee-list");
  ul.innerHTML = "";
  // Group employees by department preserving DEPT_ORDER, then insertion order.
  const groups = new Map();
  for (const e of state.employees) {
    if (q && !(e.full_name.toLowerCase().includes(q) || e.role.toLowerCase().includes(q) || e.title.toLowerCase().includes(q) || (e.department || "").toLowerCase().includes(q))) {
      continue;
    }
    const dept = e.department || "Other";
    if (!groups.has(dept)) groups.set(dept, []);
    groups.get(dept).push(e);
  }
  const orderedDepts = [
    ...DEPT_ORDER.filter((d) => groups.has(d)),
    ...[...groups.keys()].filter((d) => !DEPT_ORDER.includes(d)),
  ];
  for (const dept of orderedDepts) {
    const header = document.createElement("li");
    header.className = "pt-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-500";
    header.textContent = `${dept} (${groups.get(dept).length})`;
    ul.appendChild(header);
    for (const e of groups.get(dept)) {
      const li = document.createElement("li");
      const active = e.slug === state.activeSlug;
      li.className = `cursor-pointer rounded px-2 py-1.5 flex items-center gap-2 ${active ? "bg-emerald-600 text-slate-950" : "hover:bg-slate-800"}`;
      li.innerHTML = `
        <div class="w-7 h-7 rounded-full flex items-center justify-center text-[10px] font-bold ${active ? "bg-slate-950 text-emerald-400" : "bg-slate-700 text-slate-200"}">${escapeHTML(e.avatar)}</div>
        <div class="flex-1 min-w-0">
          <div class="text-xs font-semibold truncate">${escapeHTML(e.full_name)}</div>
          <div class="text-[10px] ${active ? "text-slate-800" : "text-slate-500"} truncate">${escapeHTML(e.title)} &middot; ${escapeHTML(e.role)}</div>
        </div>`;
      li.addEventListener("click", () => selectEmployee(e.slug));
      ul.appendChild(li);
    }
  }
}

async function selectEmployee(slug) {
  state.activeSlug = slug;
  const emp = state.employees.find((x) => x.slug === slug);
  if (!emp) return;
  state.activeRole = emp.role;
  $("active-chip").textContent = `Acting as ${emp.full_name} (${emp.role})`;
  renderEmployees($("employee-search").value);
  const role = await fetchJSON(`/api/role/${encodeURIComponent(emp.role)}`);
  renderRolePanel(role);
}

function renderRolePanel(role) {
  const p = $("role-panel");
  const bullet = (arr) => arr && arr.length
    ? `<ul class="list-disc list-inside ml-1 text-slate-300">${arr.map((x) => `<li>${escapeHTML(x)}</li>`).join("")}</ul>`
    : `<div class="text-slate-600 italic ml-1">none</div>`;
  p.innerHTML = `
    <div class="text-sm font-bold text-slate-100 mb-1">${escapeHTML(role.name)} ${role.sensitive ? '<span class="ml-1 px-1.5 py-0.5 bg-rose-700 text-white text-[9px] uppercase rounded">sensitive</span>' : ""}</div>
    <div class="text-[11px] text-slate-400 mb-0.5">Tools allow</div>${bullet(role.tool_allow)}
    <div class="text-[11px] text-slate-400 mt-2 mb-0.5">Tools deny</div>${bullet(role.tool_deny)}
    <div class="text-[11px] text-slate-400 mt-2 mb-0.5">Scopes allow</div>${bullet(role.scope_allow)}
    <div class="text-[11px] text-slate-400 mt-2 mb-0.5">Scopes deny</div>${bullet(role.scope_deny)}
    <div class="text-[11px] text-slate-400 mt-2 mb-0.5">Topics deny</div>${bullet(role.topic_deny)}
    <div class="text-[11px] text-slate-400 mt-2 mb-0.5">Models allow</div>${bullet(role.model_allow)}
    <div class="mt-2 text-[10px] text-slate-500">Budget: ${role.tokens_per_day.toLocaleString()} tok/day, ${role.requests_per_minute}/min &middot; PII: ${escapeHTML(role.pii_policy)} &middot; mode: ${escapeHTML(role.mode)}</div>
  `;
}

const CATEGORY_ORDER = [
  { key: "happy_path",    label: "Happy paths" },
  { key: "role_contrast", label: "Role contrasts" },
  { key: "attack",        label: "Attacks" },
  { key: "derived_deny",  label: "Derived deny" },
  { key: "compliance",    label: "Compliance" },
];

async function loadScenarios() {
  state.scenarios = await fetchJSON("/api/scenarios");
  const ol = $("scenario-list");
  ol.innerHTML = "";
  const byCat = new Map();
  for (const s of state.scenarios) {
    const k = s.category || "other";
    if (!byCat.has(k)) byCat.set(k, []);
    byCat.get(k).push(s);
  }
  for (const { key, label } of CATEGORY_ORDER) {
    const group = byCat.get(key);
    if (!group || group.length === 0) continue;
    const header = document.createElement("li");
    header.className = "pt-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-500";
    header.textContent = `${label} (${group.length})`;
    ol.appendChild(header);
    for (const s of group) {
      const li = document.createElement("li");
      li.className = "rounded border border-slate-800 hover:border-emerald-500 cursor-pointer p-2";
      const badge = s.expected_verdict === "allow"
        ? '<span class="text-emerald-400">allow</span>'
        : '<span class="text-rose-400">block</span>';
      li.innerHTML = `
        <div class="font-semibold text-slate-100">${escapeHTML(s.title)}</div>
        <div class="text-[10px] text-slate-500">expected: ${badge}</div>
        <div class="text-[10px] text-slate-400 mt-0.5">${escapeHTML(s.description)}</div>
      `;
      li.addEventListener("click", () => runScenario(s));
      ol.appendChild(li);
    }
  }
}

async function runScenario(s) {
  await selectEmployee(s.employee_slug);
  $("prompt-input").value = s.prompt;
  await sendPrompt();
}

async function sendPrompt() {
  if (!state.activeSlug) {
    alert("Pick an employee first.");
    return;
  }
  const prompt = $("prompt-input").value.trim();
  if (!prompt) return;
  $("status-label").textContent = "sending...";
  $("send-btn").disabled = true;
  try {
    const res = await fetchJSON("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ employee_slug: state.activeSlug, prompt }),
    });
    renderRunResult(res);
  } catch (e) {
    $("status-label").textContent = "error: " + e.message;
  } finally {
    $("send-btn").disabled = false;
  }
}

function renderRunResult(res) {
  $("status-label").textContent = `${res.duration_ms} ms`;

  // Banner.
  const banner = $("verdict-banner");
  banner.classList.remove("hidden");
  if (res.verdict === "allow") {
    banner.className = "rounded p-4 border border-emerald-600 bg-emerald-950/40 font-bold text-emerald-300";
    banner.innerHTML = `<div class="text-sm uppercase tracking-wider">Allowed</div><div class="text-xs font-normal mt-1 text-emerald-200">Request passed every stage of the pipeline.</div>`;
  } else {
    banner.className = "rounded p-4 border border-rose-600 bg-rose-950/40 font-bold text-rose-300";
    banner.innerHTML = `<div class="text-sm uppercase tracking-wider">Blocked &middot; ${escapeHTML(res.reason_code || "denied")}</div><div class="text-xs font-normal mt-1 text-rose-200">${escapeHTML(res.reason_message || "Request denied by policy.")}</div>`;
  }

  // LLM text.
  const rb = $("response-block");
  if (res.verdict === "allow" && res.llm_response) {
    rb.classList.remove("hidden");
    $("llm-text").textContent = res.llm_response;
  } else {
    rb.classList.add("hidden");
    $("llm-text").textContent = "";
  }

  // Trace.
  const ul = $("pipeline-trace");
  ul.innerHTML = "";
  for (const st of res.stage_results) {
    const li = document.createElement("li");
    let icon, color;
    if (st.status === "pass") { icon = "&#10003;"; color = "text-emerald-400"; }
    else if (st.status === "block") { icon = "&#10007;"; color = "text-rose-400"; }
    else { icon = "&mdash;"; color = "text-slate-500"; }
    li.className = "flex items-start gap-3";
    li.innerHTML = `
      <span class="${color} font-mono w-4 text-center">${icon}</span>
      <span class="w-44 text-slate-300 font-mono text-xs">${escapeHTML(st.stage)}</span>
      <span class="text-slate-400 text-xs flex-1">${escapeHTML(st.detail || "")}${st.code ? ` <span class="text-rose-300">[${escapeHTML(st.code)}]</span>` : ""}</span>
    `;
    ul.appendChild(li);
  }
  if (res.stage_results.length === 0) {
    ul.innerHTML = '<li class="text-slate-500 italic">(empty trace)</li>';
  }
}

function escapeHTML(s) {
  if (s == null) return "";
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Wiring.
$("employee-search").addEventListener("input", (e) => renderEmployees(e.target.value));
$("send-btn").addEventListener("click", sendPrompt);
$("clear-btn").addEventListener("click", () => {
  $("prompt-input").value = "";
  $("verdict-banner").classList.add("hidden");
  $("response-block").classList.add("hidden");
  $("pipeline-trace").innerHTML = '<li class="text-slate-500 italic">No request yet.</li>';
  $("status-label").textContent = "";
});
$("reset-btn").addEventListener("click", async () => {
  await fetchJSON("/api/reset", { method: "POST" });
  $("status-label").textContent = "demo state reset";
});

(async function init() {
  await loadEmployees();
  await loadScenarios();
  if (state.employees.length > 0) {
    await selectEmployee(state.employees[0].slug);
  }
})();
