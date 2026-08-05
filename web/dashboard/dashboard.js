// dashboard.js — Compliance Dashboard frontend logic.
// No build step, no dependencies. Vanilla JS.

// ----- Embed-mode shim ------------------------------------------------------
// When loaded inside the workspace drawer (?embed=1), suppress our own page
// chrome and announce readiness to the parent. ~10 lines.
(function aifwEmbedShim() {
  const params = new URLSearchParams(location.search);
  if (params.get('embed') !== '1') return;
  document.documentElement.classList.add('aifw-embed');
  window.addEventListener('DOMContentLoaded', () => {
    if (window.parent !== window) {
      window.parent.postMessage({ type: 'ready', route: 'dashboard' }, location.origin);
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

(function() {
  'use strict';

  var BASE = window.location.origin;
  var TENANT = document.body.getAttribute('data-tenant') || 'acme';

  // =====================
  // I18N (self-contained, EN/RU)
  // =====================
  // Shared lang contract with the workspace: URL ?lang → localStorage.aifw_lang
  // → 'en'. Only CHROME/labels are translated; DATA (reason codes, role names,
  // numbers, IDs, framework names, statuses) passes through untranslated.
  var I18N = {
    en: {
      // header + tabs
      header_title: 'Compliance Dashboard',
      tab_feed: 'Live Feed',
      tab_analytics: 'Analytics',
      tab_compliance: 'Compliance',
      // feed toolbar
      filter_verdict: 'Verdict',
      filter_role: 'Role',
      filter_window: 'Window',
      filter_all: 'All',
      filter_allow: 'Allowed',
      filter_monitor: 'Monitored',
      filter_block: 'Blocked',
      window_1min: 'Last 1 min',
      window_5min: 'Last 5 min',
      window_15min: 'Last 15 min',
      window_1hour: 'Last 1 hour',
      feed_resume: 'Resume Auto-scroll',
      feed_connecting: 'Connecting...',
      feed_connected: 'Connected',
      feed_disconnected: 'Disconnected — retrying...',
      // feed table columns
      col_time: 'Time',
      col_identity: 'Identity',
      col_role: 'Role',
      col_verdict: 'Verdict',
      col_reason: 'Reason',
      col_model: 'Model',
      col_tools: 'Tools',
      col_latency: 'Latency',
      // analytics
      preset_today: 'Today',
      preset_7days: '7 Days',
      preset_30days: '30 Days',
      preset_90days: '90 Days',
      date_to: 'to',
      btn_apply: 'Apply',
      stat_total: 'Total Requests',
      stat_block_rate: 'Block Rate',
      stat_identities: 'Unique Identities',
      stat_attacks: 'Attack Attempts',
      chart_reasons: 'Verdicts by Reason Code',
      chart_roles: 'Requests by Role',
      no_data: 'No data',
      // compliance
      frameworks_label: 'Frameworks',
      btn_load_controls: 'Load Controls',
      col_framework: 'Framework',
      col_control_id: 'Control ID',
      col_title: 'Title',
      col_status: 'Status',
      col_evidence: 'Evidence Count',
      compliance_empty: 'Select frameworks and click "Load Controls"',
      compliance_loading: 'Loading...',
      compliance_none: 'No controls found',
      compliance_error: 'Error loading data',
      report_title: 'Generate Report',
      btn_generate_report: 'Generate Report',
      report_generating: 'Generating...',
      chain_title: 'Chain Integrity',
      chain_not_checked: 'Not checked',
      btn_verify_chain: 'Verify Chain',
      chain_verified: 'Verified ✓ — {message}',
      chain_broken: 'Broken ✗ — {message}',
      gdpr_title: 'GDPR Data Erasure',
      gdpr_desc: 'Permanently destroy the tenant HMAC salt, making re-identification of pseudonymised audit records impossible. This action cannot be undone.',
      gdpr_erase_btn: 'Erase Tenant Data',
      // confirm modal
      confirm_title: 'Confirm',
      confirm_cancel: 'Cancel',
      confirm_ok: 'Confirm',
      confirm_erase_title: 'Erase Tenant Data',
      confirm_erase_msg: 'This will permanently destroy the HMAC salt for tenant "{tenant}". All pseudonymised audit records will become permanently non-identifiable. This action cannot be undone.',
      // gdpr certificate
      cert_heading: 'Erasure Certificate',
      cert_id: 'ID',
      cert_tenant: 'Tenant',
      cert_erased_at: 'Erased At',
      cert_records: 'Records Affected',
      cert_salt: 'Salt Destroyed',
      cert_hash: 'Certificate Hash',
      // toasts
      toast_select_framework: 'Select at least one framework',
      toast_analytics_failed: 'Failed to load analytics: {error}',
      toast_compliance_failed: 'Failed to load compliance data: {error}',
      toast_report_ok: 'Report generated and downloading',
      toast_report_failed: 'Report generation failed: {error}',
      toast_chain_failed: 'Chain verification failed: {error}',
      toast_erase_ok: 'Tenant data erased successfully',
      toast_erase_failed: 'Erasure failed: {error}',
    },
    ru: {
      // header + tabs
      header_title: 'Панель комплаенса',
      tab_feed: 'Живая лента',
      tab_analytics: 'Аналитика',
      tab_compliance: 'Комплаенс',
      // feed toolbar
      filter_verdict: 'Вердикт',
      filter_role: 'Роль',
      filter_window: 'Период',
      filter_all: 'Все',
      filter_allow: 'Разрешено',
      filter_monitor: 'Отслежено',
      filter_block: 'Заблокировано',
      window_1min: 'За 1 мин',
      window_5min: 'За 5 мин',
      window_15min: 'За 15 мин',
      window_1hour: 'За 1 час',
      feed_resume: 'Возобновить автопрокрутку',
      feed_connecting: 'Подключение...',
      feed_connected: 'Подключено',
      feed_disconnected: 'Соединение разорвано — повтор...',
      // feed table columns
      col_time: 'Время',
      col_identity: 'Идентификатор',
      col_role: 'Роль',
      col_verdict: 'Вердикт',
      col_reason: 'Причина',
      col_model: 'Модель',
      col_tools: 'Инструменты',
      col_latency: 'Задержка',
      // analytics
      preset_today: 'Сегодня',
      preset_7days: '7 дней',
      preset_30days: '30 дней',
      preset_90days: '90 дней',
      date_to: 'по',
      btn_apply: 'Применить',
      stat_total: 'Всего запросов',
      stat_block_rate: 'Доля блокировок',
      stat_identities: 'Уникальных идентификаторов',
      stat_attacks: 'Попыток атак',
      chart_reasons: 'Вердикты по кодам причин',
      chart_roles: 'Запросы по ролям',
      no_data: 'Нет данных',
      // compliance
      frameworks_label: 'Стандарты',
      btn_load_controls: 'Загрузить контроли',
      col_framework: 'Стандарт',
      col_control_id: 'ID контроля',
      col_title: 'Наименование',
      col_status: 'Статус',
      col_evidence: 'Кол-во доказательств',
      compliance_empty: 'Выберите стандарты и нажмите «Загрузить контроли»',
      compliance_loading: 'Загрузка...',
      compliance_none: 'Контроли не найдены',
      compliance_error: 'Ошибка загрузки данных',
      report_title: 'Сформировать отчёт',
      btn_generate_report: 'Сформировать отчёт',
      report_generating: 'Формирование...',
      chain_title: 'Целостность цепочки',
      chain_not_checked: 'Не проверено',
      btn_verify_chain: 'Проверить цепочку',
      chain_verified: 'Подтверждено ✓ — {message}',
      chain_broken: 'Нарушено ✗ — {message}',
      gdpr_title: 'Удаление данных по GDPR',
      gdpr_desc: 'Безвозвратно уничтожить HMAC-соль арендатора, сделав повторную идентификацию псевдонимизированных аудиторских записей невозможной. Это действие нельзя отменить.',
      gdpr_erase_btn: 'Удалить данные арендатора',
      // confirm modal
      confirm_title: 'Подтверждение',
      confirm_cancel: 'Отмена',
      confirm_ok: 'Подтвердить',
      confirm_erase_title: 'Удалить данные арендатора',
      confirm_erase_msg: 'Это безвозвратно уничтожит HMAC-соль для арендатора «{tenant}». Все псевдонимизированные аудиторские записи станут навсегда неидентифицируемыми. Это действие нельзя отменить.',
      // gdpr certificate
      cert_heading: 'Сертификат удаления',
      cert_id: 'ID',
      cert_tenant: 'Арендатор',
      cert_erased_at: 'Удалено',
      cert_records: 'Затронуто записей',
      cert_salt: 'Соль уничтожена',
      cert_hash: 'Хеш сертификата',
      // toasts
      toast_select_framework: 'Выберите хотя бы один стандарт',
      toast_analytics_failed: 'Не удалось загрузить аналитику: {error}',
      toast_compliance_failed: 'Не удалось загрузить данные комплаенса: {error}',
      toast_report_ok: 'Отчёт сформирован и загружается',
      toast_report_failed: 'Не удалось сформировать отчёт: {error}',
      toast_chain_failed: 'Не удалось проверить цепочку: {error}',
      toast_erase_ok: 'Данные арендатора успешно удалены',
      toast_erase_failed: 'Не удалось удалить данные: {error}',
    },
  };

  function resolveLang() {
    try {
      var fromURL = new URLSearchParams(location.search).get('lang');
      if (fromURL === 'en' || fromURL === 'ru') return fromURL;
    } catch (e) { /* ignore */ }
    try {
      var fromStorage = localStorage.getItem('aifw_lang');
      if (fromStorage === 'en' || fromStorage === 'ru') return fromStorage;
    } catch (e) { /* ignore */ }
    return 'en';
  }

  var LANG = resolveLang();

  // Look up key for LANG → EN fallback → key. Supports {n} interpolation.
  function t(key, vars) {
    var catalog = I18N[LANG] || I18N.en;
    var str = catalog[key];
    if (str === undefined) str = I18N.en[key];
    if (str === undefined) str = key;
    if (vars) {
      str = str.replace(/\{(\w+)\}/g, function(m, name) {
        return (vars[name] !== undefined && vars[name] !== null) ? String(vars[name]) : m;
      });
    }
    return str;
  }

  // Expose t() to charts.js (loaded as a plain script).
  window.aifwT = t;

  // Fill every [data-i18n] element with its translated textContent.
  function applyI18n(root) {
    (root || document).querySelectorAll('[data-i18n]').forEach(function(el) {
      el.textContent = t(el.getAttribute('data-i18n'));
    });
  }

  document.documentElement.lang = LANG;
  applyI18n();

  // --- Tab switching ---

  var tabBtns = document.querySelectorAll('.tab-btn');
  var tabPanels = document.querySelectorAll('.tab-content');

  tabBtns.forEach(function(btn) {
    btn.addEventListener('click', function() {
      var tab = btn.getAttribute('data-tab');
      tabBtns.forEach(function(b) { b.classList.remove('tab-active'); });
      tabPanels.forEach(function(p) { p.classList.remove('active'); });
      btn.classList.add('tab-active');
      document.getElementById(tab).classList.add('active');

      if (tab === 'analytics') loadAnalytics();
    });
  });

  // --- Toast ---

  function toast(msg, type) {
    var host = document.getElementById('toast-host');
    var el = document.createElement('div');
    el.className = 'toast toast-' + (type || 'ok');
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(function() { el.remove(); }, 4000);
  }

  // --- Confirm modal ---

  function confirm(title, message) {
    return new Promise(function(resolve) {
      var modal = document.getElementById('confirm-modal');
      document.getElementById('confirm-title').textContent = title;
      document.getElementById('confirm-message').textContent = message;
      modal.classList.remove('hidden');

      var okBtn = document.getElementById('confirm-ok');
      var cancelBtn = document.getElementById('confirm-cancel');
      var backdrop = modal.querySelector('.modal-backdrop');

      function cleanup(result) {
        modal.classList.add('hidden');
        okBtn.removeEventListener('click', onOk);
        cancelBtn.removeEventListener('click', onCancel);
        backdrop.removeEventListener('click', onCancel);
        resolve(result);
      }
      function onOk() { cleanup(true); }
      function onCancel() { cleanup(false); }

      okBtn.addEventListener('click', onOk);
      cancelBtn.addEventListener('click', onCancel);
      backdrop.addEventListener('click', onCancel);
    });
  }

  // =====================
  // LIVE FEED (SSE)
  // =====================

  var feedBody = document.getElementById('feed-body');
  var feedStatus = document.getElementById('feed-status');
  var feedResume = document.getElementById('feed-resume');
  var feedEntries = [];
  var MAX_FEED = 500;
  var autoScroll = true;
  var evtSource = null;

  function connectFeed() {
    if (evtSource) evtSource.close();

    evtSource = new EventSource(BASE + '/api/dashboard/feed');

    evtSource.onopen = function() {
      feedStatus.textContent = t('feed_connected');
      feedStatus.className = 'feed-status connected';
    };

    evtSource.onmessage = function(e) {
      try {
        var rec = JSON.parse(e.data);
        feedEntries.unshift(rec);
        if (feedEntries.length > MAX_FEED) feedEntries.pop();
        renderFeedRow(rec, true);
      } catch (err) {
        // Skip malformed events.
      }
    };

    evtSource.onerror = function() {
      feedStatus.textContent = t('feed_disconnected');
      feedStatus.className = 'feed-status error';
    };
  }

  function requestOutcome(verdict) {
    var value = String(verdict || '').toLowerCase();
    if (value === 'block' || value === 'blocked') return { kind: 'block' };
    if (value === 'monitor' || value === 'monitored' || value === 'observe' || value === 'observed' ||
        value === 'would_block' || value === 'wouldblock') return { kind: 'monitor' };
    return { kind: 'allow' };
  }

  function renderFeedRow(rec, prepend) {
    // Apply filters
    var vFilter = document.getElementById('filter-verdict').value;
    var rFilter = document.getElementById('filter-role').value;
    var wFilter = parseInt(document.getElementById('filter-window').value, 10);

    var outcome = requestOutcome(rec.verdict);
    if (vFilter && outcome.kind !== vFilter) return;
    if (rFilter && rec.role !== rFilter) return;
    if (wFilter > 0) {
      var recTime = new Date(rec.ts).getTime();
      if (Date.now() - recTime > wFilter * 1000) return;
    }

    var tr = document.createElement('tr');
    tr.className = prepend ? 'new-row' : '';

    var ts = new Date(rec.ts);
    var timeStr = ts.toLocaleTimeString();

    var identity = rec.identity_hmac ? rec.identity_hmac.substring(0, 12) + '...' : '-';
    var tools = (rec.tools_requested || []).join(', ') || '-';
    var verdictClass = 'badge-' + outcome.kind;

    tr.innerHTML =
      '<td>' + esc(timeStr) + '</td>' +
      '<td>' + esc(identity) + '</td>' +
      '<td>' + esc(rec.role || '-') + '</td>' +
      '<td><span class="badge ' + verdictClass + '">' + esc(t('filter_' + outcome.kind)) + '</span></td>' +
      '<td>' + esc(rec.verdict_reason_code || '-') + '</td>' +
      '<td>' + esc(rec.model || '-') + '</td>' +
      '<td>' + esc(tools) + '</td>' +
      '<td>' + (rec.latency_ms != null ? rec.latency_ms + ' milliseconds' : '-') + '</td>';

    if (prepend) {
      feedBody.insertBefore(tr, feedBody.firstChild);
      // Remove highlight after transition
      setTimeout(function() { tr.classList.remove('new-row'); }, 1500);
      // Cap visible rows
      while (feedBody.children.length > 200) {
        feedBody.removeChild(feedBody.lastChild);
      }
    } else {
      feedBody.appendChild(tr);
    }

    if (autoScroll && prepend) {
      var tableWrap = feedBody.closest('.table-wrap');
      if (tableWrap) tableWrap.scrollTop = 0;
    }
  }

  // Detect user scroll to pause auto-scroll.
  var feedTableWrap = feedBody ? feedBody.closest('.table-wrap') : null;
  if (feedTableWrap) {
    feedTableWrap.addEventListener('scroll', function() {
      if (feedTableWrap.scrollTop > 50) {
        autoScroll = false;
        feedResume.classList.remove('hidden');
      }
    });
  }

  feedResume.addEventListener('click', function() {
    autoScroll = true;
    feedResume.classList.add('hidden');
    if (feedTableWrap) feedTableWrap.scrollTop = 0;
  });

  // Re-render feed when filters change.
  ['filter-verdict', 'filter-role', 'filter-window'].forEach(function(id) {
    document.getElementById(id).addEventListener('change', function() {
      feedBody.innerHTML = '';
      feedEntries.forEach(function(rec) { renderFeedRow(rec, false); });
    });
  });

  connectFeed();

  // Load recent decisions into the feed on page load (so it's not empty on refresh).
  function loadRecentFeed() {
    var from = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    var to = new Date().toISOString();
    var url = BASE + '/api/dashboard/decisions?tenant=' + encodeURIComponent(TENANT) +
      '&from=' + from + '&to=' + to + '&page=1&size=50';
    fetch(url)
      .then(function(r) { return r.ok ? r.json() : null; })
      .then(function(data) {
        if (!data || !data.records) return;
        // Records come DESC from API — reverse to show oldest first, newest at top
        var recs = data.records.slice().reverse();
        recs.forEach(function(rec) {
          feedEntries.push(rec);
          renderFeedRow(rec, false);
        });
      })
      .catch(function() {});
  }
  loadRecentFeed();

  // =====================
  // ANALYTICS
  // =====================

  var currentFrom = null;
  var currentTo = null;

  function setDateRange(days) {
    var now = new Date();
    currentTo = now;
    currentFrom = new Date(now.getTime() - days * 24 * 60 * 60 * 1000);

    document.getElementById('date-from').value = currentFrom.toISOString().slice(0, 10);
    document.getElementById('date-to').value = currentTo.toISOString().slice(0, 10);

    // Update active preset
    document.querySelectorAll('.date-preset').forEach(function(b) {
      b.classList.toggle('active', parseInt(b.getAttribute('data-days'), 10) === days);
    });
  }

  // Default: 30 days — and load immediately
  setDateRange(30);

  document.querySelectorAll('.date-preset').forEach(function(btn) {
    btn.addEventListener('click', function() {
      setDateRange(parseInt(btn.getAttribute('data-days'), 10));
      loadAnalytics();
    });
  });

  document.getElementById('date-apply').addEventListener('click', function() {
    var f = document.getElementById('date-from').value;
    var t = document.getElementById('date-to').value;
    if (f && t) {
      currentFrom = new Date(f + 'T00:00:00Z');
      currentTo = new Date(t + 'T23:59:59Z');
      document.querySelectorAll('.date-preset').forEach(function(b) { b.classList.remove('active'); });
      loadAnalytics();
    }
  });

  function loadAnalytics() {
    if (!currentFrom || !currentTo) return;

    var url = BASE + '/api/dashboard/stats?tenant=' + encodeURIComponent(TENANT) +
      '&from=' + currentFrom.toISOString() +
      '&to=' + currentTo.toISOString();

    fetch(url)
      .then(function(r) {
        if (!r.ok) throw new Error('Stats request failed: ' + r.status);
        return r.json();
      })
      .then(function(stats) {
        // Metric cards
        document.getElementById('stat-total').textContent = (stats.total_requests || 0).toLocaleString();

        var blockRate = stats.total_requests > 0
          ? ((stats.block_count / stats.total_requests) * 100).toFixed(1) + '%'
          : '0%';
        var blockEl = document.getElementById('stat-block-rate');
        blockEl.textContent = blockRate;
        blockEl.className = 'metric-value' + (stats.block_count > 0 ? ' warning' : ' success');

        document.getElementById('stat-identities').textContent = (stats.unique_identities || 0).toLocaleString();

        var attackEl = document.getElementById('stat-attacks');
        attackEl.textContent = (stats.attack_attempts || 0).toLocaleString();
        attackEl.className = 'metric-value' + (stats.attack_attempts > 0 ? ' danger' : '');

        // Charts
        var reasonData = (stats.top_block_reasons || []).map(function(r) {
          // allow is a pass, not a block — color it emerald; everything
          // else in this distribution is a denial, so rose.
          return { label: r.code, value: r.count, color: r.code === 'allow' ? '#059669' : '#E11D48' };
        });
        renderBarChart(document.getElementById('chart-reasons'), reasonData);

        var roleData = (stats.top_roles || []).map(function(r, i) {
          var colors = ['#4F46E5', '#6366f1', '#818cf8', '#a5b4fc', '#c7d2fe'];
          return { label: r.role, value: r.count, color: colors[i % colors.length] };
        });
        renderBarChart(document.getElementById('chart-roles'), roleData);
      })
      .catch(function(err) {
        toast(t('toast_analytics_failed', { error: err.message }), 'error');
      });
  }

  // =====================
  // COMPLIANCE
  // =====================

  document.getElementById('btn-load-compliance').addEventListener('click', loadCompliance);

  function getSelectedFrameworks() {
    var checks = document.querySelectorAll('.framework-checks input:checked');
    return Array.from(checks).map(function(c) { return c.value; });
  }

  function loadCompliance() {
    var frameworks = getSelectedFrameworks();
    if (frameworks.length === 0) {
      toast(t('toast_select_framework'), 'error');
      return;
    }

    var tbody = document.getElementById('compliance-body');
    tbody.innerHTML = '<tr><td colspan="5" class="empty-msg">' + esc(t('compliance_loading')) + '</td></tr>';

    var from = currentFrom || new Date(Date.now() - 30 * 86400000);
    var to = currentTo || new Date();

    var fetches = frameworks.map(function(fw) {
      var url = BASE + '/api/dashboard/compliance/' + encodeURIComponent(fw) +
        '?tenant=' + encodeURIComponent(TENANT) +
        '&from=' + from.toISOString() +
        '&to=' + to.toISOString();
      return fetch(url).then(function(r) {
        if (!r.ok) throw new Error(fw + ': ' + r.status);
        return r.json();
      });
    });

    Promise.all(fetches)
      .then(function(results) {
        tbody.innerHTML = '';
        results.forEach(function(fwReport) {
          (fwReport.controls || []).forEach(function(ctrl) {
            var tr = document.createElement('tr');
            var statusClass = 'badge-' + (ctrl.status || 'planned');
            var evidenceCount = (ctrl.evidence_items || []).length;
            tr.innerHTML =
              '<td>' + esc(fwReport.framework) + '</td>' +
              '<td>' + esc(ctrl.id) + '</td>' +
              '<td style="font-family:inherit">' + esc(ctrl.title) + '</td>' +
              '<td><span class="badge ' + statusClass + '">' + esc(ctrl.status) + '</span></td>' +
              '<td>' + evidenceCount + '</td>';
            tbody.appendChild(tr);
          });
        });
        if (tbody.children.length === 0) {
          tbody.innerHTML = '<tr><td colspan="5" class="empty-msg">' + esc(t('compliance_none')) + '</td></tr>';
        }
      })
      .catch(function(err) {
        toast(t('toast_compliance_failed', { error: err.message }), 'error');
        tbody.innerHTML = '<tr><td colspan="5" class="empty-msg">' + esc(t('compliance_error')) + '</td></tr>';
      });
  }

  // --- Report generation ---

  document.getElementById('btn-generate-report').addEventListener('click', function() {
    var frameworks = getSelectedFrameworks();
    if (frameworks.length === 0) {
      toast(t('toast_select_framework'), 'error');
      return;
    }

    var format = document.getElementById('report-format').value;
    var from = currentFrom || new Date(Date.now() - 30 * 86400000);
    var to = currentTo || new Date();

    var btn = document.getElementById('btn-generate-report');
    btn.disabled = true;
    btn.textContent = t('report_generating');

    fetch(BASE + '/api/dashboard/report/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tenant: TENANT,
        frameworks: frameworks,
        from: from.toISOString(),
        to: to.toISOString(),
        format: format
      })
    })
    .then(function(r) {
      if (!r.ok) throw new Error('Generate failed: ' + r.status);
      return r.json();
    })
    .then(function(res) {
      // Auto-download
      var link = document.createElement('a');
      link.href = BASE + '/api/dashboard/report/download/' + res.report_id;
      link.download = '';
      document.body.appendChild(link);
      link.click();
      link.remove();
      toast(t('toast_report_ok'), 'ok');
    })
    .catch(function(err) {
      toast(t('toast_report_failed', { error: err.message }), 'error');
    })
    .finally(function() {
      btn.disabled = false;
      btn.textContent = t('btn_generate_report');
    });
  });

  // --- Chain integrity ---

  document.getElementById('btn-check-chain').addEventListener('click', function() {
    var from = currentFrom || new Date(Date.now() - 30 * 86400000);
    var to = currentTo || new Date();

    var url = BASE + '/api/dashboard/chain/status?tenant=' + encodeURIComponent(TENANT) +
      '&from=' + from.toISOString() +
      '&to=' + to.toISOString();

    fetch(url)
      .then(function(r) {
        if (!r.ok) throw new Error('Chain check failed: ' + r.status);
        return r.json();
      })
      .then(function(res) {
        var el = document.getElementById('chain-status');
        if (res.verified) {
          el.innerHTML = '<span class="chain-ok">' + esc(t('chain_verified', { message: res.message })) + '</span>';
        } else {
          el.innerHTML = '<span class="chain-broken">' + esc(t('chain_broken', { message: res.message })) + '</span>';
        }
      })
      .catch(function(err) {
        toast(t('toast_chain_failed', { error: err.message }), 'error');
      });
  });

  // --- GDPR erasure ---

  document.getElementById('btn-gdpr-erase').addEventListener('click', function() {
    confirm(
      t('confirm_erase_title'),
      t('confirm_erase_msg', { tenant: TENANT })
    ).then(function(ok) {
      if (!ok) return;

      fetch(BASE + '/api/dashboard/gdpr/erase', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenant: TENANT,
          reason: 'GDPR Article 17 — Right to Erasure — initiated via dashboard'
        })
      })
      .then(function(r) {
        if (!r.ok) throw new Error('Erasure failed: ' + r.status);
        return r.json();
      })
      .then(function(cert) {
        var el = document.getElementById('gdpr-result');
        el.classList.remove('hidden');
        var heading = t('cert_heading');
        el.textContent =
          heading + '\n' +
          '-'.repeat(heading.length) + '\n' +
          t('cert_id') + ': ' + cert.id + '\n' +
          t('cert_tenant') + ': ' + cert.tenant + '\n' +
          t('cert_erased_at') + ': ' + cert.erased_at + '\n' +
          t('cert_records') + ': ' + cert.records_affected + '\n' +
          t('cert_salt') + ': ' + cert.salt_destroyed + '\n' +
          t('cert_hash') + ': ' + cert.certificate_hash;
        toast(t('toast_erase_ok'), 'ok');
      })
      .catch(function(err) {
        toast(t('toast_erase_failed', { error: err.message }), 'error');
      });
    });
  });

  // --- Init: load analytics on page load (default tab) ---
  loadAnalytics();

  // --- Helpers ---

  function esc(str) {
    if (str == null) return '';
    var div = document.createElement('div');
    div.textContent = String(str);
    return div.innerHTML;
  }

})();
