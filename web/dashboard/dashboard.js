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
      feedStatus.textContent = 'Connected';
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
      feedStatus.textContent = 'Disconnected — retrying...';
      feedStatus.className = 'feed-status error';
    };
  }

  function renderFeedRow(rec, prepend) {
    // Apply filters
    var vFilter = document.getElementById('filter-verdict').value;
    var rFilter = document.getElementById('filter-role').value;
    var wFilter = parseInt(document.getElementById('filter-window').value, 10);

    if (vFilter && rec.verdict !== vFilter) return;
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
    var verdictClass = 'badge-' + rec.verdict;

    tr.innerHTML =
      '<td>' + esc(timeStr) + '</td>' +
      '<td>' + esc(identity) + '</td>' +
      '<td>' + esc(rec.role || '-') + '</td>' +
      '<td><span class="badge ' + verdictClass + '">' + esc(rec.verdict) + '</span></td>' +
      '<td>' + esc(rec.verdict_reason_code || '-') + '</td>' +
      '<td>' + esc(rec.model || '-') + '</td>' +
      '<td>' + esc(tools) + '</td>' +
      '<td>' + (rec.latency_ms != null ? rec.latency_ms + 'ms' : '-') + '</td>';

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
        toast('Failed to load analytics: ' + err.message, 'error');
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
      toast('Select at least one framework', 'error');
      return;
    }

    var tbody = document.getElementById('compliance-body');
    tbody.innerHTML = '<tr><td colspan="5" class="empty-msg">Loading...</td></tr>';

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
          tbody.innerHTML = '<tr><td colspan="5" class="empty-msg">No controls found</td></tr>';
        }
      })
      .catch(function(err) {
        toast('Failed to load compliance data: ' + err.message, 'error');
        tbody.innerHTML = '<tr><td colspan="5" class="empty-msg">Error loading data</td></tr>';
      });
  }

  // --- Report generation ---

  document.getElementById('btn-generate-report').addEventListener('click', function() {
    var frameworks = getSelectedFrameworks();
    if (frameworks.length === 0) {
      toast('Select at least one framework', 'error');
      return;
    }

    var format = document.getElementById('report-format').value;
    var from = currentFrom || new Date(Date.now() - 30 * 86400000);
    var to = currentTo || new Date();

    var btn = document.getElementById('btn-generate-report');
    btn.disabled = true;
    btn.textContent = 'Generating...';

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
      toast('Report generated and downloading', 'ok');
    })
    .catch(function(err) {
      toast('Report generation failed: ' + err.message, 'error');
    })
    .finally(function() {
      btn.disabled = false;
      btn.textContent = 'Generate Report';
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
          el.innerHTML = '<span class="chain-ok">Verified &#10003; &mdash; ' + esc(res.message) + '</span>';
        } else {
          el.innerHTML = '<span class="chain-broken">Broken &#10007; &mdash; ' + esc(res.message) + '</span>';
        }
      })
      .catch(function(err) {
        toast('Chain verification failed: ' + err.message, 'error');
      });
  });

  // --- GDPR erasure ---

  document.getElementById('btn-gdpr-erase').addEventListener('click', function() {
    confirm(
      'Erase Tenant Data',
      'This will permanently destroy the HMAC salt for tenant "' + TENANT + '". ' +
      'All pseudonymised audit records will become permanently non-identifiable. ' +
      'This action cannot be undone.'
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
        el.textContent =
          'Erasure Certificate\n' +
          '-------------------\n' +
          'ID:               ' + cert.id + '\n' +
          'Tenant:           ' + cert.tenant + '\n' +
          'Erased At:        ' + cert.erased_at + '\n' +
          'Records Affected: ' + cert.records_affected + '\n' +
          'Salt Destroyed:   ' + cert.salt_destroyed + '\n' +
          'Certificate Hash: ' + cert.certificate_hash;
        toast('Tenant data erased successfully', 'ok');
      })
      .catch(function(err) {
        toast('Erasure failed: ' + err.message, 'error');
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
