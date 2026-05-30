// drawer.js — drawer state machine + iframe lifecycle.
// drawerTransition is the pure reducer; mountDrawerHost wires DOM + iframe.

import { t } from './i18n.js';

const DRAWER_ROUTES = {
  dashboard: { url: '/dashboard',   titleKey: 'drawer_title_dashboard' },
  admin:     { url: '/admin',       titleKey: 'drawer_title_admin' },
  setup:     { url: '/setup',       titleKey: 'drawer_title_setup' },
  employees: { url: null,           titleKey: 'drawer_title_employees' },
};

export function drawerTransition(state, event) {
  switch (event.type) {
    case 'open':
      if (state.status === 'open' && state.name === event.name) return state;
      return { status: 'opening', name: event.name };
    case 'loaded':
      if (state.status !== 'opening') return state;
      return { status: 'open', name: state.name };
    case 'close':
      if (state.status === 'closed') return state;
      return { status: 'closing', name: state.name };
    case 'transitionend':
      if (state.status !== 'closing') return state;
      return { status: 'closed' };
    default:
      return state;
  }
}

export function embedURL(path) {
  if (!path) return '';
  if (/[?&]embed=1(&|$)/.test(path)) return path;
  const sep = path.includes('?') ? '&' : '?';
  return path + sep + 'embed=1';
}

export function mountDrawerHost(hostEl, { onClose, getLens, renderLocal } = {}) {
  let state = { status: 'closed' };
  let iframe = null;

  hostEl.innerHTML = `
    <div class="drawer-backdrop" data-act="close"></div>
    <div class="drawer-panel" role="dialog" aria-hidden="true">
      <div class="drawer-head">
        <span class="drawer-grip"></span>
        <span class="drawer-title">…</span>
        <a class="drawer-link" target="_blank" rel="noopener">${t('drawer_open_standalone')}</a>
        <button class="drawer-close" data-act="close" aria-label="${t('drawer_close')}">✕</button>
      </div>
      <div class="drawer-body"></div>
    </div>
  `;
  const panel = hostEl.querySelector('.drawer-panel');
  const titleEl = hostEl.querySelector('.drawer-title');
  const linkEl  = hostEl.querySelector('.drawer-link');
  const bodyEl  = hostEl.querySelector('.drawer-body');

  function applyState() {
    panel.dataset.status = state.status;
    panel.setAttribute('aria-hidden', state.status === 'closed' ? 'true' : 'false');
    if (state.status === 'closed') {
      bodyEl.innerHTML = ''; iframe = null;
    }
  }

  function open(name) {
    state = drawerTransition(state, { type: 'open', name });
    const route = DRAWER_ROUTES[name];
    if (!route) return;
    const title = t(route.titleKey);
    titleEl.textContent = title;
    linkEl.href = route.url || '#';
    linkEl.style.display = route.url ? '' : 'none';

    bodyEl.innerHTML = '';
    if (route.url) {
      iframe = document.createElement('iframe');
      iframe.src = embedURL(route.url);
      iframe.title = title;
      iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
      // Fallback: if the iframe never sends a `ready` postMessage within
      // 5s OR fires onerror, show an inline failure card linking to the
      // standalone URL. (Spec error-handling row 1.)
      const fallbackTimer = setTimeout(() => {
        if (state.status === 'opening') {
          bodyEl.innerHTML = `<div class="drawer-error">${t('drawer_load_fail', { title })} <a href="${route.url}" target="_blank" rel="noopener">${t('drawer_open_newtab')}</a></div>`;
          state = drawerTransition(state, { type: 'loaded' });
          applyState();
        }
      }, 5000);
      iframe.addEventListener('load', () => clearTimeout(fallbackTimer));
      iframe.addEventListener('error', () => {
        clearTimeout(fallbackTimer);
        bodyEl.innerHTML = `<div class="drawer-error">${t('drawer_load_fail2', { title })} <a href="${route.url}" target="_blank" rel="noopener">${t('drawer_open_newtab2')}</a></div>`;
      });
      bodyEl.appendChild(iframe);
    } else {
      // Local (non-iframe) drawer: hand the body to the bootstrap's render
      // hook (e.g. the native employee console).
      renderLocal?.(name, bodyEl);
      // Treat local drawers as "loaded" immediately.
      setTimeout(() => { state = drawerTransition(state, { type: 'loaded' }); applyState(); }, 0);
    }
    applyState();
  }

  function close() {
    state = drawerTransition(state, { type: 'close' });
    applyState();
    setTimeout(() => {
      state = drawerTransition(state, { type: 'transitionend' });
      applyState();
      onClose?.();
    }, 220);
  }

  hostEl.addEventListener('click', (e) => {
    if (e.target.dataset.act === 'close') close();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && state.status === 'open') close();
  });

  window.addEventListener('message', (e) => {
    if (e.origin !== window.location.origin) return;
    if (!e.data || typeof e.data !== 'object') return;
    if (e.data.type === 'ready' && state.status === 'opening') {
      state = drawerTransition(state, { type: 'loaded' });
      applyState();
      // Forward current lens
      iframe?.contentWindow?.postMessage({ type: 'lens', value: getLens?.() }, window.location.origin);
    }
  });

  function setLens(lens) {
    if (state.status === 'open' && iframe) {
      iframe.contentWindow?.postMessage({ type: 'lens', value: lens }, window.location.origin);
    }
  }

  return { open, close, setLens, getState: () => ({ ...state }) };
}
