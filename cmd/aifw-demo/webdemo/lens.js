// lens.js — lens bar state machine + DOM binding.
// Pure transition + color exports are testable; mountLensBar wires DOM.

import { VALID_LENSES, persistLens } from './state.js';
import { t } from './i18n.js';

const ACCENT = {
  overview:    '#6366f1',
  security:    '#f87171',
  compliance:  '#22c55e',
  engineering: '#0ea5e9',
  business:    '#a855f7',
};

const LENS_LABELS = [
  { id: 'overview',    icon: '🔭', labelKey: 'lens_overview',    subKey: 'lens_sub_overview' },
  { id: 'security',    icon: '🛡️', labelKey: 'lens_security',    subKey: 'lens_sub_security' },
  { id: 'compliance',  icon: '⚖️', labelKey: 'lens_compliance',  subKey: 'lens_sub_compliance' },
  { id: 'engineering', icon: '⚙️', labelKey: 'lens_engineering', subKey: 'lens_sub_engineering' },
  { id: 'business',    icon: '💼', labelKey: 'lens_business',    subKey: 'lens_sub_business' },
];

export function transitionLens(_from, to) {
  if (!VALID_LENSES.has(to)) throw new Error(`transitionLens: unknown lens "${to}"`);
  return to;
}

export function lensAccentColor(lens) {
  return ACCENT[lens];
}

// Mount the lens bar into `containerEl`. `currentLens` is the initial
// state. `onChange(newLens)` fires when user picks a chip.
// Returns { setLens(lens) } so the caller can update from outside.
export function mountLensBar(containerEl, currentLens, onChange) {
  containerEl.innerHTML = LENS_LABELS.map(l => `
    <button class="lens-chip" data-lens="${l.id}" type="button"
            style="--accent:${ACCENT[l.id]}">
      <span class="lens-ic">${l.icon}</span>
      <span class="lens-lbl">${t(l.labelKey)}</span>
      <span class="lens-sub">${t(l.subKey)}</span>
    </button>
  `).join('');

  const apply = (lens) => {
    containerEl.querySelectorAll('.lens-chip').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.lens === lens);
    });
  };
  apply(currentLens);

  containerEl.addEventListener('click', (e) => {
    const btn = e.target.closest('.lens-chip');
    if (!btn) return;
    const next = transitionLens(currentLens, btn.dataset.lens);
    if (next === currentLens) return;
    currentLens = next;
    apply(next);
    const url = new URL(window.location.href);
    persistLens(next, url, window.localStorage);
    history.pushState({}, '', url);
    onChange(next);
  });

  return { setLens: (lens) => { currentLens = lens; apply(lens); } };
}
