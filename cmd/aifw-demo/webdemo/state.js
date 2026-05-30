// state.js — URL ⇄ localStorage codec for lens persistence.
// Pure functions only. No DOM, no fetch, no globals.

export const VALID_LENSES = new Set([
  'overview', 'security', 'compliance', 'engineering', 'business',
]);

const ALIAS_TO_LENS = {
  ciso: 'security',
  grc:  'compliance',
  eng:  'engineering',
  biz:  'business',
  overview: 'overview',
  security: 'security',
  compliance: 'compliance',
  engineering: 'engineering',
  business: 'business',
};

const LENS_TO_ALIAS = {
  overview: 'overview',
  security: 'ciso',
  compliance: 'grc',
  engineering: 'eng',
  business: 'biz',
};

const STORAGE_KEY = 'aifw_lens';

// Resolve current lens from URL search string + localStorage.
// URL wins → localStorage → 'overview'.
export function resolveLens(searchString, storage) {
  const params = new URLSearchParams(searchString);
  const fromURL = ALIAS_TO_LENS[params.get('lens')];
  if (fromURL && VALID_LENSES.has(fromURL)) return fromURL;

  try {
    const fromStorage = storage.getItem(STORAGE_KEY);
    if (fromStorage && VALID_LENSES.has(fromStorage)) return fromStorage;
  } catch (_) { /* private browsing — ignore */ }

  return 'overview';
}

// Persist a lens choice: write canonical lens to localStorage, write
// short alias to URL.searchParams (caller decides whether to push to
// history).
export function persistLens(lens, url, storage) {
  if (!VALID_LENSES.has(lens)) {
    throw new Error(`persistLens: unknown lens "${lens}"`);
  }
  try { storage.setItem(STORAGE_KEY, lens); } catch (_) {}
  url.searchParams.set('lens', LENS_TO_ALIAS[lens]);
}
