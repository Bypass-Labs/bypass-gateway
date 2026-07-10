import { describe, expect, test } from 'vitest';
import { escapeHTML } from '../safe-html.js';

describe('escapeHTML', () => {
  test('escapes server-derived markup and attribute delimiters', () => {
    expect(escapeHTML(`<img src=x onerror="alert('x')"> &`)).toBe(
      '&lt;img src=x onerror=&quot;alert(&#39;x&#39;)&quot;&gt; &amp;',
    );
  });

  test('handles absent and non-string API values', () => {
    expect(escapeHTML(null)).toBe('');
    expect(escapeHTML(42)).toBe('42');
  });
});
