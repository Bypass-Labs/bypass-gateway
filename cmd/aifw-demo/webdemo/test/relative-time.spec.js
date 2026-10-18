import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { expect, test } from 'vitest';

const root = new URL('../', import.meta.url);
const html = readFileSync(new URL('app.html', root), 'utf8');
const catalog = readFileSync(new URL('locales/app.js', root), 'utf8');
const now = Date.parse('2026-10-18T12:00:00Z');
const normalize = text => String(text).replace(/[\u200e\u200f\u061c]/gu, '').replace(/\u00a0|\u202f/gu, ' ');

function formatters(language) {
  class FixedDate extends Date { static now() { return now; } }
  const context = vm.createContext({ window:{}, Date:FixedDate, currentLang:language, fmtTime:value=>`absolute:${value}` });
  const section = (start, end) => {
    const from = html.indexOf(start), to = html.indexOf(end, from);
    expect(from).toBeGreaterThanOrEqual(0);
    expect(to).toBeGreaterThan(from);
    return html.slice(from, to);
  };
  vm.runInContext(catalog, context);
  vm.runInContext(
    section('const i18n = {', 'let currentLang = BypassLocale.resolve();') +
    section('function t(key, vars) {', 'function dynamicMessage(') +
    section('function fmtNum(n) {', 'const METRIC_UNIT_FORMS') +
    section('function wcFmtAgo(ts){', 'function wcNum(') +
    section('function esc(s) {', 'function clientSyncMessageHTML(') +
    section('function wcDrawChart(box,days){', 'window.wcChartHover='), context);
  const expression = html.match(/const eventTime = ([\s\S]*?);\n    return `<div class="event"/);
  expect(expression).not.toBeNull();
  vm.runInContext(`function feedTime(e) { return ${expression[1]}; }`, context);
  return context;
}

function expected(language, count, unit) {
  if (language === 'en') return `${count}${{minute:'m', hour:'h', day:'d'}[unit]} ago`;
  if (language === 'ru') return `${count}${{minute:'м', hour:'ч', day:' дн.'}[unit]} назад`;
  if (language === 'es') return unit === 'day'
    ? `hace ${count} ${count === 1 ? 'día' : 'días'}`
    : `hace ${count} ${unit === 'minute' ? 'min' : 'h'}`;
  const forms = {
    minute:{one:'دقيقة واحدة', two:'دقيقتين', few:'دقائق', many:'دقيقة'},
    hour:{one:'ساعة واحدة', two:'ساعتين', few:'ساعات', many:'ساعة'},
    day:{one:'يوم واحد', two:'يومين', few:'أيام', many:'يومًا'},
  }[unit];
  if (count === 1) return `قبل ${forms.one}`;
  if (count === 2) return `قبل ${forms.two}`;
  return `قبل ${new Intl.NumberFormat('ar').format(count)} ${count >= 3 && count <= 10 ? forms.few : forms.many}`;
}

for (const language of ['es', 'ar']) {
  for (const [unit, multiplier] of [['minute', 60000], ['hour', 3600000], ['day', 86400000]]) {
    test.each([1, 2, 3, 11])(`${language} ${unit} grammar for %i`, count => {
      const actual = formatters(language).wcFmtAgo(now - count * multiplier);
      expect(normalize(actual)).toBe(normalize(expected(language, count, unit)));
    });
  }
}

test.each(['en', 'ru'])('%s retains exact abbreviated output and ungrouped counts', language => {
  const context = formatters(language);
  for (const [unit, multiplier] of [['minute', 60000], ['hour', 3600000], ['day', 86400000]]) {
    for (const count of [1, 2, 3, 11]) expect(context.wcFmtAgo(now - count * multiplier)).toBe(expected(language, count, unit));
  }
  for (const count of [1000, 10000]) expect(context.wcFmtAgo(now - count * 86400000)).toBe(expected(language, count, 'day'));
});

test.each(['en', 'ru', 'es', 'ar'])('%s keeps timestamp guards, flooring and unit boundaries', language => {
  const context = formatters(language);
  for (const value of ['bad-date', '', null, undefined, NaN, Infinity]) expect(context.wcFmtAgo(value)).toBe('—');
  for (const elapsed of [-3600000, -1, 0, 59999]) expect(context.wcFmtAgo(now - elapsed)).toBe(context.t('d.fa.now'));
  for (const [elapsed, count, unit] of [
    [60000, 1, 'minute'], [3599999, 59, 'minute'], [3600000, 1, 'hour'],
    [5399999, 1, 'hour'], [5400000, 1, 'hour'], [86399999, 23, 'hour'],
    [86400000, 1, 'day'], [172799999, 1, 'day'], [172800000, 2, 'day'],
  ]) expect(normalize(context.wcFmtAgo(now - elapsed))).toBe(normalize(expected(language, count, unit)));
});

test.each(['en', 'ru', 'es', 'ar'])('%s overview keeps rounded hours and absolute-time fallback', language => {
  const context = formatters(language);
  for (const [minutes, count, unit] of [
    [0, 0, 'minute'], [2, 2, 'minute'], [3, 3, 'minute'], [11, 11, 'minute'],
    [59, 59, 'minute'], [60, 1, 'hour'], [89, 1, 'hour'], [90, 2, 'hour'],
    [1439, 24, 'hour'], [1440, 24, 'hour'],
  ]) expect(normalize(context.feedTime({tMin:minutes}))).toBe(normalize(expected(language, count, unit)));
  expect(context.feedTime({tMin:NaN, ts:'source-time'})).toBe('absolute:source-time');
});

test.each(['en', 'ru', 'es', 'ar'])('%s chart formats its numeric fourteen-day label without changing direction', language => {
  const context = formatters(language);
  const box = {clientWidth:560, style:{}, innerHTML:''};
  context.wcDrawChart(box, Array.from({length:14}, () => ({n:1, b:0})));
  const caption = box.innerHTML.match(/<text direction="ltr" x="32" y="186"[^>]*>([^<]*)<\/text>/);
  expect(caption).not.toBeNull();
  expect(normalize(caption[1])).toBe(normalize(expected(language, 14, 'day')));
});
