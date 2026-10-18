import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { expect, test } from 'vitest';

const root = new URL('../', import.meta.url);
const html = readFileSync(new URL('app.html', root), 'utf8');
const catalog = readFileSync(new URL('locales/app.js', root), 'utf8');

function policyCounts(language) {
  const context = vm.createContext({window:{}, currentLang:language, W:{items:[],topics_deny:[],mode:'monitor',pii_policy:'log'}, conflicts:[], health:[]});
  const section = (start, end) => {
    const from=html.indexOf(start), to=html.indexOf(end,from);
    expect(from).toBeGreaterThanOrEqual(0);
    expect(to).toBeGreaterThan(from);
    return html.slice(from,to);
  };
  const line = needle => {
    const result=html.split('\n').find(value=>value.includes(needle));
    expect(result).toBeTruthy();
    return result.trim();
  };
  vm.runInContext(catalog,context);
  vm.runInContext(section('const i18n = {','let currentLang = BypassLocale.resolve();')+
    section('function t(key, vars) {','function dynamicMessage(')+
    section('function esc(s) {','function clientSyncMessageHTML(')+
    section('function fmtNum(n) {','function fmtTime(iso) {')+
    line('const WC_MODE_BADGE=')+'\n'+
    section('function rolePIIDisplayLabel(value) {','const WC_REGO_SNIPPET=')+
    line('const n=(k,s)=>')+'\n'+line('const pl=(nu,k')+
    '\nthis.summary=n;this.accordion=pl;',context);
  const health=line("if(conflicts.length) health.push(tr('d.pol.h.conflict'");
  context.conflict=count=>{
    context.conflicts=Array(count).fill('synthetic');context.health=[];
    vm.runInContext(health,context);
    return context.health;
  };
  const guard=line("+acc('guard',").match(/,(`.*`),guardInner\)/);
  expect(guard).not.toBeNull();
  context.guard=count=>{
    context.W.topics_deny=Array(count).fill('synthetic');
    return vm.runInContext(guard[1],context);
  };
  return context;
}

// Curated labels: Arabic dual construct-state data scopes omit the final noon.
const phrases = {
  es:{
    0:['0 herramientas','0 modelos','0 ámbitos de datos','0 temas'],
    1:['1 herramienta','1 modelo','1 ámbito de datos','1 tema'],
    2:['2 herramientas','2 modelos','2 ámbitos de datos','2 temas'],
    3:['3 herramientas','3 modelos','3 ámbitos de datos','3 temas'],
    11:['11 herramientas','11 modelos','11 ámbitos de datos','11 temas'],
  },
  ar:{
    0:['0 أداة','0 نموذج','0 نطاق بيانات','0 موضوع'],
    1:['أداة','نموذج','نطاق بيانات','موضوع'],
    2:['أداتان','نموذجان','نطاقا بيانات','موضوعان'],
    3:['3 أدوات','3 نماذج','3 نطاقات بيانات','3 موضوعات'],
    11:['11 أداة','11 نموذجًا','11 نطاق بيانات','11 موضوعًا'],
  },
};
const obliqueDual=['أداتين','نموذجين','نطاقي بيانات','موضوعين'];
const units=['tool','model','scope','topic'];
const localizedNumber=(text,language,count)=>text.replace(/^\d+ /,new Intl.NumberFormat(language).format(count)+' ');

for (const language of ['es','ar']) {
  test.each([0,1,2,3,11])(`${language} policy summary, conflict and accordion grammar for %i`,count=>{
    const context=policyCounts(language);
    context.W.items=Array(count).fill('synthetic');
    for (const [index,unit] of units.entries()) {
      const standalone=localizedNumber(phrases[language][count][index],language,count);
      const object=language==='ar'&&count===2?obliqueDual[index]:standalone;
      expect(context.summary('items','d.pol.u.'+unit)).toBe(`<b>${object}</b>`);
      expect(context.accordion(count,'d.pol.u.'+unit)).toBe(standalone);
    }
    if (count===0) expect(context.conflict(count)).toEqual([]);
    else {
      const tools=localizedNumber(phrases[language][count][0],language,count);
      expect(context.conflict(count)).toEqual([language==='es'
        ? `Conflicto entre permitir y bloquear: ${tools} (prevalece el bloqueo).`
        : `تعارض بين السماح والحظر: ${tools} (الأولوية للحظر).`]);
    }
  });
}

for (const language of ['es','ar']) {
  test.each([1,2,3,11])(`${language} complete guard caption keeps its verb/object agreement for %i`,count=>{
    const context=policyCounts(language);
    const topic=language==='ar'&&count===2?obliqueDual[3]:localizedNumber(phrases[language][count][3],language,count);
    expect(context.guard(count)).toBe(`${context.t('d.pol.blocks')} ${topic} · ${context.t('d.pol.mode.monitor')} · ${context.t('d.pol.pii')} ${context.t('d.pol.pii.log')}`);
  });
}

test.each(['en','ru'])('%s policy output and bold summary retain original ungrouped counts',language=>{
  const context=policyCounts(language);
  for (const count of [0,1,2,3,11,1000]) {
    context.W.items=Array(count).fill('synthetic');
    for (const unit of units) {
      const key='d.pol.u.'+unit;
      const expected=`${count} ${context.t(key)}${language==='en'&&count!==1?'s':''}`;
      expect(context.summary('items',key)).toBe(`<b>${expected}</b>`);
      expect(context.accordion(count,key)).toBe(expected);
    }
    const expected=count?[context.t('d.pol.h.conflict',{n:count+' '+context.t('d.pol.u.tool')+(language==='en'&&count>1?'s':'')})]:[];
    expect(context.conflict(count)).toEqual(expected);
    const topics=`${count} ${context.t('d.pol.u.topic')}${language==='en'&&count!==1?'s':''}`;
    expect(context.guard(count)).toBe(`${context.t('d.pol.blocks')} ${topics} · ${context.t('d.pol.mode.monitor')} · ${context.t('d.pol.pii')} ${context.t('d.pol.pii.log')}`);
  }
});

const existingMetrics={
  en:{request:['request','requests','requests','requests'],token:['token','tokens','tokens','tokens'],error:['error','errors','errors','errors'],second:['second','seconds','seconds','seconds']},
  ru:{request:['запрос','запроса','запроса','запросов'],token:['токен','токена','токена','токенов'],error:['ошибка','ошибки','ошибки','ошибок'],second:['секунда','секунды','секунды','секунд']},
  es:{request:['solicitud','solicitudes','solicitudes','solicitudes'],token:['token','tokens','tokens','tokens'],error:['error','errores','errores','errores'],second:['segundo','segundos','segundos','segundos']},
  ar:{request:['طلب','طلبان','طلبات','طلبًا'],token:['رمز','رمزان','رموز','رمزًا'],error:['خطأ','خطآن','أخطاء','خطأً'],second:['ثانية','ثانيتان','ثوانٍ','ثانيةً']},
};
test.each(['en','ru','es','ar'])('%s existing metric labels and default count output stay unchanged',language=>{
  const context=policyCounts(language);
  for (const [unit,labels] of Object.entries(existingMetrics[language])) {
    for (const [index,count] of [1,2,3,11].entries()) {
      expect(context.metricUnitLabel(count,unit)).toBe(labels[index]);
      const expected=language==='ar'&&(count===1||count===2)?labels[index]:`${new Intl.NumberFormat(language).format(count)} ${labels[index]}`;
      expect(context.formatMetricCount(count,unit)).toBe(expected);
      // The new optional context cannot change existing metrics without an explicit alternate form.
      expect(context.formatMetricCount(count,unit,true)).toBe(expected);
    }
  }
});
