import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { expect, test } from 'vitest';

const root = new URL('../', import.meta.url);
const html = readFileSync(new URL('app.html', root), 'utf8');
const catalog = readFileSync(new URL('locales/app.js', root), 'utf8');

function renderers(language) {
  const context = vm.createContext({
    window:{}, currentLang:language,
    document:{body:{classList:{toggle(){}}}},
    wcState:{pol:{roles:[{name:'qa-role',models_allow:['qa-model']}],tel:{hasMembership:true,memberCount:{}}}},
    currentPolicyHead:{revision:7,can_manage:false},
    RULE_CAT_ORDER:['CUSTOM'], policyRuleSelectMode:false,
    policyRuleSelection:new Set(), policyRuleStaged:new Map(),
    ruleGroupLabel:()=> 'QA', ruleGroupDesc:()=>'',
    ruleCap:value=>String(value||''), ruleActionLabel:value=>value, ruleSevLabel:value=>value,
    wcRolePretty:role=>role.name, wcLocalWrites:()=>false,
    pageHead:()=>'', applyI18n(){},
  });
  const section = (start,end) => {
    const from=html.indexOf(start), to=html.indexOf(end,from);
    expect(from).toBeGreaterThanOrEqual(0);
    expect(to).toBeGreaterThan(from);
    return html.slice(from,to);
  };
  const mode = html.split('\n').find(line=>line.includes('const WC_MODE_BADGE='));
  expect(mode).toBeTruthy();
  vm.runInContext(catalog,context);
  vm.runInContext(section('const i18n = {','let currentLang = BypassLocale.resolve();')+
    section('function t(key, vars) {','function dynamicMessage(')+
    section('function esc(s) {','function clientSyncMessageHTML(')+
    section('function fmtNum(n) {','function fmtTime(iso) {')+
    mode+'\n'+section('function rolePIIDisplayLabel(value) {','const WC_REGO_SNIPPET=')+
    section('function wcPolTelFor(name){','/* a select preloaded')+
    section('function wcPolIndexPaint(root){','function wcPolPaint(){')+
    section('function renderGroupedRuleRows(rules, canManage){','window.wcRuleRowClick=')+
    '\nthis.translations=i18n;',context);
  const policyRoot = {innerHTML:'',querySelectorAll:()=>[],querySelector:()=>null};
  context.members=count=>{
    context.wcState.pol.tel.memberCount['qa-role']=count;
    context.wcPolIndexPaint(policyRoot);
    const subtitle=policyRoot.innerHTML.match(/<span class="sub">([^<]*)<\/span>/);
    expect(subtitle).not.toBeNull();
    return subtitle[1];
  };
  context.matches=(count, overrides={})=>{
    const markup=context.renderGroupedRuleRows([{
      id:'qa-rule',name:'QA rule',source:'manual',status:'active',severity:'medium',
      effective_action:'monitor',match_count:count,...overrides,
    }],false);
    const cell=markup.match(/<span class="m ([^"]*)" data-mobile-label="([^"]*)">([\s\S]*?)<\/span>/);
    expect(cell).not.toBeNull();
    return {zero:cell[1]==='zero',label:cell[2],content:cell[3]};
  };
  return context;
}

const counts=[0,1,2,3,11,1000];
const arabicMembers={0:'{n} عضو',1:'عضو',2:'عضوان',3:'{n} أعضاء',11:'{n} عضوًا',1000:'{n} عضو'};
const number=(language,count)=>new Intl.NumberFormat(language).format(count);

for (const language of ['es','ar']) {
  test.each(counts)(`${language} actual policy/rule rows display count %i without changing numeric emphasis`,count=>{
    const context=renderers(language), n=number(language,count);
    const members=language==='es'?`${n} ${count===1?'miembro':'miembros'}`:arabicMembers[count].replace('{n}',n);
    expect.soft(context.members(count)).toBe(`${context.t('d.pol.applieseveryone')} · ${members}`);
    const numeral=count?`<b>${n}</b>`:n;
    const matches=language==='es'?`${numeral} ${count===1?'coincidencia':'coincidencias'}`:`المطابقات: ${numeral}`;
    expect.soft(context.matches(count)).toEqual({zero:count===0,label:context.t('d.rk.col.matches'),content:matches});
  });
}

for (const language of ['en','ru']) {
  test.each(counts)(`${language} existing complete count expressions/markup remain unchanged at %i`,count=>{
    const context=renderers(language);
    expect(context.members(count)).toBe(`${context.t('d.pol.applieseveryone')} · ${count} ${context.t('d.pol.members')}`);
    const expected=count?`<b>${number(language,count)}</b> ${context.t('d.rk.matches')}`:`0 ${context.t('d.rk.matches')}`;
    expect(context.matches(count)).toEqual({zero:count===0,label:context.t('d.rk.col.matches'),content:expected});
  });
}

for (const language of ['es','ar']) {
  test(`${language} real renderer refreshes use current membership and preserve match-count precedence`,()=>{
    const context=renderers(language);
    context.wcState.pol.tel.ev={'qa-role':{users:99}};
    expect(context.members(1)).not.toContain('99');
    expect(context.members(2)).toContain(language==='es'?'2 miembros':'عضوان');
    const telemetry=context.matches(99,{telemetry:{match_count:3}});
    expect(telemetry.content).toContain(`<b>${number(language,3)}</b>`);
    expect(telemetry.content).not.toContain('99');
    // Existing truthy fallback is deliberately retained, including a zero telemetry count.
    expect(context.matches(11,{telemetry:{match_count:0}}).content).toContain(`<b>${number(language,11)}</b>`);
    expect(context.matches(0)).toMatchObject({zero:true});
    expect(context.matches('2')).toEqual(context.matches(2));
    expect(context.matches('invalid')).toEqual(context.matches(0));
  });
}

test('Arabic label/value text is escaped while only the live numeral is bold',()=>{
  const context=renderers('ar');
  context.translations.ar['d.rk.col.matches']='<em>QA & matches</em>';
  for (const count of [0,1,2]) {
    const n=number('ar',count);
    expect(context.matches(count)).toEqual({zero:count===0,label:'&lt;em&gt;QA &amp; matches&lt;/em&gt;',
      content:`&lt;em&gt;QA &amp; matches&lt;/em&gt;: ${count?`<b>${n}</b>`:n}`});
  }
});
