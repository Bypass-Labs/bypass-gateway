import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { expect, test } from 'vitest';

const root = new URL('../', import.meta.url);
const html = readFileSync(new URL('app.html', root), 'utf8');
const catalog = readFileSync(new URL('locales/app.js', root), 'utf8');
const section = (start, end) => {
  const from=html.indexOf(start), to=html.indexOf(end,from);
  expect(from).toBeGreaterThanOrEqual(0); expect(to).toBeGreaterThan(from);
  return html.slice(from,to);
};
const rawSummary='Created draft rule "Historical <name> & قيمة" with configured action monitor.\nOriginal evidence.';
const original = (changes={}) => ({revision:2,version:'pv_2_fixture',action:'policy.rule_create',source_screen:'rules',target:'rule:R-QA-1',summary:rawSummary,details:{rule_id:'R-QA-1',status:'draft',configured_action:'monitor'},created_at:'2026-10-18T12:00:00Z',...changes});
const phrases = {
  en:{action:'Rule created',summary:'Rule created. ID: {id} · Status: Draft · Configured action: Monitor'},
  ru:{action:'Правило создано',summary:'Правило создано. ID: {id} · Статус: Черновик · Настроенное действие: Монитор'},
  es:{action:'Regla creada',summary:'Regla creada. ID: {id} · Estado: Borrador · Acción configurada: Supervisar'},
  ar:{action:'إنشاء قاعدة',summary:'تم إنشاء قاعدة. المعرّف: {id} · الحالة: مسودة · الإجراء المضبوط: المراقبة'},
};
function harness(language,event=original()) {
  const elements=new Map(); let csv='';
  const element=id=>{
    if(!elements.has(id))elements.set(id,{innerHTML:'',textContent:'',firstElementChild:{},classList:{contains:()=>true},contains:()=>true,querySelector:()=>null});
    return elements.get(id);
  };
  const policy={revision:2,version:'pv_2_fixture',application_mode:'denylist',rules:[{id:'R-QA-1',name:'Historical <name> & قيمة'}],applications:[]};
  const context=vm.createContext({window:{},currentLang:language,
    document:{getElementById:element,querySelector:()=>null,activeElement:{},body:{appendChild:()=>{}},createElement:()=>({click:()=>{},remove:()=>{}})},
    Blob:class {constructor(parts){csv=parts.join('');}},URL:{createObjectURL:()=>'',revokeObjectURL:()=>{}},
    policyRuleCatalog:new Map([['R-QA-1',{name:'Renamed CURRENT name must not appear in history summary'}]]),
    currentPolicyHead:{can_manage:false,revision:2},getTenantPolicyHistory:async()=>({events:[event]}),getTenantPolicyVersion:async()=>({event,policy}),
    openDrawerShell:()=>{},fmtTime:value=>value,policyErrorMessage:error=>{throw error;},
    localizedStateMarkup:()=>'',localizedStateLabel:value=>value,policyModeLabel:value=>value,
    aiInstructionRetentionLabel:()=>'',aiInstructionRetentionMode:()=>'',policyVersionComparisonMarkup:()=>'',
  });
  vm.runInContext(catalog,context);
  const helperStart=html.indexOf('function policyHistoryActionLabel(');
  vm.runInContext(section('const i18n = {','let currentLang = BypassLocale.resolve();')+
    section('function t(key, vars) {','function applyAccountLocale(')+
    section('function esc(s) {','function clientSyncMessageHTML(')+
    section('function ruleStatusLabel(','const AI_INSTRUCTION_RETENTION_INFO =')+
    (helperStart<0?'':html.slice(helperStart,html.indexOf('window.openPolicyHistory = async',helperStart)))+
    section('window.openPolicyHistory = async','function policyVersionDiffValue(')+
    section('window.openPolicyRuleVersionHistory=async','window.openNewRuleDrawer=')+
    section('window.openPolicyVersion = async','window.previewPolicyRollback = async')+
    section('function policyHistoryMarkup(','// Per-OS traffic exclusions')+
    section('let policyHistoryExport=[];','window.verifyChain = async'),context);
  return {context,policy,element,csv:()=>csv,
    async rows(){await context.window.openPolicyHistory('all');const all=element('drawerBody').innerHTML;
      await context.window.openPolicyRuleVersionHistory('R-QA-1');return [all,element('drawerBody').innerHTML,context.policyHistoryMarkup([event],false)];},
    async version(){await context.window.openPolicyVersion(2);return element('drawerBody').innerHTML;},
    export(){context.event=event;vm.runInContext('policyHistoryExport=[event];window.exportPolicyHistoryCSV();',context);return csv;},
  };
}

for(const language of ['en','ru','es','ar']){
  test(`${language} all three history rows localize retained create metadata without the present rule name`,async()=>{
    const event=original(), before=JSON.stringify(event), h=harness(language,event);
    const id=language==='ar'?'\u2068R-QA-1\u2069':'R-QA-1';
    for(const markup of await h.rows()){
      expect(markup).toContain('class="policy-primary">'+phrases[language].action+'<');
      expect(markup).toContain(phrases[language].summary.replace('{id}',id));
      expect(markup).not.toContain('Renamed CURRENT');expect(markup).not.toContain('Historical &lt;name&gt;');
    }
    expect(JSON.stringify(event)).toBe(before);
  });
  test(`${language} version headline is localized while exact raw evidence and immutable snapshot remain`,async()=>{
    const event=original(), h=harness(language,event), markup=await h.version();
    const headline=markup.match(/<div class="policy-band"><h3>.*?<\/h3><p>(.*?)<\/p>/s)?.[1];
    expect(headline).toBe(phrases[language].summary.replace('{id}',language==='ar'?'\u2068R-QA-1\u2069':'R-QA-1'));
    expect(markup).toContain(h.context.esc(rawSummary));
    expect(markup).toContain(h.context.esc(JSON.stringify(h.policy,null,2)));
    const csv=h.export();expect(csv).toContain('"'+rawSummary.replaceAll('"','""')+'"');
    expect(csv).toContain('rule create');expect(csv).not.toContain(phrases[language].summary.split('{id}')[0]);
  });
  test(`${language} freeform and unknown/incomplete create events retain their original bytes`,async()=>{
    const events=[original({action:'policy.application_change'}),original({action:'policy.rollback'}),original({action:'policy.unknown_custom'}),
      original({details:null}),original({details:{rule_id:'R-QA-1',status:'draft'}}),original({target:'rule:OTHER'}),
      original({details:{rule_id:'',status:'draft',configured_action:'monitor'}}),
      original({details:{rule_id:42,status:'draft',configured_action:'monitor'}}),
      original({details:{rule_id:'R-QA-1',status:'archived',configured_action:'monitor'}}),
      original({details:{rule_id:'R-QA-1',status:'draft',configured_action:'allow'}})];
    for(const event of events){const before=JSON.stringify(event),h=harness(language,event);
      for(const markup of await h.rows())expect(markup).toContain(h.context.esc(rawSummary));
      expect(JSON.stringify(event)).toBe(before);
    }
  });
  test(`${language} identifiers are escaped and Arabic display-isolated without translating or mutating data`,async()=>{
    const id='R-<script>&"\'عربي',event=original({target:'rule:'+id,details:{rule_id:id,status:'draft',configured_action:'monitor'}}),h=harness(language,event);
    const display=language==='ar'?'\u2068'+id+'\u2069':id;
    for(const markup of await h.rows()){
      expect(markup).toContain(h.context.esc(display));expect(markup).not.toContain('<script>');
    }
    expect(event.details.rule_id).toBe(id);expect(event.summary).toBe(rawSummary);
  });
  test(`${language} only valid create status/action combinations receive generated presentation`,async()=>{
    for(const status of ['draft','active'])for(const action of ['monitor','block']){
      const h=harness(language,original({details:{rule_id:'R-QA-1',status,configured_action:action}}));
      for(const markup of await h.rows()){
        expect(markup).toContain(h.context.ruleStatusLabel(status));expect(markup).toContain(h.context.ruleActionLabel(action));
        expect(markup).not.toContain(h.context.esc(rawSummary));
      }
    }
  });
  test(`${language} unknown action identifiers and no-summary fallbacks stay honest`,async()=>{
    for(const action of ['policy.future_action','toString','policy.<img src=x>']){
      const h=harness(language,original({action,summary:''}));
      for(const markup of await h.rows())expect(markup).toContain(h.context.esc(action));
    }
  });
}

test('raw audit evidence and exports are never wired to a presentation formatter',()=>{
  expect(section('window.exportPolicyHistoryCSV = function()','window.verifyChain = async')).toContain("e.summary||''");
  expect(section('async function wcAuditInspect(','async function wcAuditRestore(')).toContain('esc(ev.summary)');
  expect(section('window.openPolicyVersion = async','window.previewPolicyRollback = async')).toContain("${t('d.ph.change_evidence')}</div><div class=\"drawer-v\">${esc(event.summary||t('d.ph.no_summary'))}");
});

const actionLabels={
  en:['Rule edited','Rule priority changed','Rule validated','Rule activated','Rule submitted for approval','Rule approved','Rule disabled','Rule archived'],
  ru:['Правило изменено','Приоритет правила изменён','Правило проверено','Правило активировано','Правило отправлено на одобрение','Правило одобрено','Правило отключено','Правило архивировано'],
  es:['Regla modificada','Prioridad de la regla modificada','Regla validada','Regla activada','Regla enviada para aprobación','Regla aprobada','Regla desactivada','Regla archivada'],
  ar:['تعديل قاعدة','تغيير أولوية القاعدة','التحقق من القاعدة','تفعيل القاعدة','إرسال القاعدة للموافقة','الموافقة على القاعدة','تعطيل القاعدة','أرشفة القاعدة'],
};
for(const language of ['en','ru','es','ar'])test(`${language} exact known rule actions localize without translating their arbitrary summaries`,async()=>{
  for(const [index,operation] of ['edit','priority','validate','activate','submit','approve','disable','archive'].entries()){
    const h=harness(language,original({action:'policy.rule_'+operation}));
    for(const markup of await h.rows()){
      expect(markup).toContain('class="policy-primary">'+actionLabels[language][index]+'<');
      expect(markup).toContain(h.context.esc(rawSummary));
    }
  }
});
