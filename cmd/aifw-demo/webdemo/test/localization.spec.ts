import { expect, test, type Page } from '@playwright/test';
import { join } from 'node:path';

const webRoot = join(process.cwd(), 'cmd/aifw-demo/webdemo');
async function dashboard(page: Page, options: { workspace?: string; language?: string; loadError?: boolean; saveError?: boolean } = {}) {
  const saved = new Map([['account-a', options.language || 'en'], ['account-b', 'en']]);
  const writes: unknown[] = [];
  await page.addInitScript(() => {
    if (!localStorage.getItem('wcf-auth-token')) localStorage.setItem('wcf-auth-token', 'account-a');
    localStorage.setItem('wcf-auth-email', 'qa@example.test');
    localStorage.setItem('wcf-visited', '1');
    localStorage.setItem('wcf-lang', 'ru');
    localStorage.setItem('aifw_lang', 'ar');
  });
  await page.route(/\/(?:ru\/|es\/|ar\/)?app(?:\?.*)?$/, route => route.fulfill({contentType:'text/html', path:join(webRoot,'app.html')}));
  await page.route(/\/(?:static|assets|locales)\/[^?]+(?:\?.*)?$/, route => {
    const path = new URL(route.request().url()).pathname;
    return route.fulfill({contentType:path.endsWith('.css')?'text/css':path.endsWith('.ttf')?'font/ttf':path.endsWith('.woff2')?'font/woff2':'text/javascript', path:join(webRoot,path.startsWith('/static/')?path.slice(8):path.slice(1))});
  });
  await page.route('**/api/**', route => route.fulfill({json:{}}));
  await page.route('**/api/auth/session', route => route.fulfill({json:{tenant_id:options.workspace==='pending'?'':'locale-qa',workspace_type:options.workspace || 'individual',demo:false,role:options.workspace==='organization_admin'?'admin':'member',needs_onboarding:options.workspace==='pending',can_join_organization:true}}));
  await page.route('**/api/user/preferences', async route => {
    if (route.request().method()==='PUT') {
      writes.push(route.request().postDataJSON());
      if (options.saveError) return route.fulfill({status:503,json:{error:'unavailable'}});
      saved.set(route.request().headers().authorization?.replace('Bearer ','') || '',route.request().postDataJSON().language);
    } else if (options.loadError) return route.fulfill({status:503,json:{error:'unavailable'}});
    const language = saved.get(route.request().headers().authorization?.replace('Bearer ','') || '') || 'en';
    return route.fulfill({json:{language}});
  });
  return {saved,writes};
}

for (const workspace of ['individual','organization_member','organization_admin']) {
  test(`${workspace} saves a language in personal Settings and restores it after reload`, async ({page}) => {
    const {saved,writes}=await dashboard(page,{workspace});
    await page.goto('/app?view=settings#personal');
    await expect(page.locator('html')).toHaveAttribute('lang','en');
    await expect(page.locator('#defaultLanguage')).toHaveValue('en');
    await page.locator('#defaultLanguage').selectOption('ar');
    await page.locator('#languageSettingsForm button[type=submit]').click();
    await expect(page.locator('html')).toHaveAttribute('lang','ar');
    await expect(page.locator('html')).toHaveAttribute('dir','rtl');
    await expect(page.locator('#defaultLanguage')).toHaveValue('ar');
    expect(saved.get('account-a')).toBe('ar');
    expect(writes).toEqual([{language:'ar'}]);
    await expect(page).toHaveURL(/\/app\?view=settings&tenant=locale-qa#personal$/);
    await page.reload();
    await expect(page.locator('#defaultLanguage')).toHaveValue('ar');
    await page.evaluate(()=>localStorage.setItem('wcf-auth-token','account-b'));
    await page.reload();
    await expect(page.locator('html')).toHaveAttribute('lang','en');
    await expect(page.locator('#defaultLanguage')).toHaveValue('en');
  });
}

for (const lang of ['en','ru','es','ar']) {
  test(`${lang} explicit link overrides the view without changing a saved default`, async ({page}) => {
    const {saved,writes}=await dashboard(page,{language:'es'});
    await page.goto(lang==='en'?'/app?view=settings&lang=en':`/${lang}/app?view=settings`);
    await expect(page.locator('html')).toHaveAttribute('lang',lang);
    await expect(page.locator('#defaultLanguage')).toHaveValue('es');
    await expect(page.locator('#languageSettingsTitle')).not.toContainText('d.settings');
    expect(saved.get('account-a')).toBe('es');
    expect(writes).toEqual([]);
    await expect(page.locator('.lang-switch')).toHaveCount(0);
  });
}

for (const [path, destination] of [
  ['/app?lang=en', '/join?lang=en'],
  ['/ar/app?lang=en', '/ar/join'],
]) {
  test(`pending workspace preserves the explicit locale from ${path}`, async ({page}) => {
    const {writes} = await dashboard(page, {workspace:'pending', language:'es'});
    await page.route(/\/(?:ar\/)?join(?:\?.*)?$/, route => route.fulfill({contentType:'text/html', body:'<html><body>Join workspace</body></html>'}));
    await page.goto(path);
    await expect(page).toHaveURL(new URL(destination, page.url()).href);
    expect(writes).toEqual([]);
  });
}

test('load and save failures remain visible and do not report success', async ({page}) => {
  const state=await dashboard(page,{language:'es',saveError:true});
  await page.goto('/app?view=settings');
  await expect(page.locator('#defaultLanguage')).toHaveValue('es');
  await page.locator('#defaultLanguage').selectOption('ar');
  await page.locator('#languageSettingsForm button[type=submit]').click();
  await expect(page.locator('#languageSettingsStatus')).toContainText('No se pudo');
  await expect(page.locator('#languageSettingsForm button[type=submit]')).toBeEnabled();
  expect(state.saved.get('account-a')).toBe('es');
  await page.route('**/api/user/preferences', route=>route.fulfill({status:503,json:{error:'unavailable'}}));
  await page.reload();
  await expect(page.locator('#languagePreferenceNotice')).toBeVisible();
  await expect(page.locator('#defaultLanguage')).toBeDisabled();
  await expect(page.locator('#retryLanguagePreference')).toBeVisible();
});

test('joining from personal Settings preserves an explicit English visit', async ({page}) => {
  const {writes}=await dashboard(page,{language:'ar'});
  await page.route(/\/join(?:\?.*)?$/, route=>route.fulfill({contentType:'text/html',body:'<html><body>Join workspace</body></html>'}));
  await page.goto('/app?view=settings&lang=en');
  await expect(page.locator('#defaultLanguage')).toHaveValue('ar');
  await page.locator('#userAvatar').click();
  await page.locator('#joinOrganizationMenuItem').click();
  await expect(page).toHaveURL(new URL('/join?source=settings&lang=en',page.url()).href);
  expect(writes).toEqual([]);
});

test('Arabic settings fit mobile and keep account identifiers isolated', async ({page}, testInfo) => {
  await page.setViewportSize({width:390,height:844});
  await dashboard(page,{language:'ar'});
  await page.goto('/app?view=settings');
  await expect(page.locator('#defaultLanguage')).toHaveValue('ar');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true);
  await expect(page.locator('#languageSettingsTitle')).toHaveCSS('font-family', /Noto Sans Arabic/);
  await expect(page.locator('#userMenuEmail')).toHaveAttribute('dir', 'ltr');
  await page.screenshot({path:testInfo.outputPath('arabic-settings-mobile.png'), fullPage:true});
  await page.locator('#mobileMenuButton').click();
  await expect(page.locator('#sideNav')).toBeVisible();
  const box=await page.locator('#sideNav').boundingBox();
  expect(box?.x).toBeGreaterThan(100);
});

for(const workspace of ['individual','organization_member','organization_admin']) {
  test(`${workspace} logout does not pass its saved default to the next account`, async ({page})=>{
    await dashboard(page,{workspace,language:'ar'});
    await page.route(/\/(?:ar\/)?login(?:\?.*)?$/,route=>route.fulfill({contentType:'text/html',body:'<html lang="en"><body>Sign in</body></html>'}));
    await page.goto('/app?view=settings');
    await expect(page.locator('#defaultLanguage')).toHaveValue('ar');
    await page.locator('#userAvatar').click();
    await page.locator('#logoutMenuItem').click();
    await expect.poll(()=>new URL(page.url()).pathname).toBe('/login');
  });
}

test('stale Settings never write with a replacement account credential',async ({page})=>{
  const {saved,writes}=await dashboard(page,{language:'ar'});
  await page.goto('/app?view=settings');
  await expect(page.locator('#defaultLanguage')).toHaveValue('ar');
  await page.locator('#defaultLanguage').selectOption('es');
  await page.evaluate(()=>localStorage.setItem('wcf-auth-token','account-b'));
  await page.locator('#languageSettingsForm button[type=submit]').click();
  await expect(page.locator('#defaultLanguage')).toHaveValue('en');
  await expect(page.locator('html')).toHaveAttribute('lang','en');
  expect(writes).toEqual([]);
  expect(saved.get('account-b')).toBe('en');
});

for(const boundary of ['session','preferences']) {
  test(`an old ${boundary} response cannot replace the current account or its language`,async ({page})=>{
    const {writes}=await dashboard(page,{language:'ar'});
    let release!:()=>void;
    let observed!:()=>void;
    const held=new Promise<void>(resolve=>{release=resolve;});
    const seen=new Promise<void>(resolve=>{observed=resolve;});
    let calls=0;
    await page.route(boundary==='session'?'**/api/auth/session':'**/api/user/preferences',async route=>{
      calls++;
      if(calls===1){observed();await held;}
      const first=calls===1;
      return route.fulfill({json:boundary==='session'
        ?{tenant_id:'locale-qa',workspace_type:'individual',demo:false,role:'member',needs_onboarding:false,can_join_organization:true,...(first?{token:'account-a-renewed'}:{})}
        :{language:first?'ar':'en'}});
    });
    await page.goto('/app?view=settings',{waitUntil:'commit'});
    await seen;
    await page.evaluate(()=>localStorage.setItem('wcf-auth-token','account-b'));
    release();
    await expect(page.locator('#workspaceAccessTitle')).toHaveText('Your session changed');
    expect(calls).toBe(1);
    await page.locator('#workspaceRetry').click();
    await expect(page.locator('#defaultLanguage')).toHaveValue('en');
    await expect(page.locator('html')).toHaveAttribute('lang','en');
    expect(await page.evaluate(()=>localStorage.getItem('wcf-auth-token'))).toBe('account-b');
    expect(writes).toEqual([]);
    expect(calls).toBe(2);
  });
}

test('explicit Arabic logout keeps the link override while implicit defaults stay private',async ({page})=>{
  await dashboard(page,{language:'en'});
  await page.route('**/ar/login',route=>route.fulfill({contentType:'text/html',body:'<html lang="ar"><body>تسجيل الدخول</body></html>'}));
  await page.goto('/ar/app?view=settings');
  await expect(page.locator('#defaultLanguage')).toHaveValue('en');
  await page.locator('#userAvatar').click();
  await page.locator('#logoutMenuItem').click();
  await expect.poll(()=>new URL(page.url()).pathname).toBe('/ar/login');
});

test('failed preference reads can recover without writing a guessed default',async ({page})=>{
  const {writes}=await dashboard(page,{loadError:true});
  await page.goto('/app?view=settings');
  await expect(page.locator('#defaultLanguage')).toBeDisabled();
  await page.route('**/api/user/preferences',route=>route.fulfill({json:{language:'es'}}));
  await page.locator('#retryLanguagePreference').click();
  await expect(page.locator('#defaultLanguage')).toHaveValue('es');
  await expect(page.locator('#defaultLanguage')).toBeEnabled();
  await expect(page.locator('#languagePreferenceNotice')).toBeHidden();
  expect(writes).toEqual([]);
});


test('public demo previews a locale without loading or saving account preferences',async ({page})=>{
  const {writes}=await dashboard(page);
  const preferenceRequests:string[]=[];
  page.on('request',request=>{if(new URL(request.url()).pathname==='/api/user/preferences')preferenceRequests.push(request.method());});
  await page.goto('/app?tenant=meridian&demo=1&view=settings');
  await expect(page.locator('#defaultLanguage')).toHaveValue('en');
  await page.locator('#defaultLanguage').selectOption('es');
  await page.locator('#languageSettingsForm button[type=submit]').click();
  await expect(page.locator('html')).toHaveAttribute('lang','es');
  await expect(page.locator('#defaultLanguage')).toHaveValue('es');
  expect(new URL(page.url()).pathname).toBe('/es/app');
  expect(new URL(page.url()).searchParams.get('demo')).toBe('1');
  expect(preferenceRequests).toEqual([]);
  expect(writes).toEqual([]);
});
