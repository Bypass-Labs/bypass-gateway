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
  await page.route('**/api/auth/session', route => route.fulfill({json:{tenant_id:'locale-qa',workspace_type:options.workspace || 'individual',demo:false,role:options.workspace==='organization_admin'?'admin':'member',needs_onboarding:false,can_join_organization:true}}));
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
