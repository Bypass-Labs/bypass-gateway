import { expect, test } from '@playwright/test';

// Public defaults must not follow the browser locale or legacy global storage.
test.use({locale:'ar-EG'});
test.beforeEach(async ({page})=>{
  await page.addInitScript(()=>{localStorage.setItem('wcf-lang','ru');localStorage.setItem('aifw_lang','ar');});
});

const publicPages = ['/', '/platform', '/security', '/productivity', '/cost-savings', '/contact', '/get-started', '/docs'];

for (const width of [390, 1440]) {
  for (const language of ['en', 'ru', 'es', 'ar']) {
    test(`Bypass public identity stays readable at ${width}px in ${language}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      for (const route of publicPages) {
        const path = language === 'en' ? route : `/${language}${route === '/' ? '/' : route}`;
        await page.goto(path);
        await page.waitForLoadState('networkidle');
        await page.evaluate(() => document.fonts.ready);
        await expect(page).toHaveTitle(/Bypass Gateway/);
        await expect(page.locator('html')).toHaveAttribute('lang', language);
        await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', `https://gateway.webcook.app${path}`);
        await expect(page.locator('.lang-toggle, .login-lang, .lang-switch')).toHaveCount(0);
        const brand = page.locator('header .brand, nav .brand').first();
        await expect(brand).toHaveAccessibleName(/Bypass Gateway/);
        const mark = await brand.locator('svg, img').first().boundingBox();
        expect(mark?.width, `${path}: wordmark must not shrink into unreadable text`).toBeGreaterThan(150);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), path).toBe(true);
        // Installed paths and the active hostname remain compatibility identifiers.
        const visible = (await page.locator('body').innerText()).replaceAll('/Library/Application Support/WebCook/WCF Client', '').replaceAll('gateway.webcook.app', '');
        expect(visible, path).not.toMatch(/webcook|\bWCF (?:Client|Gateway)\b/i);
        expect(await page.locator('body').evaluate(el => getComputedStyle(el).fontFamily)).toContain(language === 'ar' ? 'Noto Sans Arabic' : 'Space Grotesk');
        expect(await page.locator('img').evaluateAll(images => images.every(img => !img.complete || img.naturalWidth > 0)), path).toBe(true);
      }
    });
  }
}

for (const colorScheme of ['light', 'dark'] as const) {
  test(`Bypass sign-in and demo controls remain legible in ${colorScheme} mode`, async ({ page }) => {
    await page.emulateMedia({ colorScheme });
    for (const [route, selector] of [
      ['/login', '.login-btn-primary'],
      ['/docs', '.tb-cta'],
      [`/demo?theme=${colorScheme}`, '#btn-explore'],
    ]) {
      await page.goto(route);
      await page.waitForLoadState('networkidle');
      await expect(page).toHaveTitle(/Bypass Gateway/);
      const control = page.locator(selector).first();
      await expect(control).toBeVisible();
      const ratio = await control.evaluate(el => {
        const style = getComputedStyle(el);
        const luminance = (color: string) => {
          const channels = color.match(/[\d.]+/g)!.slice(0, 3).map(Number).map(v => {
            const n = v / 255;
            return n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4;
          });
          return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
        };
        const a = luminance(style.color), b = luminance(style.backgroundColor);
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      });
      expect(ratio, `${route}: action text contrast`).toBeGreaterThanOrEqual(4.5);
    }
  });
}

test('Bypass brand assets and font notices work without third-party font services', async ({ request }) => {
  for (const name of ['space-grotesk', 'jetbrains-mono']) {
    const font = await request.get(`/assets/fonts/${name}-latin.woff2`);
    expect(font.status()).toBe(200);
    expect(font.headers()['content-type']).toBe('font/woff2');
    expect((await font.body()).subarray(0, 4).toString()).toBe('wOF2');
    const license = await request.get(`/assets/fonts/${name}-OFL.txt`);
    expect(license.status()).toBe(200);
    expect(await license.text()).toContain('SIL OPEN FONT LICENSE');
  }
  for (const asset of ['/logo.svg', '/logo-shield.svg', '/logo-shield-dark.svg', '/logo-wordmark-light.svg', '/logo-wordmark-dark.svg']) {
    const response = await request.get(asset);
    expect(response.status()).toBe(200);
    expect(response.headers()['content-type']).toContain('image/svg+xml');
    const svg = await response.text();
    expect(svg).toContain('Bypass Gateway');
    expect(svg).not.toMatch(/<script|\bon\w+=|webcook/i);
  }
});
