import { expect, test, type Browser, type Download, type Response, type TestInfo } from '@playwright/test';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, join } from 'node:path';

const webdemoDir = join(process.cwd(), 'cmd/aifw-demo/webdemo');
const sourcePath = join(webdemoDir, 'get-started.html');
const sum = (body: Buffer) => createHash('sha256').update(body).digest('hex');
// Localized Downloads uses the same embedded source, with only these two
// server-rendered fields changed. Keep full-byte verification for each route.
function downloadsSource(source: Buffer, language: string) {
  if (language === 'en') return source;
  return Buffer.from(source.toString()
    .replace('<html lang="en">', `<html lang="${language}">`)
    .replace('href="https://gateway.webcook.app/get-started"', `href="https://gateway.webcook.app/${language}/get-started"`));
}
// Published object types, including the release workflow's explicit macOS type.
const contentTypes: Record<string, string> = {
  '.msi': 'application/x-cfb', '.exe': 'application/x-msdownload', '.zip': 'application/zip',
  '.deb': 'application/x-deb', '.rpm': 'application/x-rpm',
  '.pkg': 'application/x-xar', '': 'application/x-elf',
};
type Artifact = { filename: string; download_url: string; sha256: string };

async function verifyDownloads(browser: Browser, origin: string, info: TestInfo) {
  const context = await browser.newContext({ acceptDownloads: true });
  context.setDefaultTimeout(15_000);
  context.setDefaultNavigationTimeout(20_000);
  const responses = new Map<string, Response>();
  const downloads: Download[] = [];
  const errors: string[] = [];
  const failures: { url: string; status: number }[] = [];
  const evidence: { origin: string; passed: boolean; views: object[]; downloads: object[]; http_errors: object[]; page_errors: string[]; page_sha256?: string; version?: string } = { origin, passed: false, views: [], downloads: [], http_errors: failures, page_errors: errors };
  context.on('response', response => {
    responses.set(response.url(), response);
    if (response.status() >= 400) failures.push({ url: response.url(), status: response.status() });
  });
  context.on('page', page => {
    page.on('pageerror', error => errors.push(error.message));
    page.on('download', download => downloads.push(download));
  });
  const page = await context.newPage();
  const source = await readFile(sourcePath);
  let artifacts: Artifact[] = [];
  const enabled = '[data-download-artifact][data-release-bound="true"], [data-download-windows-exe][data-release-bound="true"], [data-linux-recommended-download][data-release-bound="true"]';

  try {
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 });
      for (const lang of ['en', 'ru']) {
        const metadataReady = page.waitForResponse(response => new URL(response.url()).pathname === '/api/downloads/metadata');
        const route = lang === 'en' ? '/get-started' : `/${lang}/get-started`;
        const document = await page.goto(`${origin}${route}`, { waitUntil: 'networkidle' });
        expect(document?.status()).toBe(200);
        expect(new URL(document!.url()).origin, 'public page must stay on the qualified origin').toBe(origin);
        expect(new URL(document!.url()).pathname).toBe(route);
        const sourceHash = sum(downloadsSource(source, lang));
        expect(sum(await document!.body()), 'live HTML must match the verified checkout').toBe(sourceHash);
        await expect(page.locator('html')).toHaveAttribute('lang', lang);
        const metadataResponse = await metadataReady;
        expect(metadataResponse.status()).toBe(200);
        expect(new URL(metadataResponse.url()).origin, 'metadata must come from the qualified origin').toBe(origin);
        const metadata = await metadataResponse.json();
        expect(metadata.version).toMatch(/^\d+\.\d+\.\d+$/);
        expect(metadata.artifacts.length).toBeGreaterThan(0);
        if (evidence.version) {
          expect(metadata.version, 'release changed during qualification').toBe(evidence.version);
          expect(metadata.artifacts).toEqual(artifacts);
        }
        artifacts = metadata.artifacts;
        evidence.version = metadata.version;
        evidence.page_sha256 = sourceHash;
        for (const artifact of artifacts) {
          expect(artifact.sha256).toMatch(/^[a-f0-9]{64}$/);
          const url = new URL(artifact.download_url, origin);
          expect(url.origin).toBe(origin);
          expect(url.searchParams.getAll('version')).toEqual([metadata.version]);
        }
        await expect(page.locator(enabled)).toHaveCount(artifacts.length + 1);
        if (!artifacts.some(artifact => artifact.filename.startsWith('wcf-client-macos-'))) {
          await expect(page.locator('[data-download-artifact="wcf-client-macos-universal.pkg"]')).toHaveAttribute('aria-disabled', 'true');
        }
        for (const card of await page.locator('.dl-card').all()) {
          const details = card.locator(':scope > details.dl-install-details');
          const toggle = details.locator(':scope > summary');
          await expect(toggle).toHaveText(lang === 'ru' ? 'Подробности установки' : 'Installation details');
          await expect(details).not.toHaveAttribute('open', '');
          expect(await card.innerText()).not.toMatch(/evaluation|qualification|attestation|SHA-256|оценочн|квалификац/i);
          await expect(card.locator('a.btn.primary:visible')).toHaveCount(1);
          await toggle.focus();
          await page.keyboard.press('Enter');
          await expect(details).toHaveAttribute('open', '');
          await expect(toggle).toBeFocused();
          expect(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)).toBe(false);
          await page.keyboard.press('Space');
          await expect(details).not.toHaveAttribute('open', '');
          await expect(toggle).toBeFocused();
        }
        await expect(page.locator('[data-linux-other-downloads]')).not.toHaveAttribute('open', '');
        expect(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)).toBe(false);
        evidence.views.push({ language: lang, width, keyboard_disclosures: 'pass', layout: 'pass' });
        await page.screenshot({ path: info.outputPath(`downloads-${lang}-${width}.png`), fullPage: true, animations: 'disabled' });
      }
    }

    const count = await page.locator(enabled).count();
    const downloaded = new Set<string>();
    for (let index = 0; index < count; index++) {
      await page.goto(`${origin}/get-started?lang=en`, { waitUntil: 'networkidle' });
      await expect(page.locator(enabled)).toHaveCount(count);
      await page.locator('[data-linux-other-toggle]').click();
      const link = page.locator(enabled).nth(index);
      const disclosure = link.locator('xpath=ancestor::details[1]');
      if (await disclosure.count() && !await disclosure.evaluate(node => (node as HTMLDetailsElement).open)) {
        await disclosure.locator(':scope > summary').click();
      }
      const href = new URL((await link.getAttribute('href'))!, origin).href;
      const artifact = artifacts.find(item => new URL(item.download_url, origin).href === href);
      expect(artifact, 'every enabled CTA must match immutable metadata').toBeDefined();
      // Same-origin attachments can use the original page; CDN redirects can
      // open a popup. The context-level page listener covers both paths.
      const before = downloads.length;
      await link.click();
      await expect.poll(() => downloads.length, { timeout: 45_000 }).toBe(before + 1);
      const download = downloads[before];
      expect(await download.failure()).toBeNull();
      const body = await readFile((await download.path())!);
      const response = responses.get(download.url());
      expect(response, 'retain the actual browser attachment response').toBeDefined();
      const contentType = (await response!.headerValue('content-type')) || '';
      const length = await response!.headerValue('content-length');
      const digest = sum(body);
      const expectedType = contentTypes[extname(artifact!.filename)];
      evidence.downloads.push({ cta: href, url: download.url(), status: response!.status(), filename: download.suggestedFilename(), content_type: contentType, expected_content_type: expectedType, bytes: body.length, sha256: digest, expected_sha256: artifact!.sha256 });
      expect(response!.status()).toBe(200);
      expect(expectedType, 'every published artifact needs a media-type contract').toBeDefined();
      expect(contentType.split(';', 1)[0].trim().toLowerCase(), `download content type mismatch: ${artifact!.filename}`).toBe(expectedType);
      if (length !== null) expect(Number(length)).toBe(body.length);
      expect(body.length).toBeGreaterThan(0);
      expect(download.suggestedFilename()).toBe(artifact!.filename);
      expect(new URL(download.url()).pathname).toBe(`/v${evidence.version}/${artifact!.filename}`);
      expect(digest, `download checksum mismatch: ${artifact!.filename}`).toBe(artifact!.sha256);
      downloaded.add(artifact!.filename);
      for (const popup of context.pages()) if (popup !== page) await popup.close();
    }
    expect([...downloaded].sort()).toEqual(artifacts.map(item => item.filename).sort());
    expect(errors).toEqual([]);
    expect(failures).toEqual([]);
    evidence.passed = true;
  } finally {
    const evidencePath = info.outputPath('public-download-evidence.json');
    await writeFile(evidencePath, JSON.stringify(evidence, null, 2));
    await info.attach('public-download-evidence', { path: evidencePath, contentType: 'application/json' });
    await context.close();
  }
}

test.describe('public download gate contract', () => {
  for (const fault of ['none', 'bytes', 'content-type', 'localized-html']) {
    const name = fault === 'bytes' ? 'rejects corrupted attachment bytes' : fault === 'content-type' ? 'rejects incorrect attachment content type' : fault === 'localized-html' ? 'rejects mismatched localized page bytes' : 'qualifies every published CTA and leaves unpublished macOS disabled';
    test(name, async ({ browser }, info) => {
      test.setTimeout(90_000);
      const source = await readFile(sourcePath);
      const localeScripts = new Map<string, Buffer>();
      for (const path of ['assets/locale.js', 'locales/get-started.js']) {
        localeScripts.set('/' + path, await readFile(join(webdemoDir, path)));
      }
      const filenames = ['wcf-client-windows-amd64.msi', 'wcf-client-windows-amd64.exe', 'wcf-sensor-chrome.zip', ...['amd64', 'arm64'].flatMap(arch => ['', '.deb', '.rpm'].map(ext => `wcf-client-linux-${arch}${ext}`))];
      const bytes = Buffer.from('download gate fixture\n');
      const artifacts = filenames.map(filename => ({ filename, download_url: `/downloads/${filename === 'wcf-client-windows-amd64.msi' ? 'wcf-client.msi' : filename}?version=1.2.3`, sha256: sum(bytes), signing_state: filename.endsWith('.msi') ? 'authenticode_verified' : 'unsigned', native_validation_state: 'not_run' }));
      const server = createServer((request, response) => {
        const url = new URL(request.url!, 'http://fixture');
        if (localeScripts.has(url.pathname)) {
          response.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' }).end(localeScripts.get(url.pathname));
        } else if (url.pathname === '/get-started' || url.pathname === '/ru/get-started') {
          const language = url.pathname.startsWith('/ru/') ? 'ru' : 'en';
          const body = downloadsSource(source, language);
          response.writeHead(200, { 'content-type': 'text/html' }).end(fault === 'localized-html' && language === 'ru' ? Buffer.concat([body, Buffer.from('<!-- stale page -->')]) : body);
        } else if (/^\/(?:ru\/|es\/|ar\/)?join$/.test(url.pathname)) {
          response.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><title>Fixture join</title><main>Join organization</main>');
        } else if (url.pathname === '/api/downloads/metadata') {
          response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ schema_version: 4, version: '1.2.3', release_date: '2026-07-13', channel: 'evaluation', checksums_url: '/downloads/checksums.txt?version=1.2.3', artifacts }));
        } else if (url.pathname.startsWith('/downloads/')) {
          const artifact = artifacts.find(item => item.download_url === request.url);
          if (!artifact) return void response.writeHead(404).end();
          response.writeHead(302, { location: `/v1.2.3/${artifact.filename}` }).end();
        } else if (url.pathname.startsWith('/v1.2.3/')) {
          const filename = url.pathname.slice('/v1.2.3/'.length);
          const body = fault === 'bytes' ? Buffer.from('corrupted fixture\n') : bytes;
          response.writeHead(200, { 'content-type': fault === 'content-type' ? 'image/png' : contentTypes[extname(filename)], 'content-length': body.length, 'content-disposition': `attachment; filename="${filename}"` }).end(body);
        } else {
          response.writeHead(204).end();
        }
      });
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
      const address = server.address() as { port: number };
      try {
        const result = verifyDownloads(browser, `http://127.0.0.1:${address.port}`, info);
        if (fault === 'bytes') await expect(result).rejects.toThrow(/download checksum mismatch/);
        else if (fault === 'content-type') await expect(result).rejects.toThrow(/download content type mismatch/);
        else if (fault === 'localized-html') await expect(result).rejects.toThrow(/live HTML must match the verified checkout/);
        else await result;
      } finally {
        await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
      }
    });
  }
});

// Qualify the active origin; add the future hostname only after DNS/TLS/auth
// activation. Redirecting away from the qualified origin still fails above.
for (const origin of ['https://gateway.webcook.app']) {
  test(`live public download promotion (${origin})`, async ({ browser }, info) => {
    test.skip(process.env.AIFW_PUBLIC_DOWNLOAD_E2E !== '1', 'Requires explicit live public qualification.');
    test.setTimeout(10 * 60_000);
    await verifyDownloads(browser, origin, info);
  });
}
